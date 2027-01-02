"""Regression tests for repo playbooks, pulse hydration, honest hold timers, read-only reads,
GitHub signals and repo collaborator discovery. All fixtures are synthetic.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import pytest

from wavelength import cli, db, graph, mcp_server, playbooks, policy, pulse, sync_z0id
from wavelength.adapters.github import GitHubClient

REPO = "Acme-Labs/Widget"
REPO_URL = f"https://github.com/{REPO}"


def _ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(autouse=True)
def _no_env_owner(monkeypatch):
    monkeypatch.delenv("WAVELENGTH_OWNER", raising=False)


@contextmanager
def read_only(path):
    """A connection on which any write raises."""
    conn = sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def _person(conn, handle: str) -> int:
    return graph.get_or_create(conn, "github", handle, "REL_ME_RECIPROCAL", url=f"https://github.com/{handle}")


def _owner(conn) -> int:
    eid = _person(conn, "alice-dev")
    db.set_meta(conn, "owner_entity_id", str(eid))
    return eid


def _touch(conn, eid: int, when: str, *, direction: str = "out", kind: str = "pr", repo: str = REPO,
           summary: str | None = None) -> None:
    with conn:
        conn.execute(
            "INSERT INTO touches(entity_id, channel, direction, kind, summary, url, occurred_at)"
            " VALUES (?, 'github', ?, ?, ?, ?, ?)",
            (eid, direction, kind, repo if summary is None else summary,
             f"https://github.com/{repo}/pull/1" if repo else "", when))


def _hold(conn, eid: int, state: str, changed: str, cooldown: str | None = None) -> None:
    graph.set_state(conn, eid, state)
    with conn:
        conn.execute("UPDATE targets SET state_changed_at=?, cooldown_until=? WHERE entity_id=?",
                     (changed, cooldown, eid))


def _target_row(conn, eid: int) -> tuple:
    return tuple(conn.execute(
        "SELECT state, state_changed_at, cooldown_until, note FROM targets WHERE entity_id=?", (eid,)).fetchone())


def _raw_playbook(conn, repo: str, updated: str, *, rules=(), bans=(), cap=None, sections=()) -> None:
    """Insert without lowercasing, as older syncs did."""
    with conn:
        conn.execute(
            "INSERT INTO repo_playbooks(repo, max_open_prs, rules_json, bans_json, sections_json, updated_at)"
            " VALUES (?,?,?,?,?,?)",
            (repo, cap, json.dumps(list(rules)), json.dumps(list(bans)), json.dumps(list(sections)), updated))


def _mcp(path, name: str, args: dict) -> dict:
    res = mcp_server.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}, str(path)
    )["result"]
    assert not res.get("isError"), res
    return json.loads(res["content"][0]["text"])


NEXUS_SCHEMA = """
CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, url TEXT DEFAULT '',
    source TEXT NOT NULL DEFAULT 'seed', meta_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE identities (person_id TEXT, platform TEXT, handle_or_url TEXT, proof TEXT);
CREATE TABLE graph_edges (src TEXT, dst TEXT, kind TEXT, context TEXT DEFAULT '', weight REAL DEFAULT 1.0,
    evidence_url TEXT DEFAULT '');
CREATE TABLE people_ledger (id INTEGER PRIMARY KEY, gh TEXT UNIQUE, notes TEXT DEFAULT '');
CREATE TABLE targets (person_id INTEGER PRIMARY KEY, state TEXT NOT NULL, cooldown_until TEXT,
    awaiting_recip INTEGER DEFAULT 0, tier TEXT DEFAULT 'tier_a_peer');
CREATE TABLE touches (id INTEGER PRIMARY KEY, person_id INTEGER, channel TEXT, repo TEXT, kind TEXT,
    url TEXT, ts TEXT);
CREATE TABLE repo_playbooks (repo TEXT, max_open_prs INTEGER, green_patterns_json TEXT,
    red_autobans_json TEXT, archetype TEXT);
CREATE TABLE dev_pulse (login TEXT, ring TEXT, velocity_score REAL, commits_30d INTEGER);
"""


def _nexus(path, outbound_ts: str, *, bans=("never force push",)):
    con = sqlite3.connect(path)
    con.executescript(NEXUS_SCHEMA)
    for pid, handle, state, awaiting, tier in (
        (1, "alice-dev", "DIRECT", 0, "owner"),
        (2, "bob-builds", "VALUE_SHIPPED", 1, "a"),
    ):
        con.execute("INSERT INTO entities(id, kind, label) VALUES (?, 'person', ?)", (f"person:gh:{handle}", handle))
        con.execute("INSERT INTO identities VALUES (?, 'github', ?, 'seed')", (f"person:gh:{handle}", handle))
        con.execute("INSERT INTO people_ledger(id, gh) VALUES (?, ?)", (pid, handle))
        con.execute("INSERT INTO targets(person_id, state, awaiting_recip, tier) VALUES (?,?,?,?)",
                    (pid, state, awaiting, tier))
    con.execute("INSERT INTO graph_edges(src, dst, kind, evidence_url) VALUES (?,?,?,?)",
                ("person:gh:alice-dev", "person:gh:bob-builds", "merged_by", "https://github.com/acme-labs/gadget"))
    con.execute("INSERT INTO touches(person_id, channel, repo, kind, url, ts) VALUES (2,'github',?,'pr',?,?)",
                (REPO, f"{REPO_URL}/pull/9", outbound_ts))
    con.execute("INSERT INTO repo_playbooks VALUES (?, 3, ?, ?, 'CARRIER_REVIEW')",
                (REPO, json.dumps(["run the tests"]), json.dumps(list(bans))))
    con.execute("INSERT INTO dev_pulse VALUES ('bob-builds', 'hot', 99.0, 4)")
    con.commit()
    con.close()
    return path


# --- 1. playbooks ---------------------------------------------------------------------------

def test_mixed_case_playbook_is_readable_and_preflights_without_resync(conn):
    _raw_playbook(conn, REPO, _ago(1), bans=["force push"], sections=[{"archetype": "CARRIER_REVIEW"}])
    for name in (REPO, REPO.lower(), REPO.upper()):
        assert playbooks.get_playbook(conn, name)["found"] is True
    result = playbooks.preflight_pr(conn, REPO.lower(), "Fix", "I did a force push")
    assert result["problems"] == ["repo bans: force push"]
    # Synced metadata objects in sections_json are not required PR sections (they used to crash).
    assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is True


def test_normalize_merges_case_variants_newest_wins_and_keeps_policy_blocks(conn):
    _raw_playbook(conn, REPO.lower(), _ago(30), rules=["old rule"], bans=["AI_BAN", "stale"], cap=2)
    _raw_playbook(conn, REPO, _ago(1), rules=["new rule"], bans=["fresh"])
    _raw_playbook(conn, "Other/Repo", _ago(1))
    with conn:
        assert playbooks.normalize_repo_case(conn) == 2
    assert [r[0] for r in conn.execute("SELECT repo FROM repo_playbooks ORDER BY repo")] == [
        "acme-labs/widget", "other/repo"]
    merged = playbooks.get_playbook(conn, REPO)
    assert merged["rules"] == ["new rule"]
    assert merged["bans"] == ["AI_BAN", "fresh"]
    assert merged["max_open_prs"] == 2  # empty on the newer row, so the older value survives
    assert playbooks.normalize_repo_case(conn) == 0


def test_sync_writes_lowercase_keys_and_repairs_existing_rows(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    with db.connect(db_path) as conn:
        _raw_playbook(conn, REPO, _ago(40), rules=["older"])
        _raw_playbook(conn, REPO.lower(), _ago(50), bans=["AI_BAN"])
        sync_z0id.sync_from_z0id(conn, nexus)
        sync_z0id.sync_from_z0id(conn, nexus)
        rows = conn.execute("SELECT repo, bans_json FROM repo_playbooks").fetchall()
        assert [r["repo"] for r in rows] == [REPO.lower()]
        assert json.loads(rows[0]["bans_json"]) == ["AI_BAN", "never force push"]


def _fake_github(files: dict[str, str]) -> GitHubClient:
    def transport(method, url, headers, body):
        if url.endswith("/repos/acme-labs/widget"):
            return 200, {}, json.dumps({"default_branch": "trunk"}).encode()
        path = url.split("/contents/", 1)[1]
        return (200, {}, files[path].encode()) if path in files else (404, {}, b"{}")

    return GitHubClient(token="t", transport=transport)


@pytest.mark.parametrize("path", ["AI_POLICY.md", "docs/dev/AI_Policy.md", "AGENTS.md", "CLAUDE.md"])
def test_learn_playbook_finds_ai_ban_in_each_policy_file(conn, path):
    client = _fake_github({path: "# Contributions\nWe do not accept AI-generated pull requests.\n"})
    learned = playbooks.learn_playbook(conn, client, "acme-labs/widget")
    assert learned["bans"][0] == "AI_BAN"
    verdict = policy.check_repo_policy(conn, REPO)
    assert verdict["blocked"] is True and verdict["kind"] == "AI_BAN"
    assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is False
    source = conn.execute("SELECT source_url FROM repo_playbooks").fetchone()[0]
    assert source == f"https://github.com/acme-labs/widget/blob/trunk/{path}"


def test_learn_playbook_keeps_agent_code_style_out_of_bans(conn):
    client = _fake_github({
        "CONTRIBUTING.md": "Please keep at most 2 open PRs.\nPing @carol-ml for review.\n",
        "AGENTS.md": "Never use global state.\nPull requests must disclose AI assistance.\n",
        "CLAUDE.md": "@AGENTS.md\n",
    })
    learned = playbooks.learn_playbook(conn, client, "acme-labs/widget")
    assert learned["max_open_prs"] == 2
    assert "Pull requests must disclose AI assistance." in learned["rules"]
    assert not any("global state" in ban for ban in learned["bans"])
    assert learned["reviewers"] == ["carol-ml"]
    assert policy.check_repo_policy(conn, REPO)["blocked"] is False


@pytest.mark.parametrize("contributing", [
    "### Models we do not accept\n\nWe close PRs when the author says that a Gemini model wrote any of the code.\n",
    "## AI PRs Welcome!\nWe review every human-only-written application carefully.\n",
])
def test_learn_playbook_does_not_turn_contributing_nuance_into_a_repo_block(conn, contributing):
    playbooks.learn_playbook(conn, _fake_github({"CONTRIBUTING.md": contributing}), "acme-labs/widget")
    assert policy.check_repo_policy(conn, REPO)["blocked"] is False
    assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is True


def test_mcp_playbook_reports_repo_policy_without_a_playbook(db_path):
    with db.connect(db_path) as conn:
        conn.execute("INSERT INTO repo_intel(repo, topics_json, updated_at) VALUES (?,?,?)",
                     (REPO, '["policy:AI_BAN"]', _ago(0)))
        conn.commit()
    out = _mcp(db_path, "wavelength_playbook", {"repo": REPO.lower()})
    assert out["found"] is False
    assert out["repo_policy"]["found"] is True and out["repo_policy"]["kind"] == "AI_BAN"


# --- 2. active repos and pulse --------------------------------------------------------------

def test_who_orders_repos_by_touch_then_pulse_then_edge_strength(conn):
    me, bob = _owner(conn), _person(conn, "bob-builds")
    _touch(conn, bob, _ago(9), repo="acme-labs/older")
    _touch(conn, bob, _ago(2), repo="acme-labs/newer")
    with conn:
        conn.execute("INSERT INTO dev_pulse(handle, label, score, active_repos_json, computed_at)"
                     " VALUES ('bob-builds', 'hot', 50, ?, ?)", ('["acme-labs/pulsed"]', _ago(0)))
    graph.add_edge(conn, me, bob, "shared_threads", "https://github.com/acme-labs/weak")
    graph.add_edge(conn, me, bob, "merged_by", "https://github.com/acme-labs/strong/pull/3")
    graph.add_edge(conn, me, bob, "x_following", "https://github.com/bob-builds")
    graph.add_edge(conn, bob, me, "follows", "https://github.com/sponsors/bob-builds")
    assert graph.who(conn, "bob-builds")["active_repos"] == [
        "acme-labs/newer", "acme-labs/older", "acme-labs/pulsed", "acme-labs/strong", "acme-labs/weak"]


def test_sync_hydrates_pulse_repos_and_summary(tmp_path, db_path):
    when = _ago(3)
    nexus = _nexus(tmp_path / "nexus.db", when)
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        row = conn.execute("SELECT * FROM dev_pulse WHERE handle='bob-builds'").fetchone()
        assert json.loads(row["active_repos_json"]) == [REPO, "acme-labs/gadget"]
        assert row["summary"] == (
            f"GitHub: 1 touch, last {when[:10]}; merged_by; repos: {REPO}, acme-labs/gadget")
        first = tuple(row)[:6]
        sync_z0id.sync_from_z0id(conn, nexus)
        assert tuple(conn.execute("SELECT * FROM dev_pulse WHERE handle='bob-builds'").fetchone())[:6] == first
        conn.execute("UPDATE dev_pulse SET summary='hand written'")
        conn.commit()
        sync_z0id.sync_from_z0id(conn, nexus)
        assert pulse.pulse_items(conn)[0]["summary"] == "hand written"


def test_pulse_items_enriches_empty_rows_without_writing(conn, db_path):
    bob = _person(conn, "bob-builds")
    _touch(conn, bob, _ago(1))
    with conn:
        conn.execute("INSERT INTO dev_pulse(handle, label, score, computed_at) VALUES ('bob-builds','hot',9,?)",
                     (_ago(0),))
    with read_only(db_path) as ro:
        item = pulse.pulse_items(ro)[0]
    assert item["active_repos"] == [REPO] and item["summary"].startswith("GitHub: 1 touch")
    assert tuple(conn.execute("SELECT active_repos_json, summary FROM dev_pulse").fetchone()) == ("[]", "")


# --- 3. honest AWAITING_RECIP timestamps ----------------------------------------------------

def test_sync_stamps_the_outreach_time_and_repairs_old_sync_stamps(tmp_path, db_path):
    when = _ago(3)
    nexus = _nexus(tmp_path / "nexus.db", when)
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        bob = graph.find_entity(conn, "github", "bob-builds")
        assert _target_row(conn, bob)[:2] == ("AWAITING_RECIP", when)
        conn.execute("UPDATE targets SET state_changed_at=? WHERE entity_id=?", (_ago(0), bob))
        conn.commit()
        sync_z0id.sync_from_z0id(conn, nexus)
        assert _target_row(conn, bob)[:2] == ("AWAITING_RECIP", when)
        recip = graph.check_reciprocity(conn, bob)
        assert recip["reason"] == f"already reached out on {when}; wait for a reply"


def test_read_uses_outreach_time_for_reason_and_timeout(conn):
    recent, old = _person(conn, "bob-builds"), _person(conn, "carol-ml")
    for eid, days in ((recent, 5), (old, 20)):
        _hold(conn, eid, "AWAITING_RECIP", _ago(0))
        _touch(conn, eid, _ago(days))
    waiting = graph.check_reciprocity(conn, recent)
    assert waiting["state"] == "AWAITING_RECIP" and _ago(5)[:10] in waiting["reason"]
    timed_out = graph.check_reciprocity(conn, old)
    assert timed_out["state"] == "COOLDOWN_30D" and timed_out["can_dm"] is False
    # 14 days of waiting plus 30 of cooldown, counted from the outreach 20 days ago.
    assert timed_out["cooldown_until"][:10] == _ago(-24)[:10]


def test_hold_without_outbound_touch_keeps_the_stored_stamp(conn):
    eid = _person(conn, "bob-builds")
    stamp = _ago(2)
    _hold(conn, eid, "AWAITING_RECIP", stamp)
    _touch(conn, eid, _ago(40), direction="in", kind="comment")
    assert graph.check_reciprocity(conn, eid)["reason"] == f"already reached out on {stamp}; wait for a reply"


def test_newer_dm_traffic_is_not_overridden_by_an_old_public_touch(conn):
    eid = _person(conn, "bob-builds")
    _hold(conn, eid, "AWAITING_RECIP", _ago(0))
    _touch(conn, eid, _ago(60))
    _touch(conn, eid, _ago(3), direction="in", kind="dm", repo="", summary=f"sync:dm sent=2 recv=2 last={_ago(3)}")
    recip = graph.check_reciprocity(conn, eid)
    assert recip["state"] == "AWAITING_RECIP" and _ago(3)[:10] in recip["reason"]


# --- 4. read-only reads and GitHub signals --------------------------------------------------

def test_reads_never_write_even_when_holds_have_expired(conn, db_path):
    _owner(conn)
    waited, cooled = _person(conn, "bob-builds"), _person(conn, "carol-ml")
    _hold(conn, waited, "AWAITING_RECIP", _ago(30))
    _hold(conn, cooled, "COOLDOWN_30D", _ago(40), _ago(10))
    _touch(conn, waited, _ago(30))
    before = [_target_row(conn, waited), _target_row(conn, cooled)]
    with read_only(db_path) as ro:
        assert graph.check_reciprocity(ro, waited)["state"] == "COOLDOWN_30D"
        assert graph.check_reciprocity(ro, cooled)["state"] == "UNTOUCHED"
        assert graph.who(ro, "bob-builds")["reciprocity"]["state"] == "COOLDOWN_30D"
        assert graph.who(ro, "carol-ml")["reciprocity"]["state"] == "UNTOUCHED"
        assert graph.check_contact_policy(ro, waited)["blocked_by"] == "COOLDOWN_30D"
        assert graph.repo_collaborators(ro, "widget")["collaborators"][0]["relationship"] == "blocked"
        with pytest.raises(sqlite3.OperationalError):
            graph.check_reciprocity(ro, waited, persist=True)
    assert [_target_row(conn, waited), _target_row(conn, cooled)] == before

    assert graph.check_reciprocity(conn, waited, persist=True)["state"] == "COOLDOWN_30D"
    assert _target_row(conn, waited)[0] == "COOLDOWN_30D"
    assert _target_row(conn, waited)[3] == "no reply; auto cooldown"
    graph.check_reciprocity(conn, cooled, persist=True)
    assert _target_row(conn, cooled)[0] == "UNTOUCHED"


def test_new_outreach_after_an_elapsed_hold_starts_a_new_timer(conn):
    eid = _person(conn, "bob-builds")
    _hold(conn, eid, "AWAITING_RECIP", _ago(90))
    _touch(conn, eid, _ago(90), kind="dm")
    graph.record_touch(conn, eid, "github", "out", "dm", "following up")
    assert _target_row(conn, eid)[1] >= _ago(1)
    assert graph.check_reciprocity(conn, eid)["state"] == "AWAITING_RECIP"


def test_who_surfaces_github_signals_without_granting_dm(conn, db_path):
    me, bob, carol = _owner(conn), _person(conn, "bob-builds"), _person(conn, "carol-ml")
    graph.add_edge(conn, bob, me, "inbound_notif_mention", f"{REPO_URL}/pull/1#issuecomment-1")
    graph.add_edge(conn, bob, me, "inbound_notif_comment", f"{REPO_URL}/pull/2#issuecomment-2")
    graph.add_edge(conn, me, bob, "shared_threads", "https://github.com/acme-labs/noise")
    graph.add_edge(conn, carol, bob, "reviewed_by", "https://github.com/acme-labs/third-party/pull/1")
    with read_only(db_path) as ro:
        card = graph.who(ro, "bob-builds")
    assert card["github_signals"] == {
        "counts": {"inbound_notif_comment": 1, "inbound_notif_mention": 1}, "sample_repos": [REPO]}
    assert card["reciprocity"]["can_dm"] is False
    assert graph.who(conn, "nobody-here")["github_signals"] == {"counts": {}, "sample_repos": []}


# --- 5. repo collaborators ------------------------------------------------------------------

def _ecosystem(conn) -> None:
    me = _owner(conn)
    repo = graph.upsert_entity(conn, REPO, kind="repo", url=REPO_URL)
    warm = _person(conn, "warm-friend")
    graph.add_edge(conn, me, warm, "merged_by", REPO_URL)
    waiting = _person(conn, "waiting-dev")
    _hold(conn, waiting, "AWAITING_RECIP", _ago(1))
    _touch(conn, waiting, _ago(1))
    blocked = _person(conn, "no-contact")
    graph.set_state(conn, blocked, "DO_NOT_CONTACT")
    graph.add_edge(conn, me, blocked, "reviewed_by", f"{REPO_URL}/pull/4")
    builder = _person(conn, "new-builder")
    graph.add_edge(conn, builder, repo, "wide_builder", "urn:seed:builder")  # matched via the repo entity
    asker = _person(conn, "asker")
    graph.add_owed(conn, "asker", f"{REPO_URL}/issues/7", REPO, None)
    weak = _person(conn, "weak-tie")
    graph.add_edge(conn, me, weak, "shared_threads", REPO_URL)
    org = graph.upsert_entity(conn, "Acme Labs", kind="org")
    graph.add_edge(conn, org, repo, "maintains", REPO_URL)
    with conn:
        conn.execute("INSERT INTO dev_pulse(handle, label, score, computed_at) VALUES ('new-builder','hot',90,?)",
                     (_ago(0),))
        conn.execute("INSERT INTO repo_intel(repo, stars, topics_json, updated_at) VALUES (?, 42, '[]', ?)",
                     (REPO, _ago(0)))
    _raw_playbook(conn, REPO, _ago(1), rules=["run the tests"])
    assert asker and warm


def test_repo_collaborators_classifies_ranks_and_includes_repo_context(conn, db_path):
    _ecosystem(conn)
    with read_only(db_path) as ro:
        out = graph.repo_collaborators(ro, "widget")
    got = [(c["handle"], c["relationship"]) for c in out["collaborators"]]
    assert got == [("warm-friend", "warm_friend"), ("waiting-dev", "awaiting"), ("new-builder", "new_builder"),
                   ("asker", "new_builder"), ("weak-tie", "new_builder"), ("no-contact", "blocked")]
    by_handle = {c["handle"]: c for c in out["collaborators"]}
    assert by_handle["no-contact"]["flags"] == ["DO_NOT_CONTACT"] and by_handle["no-contact"]["can_dm"] is False
    assert by_handle["warm-friend"]["can_dm"] is False  # signals never unlock DMs
    assert by_handle["asker"]["owed_threads"] == [f"{REPO_URL}/issues/7"]
    assert by_handle["new-builder"]["pulse"] == {"label": "hot", "score": 90.0}
    assert by_handle["waiting-dev"]["touches"]["out"] == 1
    assert out["repo_context"]["playbooks"][0]["rules"] == ["run the tests"]
    assert out["repo_context"]["repo_intel"][0] == {
        "repo": REPO, "stars": 42, "language": "", "topics": [], "policy_block": None}
    assert out["relationship_counts"] == {"warm_friend": 1, "awaiting": 1, "new_builder": 3, "blocked": 1}


def test_repo_collaborators_limit_keeps_builders_and_never_hides_do_not_contact(conn):
    _ecosystem(conn)
    me = graph.owner_entity(conn)
    for i in range(5):
        graph.add_edge(conn, me, _person(conn, f"friend-{i}"), "merged_by", REPO_URL)
    out = graph.repo_collaborators(conn, "widget", limit=3)
    assert [c["relationship"] for c in out["collaborators"]] == [
        "warm_friend", "warm_friend", "new_builder", "blocked"]
    assert out["collaborators"][2]["handle"] == "new-builder"
    assert out["total_matched"] == 11


@pytest.mark.parametrize("scope", [REPO, "acme-labs", "dget", f"{REPO_URL}/", f"{REPO_URL}.git"])
def test_repo_scope_forms(conn, scope):
    _ecosystem(conn)
    assert graph.repo_collaborators(conn, scope)["total_matched"] == 6


def test_repo_scope_is_literal_and_exact_for_owner_repo(conn):
    _ecosystem(conn)
    me = graph.owner_entity(conn)
    other = _person(conn, "other-dev")
    graph.add_edge(conn, me, other, "merged_by", "https://github.com/acme-labs/widget_pro/pull/1")
    for scope in ("%", "wid%t", "w_dget", "pull", "github"):
        assert graph.repo_collaborators(conn, scope)["total_matched"] == 0, scope
    assert [c["handle"] for c in graph.repo_collaborators(conn, "widget_")["collaborators"]] == ["other-dev"]
    assert graph.repo_collaborators(conn, REPO)["total_matched"] == 6
    with pytest.raises(ValueError):
        graph.repo_collaborators(conn, "  ")


def test_repo_collaborators_over_cli_and_mcp(conn, db_path, capsys):
    _ecosystem(conn)
    assert cli.main(["--db", str(db_path), "repo", "widget", "--limit", "1"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert [c["handle"] for c in printed["collaborators"]] == ["warm-friend", "no-contact"]
    out = _mcp(db_path, "wavelength_repo_collaborators", {"scope": "widget", "limit": 2})
    assert out["scope"] == "widget" and len(out["collaborators"]) == 3
    tools = mcp_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    schema = next(t for t in tools if t["name"] == "wavelength_repo_collaborators")["inputSchema"]
    assert schema["required"] == ["scope"] and set(schema["properties"]) == {"scope", "limit"}
