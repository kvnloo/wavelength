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

from wavelength import atlas, cli, commons, db, graph, mcp_server, playbooks, policy, pulse, sync_z0id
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
    """A hold as earlier versions stored it: a state and a stamp, with no recorded hold boundary."""
    graph.set_state(conn, eid, state)
    with conn:
        conn.execute("DELETE FROM schema_meta WHERE key=?", (f"hold_floor:{eid}",))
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


def test_normalize_merges_case_variants_and_unions_rules_and_bans(conn):
    _raw_playbook(conn, REPO.lower(), _ago(30), rules=["old rule"], bans=["AI_BAN", "stale"], cap=2)
    _raw_playbook(conn, REPO, _ago(1), rules=["new rule"], bans=["fresh"])
    _raw_playbook(conn, "Other/Repo", _ago(1))
    with conn:
        assert playbooks.normalize_repo_case(conn) == 1
    assert [r[0] for r in conn.execute("SELECT repo FROM repo_playbooks ORDER BY repo")] == [REPO, "Other/Repo"]
    merged = playbooks.get_playbook(conn, REPO.lower())
    assert merged["rules"] == ["new rule", "old rule"]
    assert merged["bans"] == ["AI_BAN", "fresh", "stale"]
    assert merged["max_open_prs"] == 2  # empty on the newer row, so the older value survives
    assert playbooks.normalize_repo_case(conn) == 0


def test_sync_keeps_one_row_per_repo_and_repairs_existing_rows(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    with db.connect(db_path) as conn:
        _raw_playbook(conn, REPO, _ago(40), rules=["older"])
        _raw_playbook(conn, REPO.lower(), _ago(50), bans=["AI_BAN"])
        sync_z0id.sync_from_z0id(conn, nexus)
        sync_z0id.sync_from_z0id(conn, nexus)
        rows = conn.execute("SELECT repo, bans_json FROM repo_playbooks").fetchall()
        assert [r["repo"] for r in rows] == [REPO]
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

def test_who_orders_repos_by_touch_then_edge_strength_and_ignores_the_pulse_cache(conn):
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
        "acme-labs/newer", "acme-labs/older", "acme-labs/strong", "acme-labs/weak"]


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


# --- review findings ------------------------------------------------------------------------

def _sql(path, statement: str, args: tuple = ()) -> None:
    con = sqlite3.connect(path)
    with con:
        con.execute(statement, args)
    con.close()


def _add_outreach(nexus, days: int) -> None:
    _sql(nexus, "INSERT INTO touches(person_id, channel, repo, kind, url, ts) VALUES (2,'github',?,'pr',?,?)",
         (REPO, f"{REPO_URL}/pull/{100 + days}", _ago(days)))


def _bob(conn) -> int:
    return graph.find_entity(conn, "github", "bob-builds")


@pytest.mark.parametrize("new_touch_days", [1, None])
def test_p1_1_new_hold_is_not_dated_from_an_earlier_thread(tmp_path, db_path, new_touch_days):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    _sql(nexus, "UPDATE targets SET awaiting_recip=0 WHERE person_id=2")
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        if new_touch_days:
            _add_outreach(nexus, new_touch_days)
        _sql(nexus, "UPDATE targets SET awaiting_recip=1 WHERE person_id=2")
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            verdict = graph.check_contact_policy(conn, _bob(conn))
            assert (verdict["allowed"], verdict["blocked_by"]) == (False, "AWAITING_RECIP")
            stamp = _target_row(conn, _bob(conn))[1]
            # The flag went from 0 to 1, so the hold starts when that was seen. Never from 60 days ago.
            assert stamp[:10] == _ago(0)[:10]


def test_p1_1_outreach_after_a_hold_ran_out_starts_a_new_timer(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        assert graph.check_reciprocity(conn, _bob(conn))["state"] == "UNTOUCHED"  # honestly expired
        _add_outreach(nexus, 1)
        sync_z0id.sync_from_z0id(conn, nexus)
        assert _target_row(conn, _bob(conn))[1][:10] == _ago(1)[:10]
        assert graph.check_reciprocity(conn, _bob(conn))["state"] == "AWAITING_RECIP"


def test_p1_1_set_state_and_merge_keep_the_earlier_thread_closed(conn):
    bob, alt = _person(conn, "bob-builds"), _person(conn, "bob-alt")
    _touch(conn, bob, _ago(60))
    graph.set_state(conn, bob, "AWAITING_RECIP")
    assert graph.check_reciprocity(conn, bob)["state"] == "AWAITING_RECIP"
    graph.merge_entities(conn, alt, bob)
    assert graph.check_reciprocity(conn, alt)["state"] == "AWAITING_RECIP"


def test_p1_2_outbound_dm_and_awaiting_keep_a_longer_cooldown(conn):
    eid = _person(conn, "bob-builds")
    deadline = _ago(-90)
    _hold(conn, eid, "AWAITING_RECIP", _ago(20), deadline)
    _touch(conn, eid, _ago(20), kind="dm")
    graph.record_touch(conn, eid, "github", "out", "dm", "following up")
    assert _target_row(conn, eid)[0::2] == ("AWAITING_RECIP", deadline)
    recip = graph.check_reciprocity(conn, eid)
    assert (recip["state"], recip["cooldown_until"]) == ("COOLDOWN_30D", deadline)
    for state in ("COOLDOWN_30D", "AWAITING_RECIP", "VALUE_SHIPPED", "UNTOUCHED"):
        graph.set_state(conn, eid, state)
        assert _target_row(conn, eid)[2] == deadline, state
    graph.record_touch(conn, eid, "github", "in", "dm", "they replied")
    assert graph.check_reciprocity(conn, eid)["state"] == "WARM_BRIDGE"  # their reply still releases it


@pytest.mark.parametrize("tier,kind", [
    ("BLOCKED", "REPO_BLOCKED"), ("COOLDOWN", "REPO_COOLDOWN"),
    ("AI_BAN_STUDY_ONLY", "AI_BAN"), ("AI_BAN", "AI_BAN"),
])
def test_p1_3_case_variants_keep_every_policy_block(tmp_path, db_path, tier, kind):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    with db.connect(db_path) as conn:
        _raw_playbook(conn, REPO, _ago(40), rules=["older rule"], bans=[tier, "older ban"])
        _raw_playbook(conn, REPO.lower(), _ago(1), rules=["newer rule"], bans=["newer ban"])
        # Before any re-sync, every reader already sees both rows.
        assert policy.check_repo_policy(conn, REPO)["kind"] == kind
        assert playbooks.get_playbook(conn, REPO)["bans"] == [tier, "newer ban", "older ban"]
        assert playbooks.preflight_pr(conn, REPO, "Fix", "an older ban")["problems"][-1] == "repo bans: older ban"
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            assert policy.check_repo_policy(conn, REPO)["kind"] == kind
            assert tier in playbooks.get_playbook(conn, REPO)["bans"]


def test_p1_3_source_case_variants_are_unioned(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    _sql(nexus, "INSERT INTO repo_playbooks VALUES (?, 1, ?, ?, 'CARRIER_REVIEW')",
         (REPO.lower(), json.dumps(["sign the commits"]), json.dumps(["BLOCKED"])))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        book = playbooks.get_playbook(conn, REPO)
        assert set(book["rules"]) == {"run the tests", "sign the commits"}
        assert set(book["bans"]) == {"BLOCKED", "never force push"}
        assert book["max_open_prs"] == 1
        assert conn.execute("SELECT COUNT(*) FROM repo_playbooks").fetchone()[0] == 1


def test_p1_3_relearn_replaces_rules_but_keeps_an_audit_block(conn):
    _raw_playbook(conn, REPO, _ago(9), rules=["stale rule"], bans=["BLOCKED", "AI_BAN"])
    learned = playbooks.learn_playbook(conn, _fake_github({"CONTRIBUTING.md": "You must add tests.\n"}),
                                       "acme-labs/widget")
    # A ban with no recorded owner is never guessed away, whatever its marker.
    assert learned["rules"] == ["You must add tests."] and learned["bans"] == ["BLOCKED", "AI_BAN"]


@pytest.mark.parametrize("tier", ["AI_BAN", "BLOCKED", "COOLDOWN"])
@pytest.mark.parametrize("stored_playbook", [False, True])
def test_p1_4_preflight_agrees_with_the_repo_policy(db_path, tier, stored_playbook):
    with db.connect(db_path) as conn:
        conn.execute("INSERT INTO repo_intel(repo, topics_json, updated_at) VALUES (?,?,?)",
                     (REPO, json.dumps([f"policy:{tier}"]), _ago(0)))
        conn.commit()
        if stored_playbook:
            _raw_playbook(conn, REPO, _ago(1), rules=["run the tests"])
    out = _mcp(db_path, "wavelength_playbook", {"repo": REPO.lower(), "title": "Fix", "body": "body"})
    assert out["repo_policy"]["blocked"] is True and out["preflight"]["ok"] is False
    assert out["repo_policy"]["kind"] in out["preflight"]["problems"][0]


def test_p1_5_private_repo_text_is_redacted_and_never_exported(tmp_path, db_path):
    email, path = "lead" + "@" + "example.com", "/" + "Users" + "/someone/notes.md"
    doc = f"Agents must mail {email} first.\nNever commit {email} or {path}.\nAI agents should read {path}.\n"

    def client(private: bool) -> GitHubClient:
        def transport(method, url, headers, body):
            if url.endswith("/repos/acme-labs/widget"):
                return 200, {}, json.dumps({"default_branch": "main", "private": private}).encode()
            found = url.endswith(("/contents/AGENTS.md", "/contents/CONTRIBUTING.md"))
            return (200, {}, doc.encode()) if found else (404, {}, b"{}")

        return GitHubClient(token="t", transport=transport)

    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)  # writes a public-looking source_url first
        learned = playbooks.learn_playbook(conn, client(True), "acme-labs/widget")
        assert learned["rules"] and learned["bans"]
        stored = json.dumps([tuple(r) for r in conn.execute("SELECT * FROM repo_playbooks")])
        assert "example" not in stored and "someone" not in stored and "example" not in learned["reviewers"]
        assert conn.execute("SELECT source_url FROM repo_playbooks").fetchone()[0] == ""
        assert commons.export_commons(conn)["playbooks"] == []
        sync_z0id.sync_from_z0id(conn, nexus)
        assert commons.export_commons(conn)["playbooks"] == []
        # Made public: exportable again.
        playbooks.learn_playbook(conn, client(False), "acme-labs/widget")
        assert [b["repo"] for b in commons.export_commons(conn)["playbooks"]] == [REPO]


def test_p1_5_export_redacts_rows_stored_by_earlier_versions(conn):
    email = "lead" + "@" + "example.com"
    _raw_playbook(conn, REPO, _ago(1), rules=[f"mail {email}"], bans=[email],
                  sections=[email, {"visibility": "public"}])
    conn.execute("UPDATE repo_playbooks SET source_url=?", (REPO_URL,))
    conn.commit()
    bundle = commons.export_commons(conn)
    assert len(bundle["playbooks"]) == 1 and email not in json.dumps(bundle)


def test_p2_1_one_atlas_card_per_repo(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    _sql(nexus, "UPDATE repo_playbooks SET repo=?", (REPO.lower(),))
    with db.connect(db_path) as conn:
        conn.execute("INSERT INTO repo_intel(repo, updated_at) VALUES (?,?)", (REPO, _ago(0)))
        _raw_playbook(conn, REPO.lower(), _ago(9))  # as an earlier version stored it
        _raw_playbook(conn, "nousresearch/hermes-agent", _ago(9))  # not in this source
        conn.execute("INSERT INTO repo_intel(repo, updated_at) VALUES ('NousResearch/hermes-agent', ?)", (_ago(0),))
        conn.commit()
        sync_z0id.sync_from_z0id(conn, nexus)
        assert [r[0] for r in conn.execute("SELECT repo FROM repo_playbooks ORDER BY repo")] == [
            REPO, "NousResearch/hermes-agent"]
        cards = [i["id"] for i in atlas.export_atlas(conn, limit=0)["items"] if i["id"].startswith("repo:")]
        assert cards
        assert len(cards) == len({c.lower() for c in cards})
        # Lookups stay case-insensitive, and a later store keeps the canonical casing.
        playbooks.store_playbook(conn, "nousresearch/HERMES-agent", rules=["x"])
        assert playbooks.get_playbook(conn, "NOUSRESEARCH/hermes-agent")["repo"] == "NousResearch/hermes-agent"


def test_p2_2_your_own_comment_is_not_a_warm_friend(conn):
    me, bob = _owner(conn), _person(conn, "bob-builds")
    graph.add_edge(conn, me, bob, "commented_on", f"{REPO_URL}/issues/1")
    card = graph.repo_collaborators(conn, REPO)["collaborators"][0]
    assert card["relationship"] == "new_builder"
    assert card["github_signals"]["counts"] == {"commented_on": 1}
    assert graph.who(conn, "bob-builds")["warm_paths"][0]["warmth_tier"] != "warm"
    graph.add_edge(conn, bob, me, "inbound_notif_comment", f"{REPO_URL}/issues/1")
    assert graph.repo_collaborators(conn, REPO)["collaborators"][0]["relationship"] == "warm_friend"


@pytest.mark.parametrize("bad", [
    "lead" + "@" + "example.com/x", "acme/..", "../local", "acme/.", "login/oauth", "oauth/x", "settings/x",
    "notifications/x", "orgs/x", "marketplace/x", "explore/x", "topics/x", "sponsors/x", "pulls/x", "issues/x",
    "new/x", "a/b/c", "plain", "-acme/x",
])
def test_p2_3_slug_validator_rejects(bad):
    assert graph.repo_slug(bad) == ""
    assert graph.repo_from_url(f"https://github.com/{bad}") in ("", "a/b")  # a deeper path still names a repo


def test_p2_3_slug_validator_accepts_real_repos():
    for good in (REPO, "NousResearch/hermes-agent", "acme/new", "acme/.github", "a/b_c.d"):
        assert graph.repo_slug(good) == good


def test_p2_3_invalid_repo_data_never_reaches_who_or_pulse(tmp_path, db_path):
    email = "lead" + "@" + "example.com"
    bad = [email, "group/project", "login/oauth"]
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        bob = _bob(conn)
        pulse.record_activity(conn, "bob-builds", email, "commit", "1")
        pulse.record_activity(conn, "bob-builds", "group/project", "commit", "2", platform="gitlab")
        _touch(conn, bob, _ago(1), repo="", summary="login/oauth")
        with conn:
            conn.execute("INSERT INTO touches(entity_id, channel, direction, kind, summary, url, occurred_at)"
                         " VALUES (?,'github','out','pr','group/project','https://gitlab.com/group/project',?)",
                         (bob, _ago(1)))
        me = graph.owner_entity(conn)
        graph.add_edge(conn, me, bob, "reviewed_by", "https://github.com/acme/../local")

        def seen() -> str:
            item = next(i for i in pulse.pulse_items(conn) if i["handle"] == "bob-builds")
            return json.dumps([graph.who(conn, "bob-builds")["active_repos"], item["active_repos"], item["summary"]])

        assert not any(x in seen() for x in [*bad, "acme/.."])
        with conn:  # a row an earlier version stored
            conn.execute("UPDATE dev_pulse SET active_repos_json=?, summary=? WHERE handle='bob-builds'",
                         (json.dumps(bad[::2]), f"GitHub: repos: {email}"))
        assert not any(x in seen() for x in bad)
        sync_z0id.sync_from_z0id(conn, nexus)
        row = conn.execute("SELECT active_repos_json, summary FROM dev_pulse WHERE handle='bob-builds'").fetchone()
        assert REPO in row["active_repos_json"] and not any(x in "".join(row) for x in bad)
        computed = pulse.compute_pulse(conn)
        assert computed[0]["active_repos"] == []


# --- second review round --------------------------------------------------------------------

def _freeze(monkeypatch) -> str:
    now = db.utcnow()
    for module in (db, graph, sync_z0id, playbooks, pulse):
        monkeypatch.setattr(module, "utcnow", lambda: now)
    return now


def _policy(conn) -> tuple:
    verdict = graph.check_contact_policy(conn, _bob(conn))
    return verdict["allowed"], verdict["blocked_by"]


def _old_alias(conn) -> int:
    alt = _person(conn, "bob-alt")
    _touch(conn, alt, _ago(60))
    return alt


def test_r2_p1_1_same_second_dm_survives_a_sync(tmp_path, db_path, monkeypatch):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        now = _freeze(monkeypatch)
        graph.record_touch(conn, _bob(conn), "github", "out", "dm", "hello again")
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            assert _target_row(conn, _bob(conn))[:2] == ("AWAITING_RECIP", now)
            assert _policy(conn) == (False, "AWAITING_RECIP")


def test_r2_p1_1_undated_imports_are_stored_undated_and_never_date_a_hold(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", "")
    with db.connect(db_path) as conn:
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
        assert [r[0] for r in conn.execute("SELECT occurred_at FROM touches")] == [""]
        assert graph.latest_outbound_ts(conn, _bob(conn)) == ""
        assert _policy(conn) == (False, "AWAITING_RECIP")
        row = conn.execute("SELECT summary FROM dev_pulse WHERE handle='bob-builds'").fetchone()
        assert row[0].startswith("GitHub: 1 touch; ")  # no invented "last" date


@pytest.mark.parametrize("keep_alias", [False, True])
def test_r2_p1_2_merged_history_cannot_release_a_new_hold(conn, keep_alias):
    bob, alt = _person(conn, "bob-builds"), _old_alias(conn)
    graph.set_state(conn, bob, "AWAITING_RECIP")
    stamp = _target_row(conn, bob)[1]
    keep, drop = (alt, bob) if keep_alias else (bob, alt)
    graph.merge_entities(conn, keep, drop)
    assert graph.awaiting_since(conn, keep, stamp) == stamp
    assert graph.check_contact_policy(conn, keep)["blocked_by"] == "AWAITING_RECIP"


def test_r2_p1_2_redeclaring_an_elapsed_hold_restarts_it(conn):
    bob = _person(conn, "bob-builds")
    _touch(conn, bob, _ago(60))
    _hold(conn, bob, "AWAITING_RECIP", _ago(60))
    graph.set_state(conn, bob, "AWAITING_RECIP")
    assert graph.check_reciprocity(conn, bob)["state"] == "AWAITING_RECIP"


@pytest.mark.parametrize("first_flag", [False, True])
def test_r2_p1_2_late_arriving_history_cannot_backdate_a_hold(tmp_path, db_path, first_flag):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    _sql(nexus, "UPDATE targets SET awaiting_recip=0 WHERE person_id=2")
    with db.connect(db_path) as conn:
        if first_flag:
            # Declared before any history exists, so the hold has only its declaration to go on.
            _sql(nexus, "DELETE FROM touches")
        else:
            sync_z0id.sync_from_z0id(conn, nexus)
        _sql(nexus, "UPDATE targets SET awaiting_recip=1 WHERE person_id=2")
        sync_z0id.sync_from_z0id(conn, nexus)
        declared = _target_row(conn, _bob(conn))[1]
        _add_outreach(nexus, 55)
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            assert _target_row(conn, _bob(conn))[1] == declared
            assert _policy(conn) == (False, "AWAITING_RECIP")


def _intel(conn, repo: str, topics: list, description: str = "", updated: str = "") -> None:
    with conn:
        conn.execute("INSERT INTO repo_intel(repo, description, topics_json, updated_at) VALUES (?,?,?,?)",
                     (repo, description, json.dumps(topics), updated or _ago(0)))


@pytest.mark.parametrize("variant", [
    (["policy:AI_BAN"], ""),
    ([], "We do not accept AI-generated pull requests."),
])
def test_r2_p1_3_open_intel_variant_cannot_mask_a_ban(tmp_path, db_path, variant):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    with db.connect(db_path) as conn:
        _intel(conn, REPO, ["policy:OPEN_STANDARD"], updated=_ago(0))
        _intel(conn, REPO.lower(), variant[0], variant[1], updated=_ago(9))
        for sync in (False, True, True):
            if sync:
                sync_z0id.sync_from_z0id(conn, nexus)
            out = _mcp(db_path, "wavelength_playbook", {"repo": REPO, "title": "Fix", "body": "body"})
            assert out["repo_policy"]["kind"] == "AI_BAN" and out["preflight"]["ok"] is False
        assert [r[0] for r in conn.execute("SELECT repo FROM repo_intel")] == [REPO]
        cards = [i["id"] for i in atlas.export_atlas(conn, limit=0)["items"] if i["id"].startswith("repo:")]
        assert len(cards) == len({c.lower() for c in cards})


@pytest.mark.parametrize("marker", ["AI_BAN", "LICENSE_RIDER"])
def test_r2_p1_4_relearn_cannot_remove_a_source_block(tmp_path, db_path, marker):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3), bans=[marker])
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        learned = playbooks.learn_playbook(conn, _fake_github({}), "acme-labs/widget")
        assert learned["bans"] == [marker]
        assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is False


def test_r2_p1_4_sync_keeps_learned_bans_and_relearn_lifts_them(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    docs = {"AI_POLICY.md": "We do not accept AI-generated pull requests.\n",
            "CONTRIBUTING.md": "Please do not add vendored code.\n",
            ".github/PULL_REQUEST_TEMPLATE.md": "## Testing\n"}
    with db.connect(db_path) as conn:
        learned = playbooks.learn_playbook(conn, _fake_github(docs), "acme-labs/widget")
        assert "AI_BAN" in learned["bans"]
        sync_z0id.sync_from_z0id(conn, nexus)
        bans = playbooks.get_playbook(conn, REPO)["bans"]
        assert set(bans) == {*learned["bans"], "never force push"}
        assert "missing required section: Testing" in playbooks.preflight_pr(conn, REPO, "Fix", "x")["problems"]
        relearned = playbooks.learn_playbook(conn, _fake_github({}), "acme-labs/widget")
        assert relearned["bans"] == ["never force push"]


@pytest.mark.parametrize("visibility", [True, None])
def test_r2_p1_5_unconfirmed_visibility_is_never_exported(conn, visibility):
    def transport(method, url, headers, body):
        if url.endswith("/repos/acme-labs/widget"):
            info = {"default_branch": "main"} | ({} if visibility is None else {"private": visibility})
            return 200, {}, json.dumps(info).encode()
        found = url.endswith("/contents/CONTRIBUTING.md")
        return (200, {}, b"You must mention the rollout name.\n") if found else (404, {}, b"{}")

    playbooks.learn_playbook(conn, GitHubClient(token="t", transport=transport), "acme-labs/widget")
    assert commons.export_commons(conn)["playbooks"] == []


def test_r2_p1_5_synced_private_rows_and_legacy_rows_stay_home(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3), bans=["vault-only ban"])
    _sql(nexus, "ALTER TABLE repo_playbooks ADD COLUMN private INTEGER DEFAULT 0")
    docs = _fake_github({"CONTRIBUTING.md": "You must add tests.\n"})

    def transport(method, url, headers, body):
        if url.endswith("/repos/acme-labs/widget"):
            return 200, {}, json.dumps({"default_branch": "main", "private": False}).encode()
        return docs.transport(method, url, headers, body)

    confirmed = GitHubClient(token="t", transport=transport)
    with db.connect(db_path) as conn:
        _raw_playbook(conn, "acme-labs/legacy", _ago(9), rules=["confidential"])
        conn.execute("UPDATE repo_playbooks SET source_url='https://github.com/acme-labs/legacy/blob/main/A.md'")
        conn.commit()

        def exported() -> list[str]:
            return [b["repo"] for b in commons.export_commons(conn)["playbooks"]]

        sync_z0id.sync_from_z0id(conn, nexus)
        assert exported() == []
        playbooks.learn_playbook(conn, confirmed, "acme-labs/widget")
        assert exported() == [REPO]
        assert "vault-only" not in json.dumps(commons.export_commons(conn))
        sync_z0id.sync_from_z0id(conn, nexus)  # the rules now come from the vault
        assert exported() == []
        _sql(nexus, "UPDATE repo_playbooks SET private=1")
        sync_z0id.sync_from_z0id(conn, nexus)
        playbooks.learn_playbook(conn, confirmed, "acme-labs/widget")
        assert exported() == []  # the source mark outranks GitHub's answer


def test_r2_p1_5_legacy_rows_are_redacted_on_read(db_path):
    email = "lead" + "@" + "example.com"
    with db.connect(db_path) as conn:
        _raw_playbook(conn, REPO, _ago(1), rules=[f"mail {email}"], bans=[f"skipping {email}"], sections=[email])
        conn.execute("UPDATE repo_playbooks SET reviewers_json=?", (json.dumps([email]),))
        conn.commit()
    out = _mcp(db_path, "wavelength_playbook",
               {"repo": REPO, "title": "Fix", "body": f"skipping {email}"})
    assert out["preflight"]["ok"] is False and email not in json.dumps(out)


@pytest.mark.parametrize("tier", ["COOLDOWN", "BLOCKED", "AI_BAN_STUDY_ONLY"])
def test_r2_p2_1_a_restriction_lifted_at_the_source_clears(tmp_path, db_path, tier):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3), bans=[tier])
    _sql(nexus, "CREATE TABLE repo_intel (repo TEXT, stars INTEGER, policy_tier TEXT)")
    _sql(nexus, "INSERT INTO repo_intel VALUES (?, 1, ?)", (REPO, tier))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is False
        _sql(nexus, "UPDATE repo_playbooks SET red_autobans_json='[]'")
        _sql(nexus, "UPDATE repo_intel SET policy_tier='OPEN_STANDARD'")
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
        playbooks.learn_playbook(conn, _fake_github({"CONTRIBUTING.md": "You must add tests.\n"}),
                                 "acme-labs/widget")
        assert policy.check_repo_policy(conn, REPO)["blocked"] is False
        assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is True


@pytest.mark.parametrize("persist_early", [True, False])
def test_r2_p2_2_persisted_expiry_is_not_revived_by_the_same_source_row(tmp_path, db_path, persist_early):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60 if persist_early else 20))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        graph.check_reciprocity(conn, _bob(conn), persist=True)
        if not persist_early:  # the stored cooldown elapses without another persisting read
            conn.execute("UPDATE targets SET cooldown_until=?", (_ago(1),))
            conn.commit()
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            assert _target_row(conn, _bob(conn))[0] != "AWAITING_RECIP"
            assert graph.check_reciprocity(conn, _bob(conn))["state"] in ("UNTOUCHED", "VALUE_SHIPPED")
        # New outreach is a new hold.
        _add_outreach(nexus, 1)
        sync_z0id.sync_from_z0id(conn, nexus)
        state, stamp = _target_row(conn, _bob(conn))[:2]
        assert (state, stamp[:10]) == ("AWAITING_RECIP", _ago(1)[:10])


def test_r2_p2_2_a_reraised_source_flag_is_a_new_declaration(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        graph.check_reciprocity(conn, _bob(conn), persist=True)
        _sql(nexus, "UPDATE targets SET awaiting_recip=0 WHERE person_id=2")
        sync_z0id.sync_from_z0id(conn, nexus)
        _sql(nexus, "UPDATE targets SET awaiting_recip=1 WHERE person_id=2")
        sync_z0id.sync_from_z0id(conn, nexus)
        assert _policy(conn) == (False, "AWAITING_RECIP")
        assert _target_row(conn, _bob(conn))[1][:10] == _ago(0)[:10]


def test_r2_p2_3_cached_non_github_repo_is_dropped(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    with db.connect(db_path) as conn:
        conn.execute("INSERT INTO dev_pulse(handle, label, score, active_repos_json, computed_at)"
                     " VALUES ('erin-gl', 'hot', 500, ?, ?)", ('["group/project"]', _ago(0)))
        _person(conn, "erin-gl")
        pulse.record_activity(conn, "erin-gl", "group/project", "commit", "1", platform="gitlab")

        def seen() -> list:
            item = next(i for i in pulse.pulse_items(conn) if i["handle"] == "erin-gl")
            return graph.who(conn, "erin-gl")["active_repos"] + item["active_repos"]

        assert seen() == []  # before any re-sync
        sync_z0id.sync_from_z0id(conn, nexus)
        assert seen() == []
        assert conn.execute("SELECT active_repos_json FROM dev_pulse WHERE handle='erin-gl'").fetchone()[0] == "[]"


def test_r2_p2_4_legacy_variants_keep_the_strictest_draft_requirements(conn):
    _raw_playbook(conn, REPO.lower(), _ago(30), cap=1, sections=["Testing"])
    _raw_playbook(conn, REPO, _ago(1), cap=8, sections=[{"archetype": "CARRIER_REVIEW"}])

    def check() -> None:
        result = playbooks.preflight_pr(conn, REPO, "Fix", "body", open_prs=1)
        assert result["problems"] == ["open PR cap reached (1/1)", "missing required section: Testing"]

    check()
    with conn:
        playbooks.normalize_repo_case(conn)
    check()


def test_r2_p1_2_merge_cannot_backdate_a_hold_stored_without_a_boundary(conn):
    bob, alt = _person(conn, "bob-builds"), _old_alias(conn)
    stamp = _ago(2)
    _hold(conn, bob, "AWAITING_RECIP", stamp)
    graph.merge_entities(conn, alt, bob)
    assert graph.check_reciprocity(conn, alt)["reason"] == f"already reached out on {stamp}; wait for a reply"


def test_r2_p1_1_a_future_dated_source_touch_does_not_date_a_hold_ahead(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(-30))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        assert _target_row(conn, _bob(conn))[1] <= db.utcnow()


def test_r2_p1_4_each_refresh_replaces_only_its_own_pr_cap(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))  # source cap: 3

    def cap() -> int | None:
        return playbooks.get_playbook(conn, REPO)["max_open_prs"]

    def learn(text: str = "") -> None:
        playbooks.learn_playbook(conn, _fake_github({"CONTRIBUTING.md": text} if text else {}), "acme-labs/widget")

    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        learn()
        assert cap() == 3  # a read that finds no cap cannot lift the source's
        learn("Please keep at most 1 open PRs.\n")
        sync_z0id.sync_from_z0id(conn, nexus)
        assert cap() == 1  # the source cannot loosen what the repo's own docs say
        learn()
        assert cap() == 3
        _sql(nexus, "DELETE FROM repo_playbooks")
        _sql(nexus, "INSERT INTO repo_playbooks VALUES (?, NULL, '[]', '[]', '')", (REPO,))
        sync_z0id.sync_from_z0id(conn, nexus)
        assert cap() is None  # lifted at the source


# --- third review round ---------------------------------------------------------------------

@pytest.mark.parametrize("keep_fresh", [True, False])
def test_r3_p1_1_merge_takes_the_live_hold_over_an_expired_cooldown(tmp_path, db_path, keep_fresh):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    _sql(nexus, "UPDATE targets SET cooldown_until=? WHERE person_id=2", (_ago(5),))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        old, new = _bob(conn), _person(conn, "bob-alt")
        graph.record_touch(conn, new, "github", "out", "dm")
        keep, drop = (new, old) if keep_fresh else (old, new)
        graph.merge_entities(conn, keep, drop)
        verdict = graph.check_contact_policy(conn, keep)
        assert (verdict["allowed"], verdict["blocked_by"]) == (False, "AWAITING_RECIP")
        assert _target_row(conn, keep)[1][:10] == _ago(0)[:10]


def test_r3_p1_1_merge_keeps_the_later_future_cooldown_and_the_later_hold(conn):
    bob, alt = _person(conn, "bob-builds"), _person(conn, "bob-alt")
    late = _ago(-20)
    _hold(conn, bob, "AWAITING_RECIP", _ago(9), late)
    _hold(conn, alt, "AWAITING_RECIP", _ago(2), _ago(-3))
    graph.merge_entities(conn, bob, alt)
    assert _target_row(conn, bob)[1:3] == (_ago(2), late)


def test_r3_p1_2_a_reraised_flag_holds_again_after_a_read_only_expiry(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        assert graph.check_reciprocity(conn, _bob(conn))["state"] != "AWAITING_RECIP"  # elapsed, not stored
        _sql(nexus, "UPDATE targets SET awaiting_recip=0 WHERE person_id=2")
        sync_z0id.sync_from_z0id(conn, nexus)
        _sql(nexus, "UPDATE targets SET awaiting_recip=1 WHERE person_id=2")
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            assert _policy(conn) == (False, "AWAITING_RECIP")
            assert _target_row(conn, _bob(conn))[1][:10] == _ago(0)[:10]


@pytest.mark.parametrize("persist", [True, False])
@pytest.mark.parametrize("age", [55, 40, 20])
def test_r3_p2_1_backfilled_history_cannot_resurrect_an_expired_hold(tmp_path, db_path, persist, age):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        graph.check_reciprocity(conn, _bob(conn), persist=persist)
        _add_outreach(nexus, age)
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            verdict = graph.check_reciprocity(conn, _bob(conn))
            assert verdict["state"] in ("UNTOUCHED", "VALUE_SHIPPED"), verdict


@pytest.mark.parametrize("stars_only", [True, False])
def test_r3_p1_3_a_metadata_refresh_keeps_the_stored_policy(tmp_path, db_path, stars_only):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    _sql(nexus, "CREATE TABLE repo_intel (repo TEXT, stars INTEGER)")
    _sql(nexus, "INSERT INTO repo_intel VALUES (?, 100)", (REPO.lower(),))
    wide = tmp_path / "wide.db"
    _sql(wide, "CREATE TABLE repos (full_name TEXT, stars INTEGER)")
    _sql(wide, "INSERT INTO repos VALUES (?, 100)", (REPO.lower(),))
    with db.connect(db_path) as conn:
        _intel(conn, REPO, ["policy:AI_BAN"], "a library", _ago(9))
        _intel(conn, REPO.lower(), ["policy:OPEN_STANDARD"], "", _ago(1))
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=None if stars_only else wide)
            assert policy.check_repo_policy(conn, REPO)["kind"] == "AI_BAN"
            assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is False
        assert tuple(conn.execute("SELECT stars, description FROM repo_intel").fetchone()) == (100, "a library")


@pytest.mark.parametrize("marker", ["AI_BAN", "LICENSE_RIDER"])
def test_r3_p1_4_a_matching_ban_never_takes_over_a_legacy_claim(tmp_path, db_path, marker):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3), bans=[marker])
    ai_ban = {"AI_POLICY.md": "We do not accept AI-generated pull requests.\n"}
    with db.connect(db_path) as conn:
        _raw_playbook(conn, REPO, _ago(9), bans=[marker])
        playbooks.learn_playbook(conn, _fake_github(ai_ban), "acme-labs/widget")
        sync_z0id.sync_from_z0id(conn, nexus)
        _sql(nexus, "UPDATE repo_playbooks SET red_autobans_json='[]'")
        sync_z0id.sync_from_z0id(conn, nexus)
        learned = playbooks.learn_playbook(conn, _fake_github({}), "acme-labs/widget")
        assert learned["bans"] == [marker]
        assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is False


def test_r3_p2_2_a_source_sync_cannot_weaken_a_legacy_cap(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))  # source cap: 3
    with db.connect(db_path) as conn:
        _raw_playbook(conn, REPO.lower(), _ago(30), cap=1, sections=["Testing"])
        _raw_playbook(conn, REPO, _ago(1), cap=8, sections=[{"archetype": "CARRIER_REVIEW"}])
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            problems = playbooks.preflight_pr(conn, REPO, "Fix", "## Testing", open_prs=1)["problems"]
            assert problems == ["open PR cap reached (1/1)"]


@pytest.mark.parametrize("public_cap", [None, 8])
def test_r3_p2_3_export_carries_only_the_learned_cap_and_bans(tmp_path, db_path, public_cap):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3), bans=["vault only"])  # source cap: 3
    text = "You must add tests.\n" + (f"Keep at most {public_cap} open PRs.\n" if public_cap else "")
    docs = _fake_github({"CONTRIBUTING.md": text})

    def transport(method, url, headers, body):
        if url.endswith("/repos/acme-labs/widget"):
            return 200, {}, json.dumps({"default_branch": "main", "private": False}).encode()
        return docs.transport(method, url, headers, body)

    with db.connect(db_path) as conn:
        _raw_playbook(conn, REPO, _ago(9), bans=["legacy only"], cap=2)
        sync_z0id.sync_from_z0id(conn, nexus)
        playbooks.learn_playbook(conn, GitHubClient(token="t", transport=transport), "acme-labs/widget")
        [book] = commons.export_commons(conn)["playbooks"]
        assert (book["max_open_prs"], book["bans"]) == (public_cap, [])
        assert playbooks.get_playbook(conn, REPO)["max_open_prs"] == 2  # preflight keeps the strictest


@pytest.mark.parametrize("contributing", [
    "We do not accept AI-generated pull requests.\n",
    "# Contributing\n\nThanks! We do not accept\nAI-generated pull requests.\n",
    "## Rules\n- No AI-generated contributions.\n",
    "> We do not accept\n> AI-generated pull requests.\n",
    "We welcome human contributors but do not accept AI-generated pull requests.\n",
    "We do not accept code generated by AI tools (e.g. ChatGPT or Copilot).\n",
])
def test_r3_p1_5_a_blanket_ban_in_contributing_blocks(conn, contributing):
    learned = playbooks.learn_playbook(conn, _fake_github({"CONTRIBUTING.md": contributing}), "acme-labs/widget")
    assert learned["bans"][0] == "AI_BAN"
    assert playbooks.preflight_pr(conn, REPO, "Fix", "body")["ok"] is False


@pytest.mark.parametrize("contributing", [
    "### Models we do not accept\n\nWe do not accept AI-generated PRs from Gemini models.\n",
    "Do not use Claude models for PRs.\n",
    "We welcome the use of LLMs for coding, but we expect a human in the loop who understands the work.\n",
])
def test_r3_p1_5_a_rule_about_one_model_is_not_a_repo_ban(conn, contributing):
    playbooks.learn_playbook(conn, _fake_github({"CONTRIBUTING.md": contributing}), "acme-labs/widget")
    assert policy.check_repo_policy(conn, REPO)["blocked"] is False


def test_r3_base_old_incoming_history_cannot_clear_a_fresh_outbound_dm(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(90))
    _sql(nexus, "UPDATE targets SET awaiting_recip=0 WHERE person_id=2")
    _sql(nexus, "CREATE TABLE x_contacts (id TEXT, handle TEXT, dm_sent INTEGER, dm_recv INTEGER,"
                " last_interaction_at TEXT)")
    _sql(nexus, "INSERT INTO x_contacts VALUES ('7', 'bob-x', 2, 2, ?)", (_ago(60),))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        eid = graph.find_entity(conn, "x", "bob-x")
        graph.record_touch(conn, eid, "x", "out", "dm")
        _sql(nexus, "UPDATE x_contacts SET dm_recv=3, last_interaction_at=?", (_ago(55),))
        sync_z0id.sync_from_z0id(conn, nexus)
        assert _target_row(conn, eid)[0] == "AWAITING_RECIP"
        assert graph.check_reciprocity(conn, eid)["can_dm"] is False
        _sql(nexus, "UPDATE x_contacts SET dm_recv=4, last_interaction_at=?", (_ago(-1),))  # a real reply
        sync_z0id.sync_from_z0id(conn, nexus)
        assert _target_row(conn, eid)[0] == "WARM_BRIDGE"


def test_r3_p1_2_a_reraised_flag_during_a_cooldown_outlasts_it(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(20))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        graph.check_reciprocity(conn, _bob(conn), persist=True)  # ran out: cooldown still running
        for flag in (0, 1):
            _sql(nexus, "UPDATE targets SET awaiting_recip=? WHERE person_id=2", (flag,))
            sync_z0id.sync_from_z0id(conn, nexus)
        state, stamp, cooldown = _target_row(conn, _bob(conn))[:3]
        assert (state, stamp[:10]) == ("AWAITING_RECIP", _ago(0)[:10])
        assert cooldown > _ago(0)
        assert graph.check_reciprocity(conn, _bob(conn))["state"] == "COOLDOWN_30D"


# --- fourth review round --------------------------------------------------------------------

@pytest.mark.parametrize("update", ["outbound bump", "empty case variant"])
def test_r4_p1_1_only_new_source_inbound_releases_an_outbound_dm(tmp_path, db_path, update):
    nexus = _nexus(tmp_path / "nexus.db", _ago(90))
    _sql(nexus, "UPDATE targets SET awaiting_recip=0 WHERE person_id=2")
    _sql(nexus, "CREATE TABLE x_contacts (id TEXT, handle TEXT, dm_sent INTEGER, dm_recv INTEGER,"
                " last_interaction_at TEXT)")
    _sql(nexus, "INSERT INTO x_contacts VALUES ('7', 'bob-x', 2, 2, ?)", (_ago(60),))
    with db.connect(db_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        eid = graph.find_entity(conn, "x", "bob-x")
        if update == "outbound bump":  # a local inbound DM must not pass for a new source one
            graph.record_touch(conn, eid, "x", "in", "dm")
            conn.execute("UPDATE touches SET occurred_at=? WHERE direction='in' AND summary NOT GLOB 'sync:*'"
                         " AND kind='dm'", (_ago(2),))
            conn.commit()
        graph.record_touch(conn, eid, "x", "out", "dm")
        assert graph.check_contact_policy(conn, eid)["allowed"] is False
        if update == "outbound bump":
            _sql(nexus, "UPDATE x_contacts SET dm_sent=3, last_interaction_at=?", (_ago(-1),))
        else:
            _sql(nexus, "UPDATE x_contacts SET dm_recv=3, last_interaction_at=?", (_ago(55),))  # old backfill
            _sql(nexus, "INSERT INTO x_contacts VALUES ('7', 'Bob-X', 0, 0, ?)", (_ago(-1),))
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            verdict = graph.check_contact_policy(conn, eid)
            assert (verdict["allowed"], verdict["blocked_by"]) == (False, "AWAITING_RECIP")
            assert graph.check_reciprocity(conn, eid)["can_dm"] is False
        _sql(nexus, "UPDATE x_contacts SET dm_recv=dm_recv+1, last_interaction_at=? WHERE dm_sent > 0", (_ago(-1),))
        sync_z0id.sync_from_z0id(conn, nexus)  # a real reply
        assert _target_row(conn, eid)[0] == "WARM_BRIDGE"
        assert graph.check_reciprocity(conn, eid)["can_dm"] is True


def test_r4_p1_2_first_sync_keeps_a_new_hold_and_repairs_an_old_stamp(tmp_path, db_path):
    nexus = _nexus(tmp_path / "nexus.db", _ago(60))
    _sql(nexus, "UPDATE targets SET awaiting_recip=0 WHERE person_id=2")
    with db.connect(db_path) as conn:
        bob, carol = _person(conn, "bob-builds"), _person(conn, "carol-ml")
        stamp = _ago(0)
        _hold(conn, bob, "AWAITING_RECIP", stamp)  # as the earlier version stored it: no history yet
        _hold(conn, carol, "AWAITING_RECIP", stamp)  # a sync stamp over outreach already on file
        _touch(conn, carol, _ago(5))
        for _ in range(2):
            sync_z0id.sync_from_z0id(conn, nexus)
            assert _target_row(conn, bob)[:2] == ("AWAITING_RECIP", stamp)
            assert graph.check_contact_policy(conn, bob)["blocked_by"] == "AWAITING_RECIP"
            assert _target_row(conn, carol)[1][:10] == _ago(5)[:10]


@pytest.mark.parametrize("empty", [None, ""])
@pytest.mark.parametrize("source", ["nexus", "wide"])
def test_r4_p1_3_empty_audit_fields_keep_the_stored_block(tmp_path, db_path, source, empty):
    nexus = _nexus(tmp_path / "nexus.db", _ago(3))
    wide = tmp_path / "wide.db"
    path, table, key = (nexus, "repo_intel", "repo") if source == "nexus" else (wide, "repos", "full_name")
    _sql(path, f"CREATE TABLE {table} ({key} TEXT, stars INTEGER, policy_tier TEXT, policy_note TEXT)")
    _sql(path, f"INSERT INTO {table} VALUES (?, 100, ?, ?)", (REPO.lower(), empty, empty))
    _sql(path, f"INSERT INTO {table} VALUES ('acme-labs/prose', 100, ?, ?)", (empty, empty))

    def sync() -> None:
        sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=wide if source == "wide" else None)

    with db.connect(db_path) as conn:
        _intel(conn, REPO, ["policy:AI_BAN"], "a library", _ago(9))
        _intel(conn, REPO.lower(), ["policy:OPEN_STANDARD"], "", _ago(1))
        _intel(conn, "acme-labs/prose", [], "We do not accept AI-generated pull requests.")
        for _ in range(2):
            sync()
            for repo in (REPO, "acme-labs/prose"):
                assert policy.check_repo_policy(conn, repo)["kind"] == "AI_BAN", repo
        _sql(path, f"UPDATE {table} SET policy_tier='OPEN_STANDARD'")
        sync()
        for repo in (REPO, "acme-labs/prose"):
            assert policy.check_repo_policy(conn, repo)["blocked"] is False, repo


@pytest.mark.parametrize(("sentence", "blocked"), [
    ("We do not accept AI-generated pull requests, whether from Copilot or any other tool.", True),
    ("We do not accept AI-generated pull requests from Copilot, ChatGPT or Claude.", True),
    ("We do not accept code from AI tools like Copilot.", True),
    ("Some of us use Copilot, but we do not accept AI-generated pull requests.", True),
    ("We do not accept AI-generated PRs from Gemini models.", False),
    ("We welcome AI help, but do not open AI-generated PRs with Gemini.", False),
])
def test_r4_p1_4_naming_a_tool_does_not_narrow_a_blanket_ban(conn, sentence, blocked):
    learned = playbooks.learn_playbook(conn, _fake_github({"CONTRIBUTING.md": sentence + "\n"}), "acme-labs/widget")
    assert ("AI_BAN" in learned["bans"]) is blocked
    assert policy.check_repo_policy(conn, REPO)["blocked"] is blocked
