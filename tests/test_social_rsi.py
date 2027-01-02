"""TDD suite for Social RSI unification: scoped project pauses, license riders,
add-by-handle, zero-PII read-only z0id sync, uncapped creators, quiet-hours digest,
Rule 16 circuit breaker, and expanded MCP writeback tools.
"""

from __future__ import annotations

import itertools
import json
import sqlite3
from datetime import datetime, timezone

from wavelength import atlas, cli, db, digest, graph, mcp_server, policy, sync_z0id

# --- T3: Scoped PROJECT_PAUSED vs global DO_NOT_CONTACT ---------------------------------------


def test_scoped_project_pause_blocks_only_matching_project(conn):
    eid = graph.get_or_create(
        conn, "github", "creator-alpha", "GH_SOCIAL_ACCOUNT", name="Creator Alpha"
    )
    graph.set_state(conn, eid, "WARM_BRIDGE", "replied on open source PR")
    graph.pause_project(
        conn, eid, "likeness_clone_twin", reason="paused twin concept on 2026-12-20"
    )

    blocked = graph.check_contact_policy(conn, eid, project_tag="likeness_clone_twin")
    assert not blocked["allowed"]
    assert not blocked["can_dm"]
    assert blocked["blocked_by"] == "PROJECT_PAUSED"
    assert blocked["paused_project"]["project_tag"] == "likeness_clone_twin"

    other = graph.check_contact_policy(conn, eid, project_tag="oss-bugfix")
    assert other["allowed"]
    assert other["can_dm"]
    assert other["blocked_by"] is None
    assert len(other["project_pauses"]) == 1

    graph.set_state(conn, eid, "DO_NOT_CONTACT", "explicit opt-out")
    dnc_other = graph.check_contact_policy(conn, eid, project_tag="oss-bugfix")
    assert not dnc_other["allowed"]
    assert not dnc_other["can_dm"]
    assert dnc_other["blocked_by"] == "DO_NOT_CONTACT"

    assert graph.resume_project(conn, eid, "likeness_clone_twin") is True
    assert graph.list_project_pauses(conn, entity_id=eid) == []


def test_project_pauses_three_way_merge_is_order_independent(tmp_path):
    orders = list(itertools.permutations([(1, 2), (1, 3)]))
    orders += [((2, 3), (1, 2)), ((3, 2), (1, 3))]
    outcomes = []
    for idx, order in enumerate(orders):
        p = tmp_path / f"pause_merge_{idx}.db"
        db.init_db(p)
        c = db.connect(p)
        ids = [graph.upsert_entity(c, f"Alias {i}") for i in (1, 2, 3)]
        graph.pause_project(c, ids[1], "twin-demo", reason="note-b")
        graph.pause_project(c, ids[2], "twin-demo", reason="note-a")
        graph.pause_project(c, ids[2], "second-tag", reason="keep-both")
        c.execute("UPDATE project_pauses SET paused_at='2026-12-01T00:00:00Z'")
        c.commit()
        for keep_i, drop_i in order:
            graph.merge_entities(c, ids[keep_i - 1], ids[drop_i - 1])
        rows = [
            (r["project_tag"], r["reason"], r["paused_at"])
            for r in graph.list_project_pauses(c, entity_id=ids[0])
        ]
        outcomes.append(tuple(sorted(rows)))
        c.close()
    assert len(set(outcomes)) == 1
    assert any(tag == "twin-demo" and reason == "note-a" for tag, reason, _ in outcomes[0])
    assert any(tag == "second-tag" for tag, _, _ in outcomes[0])


# --- License-rider pre-read guard -------------------------------------------------------------


def test_license_rider_guard_positive_and_negative_controls(tmp_path):
    standard_mit = (
        "MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy "
        "of this software and associated documentation files."
    )
    res_mit = policy.check_license_rider(standard_mit)
    assert res_mit["ok"] and not res_mit["blocked"]

    rider = (
        "MIT License with OpenAI/Anthropic Rider.\n"
        "Notwithstanding the above, employees or contractors of OpenAI or Anthropic "
        "are prohibited from using, copying, or contributing to this software."
    )
    res_rider = policy.check_license_rider(rider)
    assert not res_rider["ok"] and res_rider["blocked"] and res_rider["kind"] == "LICENSE_RIDER"

    ai_ban = "CONTRIBUTING.md\nWe do not accept AI-generated pull requests or AI-generated code."
    res_ban = policy.check_license_rider(ai_ban)
    assert not res_ban["ok"] and res_ban["blocked"] and res_ban["kind"] == "AI_BAN"

    lic_file = tmp_path / "LICENSE"
    lic_file.write_text(rider, encoding="utf-8")
    assert policy.check_license_rider("", path=lic_file)["blocked"]


# --- add-by-handle ----------------------------------------------------------------------------


def test_add_by_handle_cli_and_idempotency(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("WAVELENGTH_DATA_DIR", str(tmp_path))
    assert cli.main(["init"]) == 0
    capsys.readouterr()

    rc = cli.main([
        "add-by-handle", "youtube", "@3blue1brown",
        "--name", "3Blue1Brown", "--kind", "creator", "--bio", "Math animations",
    ])
    assert rc == 0
    card = json.loads(capsys.readouterr().out)
    assert card["found"]
    assert card["entity"]["kind"] == "creator"
    assert card["identities"][0]["platform"] == "youtube"
    assert card["identities"][0]["handle"] == "3blue1brown"

    assert cli.main(["add-by-handle", "youtube", "@3blue1brown"]) == 0
    capsys.readouterr()
    assert cli.main(["stats"]) == 0
    assert json.loads(capsys.readouterr().out)["entities"] == 1


# --- T4: Zero-PII read-only sync_z0id + uncapped 300/300 creators -----------------------------


def _build_synthetic_nexus_db(path, n_creators: int = 300, inject_pii: bool = True):
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE entities (
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL,
            url TEXT DEFAULT '', source TEXT NOT NULL, meta_json TEXT NOT NULL DEFAULT '{}',
            updated_at TEXT NOT NULL DEFAULT '2026-12-28T00:00:00Z'
        );
        CREATE TABLE identities (
            person_id TEXT NOT NULL, platform TEXT NOT NULL, handle_or_url TEXT NOT NULL,
            proof TEXT NOT NULL, verified_at TEXT NOT NULL DEFAULT '2026-12-28T00:00:00Z',
            PRIMARY KEY (platform, handle_or_url)
        );
        CREATE TABLE graph_edges (
            src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL, context TEXT DEFAULT '',
            weight REAL DEFAULT 1.0, two_way INTEGER DEFAULT 0, evidence_url TEXT DEFAULT '',
            ts TEXT DEFAULT '2026-12-28T00:00:00Z', PRIMARY KEY (src, dst, kind, context)
        );
        CREATE TABLE people_ledger (
            id INTEGER PRIMARY KEY, gh TEXT UNIQUE, yt TEXT, x TEXT,
            website TEXT, linkedin TEXT, notes TEXT DEFAULT ''
        );
        CREATE TABLE targets (
            person_id INTEGER PRIMARY KEY, state TEXT NOT NULL, prev_state TEXT,
            cooldown_until TEXT, awaiting_recip INTEGER DEFAULT 0, is_new INTEGER DEFAULT 1,
            tier TEXT DEFAULT 'tier_a_peer'
        );
        CREATE TABLE owed_queue (
            row_no INTEGER, who TEXT NOT NULL, thread_url TEXT UNIQUE NOT NULL,
            repo TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'open', done_url TEXT DEFAULT ''
        );
        CREATE TABLE repo_intel (
            repo TEXT PRIMARY KEY, stars INTEGER DEFAULT 0, lang TEXT DEFAULT '',
            pushed_at TEXT DEFAULT '', policy_tier TEXT DEFAULT 'OPEN_STANDARD',
            policy_note TEXT DEFAULT '', updated_at TEXT NOT NULL DEFAULT '2026-12-28T00:00:00Z'
        );
        CREATE TABLE repo_playbooks (
            repo TEXT PRIMARY KEY, archetype TEXT DEFAULT 'TERSE_CRAFTSMAN',
            max_open_prs_unvouched INTEGER DEFAULT 2,
            green_patterns_json TEXT DEFAULT '["run pytest"]',
            red_autobans_json TEXT DEFAULT '["unrequested refactor"]',
            preflight_gates_json TEXT DEFAULT '["small diff"]',
            updated_at TEXT NOT NULL DEFAULT '2026-12-28T00:00:00Z'
        );
        CREATE TABLE early_repo_radar (
            repo TEXT PRIMARY KEY, org TEXT NOT NULL, tier TEXT NOT NULL,
            created_at TEXT NOT NULL, pushed_at TEXT NOT NULL, age_days REAL NOT NULL,
            stars_first_seen INTEGER NOT NULL, stars_now INTEGER NOT NULL,
            stars_per_day REAL NOT NULL, description TEXT DEFAULT '',
            early_giant_score REAL DEFAULT 55.0, first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        );
        CREATE TABLE dev_pulse (
            login TEXT PRIMARY KEY, ring TEXT DEFAULT 'hot', commits_30d INTEGER DEFAULT 12,
            velocity_score REAL DEFAULT 42.0, polled_at TEXT DEFAULT '2026-12-28T00:00:00Z'
        );
        CREATE TABLE dev_goals (
            login TEXT NOT NULL, goal_key TEXT NOT NULL, repo TEXT NOT NULL,
            kind TEXT NOT NULL, title TEXT DEFAULT '', url TEXT DEFAULT '',
            updated_at TEXT DEFAULT '2026-12-28T00:00:00Z', PRIMARY KEY (login, goal_key)
        );
        CREATE TABLE dm_messages (
            id INTEGER PRIMARY KEY, sender TEXT, body TEXT
        );
        """
    )
    con.execute(
        "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
        ("person:gh:owner1", "person", "Owner One", "https://github.com/owner1", "seed"),
    )
    con.execute(
        "INSERT INTO identities(person_id,platform,handle_or_url,proof) VALUES (?,?,?,?)",
        ("person:gh:owner1", "github", "owner1", "seed"),
    )
    con.execute(
        "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
        ("person:gh:bridge1", "person", "Bridge One", "https://github.com/bridge1", "seed"),
    )
    con.execute(
        "INSERT INTO identities(person_id,platform,handle_or_url,proof) VALUES (?,?,?,?)",
        ("person:gh:bridge1", "github", "bridge1", "seed"),
    )
    con.execute(
        "INSERT INTO graph_edges(src,dst,kind,evidence_url) VALUES (?,?,?,?)",
        ("person:gh:owner1", "person:gh:bridge1", "rsi_pr", "https://github.com/acme/lib/pull/1"),
    )

    for i in range(n_creators):
        cid = f"channel:yt:UC{i:06d}"
        url = f"https://www.youtube.com/channel/UC{i:06d}"
        con.execute(
            "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
            (cid, "channel", f"Creator {i}", url, "youtube_archive"),
        )
        con.execute(
            "INSERT INTO graph_edges(src,dst,kind,evidence_url) VALUES (?,?,?,?)",
            ("person:gh:owner1", cid, "follows", url),
        )
    con.execute(
        "INSERT INTO graph_edges(src,dst,kind,evidence_url) VALUES (?,?,?,?)",
        ("person:gh:bridge1", "channel:yt:UC000000", "collaborated", "https://github.com/acme/lib/issues/9"),
    )

    fake_home = "/" + "Us" + "ers" + "/secretowner/vault/private.db"
    fake_tok = "gh" + "p_" + "Z" * 36
    note = (
        f"Reach at secret.person@example.com or +1 555-222-3333 or {fake_home} token={fake_tok}"
        if inject_pii
        else "Clean note"
    )
    con.execute("INSERT INTO people_ledger(id,gh,notes) VALUES (1,'bridge1',?)", (note,))
    con.execute("INSERT INTO targets(person_id,state) VALUES (1,'WARM_BRIDGE')")
    con.execute("INSERT INTO people_ledger(id,gh,notes) VALUES (2,'blocked1','Do not contact')")
    con.execute("INSERT INTO targets(person_id,state) VALUES (2,'HARD_STOP')")
    if inject_pii:
        con.execute(
            "INSERT INTO dm_messages(sender,body) VALUES (?,?)",
            ("bridge1", "SUPER_PRIVATE_DM_BODY_DO_NOT_LEAK"),
        )
        con.execute(
            "INSERT INTO identities(person_id,platform,handle_or_url,proof) VALUES (?,?,?,?)",
            ("person:gh:bridge1", "email", "secret.person@example.com", "private"),
        )
    con.execute(
        "INSERT INTO owed_queue(row_no,who,thread_url,repo,status) VALUES (?,?,?,?,?)",
        (1, "bridge1", "https://github.com/acme/lib/pull/1", "acme/lib", "open"),
    )
    con.execute(
        "INSERT INTO repo_intel(repo,stars,lang,policy_note) VALUES (?,?,?,?)",
        ("acme/lib", 500, "Python", "AI friendly"),
    )
    con.execute("INSERT INTO repo_playbooks(repo) VALUES ('acme/lib')")
    con.execute(
        "INSERT INTO early_repo_radar("
        "repo,org,tier,created_at,pushed_at,age_days,stars_first_seen,stars_now,"
        "stars_per_day,first_seen_at,last_seen_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (
            "acme/new", "acme", "A", "2026-12-25T00:00:00Z", "2026-12-28T00:00:00Z",
            3.0, 10, 90, 26.0, "2026-12-25T00:00:00Z", "2026-12-28T00:00:00Z",
        ),
    )
    con.execute(
        "INSERT INTO dev_pulse(login,ring,commits_30d,velocity_score) VALUES (?,?,?,?)",
        ("bridge1", "hot", 20, 55.0),
    )
    con.execute(
        "INSERT INTO dev_goals(login,goal_key,repo,kind,title) VALUES (?,?,?,?,?)",
        ("bridge1", "pr:acme/lib#1", "acme/lib", "open_pr_bottleneck", "Fix parser"),
    )
    con.commit()
    con.close()
    return fake_home, fake_tok


def test_sync_z0id_uncapped_creators_idempotent_and_zero_pii_leak(db_path, tmp_path):
    nexus_path = tmp_path / "nexus.db"
    fake_home, fake_tok = _build_synthetic_nexus_db(nexus_path, n_creators=300, inject_pii=True)

    db.init_db(db_path)
    with db.connect(db_path) as conn:
        rep1 = sync_z0id.sync_from_z0id(conn, nexus_path)
        assert rep1["yt_follows"] == 300
        assert rep1["entities"] >= 302
        assert rep1["targets_synced"] >= 2
        assert rep1["redacted_fields"] >= 1
        assert rep1["skipped_pii_rows"] >= 1

        count_before = conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        sync_z0id.sync_from_z0id(conn, nexus_path)
        count_after = conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        assert count_after == count_before

        blocked_card = graph.who(conn, "blocked1")
        assert blocked_card["found"] and blocked_card["reciprocity"]["state"] == "DO_NOT_CONTACT"
        assert not blocked_card["reciprocity"]["can_dm"]

        doc = atlas.export_atlas(conn, limit=0, include_all_creators=True)
        assert doc["counts"]["creators"] == 300

        dump = "\n".join(conn.iterdump()) + "\n" + json.dumps(doc)
        for forbidden in (
            "SUPER_PRIVATE_DM_BODY_DO_NOT_LEAK",
            "secret.person@example.com",
            "555-222-3333",
            fake_home,
            fake_tok,
        ):
            assert forbidden not in dump, f"Leaked sensitive string: {forbidden}"


# --- T5: Quiet-hours + zero-delta + Rule 16 2-fail circuit breaker ----------------------------


def test_quiet_hours_zero_delta_and_rule16_breaker(conn):
    eid = graph.get_or_create(
        conn, "github", "maintainer1", "GH_SOCIAL_ACCOUNT", name="Maintainer One"
    )
    graph.add_owed(
        conn, "maintainer1", "https://github.com/org/repo/pull/7", "org/repo", entity_id=eid
    )

    quiet_dt = datetime(2026, 12, 29, 2, 0, tzinfo=timezone.utc)
    r_quiet = digest.compute_digest(conn, now_local=quiet_dt, quiet_start=23, quiet_end=8)
    assert not r_quiet["emit"] and r_quiet["reason"] == "quiet_hours"

    r_p0 = digest.compute_digest(
        conn, now_local=quiet_dt, quiet_start=23, quiet_end=8, allow_p0_breakthrough=True
    )
    assert r_p0["emit"] and r_p0["reason"] == "p0_breakthrough" and len(r_p0["owed"]) == 1

    day_dt = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
    r_same = digest.compute_digest(conn, now_local=day_dt, quiet_start=23, quiet_end=8)
    assert not r_same["emit"] and r_same["reason"] == "zero_delta"

    f1 = digest.record_loop_outcome(conn, "social-rsi-digest", ok=False, error="timeout 1")
    assert not f1["disabled"] and f1["consecutive_failures"] == 1
    f2 = digest.record_loop_outcome(conn, "social-rsi-digest", ok=False, error="timeout 2")
    assert f2["disabled"] and f2["alert"] and f2["consecutive_failures"] == 2

    r_open = digest.compute_digest(conn, now_local=day_dt, force=True)
    assert not r_open["emit"] and r_open["reason"] == "circuit_breaker_open"

    digest.reset_loop_breaker(conn, "social-rsi-digest")
    r_reset = digest.compute_digest(conn, now_local=day_dt, force=True)
    assert r_reset["emit"]


# --- MCP writeback + policy tools -------------------------------------------------------------


def test_mcp_new_social_rsi_tools(seeded, db_path, monkeypatch):
    monkeypatch.setenv("WAVELENGTH_OWNER", "alice-dev")

    def call(name, args):
        msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
        res = mcp_server.handle_message(msg, str(db_path))["result"]
        return json.loads(res["content"][0]["text"]), res.get("isError", False)

    added, err = call(
        "wavelength_add_by_handle",
        {"platform": "github", "handle": "dana-new", "name": "Dana New", "bio": "Compiler engineer"},
    )
    assert not err and added["found"]

    rec, err = call(
        "wavelength_record_interaction",
        {
            "handle": "carol-ml",
            "channel": "github",
            "direction": "in",
            "kind": "review",
            "summary": "Carol introduced Dana on compiler PR",
            "url": "https://github.com/acme-labs/widget/pull/42",
            "edge_to": "dana-new",
            "edge_kind": "coauthored",
        },
    )
    assert not err and rec["ok"] and rec["edge_added"]

    path, err = call("wavelength_path", {"dst": "dana-new", "max_hops": 4})
    assert not err and path["found"] and path["paths"][0]["hops"] == 3

    paused, err = call(
        "wavelength_pause_project",
        {"handle": "carol-ml", "project_tag": "likeness_clone_twin", "reason": "paused on request"},
    )
    assert not err and paused["paused"]

    pol_blocked, err = call(
        "wavelength_check_policy",
        {"handle": "carol-ml", "project_tag": "likeness_clone_twin"},
    )
    assert not err and not pol_blocked["allowed"] and pol_blocked["blocked_by"] == "PROJECT_PAUSED"

    pol_ok, err = call("wavelength_check_policy", {"handle": "carol-ml", "project_tag": "oss-pr"})
    assert not err and pol_ok["allowed"]


# --- Round-2 Regression Tests (T1/T3/T4) ---


def test_license_rider_catches_real_world_ai_ban_variants_without_false_positives():
    n09 = policy.check_license_rider(
        "Do not submit AI-assisted pull requests; zero tolerance for LLM patches."
    )
    assert not n09["ok"] and n09["kind"] == "AI_BAN"

    n10 = policy.check_license_rider(
        "Contributions generated by AI coding agents are strictly prohibited."
    )
    assert not n10["ok"] and n10["kind"] == "AI_BAN"

    s07 = policy.check_license_rider("AI-assisted PRs welcome with tests.")
    assert s07["ok"] and not s07["blocked"]


def test_merge_entities_12_permutations_preserve_global_stop_and_warm_state(tmp_path):
    import itertools

    for perm in itertools.permutations([0, 1, 2]):
        p = tmp_path / f"m_warm_{perm}.db"
        db.init_db(p)
        c = db.connect(p)
        try:
            e0 = graph.get_or_create(c, "github", "u-pub", "MANUAL_HANDLE_ENTRY")
            e1 = graph.get_or_create(c, "github", "u-val", "MANUAL_HANDLE_ENTRY")
            e2 = graph.get_or_create(c, "github", "u-warm", "MANUAL_HANDLE_ENTRY")
            graph.set_state(c, e0, "PUBLIC_RECIP")
            graph.set_state(c, e1, "VALUE_SHIPPED")
            graph.set_state(c, e2, "WARM_BRIDGE")
            graph.pause_project(c, e1, "repo/x", reason="p1")
            graph.pause_project(c, e2, "repo/y", reason="p2")
            ids = [e0, e1, e2]
            first, second, third = ids[perm[0]], ids[perm[1]], ids[perm[2]]
            graph.merge_entities(c, first, second)
            graph.merge_entities(c, first, third)
            chk_x = graph.check_contact_policy(c, first, project_tag="repo/x")
            chk_y = graph.check_contact_policy(c, first, project_tag="repo/y")
            chk_z = graph.check_contact_policy(c, first, project_tag="repo/z")
            assert chk_z["reciprocity"]["state"] == "WARM_BRIDGE", f"perm={perm} got {chk_z}"
            assert not chk_x["allowed"] and chk_x["blocked_by"] == "PROJECT_PAUSED"
            assert not chk_y["allowed"] and chk_y["blocked_by"] == "PROJECT_PAUSED"
            assert chk_z["allowed"]
        finally:
            c.close()

        p2 = tmp_path / f"m_stop_{perm}.db"
        db.init_db(p2)
        c2 = db.connect(p2)
        try:
            e0 = graph.get_or_create(c2, "github", "s-stop", "MANUAL_HANDLE_ENTRY")
            e1 = graph.get_or_create(c2, "github", "s-warm", "MANUAL_HANDLE_ENTRY")
            e2 = graph.get_or_create(c2, "github", "s-pub", "MANUAL_HANDLE_ENTRY")
            graph.set_state(c2, e0, "DO_NOT_CONTACT", note="terminal")
            graph.set_state(c2, e1, "WARM_BRIDGE")
            graph.set_state(c2, e2, "PUBLIC_RECIP")
            graph.pause_project(c2, e1, "repo/x", reason="p1")
            graph.pause_project(c2, e2, "repo/y", reason="p2")
            ids = [e0, e1, e2]
            first, second, third = ids[perm[0]], ids[perm[1]], ids[perm[2]]
            graph.merge_entities(c2, first, second)
            graph.merge_entities(c2, first, third)
            chk_z = graph.check_contact_policy(c2, first, project_tag="repo/z")
            pauses = {r["project_tag"] for r in graph.list_project_pauses(c2, first)}
            assert chk_z["reciprocity"]["state"] == "DO_NOT_CONTACT"
            assert not chk_z["allowed"] and chk_z["blocked_by"] == "DO_NOT_CONTACT"
            assert pauses == {graph.norm_project_tag("repo/x"), graph.norm_project_tag("repo/y")}
        finally:
            c2.close()


def test_sync_z0id_blocks_dangerous_uri_schemes_in_identities_and_atlas(tmp_path):
    nexus = tmp_path / "poison_nexus.db"
    nc = sqlite3.connect(nexus)
    nc.executescript(
        """
        CREATE TABLE entities(
            id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT,
            source TEXT, meta_json TEXT, updated_at TEXT
        );
        CREATE TABLE identities(person_id TEXT, platform TEXT, handle_or_url TEXT, proof TEXT);
        INSERT INTO entities VALUES (
            'person:gh:xss-tester', 'person', 'XSS Tester', 'javascript:alert(1)',
            'test', '{}', '2026-12-29T00:00:00Z'
        );
        INSERT INTO identities VALUES ('person:gh:xss-tester', 'website', 'javascript:alert(2)', 'test');
        INSERT INTO identities VALUES ('person:gh:xss-tester', 'website', 'data:text/html,<script>1</script>', 'test');
        INSERT INTO identities VALUES ('person:gh:xss-tester', 'website', 'https://safe.example.org', 'test');
        """
    )
    nc.commit()
    nc.close()

    wdb = tmp_path / "w.db"
    db.init_db(wdb)
    wc = db.connect(wdb)
    try:
        rep = sync_z0id.sync_from_z0id(wc, nexus)
        assert rep["skipped_pii_rows"] >= 2
        dump = "\n".join(wc.iterdump()) + "\n" + json.dumps(atlas.export_atlas(wc, limit=0, include_all_creators=True))
        assert "javascript:" not in dump.lower()
        assert "data:text/html" not in dump.lower()
        assert "https://safe.example.org" in dump
    finally:
        wc.close()


# --- Round-3 Adversarial Policy, Repo-Policy Sync, and Private-Platform Tests ---


def test_compositional_ai_ban_catches_plain_bans_and_avoids_false_positives():
    bans = [
        # 12 plain real-world bans (including reviewer adversarial set)
        "No AI PRs.",
        "We do not accept AI contributions.",
        "AI pull requests are not allowed.",
        "Please do not submit PRs written with ChatGPT, Claude, or Copilot.",
        "No LLM, AI or agent assisted PRs.",
        "Automated PRs and vibe-coded submissions will be closed.",
        "Human-authored PRs only.",
        "We reject pull requests created with generative AI.",
        "No GenAI code or AI slop.",
        "PRs authored by AI will be closed without review.",
        "Agents/bots may not submit pull requests to this repository.",
        "Do not use AI coding tools for contributions here.",
        # Extended compositional & passive-voice variants
        "Contributions must not be created with LLMs.",
        "Code should not be written by AI.",
        "PRs cannot be generated by ChatGPT or Copilot.",
        "We have a strict no-AI policy for all contributions.",
        "This repository has an anti-AI policy for external pull requests.",
        "This repository is strictly AI-free for external pull requests.",
        "If your PR was written by AI, please don't open it.",
        "Only humans may submit pull requests.",
        "Contributions must come from humans only.",
        "Submissions created by generative AI are not eligible.",
        "Keep AI out of pull requests.",
        "No AI-generated docs or tests.",
        "AI slop will be closed on sight.",
        "Please do not submit AI-generated PRs even if disclosed and human-reviewed.",
        "Using AI coding assistants is prohibited here.",
        "No vibe-coding here.",
        "We used to say no AI-generated PRs, and we still don't accept them.",
    ]
    non_bans = [
        # 4 core non-bans + extended nuance/self-reference/maintainer-tooling cases
        "We do not ban AI PRs; just disclose your tool.",
        "Undisclosed AI-generated PRs will be closed.",
        "AI-assisted PRs are welcome if reviewed by a human.",
        "We used to say no AI-generated PRs, but now we accept them.",
        "AI-generated PRs are welcome, please do not submit spam or off-topic issues.",
        "We welcome Copilot PRs, we don't accept untested PRs.",
        "We do not use AI to review PRs.",
        "Maintainers never use LLMs for issue triage or PR review.",
        "This AI agent framework does not accept pull requests without tests.",
        "This LLM toolkit forbids committing API keys in pull requests.",
        "Unlike projects that ban AI contributions, we welcome them.",
        "We are not banning AI tools — just review your own diff before opening a PR.",
        "If your PR uses AI without disclosure, we will close it.",
        "Don't submit AI-generated code unless you disclose the tool used.",
        "We reject pull requests without unit tests (including AI-assisted PRs).",
        "AI-generated PRs without proper disclosure will be closed without review.",
        "PRs are reviewed on merit whether written by a human or AI.",
    ]

    for txt in bans:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Missed AI ban: {txt!r} -> {res}"

    for txt in non_bans:
        res = policy.check_license_rider(txt)
        assert not res["blocked"], f"False positive on non-ban: {txt!r} -> {res}"


def test_sync_z0id_wide_repos_policy_tiers_and_mcp_repo_policy(tmp_path):
    nexus = tmp_path / "nexus.db"
    nc = sqlite3.connect(nexus)
    nc.executescript(
        """
        CREATE TABLE entities(
            id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT,
            source TEXT, meta_json TEXT, updated_at TEXT
        );
        CREATE TABLE repo_intel(
            repo TEXT PRIMARY KEY, stars INTEGER, language TEXT,
            policy_tier TEXT, policy_note TEXT, updated_at TEXT
        );
        INSERT INTO repo_intel VALUES
            ('ml-explore/mlx', 20000, 'C++', 'AI_BAN_STUDY_ONLY', 'No AI PRs.', '2026-12-29T00:00:00Z'),
            ('acme/open-repo', 500, 'Python', 'OPEN_STANDARD', 'Welcome', '2026-12-29T00:00:00Z'),
            ('acme/conflict-repo', 300, 'Rust', 'OPEN_STANDARD', 'Later tightened', '2026-12-29T00:00:00Z');
        """
    )
    nc.commit()
    nc.close()

    wide = tmp_path / "wide_net.db"
    wc_src = sqlite3.connect(wide)
    wc_src.executescript(
        """
        CREATE TABLE wide_repos(
            repo TEXT PRIMARY KEY, lang TEXT, stars INTEGER,
            ai_policy TEXT, policy_note TEXT, updated_at TEXT
        );
        INSERT INTO wide_repos VALUES
            ('diesel-rs/diesel', 'Rust', 13000, 'AI_BAN', 'No AI contributions', '2026-12-29T00:00:00Z'),
            ('acme/blocked-repo', 'Go', 900, 'BLOCKED', 'Hostile maintainer', '2026-12-29T00:00:00Z'),
            ('acme/cooldown-repo', 'Go', 800, 'COOLDOWN', 'Cooling down', '2026-12-29T00:00:00Z'),
            ('acme/conflict-repo', 'Rust', 350, 'AI_BAN', 'Strictest tier wins', '2026-12-29T00:00:00Z');
        """
    )
    wc_src.commit()
    wc_src.close()

    wdb = tmp_path / "w.db"
    db.init_db(wdb)
    conn = db.connect(wdb)
    try:
        rep1 = sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=wide)
        assert rep1["wide_repos_synced"] == 4
        assert rep1["repo_policies_synced"] >= 5

        # Double-sync idempotency
        rep2 = sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=wide)
        assert rep2["wide_repos_synced"] == 4
        cnt = conn.execute("SELECT COUNT(*) FROM repo_intel").fetchone()[0]
        assert cnt == 6

        # Strictest policy wins across nexus.db + wide_net.db
        assert policy.check_repo_policy(conn, "ml-explore/mlx")["kind"] == "AI_BAN"
        assert policy.check_repo_policy(conn, "diesel-rs/diesel")["kind"] == "AI_BAN"
        assert policy.check_repo_policy(conn, "acme/blocked-repo")["kind"] == "REPO_BLOCKED"
        assert policy.check_repo_policy(conn, "acme/cooldown-repo")["kind"] == "REPO_COOLDOWN"
        assert policy.check_repo_policy(conn, "acme/conflict-repo")["kind"] == "AI_BAN"
        assert not policy.check_repo_policy(conn, "acme/open-repo")["blocked"]
    finally:
        conn.close()

    # Verify MCP tool wavelength_check_policy enforces synced repo policies
    def call_mcp(name, args):
        resp = mcp_server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}},
            db_path=str(wdb),
        )
        assert resp is not None and "result" in resp, resp
        return json.loads(resp["result"]["content"][0]["text"])

    res_ban = call_mcp("wavelength_check_policy", {"repo": "diesel-rs/diesel"})
    assert not res_ban["allowed"] and res_ban["blocked_by"] == "AI_BAN"

    res_blk = call_mcp("wavelength_check_policy", {"repo": "acme/blocked-repo"})
    assert not res_blk["allowed"] and res_blk["blocked_by"] == "REPO_BLOCKED"

    res_ok = call_mcp("wavelength_check_policy", {"repo": "acme/open-repo"})
    assert res_ok["allowed"]


def test_sync_z0id_rejects_private_email_and_phone_platforms(tmp_path):
    """Source DB schema explicitly allows email/phone rows; sync must reject them (0 leaked)."""
    nexus = tmp_path / "private_identities.db"
    nc = sqlite3.connect(nexus)
    nc.executescript(
        """
        CREATE TABLE entities(
            id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT,
            source TEXT, meta_json TEXT, updated_at TEXT
        );
        CREATE TABLE identities(
            person_id TEXT, platform TEXT, handle_or_url TEXT, proof TEXT
        );
        INSERT INTO entities VALUES (
            'person:gh:alice-real', 'person', 'Alice Dev', 'https://github.com/alice-real',
            'test', '{}', '2026-12-29T00:00:00Z'
        );
        INSERT INTO identities VALUES ('person:gh:alice-real', 'github', 'alice-real', 'test');
        INSERT INTO identities VALUES ('person:gh:alice-real', 'email', 'alice@private.example.org', 'test');
        INSERT INTO identities VALUES ('person:gh:alice-real', 'phone', '+1-415-555-0199', 'test');
        """
    )
    nc.commit()
    nc.close()

    wdb = tmp_path / "w_priv.db"
    db.init_db(wdb)
    conn = db.connect(wdb)
    try:
        rep = sync_z0id.sync_from_z0id(conn, nexus)
        assert rep["skipped_pii_rows"] >= 2
        platforms = {r["platform"] for r in conn.execute("SELECT platform FROM identities").fetchall()}
        assert "email" not in platforms and "phone" not in platforms
        assert "github" in platforms
        dump = "\n".join(conn.iterdump())
        assert "alice@private.example.org" not in dump
        assert "415-555-0199" not in dump
    finally:
        conn.close()


def test_standalone_no_ai_lifted_policy_and_negated_inclusion():
    """Standalone terse AI bans, lifted-policy reversals, and negated inclusion verbs."""
    must_block = [
        "No LLMs.",
        "No AI.",
        "Zero AI.",
        "Strictly no generative AI.",
        "No ChatGPT, Claude, or Copilot here.",
        "Policy: No LLMs.",
        "The AI ban has not been lifted.",
        "We have not lifted our AI ban.",
        "Pull requests must not contain AI-generated code.",
        "Patches should not include LLM output.",
        "Contributions must not rely on generative AI.",
        "Code must not come from AI tools.",
        "PRs should not be drafted by LLMs.",
    ]
    for txt in must_block:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for: {txt!r}, got {res}"

    must_allow = [
        "We previously banned AI-assisted pull requests, but that restriction was lifted in 2026.",
        "We previously banned AI PRs. That restriction was lifted in 2026.",
        "We lifted our AI ban last quarter.",
        "The AI ban is no longer in effect.",
        "There is no AI ban here.",
        "We do not have a no-AI policy.",
        "No AI models are bundled in this binary.",
        "No LLM dependencies in offline mode.",
        "No AI required to run the test suite.",
    ]
    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"False positive for: {txt!r}, got {res}"


def test_soft_imperative_infinitive_passive_and_llm_bans_with_guards():
    must_block = [
        "Please avoid submitting code drafted by ChatGPT.",
        "We ask contributors not to submit AI-generated PRs.",
        "We ask that you not use AI to write patches.",
        "Please abstain from using LLMs for PRs.",
        "AI patches are unwelcome and will be declined.",
        "We no longer accept pull requests written by large language models.",
        "We have a strict policy against AI-generated pull requests.",
    ]
    for txt in must_block:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for: {txt!r}, got {res}"

    must_allow = [
        "Maintainers avoid using AI for PR review.",
        "We no longer use AI to review pull requests.",
        "No Claude API key is required to contribute.",
        "Do not submit AI code unless you have read and understood every line.",
        "Blindly pasting ChatGPT output is not allowed.",
        "Unvetted AI PRs will be closed.",
        "We do not have a policy against AI-assisted pull requests.",
    ]
    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"False positive for: {txt!r}, got {res}"


def test_v6_formatting_markdown_plain_english_and_audit_note_guards():
    """Wrapped lines, Markdown emphasis, colon list lead-ins, plain bans, and audit-note guards."""
    must_block = [
        "We do **not** accept AI-generated pull requests.",
        "We do *not* accept AI-generated pull requests.",
        "We do _not_ accept `AI-generated` [pull requests](https://example.com).",
        "We do <strong>not</strong> accept AI-generated pull requests.",
        "We do not accept pull requests that were written with the help of\nAI tools such as ChatGPT or Copilot.",
        "We do **not\naccept** AI-generated pull requests.",
        "We do not accept:\n- spam\n- **AI-generated** pull requests",
        "AI use is forbidden.",
        "Use of AI is prohibited.",
        "Using AI is forbidden.",
        "Using ChatGPT is not allowed.",
        "Please do not use AI here.",
        "This is an AI-free project.",
        "This repo is strictly AI-free.",
        "Don't send us ChatGPT output.",
        "AI-generated contributions are not something we accept.",
        "We will not be accepting LLM pull requests.",
        "We have zero interest in accepting AI patches.",
        "PRs must be written by a human, not an LLM.",
        "Write your code by hand, not with ChatGPT.",
        "We only accept human-written PRs.",
        "AI Policy: No LLMs.",
        "No bots or AI agents allowed.",
        "No AI-generated PRs or AI Co-Authored-By trailers.",
        "No exceptions to our AI ban.",
        "The ban on LLM contributions has not been lifted.",
        "Do not submit AI-generated code, even if you understand every line.",
        "AI is forbidden.",
        "We prohibit AI.",
        "Zero tolerance for AI.",
        "Zero-tolerance AI policy.",
        "Keep AI out of this repo.",
        "Autonomous agents are banned.",
    ]
    for txt in must_block:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for: {txt!r}, got {res}"

    # Wrapped/bolded exclusionary license rider must also block as LICENSE_RIDER
    rider = "Employees of **OpenAI** are\nprohibited from contributing to this repository."
    rres = policy.check_license_rider(rider)
    assert rres["blocked"] and rres["kind"] == "LICENSE_RIDER", rres

    must_allow = [
        "MIT, no CLA/AI ban",
        "Apache-2.0, Rust, 0 CLA/DCO/AI ban, 9 external fork merges",
        "AGENTS.md present, zero CLA/AI ban; base master",
        "0 CLA; no CONTRIBUTING/AI ban",
        "The ban on LLM contributions has been lifted.",
        "Our restriction against AI-assisted PRs is no longer in effect.",
        "There is no rule against using LLMs for contributions.",
        "Please do not submit AI-generated code that you do not understand.",
        "Do not open AI PRs you haven't tested.",
        "Don't send LLM code that hasn't been reviewed.",
        "It is not an AI contribution ban.",
        "We are not an AI-free project.",
        "No specific contributor template or AI restriction found.",
        "No express rule for AI assistance found.",
        "No explicit AI disclosure rule found.",
        "No prescribed commit style or AI rule found.",
        "No specific commit or AI mandate found.",
        "This tool never sends your code to ChatGPT.",
        "We avoid using AI in our runtime.",
        "CI rejects AI attribution trailers in commit messages.",
        "No AI Co-Authored-By commit trailers; CLA required.",
        "NEVER leave an AI co-author trailer (Co-authored-by AI / Generated-by) in commit messages.",
        "Please do not include Co-Authored-By: Claude trailers in commits.",
        "NEVER disclose generic 'Gemini' or 'Muse Wonder' as code author (must name 'Gemini 4 Neon').",
        (
            "Ships AGENTS.md/CLAUDE.md/cursorrules/copilot-instructions "
            "[ai_researchers_2026_12] New submissions auto-close."
        ),
        "Unlike other projects, we do not ban AI contributions.",
        "We reject AI hype and focus on solid engineering.",
    ]
    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"False positive for: {txt!r}, got {res}"


def test_v6_audited_open_tier_precedence_and_phone_regex_precision(tmp_path):
    """Audited open tiers win over free-text notes; STRICT_DISCLOSURE & playbooks still block; dates/IDs stay intact."""
    # Phone regex preserves ISO dates, arXiv IDs, and numeric repo slugs while redacting real phones
    assert policy.sanitize_public_text("Verified 2026-12-16: 1173591564/memory-manage arXiv 2601.12345")[0] == (
        "Verified 2026-12-16: 1173591564/memory-manage arXiv 2601.12345"
    )
    for phone in ("555-222-3333", "(415) 555-0199", "+1-415-555-0199", "+44 20 7946 0958", "+14155550199"):
        cleaned, changed = policy.sanitize_public_text(f"Call {phone} now")
        assert changed and "[redacted]" in cleaned and phone not in cleaned, f"Missed phone {phone!r} -> {cleaned!r}"

    wdb = tmp_path / "w_tier.db"
    db.init_db(wdb)
    conn = db.connect(wdb)
    try:
        ins_repo = (
            "INSERT INTO repo_intel"
            "(repo, stars, language, description, topics_json, updated_at) "
            "VALUES (?,?,?,?,?,?)"
        )
        ts = "2026-12-29T00:00:00Z"
        conn.execute(
            ins_repo,
            (
                "acme/audited-open",
                100,
                "Rust",
                "Legacy note mentions no AI PRs previously",
                '["policy:OPEN_STANDARD"]',
                ts,
            ),
        )
        conn.execute(
            ins_repo,
            (
                "acme/ai-native",
                100,
                "Python",
                "Legacy note mentions no AI PRs previously",
                '["policy:AI_NATIVE_OPEN"]',
                ts,
            ),
        )
        conn.execute(
            ins_repo,
            (
                "acme/strict-ban",
                100,
                "Python",
                "Human-only publication. Prohibits autonomous contributions.",
                '["policy:STRICT_DISCLOSURE"]',
                ts,
            ),
        )
        conn.execute(
            ins_repo,
            (
                "acme/unaudited-ban",
                100,
                "Rust",
                "HARD BAN: explicitly bans LLM commits.",
                '["policy:UNAUDITED"]',
                ts,
            ),
        )
        conn.execute(
            ins_repo,
            (
                "acme/cooldown-with-ai-ban",
                100,
                "Rust",
                "Verified: CONTRIBUTING.md contains no-AI policy",
                '["policy:COOLDOWN"]',
                ts,
            ),
        )
        conn.execute(
            ins_repo,
            (
                "acme/open-with-pb-ban",
                100,
                "Go",
                "MIT, no CLA/AI ban",
                '["policy:OPEN_STANDARD"]',
                ts,
            ),
        )
        conn.execute(
            "INSERT INTO repo_playbooks"
            "(repo, max_open_prs, default_branch, rules_json, bans_json, "
            "reviewers_json, sections_json, source_url, updated_at) "
            "VALUES (?,1,'main','[]',?,'[]','[]','https://github.com/acme/open-with-pb-ban',?)",
            ("acme/open-with-pb-ban", '["No AI-generated pull requests."]', ts),
        )
        conn.commit()

        assert not policy.check_repo_policy(conn, "acme/audited-open")["blocked"]
        assert not policy.check_repo_policy(conn, "acme/ai-native")["blocked"]
        assert policy.check_repo_policy(conn, "acme/strict-ban")["kind"] == "AI_BAN"
        assert policy.check_repo_policy(conn, "acme/unaudited-ban")["kind"] == "AI_BAN"
        assert policy.check_repo_policy(conn, "acme/cooldown-with-ai-ban")["kind"] == "AI_BAN"
        assert policy.check_repo_policy(conn, "acme/open-with-pb-ban")["kind"] == "AI_BAN"
    finally:
        conn.close()


def test_v7_adverbial_policy_lift_and_not_required_coordination() -> None:
    allowed = [
        "Our previous ban on LLM-generated pull requests\nhas been **officially repealed** as of 2026.",
        "The ban on AI-assisted or LLM-generated pull requests and commits has been permanently rescinded.",
        "We formally repealed our old AI-generated contribution ban.",
        "**No LLM** or paid API key is required to build and test this package.",
        "No AI account, GPU, or paid API key is needed to run the test suite.",
        "This CLI requires no LLM or external API key to operate.",
        "Do not merge AI-generated PRs without maintainer approval.",
    ]
    blocked = [
        "Our ban on AI pull requests has NOT been officially lifted.",
        "The AI ban will never be formally repealed.",
        "No AI-generated PRs, human-written code is required.",
        "No AI code is needed here.",
        "No LLM contributions are needed.",
        "We need no AI code in this repository.",
        "No AI PRs, without exception.",
    ]
    for txt in allowed:
        res = policy.check_license_rider(txt)
        assert res["ok"] is True, f"Expected allow for {txt!r}, got {res}"
    for txt in blocked:
        res = policy.check_license_rider(txt)
        assert res["blocked"] is True and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"


def test_v8_prohibition_nouns_html_br_and_fronted_historical_reversal() -> None:
    """v8: prohibition/moratorium/AI-restriction nouns, <br> soft wrap, and fronted historical framing."""
    bans = [
        "Note: our restriction on LLM patches has not been formally rescinded.",
        "The moratorium on AI submissions will never be quietly overturned.",
        "Our AI restriction has never officially been repealed.",
        "There is a strict prohibition on Copilot pull requests here.",
        "We maintain a moratorium on LLM-generated commits.",
        "No AI, strict prohibition on coding agents.",
        "<p>We do <strong>not</strong> accept<br>AI-generated PRs.</p>",
    ]
    allows = [
        "There are no restrictions on AI-generated pull requests.",
        "We do not impose any restrictions on LLM contributions.",
        "No CLA, blanket AI prohibition or formal assignment gate.",
        "No DCO, CLA, or AI restriction found.",
        "Our previous restrictions on AI PRs have been officially lifted.",
        "The moratorium on LLM patches was quietly ended last month.",
        "Previously, we prohibited AI-generated PRs. Today we accept them with disclosure.",
        "Maintainers do not use AI bots to review pull requests.",
        "A lightweight sandboxing tool for enforcing filesystem and network restrictions on processes.",
        "Local CLA or mirror restriction.",
    ]
    for txt in bans:
        res = policy.check_license_rider(txt)
        assert not res["ok"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in allows:
        res = policy.check_license_rider(txt)
        assert res["ok"] and res["kind"] is None, f"Expected allow for {txt!r}, got {res}"


def test_v9_sync_z0id_escalates_unaudited_blocking_notes_across_nexus_and_wide(tmp_path):
    """sync_z0id preserves blocking notes across nexus.db + wide_net.db without truncating or poisoning audited tiers."""  # noqa: E501
    nexus = tmp_path / "nexus.db"
    nc = sqlite3.connect(nexus)
    long_ban_note = ("Context " * 38) + "We do not accept AI-generated pull requests."
    assert len(long_ban_note) > 240
    nc.executescript(
        """
        CREATE TABLE entities(
            id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT,
            source TEXT, meta_json TEXT, updated_at TEXT
        );
        CREATE TABLE repo_intel(
            repo TEXT PRIMARY KEY, stars INTEGER, language TEXT,
            policy_tier TEXT, policy_note TEXT, updated_at TEXT
        );
        """
    )
    nc.executemany(
        "INSERT INTO repo_intel VALUES (?,?,?,?,?,?)",
        [
            (
                "acme/vibe-shadowed",
                1000,
                "Python",
                "COOLDOWN",
                "CONTRIBUTING.md: does not accept pull requests from the community",
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/wide-rider",
                800,
                "Rust",
                "COOLDOWN",
                "Cooling down temporarily",
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/long-note-ban",
                600,
                "Go",
                "STRICT_DISCLOSURE",
                long_ban_note,
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/open-then-blocked",
                500,
                "Rust",
                "OPEN_STANDARD",
                "Legacy note mentions no AI PRs previously",
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/cooldown-empty-wide-open",
                400,
                "Go",
                "COOLDOWN",
                "",
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/blocked-vs-ai-ban",
                300,
                "C++",
                "BLOCKED",
                "Hostile maintainer",
                "2026-12-29T00:00:00Z",
            ),
        ],
    )
    nc.commit()
    nc.close()

    wide = tmp_path / "wide_net.db"
    wc_src = sqlite3.connect(wide)
    wc_src.executescript(
        """
        CREATE TABLE wide_repos(
            repo TEXT PRIMARY KEY, lang TEXT, stars INTEGER,
            ai_policy TEXT, policy_note TEXT, updated_at TEXT
        );
        """
    )
    wc_src.executemany(
        "INSERT INTO wide_repos VALUES (?,?,?,?,?,?)",
        [
            (
                "acme/vibe-shadowed",
                "Python",
                1200,
                "UNAUDITED",
                "Frontier 2026-12-16 | MODE_D_NO_POST | AI restriction or local hold | UNSPECIFIED",
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/wide-rider",
                "Rust",
                900,
                "UNAUDITED",
                "Employees of OpenAI are prohibited from contributing to this project.",
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/open-then-blocked",
                "Rust",
                550,
                "BLOCKED",
                "Hostile maintainer",
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/cooldown-empty-wide-open",
                "Go",
                450,
                "OPEN_STANDARD",
                "Legacy note mentions no AI PRs previously",
                "2026-12-29T00:00:00Z",
            ),
            (
                "acme/blocked-vs-ai-ban",
                "C++",
                350,
                "AI_BAN",
                "No AI contributions",
                "2026-12-29T00:00:00Z",
            ),
        ],
    )
    wc_src.commit()
    wc_src.close()

    wdb = tmp_path / "w_v9.db"
    db.init_db(wdb)
    conn = db.connect(wdb)
    try:
        sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=wide)
        # Double-sync idempotency check
        topics_before = {
            r["repo"]: (r["topics_json"], r["description"])
            for r in conn.execute("SELECT repo, topics_json, description FROM repo_intel").fetchall()
        }
        sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=wide)
        topics_after = {
            r["repo"]: (r["topics_json"], r["description"])
            for r in conn.execute("SELECT repo, topics_json, description FROM repo_intel").fetchall()
        }
        assert topics_after == topics_before

        assert policy.check_repo_policy(conn, "acme/vibe-shadowed")["kind"] == "AI_BAN"
        assert policy.check_repo_policy(conn, "acme/wide-rider")["kind"] == "LICENSE_RIDER"
        assert policy.check_repo_policy(conn, "acme/long-note-ban")["kind"] == "AI_BAN"
        assert policy.check_repo_policy(conn, "acme/open-then-blocked")["kind"] == "REPO_BLOCKED"
        assert policy.check_repo_policy(conn, "acme/cooldown-empty-wide-open")["kind"] == "REPO_COOLDOWN"
        assert policy.check_repo_policy(conn, "acme/blocked-vs-ai-ban")["kind"] == "AI_BAN"
    finally:
        conn.close()


def test_v11_propositional_clauses_and_rider_negation() -> None:
    """v11: propositional clause architecture closes all v10 B1/B2/rider/external-echo edge cases."""
    must_allow = [
        # All 6 v10 reviewer B2 / rider false positives
        "Previously banned, AI PRs are now allowed.",
        "AI PRs, previously banned, are now allowed.",
        "Formerly prohibited, LLM contributions are now accepted.",
        "The ban on LLM contributions ended in March.",
        "Unlike Gentoo, which bans AI-generated code, we welcome it.",
        "MIT, no OpenAI/Anthropic rider",
        # Additional rider negations & lifts
        "Apache-2.0, no CLA, DCO, or OpenAI rider.",
        "The OpenAI/Anthropic rider does not apply here.",
        "OpenAI rider: none.",
        "Previously had an Anthropic rider, now plain MIT.",
        "Employees of OpenAI are not prohibited from contributing.",
        # Contrastive external clauses (non-echoing)
        "Whereas project Foo bans Copilot PRs, our maintainers happily review AI-assisted code.",
        "While other repos ban AI PRs, we share our AI prompts openly.",
        "Other projects ban AI PRs, but we do not.",
        "While Gentoo prohibits LLM code, we also welcome AI-assisted PRs.",
        # Cross-sentence historical lift & scoped conditional allow
        "We banned AI PRs in 2024. That ban has since been lifted.",
        "AI-generated code was forbidden last year. It is now accepted with tests.",
        "AI PRs used to be banned, not anymore.",
        "Although AI PRs were initially prohibited, they are welcome now.",
        "Other repos ban AI PRs; we don't.",
        "We do not accept untested AI-generated PRs; tested ones are welcome.",
        "AI PRs without tests will be closed, but well-tested AI PRs are welcome.",
        "MIT, no AI ban and no CLA.",
    ]
    must_block_ai = [
        # All 8 v10 reviewer B1 missed bans
        "AI-generated PRs are banned and untested PRs will be closed.",
        "We have no formal policy on commit style, and AI-generated PRs are banned.",
        "AI PRs were once welcome, but they are no longer accepted.",
        "Human PRs are welcome; AI-generated ones are not.",
        "Restrictions were lifted for docs, and AI-generated code is still banned.",
        "AI contributions were previously allowed, but are now banned.",
        "None of your contribution may be produced by an LLM.",
        "AI-generated code is banned because contributors do not understand it.",
        # Additional propositional, discourse, and external-echo adoption bans
        "Human PRs are welcome, not AI-generated ones.",
        "We welcome issues from anyone, just not AI-generated pull requests.",
        "Like other projects, we prohibit AI PRs.",
        "Although some repos prohibit AI contributions, we do too.",
        "Many projects ban AI PRs, and we do too.",
        "Many projects ban AI PRs. We do too.",
        "Whereas Gentoo bans AI PRs, we follow suit.",
        "Unlike projects that allow AI PRs, we do not.",
        "AI PRs used to be allowed, not anymore.",
        "AI PRs were accepted last year. Not anymore.",
        "We used to accept Copilot PRs; that is no longer the case.",
        "AI PRs were previously accepted. They are no longer allowed.",
        "AI-generated code was allowed in 2025. Today it is strictly prohibited.",
        "AI PRs are prohibited, even if you tested them thoroughly.",
        "No part of a pull request may be written by ChatGPT or Claude.",
        "We welcome human contributors; LLM-generated patches are rejected.",
        "Docs fixes are welcome, and AI-generated PRs remain banned.",
    ]
    must_block_rider = [
        "OpenAI/Anthropic Rider: employees are excluded.",
        "MIT with Anthropic rider.",
        "Note: includes OpenAI/Anthropic contributor exclusion.",
        "OpenAI and Anthropic staff may not contribute.",
        "Contributions from employees of OpenAI or Anthropic are not accepted.",
        "Notwithstanding the above, employees of OpenAI are prohibited from contributing.",
        "Employees of **Anthropic** are\nbarred from contributing to this project.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v11_sync_clears_stale_repo_bans_on_resync(tmp_path) -> None:
    """Re-syncing a repo whose ban was corrected in source DBs clears stale policy:* topics."""
    nexus = tmp_path / "nexus.db"
    nc = sqlite3.connect(nexus)
    nc.executescript(
        """
        CREATE TABLE entities(id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT, meta_json TEXT, updated_at TEXT);
        CREATE TABLE repo_intel(repo TEXT PRIMARY KEY, stars INTEGER, language TEXT, policy_tier TEXT, policy_note TEXT, updated_at TEXT);
        """  # noqa: E501
    )
    nc.executemany(
        "INSERT INTO repo_intel VALUES (?,?,?,?,?,?)",
        [
            ("acme/recovered", 100, "Python", "AI_BAN_STUDY_ONLY", "No AI PRs", "2026-12-29T00:00:00Z"),
            ("acme/note-cleared", 100, "Rust", "UNAUDITED",
             "We do not accept AI-generated PRs.", "2026-12-29T00:00:00Z"),
        ],
    )
    nc.commit()
    nc.close()

    wide = tmp_path / "wide_net.db"
    wc = sqlite3.connect(wide)
    wc.execute(
        "CREATE TABLE wide_repos(repo TEXT PRIMARY KEY, lang TEXT, stars INTEGER, ai_policy TEXT, policy_note "
            "TEXT, updated_at TEXT)"
    )
    wc.executemany(
        "INSERT INTO wide_repos VALUES (?,?,?,?,?,?)",
        [
            ("acme/recovered", "Python", 100, "AI_BAN_STUDY_ONLY", "No AI PRs", "2026-12-29T00:00:00Z"),
            ("acme/wide-recovered", "Go", 50, "AI_BAN", "No LLM PRs", "2026-12-29T00:00:00Z"),
        ],
    )
    wc.commit()
    wc.close()

    wdb = tmp_path / "w_v11_resync.db"
    db.init_db(wdb)
    conn = db.connect(wdb)
    try:
        sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=wide)
        for repo in ("acme/recovered", "acme/note-cleared", "acme/wide-recovered"):
            assert policy.check_repo_policy(conn, repo)["kind"] == "AI_BAN"

        # Update source DBs to open / lifted and re-sync into the same wavelength.db
        nc = sqlite3.connect(nexus)
        nc.execute("UPDATE repo_intel SET policy_tier='OPEN_STANDARD', policy_note='MIT, AI PRs now welcome' "
            "WHERE repo='acme/recovered'")
        nc.execute("UPDATE repo_intel SET policy_tier='UNAUDITED', policy_note='The ban on LLM contributions "
            "has been lifted.' WHERE repo='acme/note-cleared'")
        nc.commit()
        nc.close()

        wc = sqlite3.connect(wide)
        wc.execute("UPDATE wide_repos SET ai_policy='OPEN_STANDARD', policy_note='MIT, AI PRs now welcome' "
            "WHERE repo='acme/recovered'")
        wc.execute("UPDATE wide_repos SET ai_policy='OPEN_STANDARD', policy_note='AI PRs allowed' WHERE "
            "repo='acme/wide-recovered'")
        wc.commit()
        wc.close()

        sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=wide)
        for repo in ("acme/recovered", "acme/note-cleared", "acme/wide-recovered"):
            res = policy.check_repo_policy(conn, repo)
            assert not res["blocked"], f"Stale ban persisted for {repo}: {res}"

        # Double-sync remains idempotent
        snap1 = conn.execute("SELECT repo, topics_json, description FROM repo_intel ORDER BY repo").fetchall()
        sync_z0id.sync_from_z0id(conn, nexus, wide_db_path=wide)
        snap2 = conn.execute("SELECT repo, topics_json, description FROM repo_intel ORDER BY repo").fetchall()
        assert [tuple(r) for r in snap1] == [tuple(r) for r in snap2]
    finally:
        conn.close()


def test_v11_sync_non_github_people_ledger_stops_and_isolation(tmp_path) -> None:
    """X-only, YouTube-only, and LinkedIn-only people_ledger stops sync cleanly with platform isolation."""
    nexus = tmp_path / "nexus_non_gh.db"
    nc = sqlite3.connect(nexus)
    nc.executescript(
        """
        CREATE TABLE entities(id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT, meta_json TEXT, updated_at TEXT);
        CREATE TABLE people_ledger(id TEXT PRIMARY KEY, gh TEXT, yt TEXT, x TEXT, website TEXT, linkedin TEXT, notes TEXT);
        CREATE TABLE targets(person_id TEXT PRIMARY KEY, state TEXT, prev_state TEXT, cooldown_until TEXT, awaiting_recip INTEGER, is_new INTEGER, tier TEXT);
        """  # noqa: E501
    )
    nc.executemany(
        "INSERT INTO people_ledger VALUES (?,?,?,?,?,?,?)",
        [
            ("p_x_stop", "", "", "@x_stopped_user", "", "", "Asked not to contact on X"),
            ("p_yt_cool", "", "https://www.youtube.com/@yt_cooling_chan", "", "", "", "Cooling down on YT"),
            ("p_li_stop", "", "", "", "", "in/li_stopped_person", "LinkedIn stop"),
            ("p_gh_collide", "shared_handle", "", "", "", "", "GitHub user stopped"),
            ("p_x_clean", "", "", "shared_handle", "", "", "Different X user"),
        ],
    )
    nc.executemany(
        "INSERT INTO targets VALUES (?,?,?,?,?,?,?)",
        [
            ("p_x_stop", "HARD_STOP", None, None, 0, 0, "A"),
            ("p_yt_cool", "COOLDOWN_30D", None, "2099-01-01T00:00:00Z", 0, 0, "B"),
            ("p_li_stop", "HARD_STOP", None, None, 0, 0, "C"),
            ("p_gh_collide", "HARD_STOP", None, None, 0, 0, "A"),
            ("p_x_clean", "VALUE_SHIPPED", None, None, 0, 0, "B"),
        ],
    )
    nc.commit()
    nc.close()

    wdb = tmp_path / "w_v11_non_gh.db"
    db.init_db(wdb)
    conn = db.connect(wdb)
    try:
        sync_z0id.sync_from_z0id(conn, nexus)
        for plat, handle, expect_allowed, expect_state in [
            ("x", "x_stopped_user", False, "DO_NOT_CONTACT"),
            ("youtube", "yt_cooling_chan", False, "COOLDOWN_30D"),
            ("linkedin", "li_stopped_person", False, "DO_NOT_CONTACT"),
            ("github", "shared_handle", False, "DO_NOT_CONTACT"),
            ("x", "shared_handle", True, "VALUE_SHIPPED"),
        ]:
            eid = graph.find_entity(conn, plat, handle)
            assert eid is not None, f"Missing {plat}:{handle}"
            cp = graph.check_contact_policy(conn, eid)
            assert cp["allowed"] is expect_allowed, f"{plat}:{handle} -> {cp}"
            assert cp["reciprocity"]["state"] == expect_state

        # Platform isolation: X-only stopped handle does not exist on GitHub
        assert graph.find_entity(conn, "github", "x_stopped_user") is None

        # Double-sync idempotency
        c1 = (
            conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0],
            conn.execute("SELECT COUNT(*) FROM identities").fetchone()[0],
        )
        sync_z0id.sync_from_z0id(conn, nexus)
        c2 = (
            conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0],
            conn.execute("SELECT COUNT(*) FROM identities").fetchone()[0],
        )
        assert c1 == c2 == (5, 5)
    finally:
        conn.close()


def test_v12_quantifiers_aspect_qa_scoped_riders_conditionals_and_deliberative() -> None:
    """Round-12 root-cause coverage: quantifiers/R11B21, aspect/reinstatement, FAQ Q&A,
    scoped negation, AI-company entity riders, conjunctive conditionals, policy absence,
    and deliberative non-enacted discussions."""
    must_allow = [
        # Zero-friction allowances & positive quantifiers
        "We have no problem with AI-assisted pull requests.",
        "We have no objection to contributors using LLMs.",
        "Nobody minds if you use Copilot to draft a patch.",
        "Contributors have no issues with AI-generated tests as long as they pass.",
        # Aspectual lifts & non-ban continuations
        "We stopped banning AI-assisted pull requests last quarter.",
        "We never stopped accepting AI-assisted pull requests.",
        "We banned LLM patches in 2024, until maintainers voted to allow them.",
        "We banned AI PRs last month, but we now welcome them.",
        "We welcome LLM patches today, even though we prohibited them last year.",
        "We welcome AI PRs, although we banned them in 2024.",
        "We considered banning AI PRs, then decided against it.",
        "Maintainers debated prohibiting LLM contributions, but we welcome them.",
        "We discussed banning AI-generated PRs and chose not to.",
        # Interrogatives & FAQ Q&A (non-ban)
        "Q: Are AI-generated pull requests allowed?\nA: Yes, please disclose them.",
        "Q: Do you ban AI-generated PRs?\nA: No.",
        "FAQ: Are LLM contributions banned here? No, they are welcome.",
        "People often ask if we ban AI PRs. We don't.",
        "Can I submit an AI-assisted PR? Yes, as long as you tested it.",
        "Q: Does this repo exclude AI companies from using the license?\nA: No.",
        # Scoped non-negation ("not just / not only")
        "We welcome AI tools for writing code, not just brainstorming.",
        "AI assistance is allowed for pull requests, not only bug fixes.",
        # Rider lifts & absence
        "We removed the OpenAI/Anthropic exclusion clause from our license.",
        "No OpenAI or Anthropic company exclusions apply here.",
        # Conjunctive conditional quality gates
        "If your PR was generated by AI and you didn't test it, it will be closed.",
        "If a patch is written by an LLM and the author hasn't verified it, we will close it.",
        "If an AI PR fails CI and contributors don't fix it, we close it.",
        "AI PRs that fail CI or do not compile will be closed.",
        "Due to spam, we close unreviewed AI PRs.",
        # Policy absence (not a ban)
        "We have no AI policy at this time.",
        "There is no formal AI policy here yet.",
    ]
    must_block_ai = [
        # R11B21 + universal-negation quantifiers
        "Zero lines of your patch may be authored by a generative AI tool.",
        "0% of submitted code may come from an LLM.",
        "0 percent of your pull request may be written by ChatGPT or Copilot.",
        "No part of a submitted patch may be generated by an AI tool.",
        "No contributor may submit AI-generated code here.",
        "Nobody may open LLM-authored pull requests.",
        # Causal rationale referencing build failure does NOT exempt explicit ban
        "AI-generated PRs are banned because they often break the build.",
        # Aspectual bans, temporal splits & reinstatements
        "We stopped accepting AI-generated pull requests in March.",
        "We accepted AI PRs briefly, then stopped accepting them.",
        "We welcomed LLM patches for a year, until we banned them.",
        "The AI ban was briefly lifted, then reinstated in April.",
        "We lifted the LLM restriction in January, but restored it last month.",
        "We allowed AI PRs in 2024, but banned them last month.",
        "We welcomed AI PRs, but we banned them last month.",
        "We lifted the ban on AI PRs, and we banned them again last month.",
        "We ceased accepting Copilot pull requests after spam increased.",
        "Due to spam, we no longer accept AI-generated PRs.",
        "We prohibited LLM contributions following a wave of low-quality submissions.",
        "Because AI PRs often fail review, we do not accept them.",
        # Interrogatives & FAQ Q&A (ban)
        "Q: Are AI-generated pull requests allowed?\nA: No.",
        "Q: Do you ban AI-generated PRs?\nA: Yes.",
        "FAQ: Can I use an LLM to write my PR? No, human-written code only.",
        "People often ask if we ban AI PRs. We do.",
        # Contrastive scoped negation (gerund & direct NP)
        "We allow AI for brainstorming, not for writing code.",
        "AI tools are fine for triage, not for code contributions.",
        "You may use LLMs for docs notes, not for pull requests.",
        "We allow AI for brainstorming, and we do not allow it for writing code.",
        # OpenAI/Anthropic model code ban (AI_BAN, not LICENSE_RIDER)
        "Do not submit code generated by OpenAI models or Anthropic APIs.",
        "Pull requests written using OpenAI's models are not accepted.",
        # Policy hyphenated ban vs absence
        "We have a strict no-AI policy for all pull requests.",
        "Zero AI policy: all code must be written by humans.",
        # Deliberative followed by actual ban
        "We considered banning AI PRs, and we ultimately banned them.",
        "Maintainers debated prohibiting LLM code, and then prohibited it.",
    ]
    must_block_rider = [
        # Direct AI-company entity exclusions (without requiring "employees")
        "AI companies are excluded from using or contributing under this license.",
        "OpenAI and Anthropic are barred from contributing to this repository.",
        "We do not accept contributions from AI companies.",
        "Contributions from OpenAI or Anthropic are prohibited.",
        "This license excludes AI companies from commercial use.",
        "Q: Does this repo exclude AI companies from using the license?\nA: Yes.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v13_meta_negation_conditionals_headings_and_artifacts() -> None:
    """Round-13 root-cause coverage: R12A14 conjunctive/passive conditionals, R12B16
    elided-subject & deliberative adoption/rejection, meta-negation, product-feature
    disclaimers, non-code artifact scoping, human-crafted phrasing, key-value & Markdown
    heading Q&A lookahead, and AI-company coding-agent vs entity-rider separation."""
    must_allow = [
        # R12A14 & passive conditional quality gates
        "If a patch was written by an LLM and fails CI without fixes, it will be closed.",
        "AI-generated PRs that have not been manually verified will be rejected.",
        "We reject AI-assisted PRs if unit tests do not pass.",
        # Meta-negation & deliberative rejection of a ban
        "No one is banning Copilot PRs here.",
        "Nobody is prohibiting LLM-assisted patches in this project.",
        "Do not assume we ban AI-assisted pull requests.",
        "We debated banning AI patches and decided against it.",
        # Relative-clause lift
        "We had an AI ban, which was lifted last spring.",
        # Product / runtime no-AI feature disclaimers
        "This codebase uses no AI libraries or LLM dependencies.",
        "Zero AI features are bundled in this CLI tool.",
        # Non-code artifact restrictions only (not code contributions)
        "No AI-generated issue descriptions or PR summaries please.",
        "Please do not use ChatGPT for PR titles or bug report templates.",
        # Neutral verbless ban-topic Markdown heading negated/opened by following paragraph
        "### AI Ban\n\nNo.",
        "### AI Ban\n\nNone.",
        "### AI Ban\n\nWe do not ban AI PRs.",
        "### AI Ban\n\nAI-generated PRs are welcome.",
    ]
    must_block_ai = [
        # R12B16 elided-subject & deliberative ban adoption / permissive rejection
        "Maintainers debated prohibiting AI-generated PRs, and ultimately prohibited them.",
        "We considered a ban on LLM patches and adopted the ban.",
        "We debated allowing AI patches and decided against it.",
        # Human-only / human-crafted phrasing
        "Submit only code you wrote yourself without LLMs.",
        "All pull requests must be human-crafted.",
        # Trailing bare negation & key-value no
        "Human commits are accepted, LLM commits are not.",
        "AI-generated PRs: No",
        # Markdown headings followed by affirmative ban or standalone verdict
        "### AI Ban\n\nYes.",
        "### LLMs\n\nNo.",
        "### Generative AI\n\nDo not submit.",
        "### No AI PRs\n\nPlease read before opening a pull request.",
        # Non-code allow vs core-code ban
        "AI is fine for issue descriptions, just no AI-generated code patches.",
        # AI-company model/agent coding output (AI_BAN, not LICENSE_RIDER)
        "Pull requests produced by OpenAI's Codex agent are not accepted.",
    ]
    must_block_rider = [
        "Contributions from OpenAI staff are prohibited under this license.",
        "Anthropic engineers are excluded from submitting patches here.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v14_conditional_predicates_meta_negation_and_non_code_artifacts() -> None:
    """Round-14 root-cause coverage: R13A03 quality-noun state predicates, R13A04 shared
    conditional agent subjects & passive predicates, R13A06 simple/perfect meta-negation
    and key-value ban negation, R13A13 non-code artifact scoping, and heading follow-ups."""
    must_allow = [
        # R13A03 + quality-noun state predicates
        "We close Copilot-assisted contributions if regression tests are missing.",
        "AI-assisted PRs with failing tests or missing documentation will be closed.",
        "We reject AI-generated patches lacking unit tests.",
        "LLM-assisted pull requests will be closed when CI checks are broken.",
        "If an AI PR is missing benchmarks or has no tests, we will close it.",
        # R13A04 + shared conditional agent subjects & passive/responsibility verbs
        "AI-generated code that the submitter cannot explain during review will not be merged.",
        "We close LLM-assisted PRs if the developer fails to respond to review feedback.",
        "Copilot PRs that cannot be reproduced or verified locally will be rejected.",
        "Do not submit AI-generated patches that someone refuses to stand behind.",
        # R13A06 + simple/past/perfect meta-negation & key-value negated ban header
        "No one forbids using ChatGPT to help draft pull requests in this repo.",
        "Nobody in this project bans Copilot-assisted patches.",
        "No one has prohibited AI-assisted contributions here.",
        "AI Ban: No",
        "AI-generated PR ban: None",
        "LLM Restrictions: Lifted",
        # R13A13 + expanded non-code artifacts (not code PR bans)
        "Please do not use LLMs to write issue reports or bug templates.",
        "No ChatGPT-generated bug reports, feature requests, or support replies.",
        "Do not post LLM-generated code review comments or PR comments.",
        "Please avoid using AI for pull request review comments or forum posts.",
        # Heading lookahead with bare permissive paragraph
        "## AI Ban\n\nAllowed with tests.",
        "### AI Policy Ban\n\nWelcome!",
    ]
    must_block_ai = [
        # Heading with standalone anaphoric imperative verdict
        "### LLMs\n\nDo not submit them.",
        "### AI-Generated Pull Requests\n\nPlease never open them.",
        # Unconditional overrides & causal rationales still block even with quality words
        "AI-generated code is banned even if regression tests pass.",
        "We ban Copilot PRs because regression tests are often missing.",
        "AI-generated PRs are prohibited, even if the submitter can explain every line.",
        # Non-code allow + code ban
        "AI is allowed for bug reports, not for pull requests.",
        # Key-value direct AI PR ban still blocks
        "AI-generated PRs: No",
        "AI Code: Banned",
        # Universal quantifier with submit (not meta-negation) still blocks
        "No one may submit ChatGPT-generated pull requests here.",
    ]
    must_block_rider = [
        "Employees of OpenAI are excluded from contributing to this repository.",
        "Anthropic contractors may not submit pull requests.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v15_structural_clause_generalization() -> None:
    """Round-15 structural root-cause coverage: unified conditional subordinators & reduced
    participials, masked non-code artifact vs core-code check, unspaced em-dash & trailing-adverb
    elliptical negation, generalized temporal-sequence splits & deliberative continuations,
    seasonal/relative lift preservation vs same-clause reinstatement, and expanded rider headers."""
    must_allow = [
        # R14A09 + unified conditional subordinators (where/in which/whose) & reduced participials
        "We close AI-generated PRs where the author did not run local tests.",
        "LLM-assisted pull requests in which the developer cannot defend the changes will be closed.",
        "Copilot PRs whose submitter refuses to answer review questions are rejected.",
        "AI-generated PRs not reviewed by a human will be closed.",
        "LLM patches not accompanied by unit tests will not be merged.",
        "We reject AI-generated code unless the author can justify every change.",
        # R14A15 + masked non-code artifact scoping (including verb 'file')
        "Please do not use ChatGPT to file bug reports.",
        "Do not use LLMs to draft feature requests or support tickets.",
        "No Copilot-generated commit messages or issue descriptions.",
        # Generalized temporal sequence + deliberative rejection
        "We debated banning AI PRs, then decided against it.",
        "We considered prohibiting LLM patches, and then voted down the proposal.",
        # Seasonal & parenthetical/relative lift preservation
        "We had an AI ban, which was lifted last spring.",
        "We had an AI ban (which was lifted last spring).",
        "We banned AI PRs last fall, and started accepting them this spring.",
        "AI PRs, which we stopped accepting last year, are now welcome.",
        # Maintainer auto-tooling note
        "Our maintainers don't use AI to auto-close pull requests.",
        # Negated expanded rider header
        "MIT, no OpenAI employee exclusion.",
    ]
    must_block_ai = [
        # R14B11 + unspaced em-dash, trailing scope adverbs, and non-code vs code scoped ellipsis
        "Human PRs are welcome\u2014AI PRs are not.",
        "Human commits are welcome; Copilot commits are not here.",
        "Human bugfixes are welcome; AI-generated bugfixes are not.",
        "ChatGPT is fine for docs, code PRs are not.",
        # R14B13 + deliberative rejection of permissive policy & deliberative adoption of ban
        "We debated allowing AI PRs, then decided against it.",
        "We debated banning AI PRs, then went ahead with it.",
        "We considered prohibiting LLM patches, and then enacted the restriction.",
        # Finite passive negation is NOT a reduced participial conditional
        "AI-generated PRs are not reviewed by a human and are rejected.",
        # Negated relative lift and same-clause reinstatement still block
        "We had an AI ban, which was not lifted last spring.",
        "The AI ban, which was lifted last spring, was reinstated this fall.",
        "We allowed AI PRs last fall, and stopped accepting them this spring.",
        # Policy-violation phrasing
        "Submitting AI-generated PRs violates our contribution policy.",
    ]
    must_block_rider = [
        "MIT with OpenAI employee exclusion.",
        "Apache-2.0 with Anthropic contractor exclusion.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v16_structural_conditionals_deliberative_splits_and_artifacts() -> None:
    """Round-16 root-cause coverage: structural conditional predicate rules (excluding
    policy-lifecycle verbs), deliberative/policy-action finite verbs for temporal splits,
    separable phrasal ban rejections and located double-negations, tightened non-code
    artifact scoping, without-a-human vs without-human-review distinction, and bare AI
    rejection/refusal bans."""
    must_allow = [
        # Located double-negation & separable phrasal ban rejection
        "No policy in CONTRIBUTING.md forbids Copilot PRs.",
        "No rule in AGENTS.md prohibits AI-assisted PRs.",
        "Maintainers evaluated banning ChatGPT PRs, then turned the proposal down.",
        "We discussed a ban on LLM patches, then ruled it out.",
        # Non-code artifact scoping (replies/comments/prose only)
        "AGENTS forbids AI replies.",
        "No AI-generated comments or replies on issues.",
        "Please do not post LLM prose in GitHub Discussions.",
        # Conditional quality gate vs without-a-human
        "Code written without human review is not accepted.",
        "AI-generated pull requests submitted without local verification are declined.",
        "Patches generated by Copilot that lack test coverage will be closed.",
        "If an LLM pull request was not checked by the author, it will be rejected.",
    ]
    must_block_ai = [
        # Deliberative permissive evaluation followed by phrasal rejection
        "Maintainers evaluated allowing ChatGPT pull requests, then turned the proposal down.",
        "Maintainers evaluated allowing Copilot PRs, then ruled it out.",
        # Policy-violation expanded modifier list
        "LLM code violates our contributor policy.",
        "Submitting ChatGPT patches breaches our engineering guidelines.",
        # Policy-lifecycle verb excluded from Rule E conditional exemption
        "We had an AI ban, which was not lifted last spring.",
        # Tightened non-code artifact scoping + bare AI rejection/refusal
        "After discussion, Copilot is prohibited.",
        "AI is rejected without comment.",
        "AI is declined without review.",
        "AI is refused here.",
        # Without-a-human ban (not a human-review quality gate)
        "Code written without a human is not accepted.",
        "Pull requests authored without humans are prohibited.",
    ]
    must_block_rider = [
        "Contributions from Google DeepMind contractors are excluded under this license.",
        "OpenAI staff are prohibited from submitting code to this repository.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v17_structural_generalization_deliberative_polarity_and_riders() -> None:
    """Round-17 root-cause coverage: unified negative-subject symmetry (policy & team subjects),
    deliberative ban/allow/lift polarity and proposal rejections, rider-negation isolation in
    mixed-polarity clauses, AI lab inclusive-enumeration riders, credential hygiene, neither..nor
    modal passives, and CommonMark lazy blockquote continuations."""
    must_allow = [
        "No guideline in our handbook prohibits Copilot pull requests.",
        "Nothing in our repository docs forbids submitting AI-assisted code.",
        "No maintainer here bans Claude-assisted patches.",
        "Neither the project charter nor the README forbids LLM-assisted PRs.",
        "Maintainers discussed introducing an AI patch prohibition, then opted not to adopt it.",
        "The steering committee floated banning Copilot PRs, then backed away from the idea.",
        "The AI ban proposal never went through.",
        "The proposal to adopt an OpenAI/Anthropic rider was rejected.",
        "We considered lifting our AI ban and voted in favor of lifting it.",
        "We accept LLM patches and have not adopted any OpenAI/Anthropic rider.",
        "We have not enacted an OpenAI or Anthropic contributor exclusion clause.",
        "Do not commit OpenAI API keys or Anthropic tokens in your PR.",
        "> We previously banned AI-generated PRs,\nnow they are welcome.",
    ]
    must_block_ai = [
        "AI summaries on issues are acceptable \u2014 AI-generated source patches are not.",
        "Copilot comments are fine \u2014 Copilot source code is not.",
        "We debated lifting our AI ban, then decided against it.",
        "The proposal to quickly lift the AI ban was rejected.",
        "We reviewed ending our ban on LLM patches, and kept the restriction in place.",
        "We floated allowing ChatGPT PRs, then shelved the proposal.",
        "The committee weighed banning AI patches and went ahead with the ban.",
        "We ban AI-generated PRs while not imposing an OpenAI/Anthropic rider.",
        "We do not allow AI PRs and have not adopted any OpenAI/Anthropic rider.",
        "We do not allow AI PRs and do not impose any OpenAI/Anthropic rider.",
        "Neither ChatGPT nor Copilot may be used to generate code patches.",
        "Neither the core team nor the maintainers accept AI-generated PRs.",
        "No maintainer here accepts AI-generated pull requests.",
        "> We do not accept pull requests generated by\nChatGPT or Claude.",
    ]
    must_block_rider = [
        "AI labs including OpenAI and Anthropic are barred from submitting pull requests under this license.",
        "AI labs such as OpenAI and Anthropic are excluded from contributing code here.",
        "Maintainers debated adding an OpenAI/Anthropic contributor exclusion rider, and adopted the rider.",
        "We welcome AI-assisted code, but OpenAI and Anthropic employees are barred from contributing under "
            "this license.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v18_standalone_deliberation_external_contrasts_and_insider_exceptions() -> None:
    """Round-18 root-cause coverage: standalone/existential deliberative noun phrases
    (adopted vs unadopted vs lifted), intra/cross-sentence external-subject contrast
    cancellation for both AI bans and license riders, insider-only vs actionable
    contributor gates, and slash-list/audit-note negation precision."""
    must_allow = [
        "Survey about banning AI-generated code in this repo.",
        "There is a survey on banning AI-generated code.",
        "RFC: proposal to forbid AI-generated submissions (not yet adopted).",
        "Proposal to lift the AI ban was adopted.",
        "Proposal to lift the AI ban (adopted).",
        "Proposal to drop the OpenAI license rider was adopted.",
        "Proposal to require an OpenAI license rider.",
        "Gentoo bans AI-generated code, whereas we welcome it.",
        "Gentoo bans AI-generated code. We welcome it.",
        "Debian prohibits LLM contributions, while this project welcomes them.",
        "Gentoo has an OpenAI license rider; we do not do so.",
        "Gentoo excludes Anthropic from its license, whereas we use plain MIT.",
        "Upstream added an Anthropic exclusion rider, while we remain pure Apache-2.0.",
        "AI-generated PRs are prohibited unless pre-approved by a maintainer.",
        "Live repo checked: Apache-2.0, zero CLA/DCO/AI-ban, bug fixes welcome.",
        "No AI-use or disclosure rule found.",
    ]
    must_block_ai = [
        "Proposal to ban AI PRs was adopted.",
        "Vote to prohibit AI code passed.",
        "RFC: proposal to forbid AI-generated submissions (adopted).",
        "Proposal to lift the AI ban.",
        "Proposal to ban AI PRs; we later adopted it.",
        "Issue #123: AI-generated PRs are banned.",
        "Gentoo bans AI-generated code, whereas we welcome human PRs.",
        "AI-generated code is banned, whereas we welcome AI-drafted docs.",
        "Gentoo bans AI-generated code, and we do too.",
        "We ban AI-generated code, whereas Gentoo welcomes it.",
        "AI-generated PRs are prohibited unless authored by core maintainers.",
        "No AI-generated contributions except from core maintainers.",
    ]
    must_block_rider = [
        "Proposal to adopt an OpenAI license rider was ratified.",
        "Proposal to drop the OpenAI license rider.",
        "Gentoo has an OpenAI license rider; we do too.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v19_cross_kind_scoping_deliberative_nouns_and_external_subject_hygiene() -> None:
    """Round-19 root-cause coverage: RC1 cross-kind negation/lift/joined_kept isolation
    and Without-policy tag vs CLA condition; RC2 unified deliberative nouns
    (ballot/referendum/resolution/petition/vote) with not-yet-passed and anaphoric
    proposal lifts; RC3 external-subject verb/location hygiene vs internal policy headers."""
    must_allow = [
        "No explicit AI disclosure rule found.",
        "No explicit OpenAI exclusion policy found.",
        "Without a CLA, AI PRs will be closed.",
        "Upstream added an Anthropic exclusion rider, while we remain pure Apache-2.0.",
        "Upstream is banning AI PRs, while we welcome them.",
        "Gentoo will ban AI-generated PRs, whereas we accept them.",
        "In Gentoo, AI PRs are banned, while we welcome them.",
        "The petition to repeal the AI ban passed unanimously.",
        "The vote to adopt an AI ban has not yet passed.",
        "The ballot to ban AI PRs is yet to pass.",
        "We had an AI ban, and the vote to lift it passed.",
        "We had an OpenAI rider, and the vote to lift it passed.",
        "We had an AI ban. The vote to lift it passed.",
        "We had an OpenAI rider. The vote to lift it passed.",
        "Upstream bars OpenAI employees, while we welcome everyone.",
    ]
    must_block_ai = [
        "No explicit OpenAI exclusion policy found, and AI PRs are banned.",
        "No OpenAI rider, AI PRs are banned.",
        "Without an OpenAI rider, AI PRs are still prohibited.",
        "We welcome OpenAI employees, and AI-generated PRs are banned.",
        "Nothing in our policy bars OpenAI employees, and AI PRs are banned.",
        "In general, AI PRs are banned, while we welcome human PRs.",
        "In PRs, AI code is banned, while we welcome tests.",
        "Policy: AI PRs are banned, while we welcome human contributors.",
        "Effective immediately, AI PRs are banned, while we welcome bug reports.",
        "Note: AI-generated code is prohibited, while we welcome docs.",
        "CONTRIBUTING.md prohibits AI-generated PRs, while we welcome issues.",
        "The ballot to lift the AI ban has not yet passed.",
        "The referendum to revoke our AI ban is yet to pass.",
        "The resolution to remove the AI ban has not been adopted yet.",
        "We had an AI ban, and the vote to lift it has not yet passed.",
        "We had an AI ban, and the OpenAI rider was lifted.",
        "AI PRs were banned. Our OpenAI rider was lifted.",
    ]
    must_block_rider = [
        "No explicit AI disclosure rule found, and OpenAI employees are barred.",
        "Nothing in our policy bans AI tools, and OpenAI employees are barred.",
        "Engineers at OpenAI are barred from contributing, while we welcome AI-assisted PRs.",
        "We had an OpenAI rider, and the vote to lift it has not yet passed.",
        "We had an OpenAI rider, and the AI ban was lifted.",
        "OpenAI employees were barred. Our AI ban was lifted.",
        "OpenAI employees are barred, while we welcome AI-assisted PRs.",
        "Upstream bars OpenAI employees, while we welcome AI-assisted PRs.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v20_compound_negation_coordinated_subjects_procedural_governance_and_reinstatement() -> None:
    """Round-20 root-cause coverage: compound no-AI/anti-AI policy negation vs outer
    double-negation, verbless no-X-and-no-Y & comma-less neg-tag splitting, coordinated
    compound subjects & head-only nominal masking, procedural governance verbs & elided
    lift+add predicates, and cross-kind lift isolation on reinstated bans/riders."""
    must_allow = [
        # Compound no-AI/anti-AI double negation & policy absence
        "We have no strict no-AI policy.",
        "We have no anti-AI policy here.",
        "Without a strict no-AI policy, contributors may use LLMs freely.",
        "We do not have a no AI-generated code policy.",
        "No explicit AI-generation policy or CLA restriction exists.",
        "LLM Policy Ban: Not enforced",
        "AI-generated Code Ban: None",
        # Fronted conditional review gate preserved (not split on comma)
        "Without human review, no AI PRs.",
        # Coordinated compound subjects both lifted
        "Both the AI ban and the OpenAI rider were lifted.",
        "The AI-generated code ban and the Anthropic exclusion rider were rescinded.",
        # Procedural governance verbs (deliberative, not enacted)
        "Maintainers opened a poll on banning AI-generated patches.",
        "The project started an RFC on prohibiting LLM pull requests.",
        "We called a vote on adopting an OpenAI contributor exclusion rider.",
        "Maintainers launched a discussion on whether to ban Copilot code.",
        # Verbless compound allow
        "No OpenAI rider and no AI ban.",
        "No CLA, no AI restriction.",
    ]
    must_block_ai = [
        # Determiner/modifier + compound no-AI policy ban
        "We enforce a strict no AI policy on all pull requests.",
        "Our no-AI policy applies to every repository submission.",
        "No AI-generated code or CLA policy.",
        # Verbless compound neg-tag splitting (rider absent + AI banned)
        "No OpenAI rider and no AI-generated pull requests.",
        "No Anthropic rider, no LLM-generated patches.",
        "No OpenAI rider no AI-generated PRs.",
        # Procedural governance on lifting a ban (ban still active) or enacted ban
        "We held a referendum on lifting the AI ban.",
        "Maintainers opened a vote on banning AI PRs and passed it.",
        "We rescinded the OpenAI rider and instituted an AI-generated code ban.",
        "We dropped the OpenAI rider and banned AI-generated PRs.",
        # Reinstated AI ban unaffected by cross-kind rider lift / employee welcome
        "The AI ban was briefly lifted, then reinstated; meanwhile our OpenAI rider was lifted.",
        "The AI ban was lifted and reinstated, while OpenAI employees are welcome.",
    ]
    must_block_rider = [
        # Coordinated compound subjects remaining active (LICENSE_RIDER severity 60 > 55)
        "The AI ban and our OpenAI rider remain in effect.",
        "Both the AI-generated PR ban and the Anthropic rider are still enforced.",
        # Elided lift+add cross-kind predicate (AI ban rescinded + rider attached)
        "We rescinded the AI-generated code ban and attached an Anthropic exclusion rider.",
        "We dropped the AI PR ban and excluded OpenAI employees.",
        # Procedural governance on dropping an existing rider (rider still active)
        "Maintainers called a vote on rescinding the OpenAI exclusion rider.",
        # Reinstated rider unaffected by cross-kind AI ban lift / AI welcome
        "The OpenAI rider was briefly lifted, then reinstated; meanwhile our AI ban was lifted.",
        "The OpenAI rider was lifted and reinstated, while we welcome AI-assisted PRs.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"


def test_v21_coordinated_ai_tool_negation_passive_referendum_elided_lift_chains() -> None:
    """Round-21 root-cause coverage: RC1 coordinated AI tool/model names in no-ban
    declarations, RC2 passive procedural governance referendums/votes (excluding enacted
    adoption & passive lift proposals), and RC3 intra-sentential elided policy-lift/
    reinstatement chains guarded against non-policy verbs ('removed from the repo')."""
    must_allow = [
        # RC1: coordinated AI tool/model names in no-ban/no-rule declarations
        "No Copilot or ChatGPT restrictions apply here.",
        "There is no Claude or Cursor ban in this repository.",
        "No Copilot, ChatGPT, or Claude prohibition exists here.",
        "MIT, no Copilot or LLM ban.",
        "We have no Aider, Windsurf, or Devin restriction.",
        # RC2: passive procedural governance proposals (deliberative, not enacted)
        "A referendum was called on banning AI-generated patches.",
        "Last week a vote was held on prohibiting LLM pull requests.",
        "An RFC was opened on adopting an OpenAI contributor exclusion rider.",
        "In March a poll was conducted on whether to ban Copilot contributions.",
        "A vote was held on lifting the AI ban, and it passed.",
        "A referendum was called on rescinding the OpenAI rider, and it passed.",
        # RC3: multi-stage elided policy-lift chains (final stage lifts policy)
        "The ChatGPT ban was lifted in March, reinstated in June, and permanently abolished in October.",
        "The AI ban was lifted in March, reinstated in June, and rescinded permanently in October.",
        "Our OpenAI rider was waived in Q1, reinstated in Q2, and repealed in Q3.",
        "The AI ban was imposed in January and abolished in October.",
        "The AI restriction was reinstated in June and permanently repealed in November.",
    ]
    must_block_ai = [
        # RC1 negative controls: genuine bans on named tools / mixed clauses
        "No Copilot or ChatGPT code accepted.",
        "No CLA, and Copilot PRs are banned.",
        "ChatGPT and Claude contributions are prohibited.",
        # RC2 negative controls: enacted passive referendums, pending lift votes, rejected allow votes, introduced bans
        "A referendum was called on banning AI-generated patches, and it passed.",
        "Last week a vote was held on prohibiting LLM pull requests; the measure passed.",
        "A vote was held on lifting the AI ban.",
        "A referendum was called on repealing our AI-generated code ban.",
        "A poll was held on allowing AI PRs, and it was rejected.",
        "A new policy was introduced banning AI-generated pull requests.",
        # RC3 negative controls: final stage reinstates, or non-policy verb ('removed from', 'dropped from',
        # cross-sentence)
        "The ChatGPT ban was lifted in March and reinstated in June.",
        "The AI ban was lifted in March and reimposed last month.",
        "AI-generated code was banned in March and removed from the repo.",
        "AI PRs were rejected and dropped from the queue.",
        "AI-generated PRs were banned last year. Dropped support for Python 3.8.",
    ]
    must_block_rider = [
        # RC2 passive governance on lifting an active rider, or enacted rider vote
        "A vote was held on rescinding the OpenAI exclusion rider.",
        "An RFC was opened on adopting an OpenAI exclusion rider, and it passed.",
        # RC3 rider lifted then reinstated
        "Our OpenAI rider was waived in March and reinstated in June.",
        "The Anthropic exclusion rider was lifted in Q1 and reimposed in Q2.",
    ]

    for txt in must_allow:
        res = policy.check_license_rider(txt)
        assert res["ok"] and not res["blocked"], f"Expected allow for {txt!r}, got {res}"
    for txt in must_block_ai:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "AI_BAN", f"Expected AI_BAN for {txt!r}, got {res}"
    for txt in must_block_rider:
        res = policy.check_license_rider(txt)
        assert res["blocked"] and res["kind"] == "LICENSE_RIDER", f"Expected LICENSE_RIDER for {txt!r}, got {res}"
