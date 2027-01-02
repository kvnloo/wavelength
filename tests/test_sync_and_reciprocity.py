"""Regression tests for z0id sync completeness, proof-backed identity merging,
Facebook metadata handling, multi-channel reciprocity (recency, one-sided/lopsided
detection, awaiting_recip), and honest warm-path semantics.

All fixtures are strictly synthetic (zero personal data).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from wavelength import atlas, cli, db, graph, mcp_server, sync_z0id


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _date_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")


def _build_full_synthetic_nexus(path) -> None:
    recent_ts = _iso_days_ago(20)
    very_recent_ts = _iso_days_ago(3)
    recent_date = _date_days_ago(15)
    stale_ts = _iso_days_ago(600)
    stale_date = _date_days_ago(700)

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
        CREATE TABLE linkedin_connections (
            url TEXT, slug TEXT, full_name TEXT, company TEXT, company_norm TEXT,
            position TEXT, connected_on TEXT, dm_total INTEGER, dm_sent INTEGER,
            dm_recv INTEGER, dm_bidirectional INTEGER, last_dm_at TEXT,
            endorsed_by INTEGER DEFAULT 0, endorsed_to INTEGER DEFAULT 0,
            warmth_score REAL DEFAULT 1.0, matched_entity_id TEXT, updated_at TEXT
        );
        CREATE TABLE x_contacts (
            account_id TEXT, handle TEXT, handle_lower TEXT,
            is_following INTEGER DEFAULT 0, is_follower INTEGER DEFAULT 0,
            is_mutual INTEGER DEFAULT 0, replies_sent INTEGER DEFAULT 0,
            mentions_sent INTEGER DEFAULT 0, retweets_sent INTEGER DEFAULT 0,
            dm_total INTEGER DEFAULT 0, dm_sent INTEGER DEFAULT 0,
            dm_recv INTEGER DEFAULT 0, dm_bidirectional INTEGER DEFAULT 0,
            group_dm_threads INTEGER DEFAULT 0, xchat_events INTEGER DEFAULT 0,
            last_interaction_at TEXT DEFAULT '', warmth_score REAL DEFAULT 1.0,
            matched_entity_id TEXT, updated_at TEXT
        );
        CREATE TABLE fb_contacts (
            name TEXT, is_friend INTEGER DEFAULT 0, friends_since TEXT DEFAULT '',
            dm_sent INTEGER DEFAULT 0, dm_recv INTEGER DEFAULT 0, last_dm_at TEXT DEFAULT '',
            small_group_chats INTEGER DEFAULT 0, group_msgs INTEGER DEFAULT 0,
            last_group_at TEXT DEFAULT '', history_incomplete INTEGER DEFAULT 0,
            warmth_score REAL DEFAULT 1.0, candidate_linkedin_url TEXT DEFAULT '',
            candidate_entity_id TEXT DEFAULT '', updated_at TEXT
        );
        CREATE TABLE touches (
            id INTEGER PRIMARY KEY, person_id INTEGER, channel TEXT, repo TEXT,
            kind TEXT, url TEXT, lane_id TEXT, posted_by TEXT, ts TEXT
        );
        CREATE TABLE observed_touches (
            id INTEGER PRIMARY KEY, person_gh TEXT, entity_id TEXT, channel TEXT,
            repo TEXT, kind TEXT, url TEXT, source TEXT, ref TEXT, observed_at TEXT
        );
        """
    )

    # Owner
    con.execute(
        "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
        ("person:gh:alice-dev", "person", "Alice Dev", "https://github.com/alice-dev", "seed"),
    )
    con.execute(
        "INSERT INTO identities(person_id,platform,handle_or_url,proof) VALUES (?,?,?,?)",
        ("person:gh:alice-dev", "github", "alice-dev", "seed"),
    )
    con.execute("INSERT INTO people_ledger(id,gh,notes) VALUES (1,'alice-dev','owner')")
    con.execute("INSERT INTO targets(person_id,state,awaiting_recip,tier) VALUES (1,'DIRECT',0,'owner')")

    # Split duplicate entity pair joined by proof-backed same_person + awaiting_recip=1 on GH side
    con.execute(
        "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
        ("person:gh:bob-builds", "person", "Bob Builds", "https://github.com/bob-builds", "seed"),
    )
    con.execute(
        "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
        ("person:li:bob-builds-li", "person", "Bob Builds", "https://www.linkedin.com/in/bob-builds-li", "li"),
    )
    con.execute(
        "INSERT INTO graph_edges(src,dst,kind,context,weight,two_way,evidence_url) VALUES (?,?,?,?,?,?,?)",
        (
            "person:gh:bob-builds",
            "person:li:bob-builds-li",
            "same_person",
            "linkedin_github_crosslink",
            1.0,
            1,
            "https://github.com/bob-builds",
        ),
    )
    con.execute("INSERT INTO people_ledger(id,gh,linkedin,notes) VALUES (2,'bob-builds','bob-builds-li','Lead @Acme')")
    con.execute("INSERT INTO targets(person_id,state,awaiting_recip) VALUES (2,'WARM_BRIDGE',1)")

    # Proof-backed identities collision (even without evidence_url on same_person!) -> MUST merge
    con.execute(
        "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
        ("person:gh:hana-proof", "person", "Hana Proof", "https://github.com/hana-proof", "seed"),
    )
    con.execute(
        "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
        ("person:li:hana-proof-li", "person", "Hana Proof", "https://www.linkedin.com/in/hana-proof-li", "li"),
    )
    con.execute(
        "INSERT INTO identities(person_id,platform,handle_or_url,proof) VALUES (?,?,?,?)",
        ("person:gh:hana-proof", "linkedin", "hana-proof-li", "stitch_v1:verified:HIGH"),
    )

    # Hard-stop person who also has recent LinkedIn DMs (DO_NOT_CONTACT must still win!)
    con.execute("INSERT INTO people_ledger(id,gh,linkedin,notes) VALUES (3,'dnc-user','dnc-li','Opted out')")
    con.execute("INSERT INTO targets(person_id,state,awaiting_recip) VALUES (3,'HARD_STOP',0)")

    # local_bridge_x_gh from owner (negative control: MUST NEVER merge owner with target!)
    con.execute(
        "INSERT INTO entities(id,kind,label,url,source) VALUES (?,?,?,?,?)",
        ("person:gh:carol-ml", "person", "Carol ML", "https://github.com/carol-ml", "seed"),
    )
    con.execute(
        "INSERT INTO graph_edges(src,dst,kind,context,weight,two_way,evidence_url) VALUES (?,?,?,?,?,?,?)",
        (
            "person:gh:alice-dev",
            "person:gh:carol-ml",
            "local_bridge_x_gh",
            "stitch_v1_local_only",
            1.2,
            0,
            "https://x.com/carolml",
        ),
    )

    # LinkedIn connections:
    li_rows = [
        (
            "https://www.linkedin.com/in/dave-warm",
            "dave-warm",
            "Dave Warm",
            "Acme Ventures",
            "acme ventures",
            "Managing Partner",
            "2025-05-01",
            40,
            22,
            18,
            1,
            recent_ts,
            70.0,
            None,
        ),
        (
            "https://www.linkedin.com/in/frank-fin",
            "frank-fin",
            "Frank Finance",
            "Example Bank",
            "example bank",
            "VP Project Finance",
            "2016-08-26",
            0,
            0,
            0,
            0,
            "",
            1.0,
            None,
        ),
        (
            "https://www.linkedin.com/in/onesided-li",
            "onesided-li",
            "One Sided",
            "BigCorp",
            "bigcorp",
            "Director",
            "2025-01-01",
            3,
            3,
            0,
            0,
            recent_ts,
            22.0,
            None,
        ),
        (
            "https://www.linkedin.com/in/recent-out",
            "recent-out",
            "Recent Outbound",
            "StartupCo",
            "startupco",
            "CEO",
            "2026-01-01",
            1,
            1,
            0,
            0,
            very_recent_ts,
            20.0,
            None,
        ),
        (
            "https://www.linkedin.com/in/lopsided-li",
            "lopsided-li",
            "Lop Sided",
            "CloudCo",
            "cloudco",
            "Exec Director",
            "2025-12-01",
            15,
            14,
            1,
            1,
            recent_ts,
            58.0,
            None,
        ),
        (
            "https://www.linkedin.com/in/stale-peer",
            "stale-peer",
            "Stale Peer",
            "SpaceCo",
            "spaceco",
            "Engineer",
            "2015-08-01",
            35,
            20,
            15,
            1,
            stale_ts,
            68.0,
            None,
        ),
        (
            "https://www.linkedin.com/in/dnc-li",
            "dnc-li",
            "DNC User",
            "NoContact Inc",
            "nocontact",
            "Founder",
            "2025-01-01",
            10,
            5,
            5,
            1,
            recent_ts,
            60.0,
            None,
        ),
        (
            "https://www.linkedin.com/in/common-name-exec",
            "common-name-exec",
            "Common Name",
            "ChipCorp",
            "chipcorp",
            "SVP Engineering",
            "2025-11-14",
            0,
            0,
            0,
            0,
            "",
            6.0,
            None,
        ),
    ]
    for r in li_rows:
        con.execute(
            "INSERT INTO linkedin_connections("
            "url,slug,full_name,company,company_norm,position,connected_on,"
            "dm_total,dm_sent,dm_recv,dm_bidirectional,last_dm_at,warmth_score,matched_entity_id,updated_at"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'2026-12-28T00:00:00Z')",
            r,
        )
    # Pre-existing legacy linkedin_dm_warm edge on lopsided-li (sync must remove it!)
    con.execute(
        "INSERT INTO graph_edges(src,dst,kind,weight,two_way,evidence_url) VALUES (?,?,?,?,?,?)",
        (
            "person:gh:alice-dev",
            "person:li:lopsided-li",
            "linkedin_dm_warm",
            5.0,
            1,
            "https://www.linkedin.com/in/lopsided-li",
        ),
    )

    # X contacts:
    x_rows = [
        ("1001", "eve_x", "eve_x", 1, 1, 1, 12, 3, 0, 424, 238, 186, 1, recent_ts, 36.0, None),
        ("1002", "stack_x", "stack_x", 1, 1, 1, 0, 0, 0, 7, 7, 0, 0, recent_ts, 12.0, None),
        ("1003", "public_figure", "public_figure", 1, 0, 0, 0, 4, 0, 0, 0, 0, 0, recent_ts, 4.6, None),
        ("999001", "", "", 0, 0, 0, 0, 0, 0, 19, 9, 10, 1, recent_ts, 16.0, None),
        ("999002", "", "", 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, recent_ts, 1.0, None),
    ]
    for r in x_rows:
        con.execute(
            "INSERT INTO x_contacts("
            "account_id,handle,handle_lower,is_following,is_follower,is_mutual,"
            "replies_sent,mentions_sent,retweets_sent,dm_total,dm_sent,dm_recv,"
            "dm_bidirectional,last_interaction_at,warmth_score,matched_entity_id,updated_at"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'2026-12-28T00:00:00Z')",
            r,
        )

    # Facebook contacts (name-only rows MUST NOT get fabricated facebook:<name-slug> identities!)
    fb_rows = [
        ("Grace Live", 1, "2014-05-25", 18, 6, recent_date, 2, 120, recent_date, 0, 62.0, "", ""),
        (
            "Frank Finance",
            1,
            "2014-03-18",
            584,
            9154,
            stale_date,
            7,
            12283,
            stale_date,
            1,
            70.0,
            "https://www.linkedin.com/in/frank-fin",
            "",
        ),
        (
            "Common Name",
            1,
            "2017-04-30",
            1,
            0,
            stale_date,
            0,
            0,
            "",
            0,
            10.0,
            "https://www.linkedin.com/in/common-name-exec",
            "",
        ),
    ]
    for r in fb_rows:
        con.execute(
            "INSERT INTO fb_contacts("
            "name,is_friend,friends_since,dm_sent,dm_recv,last_dm_at,"
            "small_group_chats,group_msgs,last_group_at,history_incomplete,"
            "warmth_score,candidate_linkedin_url,candidate_entity_id,updated_at"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'2026-12-28T00:00:00Z')",
            r,
        )

    # GitHub touches + observed_touches
    con.execute(
        "INSERT INTO touches(id,person_id,channel,repo,kind,url,lane_id,posted_by,ts) "
        "VALUES (1,2,'github','acme-labs/widget','pr','https://github.com/acme-labs/widget/pull/9','l1','alice',?)",
        (recent_ts,),
    )
    con.execute(
        "INSERT INTO observed_touches(id,person_gh,entity_id,channel,repo,kind,url,source,ref,observed_at) "
        "VALUES (1,'carol-ml','person:gh:carol-ml','github','acme-labs/widget','comment',"
        "'https://github.com/acme-labs/widget/issues/1#c1','rsi','c1',?)",
        (recent_ts,),
    )
    con.commit()
    con.close()


def _find_fb_entity_by_name(conn: sqlite3.Connection, name: str) -> int | None:
    row = conn.execute(
        "SELECT e.id FROM entities e JOIN sync_map m ON m.entity_id = e.id "
        "WHERE e.name = ? AND m.source_key LIKE 'person:fb:%'",
        (name,),
    ).fetchone()
    return int(row[0]) if row else None


def test_sync_fixes_all_five_bugs_with_negative_controls_and_idempotency(tmp_path):
    nexus_path = tmp_path / "nexus.db"
    _build_full_synthetic_nexus(nexus_path)
    wdb_path = tmp_path / "wavelength.db"
    db.init_db(wdb_path)

    with db.connect(wdb_path) as conn:
        rep1 = sync_z0id.sync_from_z0id(conn, nexus_path)
        assert rep1["entities_merged"] >= 2  # bob-builds (same_person URL) + hana-proof (identities proof)
        assert rep1["linkedin_synced"] == 8
        assert rep1["x_contacts_synced"] == 4  # blank non-bidirectional spam stub skipped
        assert rep1["fb_contacts_synced"] == 3
        assert rep1["touches_synced"] >= 10
        stats1 = db.stats(conn)

        # Idempotency check on second sync
        sync_z0id.sync_from_z0id(conn, nexus_path)
        stats2 = db.stats(conn)
        assert stats1 == stats2

        # Owner resolved automatically via schema_meta without WAVELENGTH_OWNER env var
        owner = graph.owner_entity(conn)
        assert owner == graph.find_entity(conn, "github", "alice-dev")
        # Negative control: owner was NOT merged with carol-ml by local_bridge_x_gh
        carol = graph.find_entity(conn, "github", "carol-ml")
        assert carol is not None and carol != owner

        # Proof-backed identities collision merged Hana Proof and preserved stitch proof
        hana_gh = graph.find_entity(conn, "github", "hana-proof")
        hana_li = graph.find_entity(conn, "linkedin", "hana-proof-li")
        assert hana_gh is not None and hana_gh == hana_li
        hana_proof = conn.execute(
            "SELECT proof FROM identities WHERE platform='linkedin' AND handle='hana-proof-li'"
        ).fetchone()[0]
        assert hana_proof == "stitch_v1:verified:HIGH"

        # Bug 1: touches populated + active balanced LinkedIn DMs -> WARM_BRIDGE, can_dm=True
        dave = graph.find_entity(conn, "linkedin", "dave-warm")
        dave_pol = graph.check_contact_policy(conn, dave)
        assert dave_pol["can_dm"] is True
        assert dave_pol["reciprocity"]["state"] == "WARM_BRIDGE"
        assert "linkedin" in dave_pol["reciprocity"]["recommended_channels"]

        # Bug 1 negative controls: one-sided, recent awaiting, lopsided, stale, and DNC
        one_sided = graph.check_contact_policy(conn, graph.find_entity(conn, "linkedin", "onesided-li"))
        assert one_sided["can_dm"] is False
        assert "linkedin" in one_sided["reciprocity"]["one_sided_channels"]

        recent_out = graph.check_contact_policy(conn, graph.find_entity(conn, "linkedin", "recent-out"))
        assert recent_out["can_dm"] is False
        assert recent_out["reciprocity"]["state"] == "AWAITING_RECIP"
        assert recent_out["blocked_by"] == "AWAITING_RECIP"

        lopsided_eid = graph.find_entity(conn, "linkedin", "lopsided-li")
        lopsided = graph.check_contact_policy(conn, lopsided_eid)
        assert lopsided["can_dm"] is False
        assert "linkedin" in lopsided["reciprocity"]["one_sided_channels"]
        # Legacy false linkedin_dm_warm edge must have been cleaned up!
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='linkedin_dm_warm'",
                (owner, lopsided_eid),
            ).fetchone()[0]
            == 0
        )

        stale = graph.check_contact_policy(conn, graph.find_entity(conn, "linkedin", "stale-peer"))
        assert stale["can_dm"] is False
        assert stale["reciprocity"]["stale"] is True

        dnc = graph.check_contact_policy(conn, graph.find_entity(conn, "linkedin", "dnc-li"))
        assert dnc["can_dm"] is False
        assert dnc["allowed"] is False
        assert dnc["blocked_by"] == "DO_NOT_CONTACT"

        # Bug 2: Facebook proof-or-nothing — NO fabricated name-slug identities; lookup via #id / search
        assert graph.find_entity(conn, "facebook", "grace-live") is None
        grace_eid = _find_fb_entity_by_name(conn, "Grace Live")
        assert grace_eid is not None
        assert graph.identities_of(conn, grace_eid) == []
        grace_card = graph.who(conn, f"#{grace_eid}")
        assert grace_card["found"] is True
        assert grace_card["reciprocity"]["state"] == "WARM_BRIDGE"
        assert grace_card["reciprocity"]["can_dm"] is True
        assert "facebook" in grace_card["reciprocity"]["recommended_channels"]

        # Negative control: Common Name FB contact stays strictly separate from ChipCorp LI SVP!
        fb_common = _find_fb_entity_by_name(conn, "Common Name")
        li_common = graph.find_entity(conn, "linkedin", "common-name-exec")
        assert fb_common is not None and li_common is not None and fb_common != li_common

        # Bug 3: Unmatched X DM contacts linked + one-sided blocked + active blank-handle bi DM kept
        eve_x = graph.check_contact_policy(conn, graph.find_entity(conn, "x", "eve_x"))
        assert eve_x["can_dm"] is True
        assert eve_x["reciprocity"]["state"] == "WARM_BRIDGE"

        stack_x = graph.check_contact_policy(conn, graph.find_entity(conn, "x", "stack_x"))
        assert stack_x["can_dm"] is False
        assert "x" in stack_x["reciprocity"]["one_sided_channels"]

        assert graph.find_entity(conn, "x", "id:999001") is not None
        assert graph.find_entity(conn, "x", "id:999002") is None

        # Bug 4: same_person merged cleanly + awaiting_recip=1 enforced on BOTH platforms (zero policy bypass!)
        bob_gh = graph.find_entity(conn, "github", "bob-builds")
        bob_li = graph.find_entity(conn, "linkedin", "bob-builds-li")
        assert bob_gh is not None and bob_gh == bob_li
        assert conn.execute("SELECT COUNT(*) FROM graph_edges WHERE kind='same_person'").fetchone()[0] == 0
        for plat, h in (("github", "bob-builds"), ("linkedin", "bob-builds-li")):
            pol = graph.check_contact_policy(conn, graph.find_entity(conn, plat, h))
            assert pol["allowed"] is False
            assert pol["can_dm"] is False
            # The hold dates from the real outreach (a PR 20d ago), so its 14d wait has become a cooldown.
            assert pol["blocked_by"] == "COOLDOWN_30D"
        stored = conn.execute("SELECT state, state_changed_at FROM targets WHERE entity_id=?", (bob_gh,)).fetchone()
        pr_ts = conn.execute("SELECT occurred_at FROM touches WHERE entity_id=? AND kind='pr'", (bob_gh,)).fetchone()
        assert (stored["state"], stored["state_changed_at"]) == ("AWAITING_RECIP", pr_ts["occurred_at"])

        # Bug 5: 0-DM 1st-degree LinkedIn contact synced with bio + searchable + separate from FB
        frank_li = graph.find_entity(conn, "linkedin", "frank-fin")
        frank_fb = _find_fb_entity_by_name(conn, "Frank Finance")
        assert frank_li is not None and frank_fb is not None and frank_li != frank_fb
        assert "Project Finance" in graph.get_entity(conn, frank_li)["bio"]
        assert any(r["name"] == "Frank Finance" for r in graph.search(conn, "Project Finance"))
        assert (
            "history_incomplete" in graph.who(conn, f"#{frank_fb}")["touches_summary"]["channels"]["facebook"]["flags"]
        )

        # Warm-path semantics: one-way X follow is flagged and excluded when warm_only=True
        pub = graph.find_entity(conn, "x", "public_figure")
        all_paths = graph.find_warm_paths(conn, owner, pub, max_hops=3, warm_only=False)
        warm_paths = graph.find_warm_paths(conn, owner, pub, max_hops=3, warm_only=True)
        assert len(all_paths) == 1
        assert all_paths[0]["warmth_tier"] == "one_way_interest"
        assert all_paths[0]["has_one_way_interest"] is True
        assert warm_paths == []

        # Atlas export includes Facebook label and excludes owner from warm-outreach opportunities
        doc = atlas.export_atlas(conn, limit=0, include_all_creators=True)
        assert not any(it["id"] == f"opp:warm:{owner}" for it in doc["items"])
        grace_item = next(it for it in doc["items"] if it["id"] == f"person:{grace_eid}")
        assert "facebook" in grace_item["platforms"]
        assert grace_item["can_dm"] is True


def test_mcp_and_cli_support_facebook_warm_only_and_cross_platform_who(tmp_path):
    nexus_path = tmp_path / "nexus.db"
    _build_full_synthetic_nexus(nexus_path)
    wdb_path = tmp_path / "wavelength.db"
    db.init_db(wdb_path)
    with db.connect(wdb_path) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        grace_eid = _find_fb_entity_by_name(conn, "Grace Live")
        assert grace_eid is not None

    def call(name, args):
        res = mcp_server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}},
            str(wdb_path),
        )["result"]
        return json.loads(res["content"][0]["text"]), res.get("isError", False)

    # Cross-platform who without needing --platform
    card, err = call("wavelength_who", {"handle": "dave-warm"})
    assert not err and card["found"] and card["reciprocity"]["can_dm"] is True

    # Name-only Facebook policy check over MCP using entity id ref (#id)
    fb_pol, err = call("wavelength_check_policy", {"handle": f"#{grace_eid}"})
    assert not err and fb_pol["found"] and fb_pol["can_dm"] is True

    # warm_only=True excludes one-way X follow over MCP
    p_warm, err = call("wavelength_path", {"dst": "x:public_figure", "warm_only": True})
    assert not err and p_warm["found"] is False
    p_all, err = call("wavelength_path", {"dst": "x:public_figure", "warm_only": False})
    assert not err and p_all["found"] is True and p_all["paths"][0]["warmth_tier"] == "one_way_interest"

    # CLI --warm-only works
    assert cli.main(["--db", str(wdb_path), "path", "alice-dev", "x:public_figure", "--warm-only"]) == 0


# --- Adversarial regression tests (Probes P1-P6, owner-missing, zeroed-DM, savepoint) ---


def test_probe_p1_one_sided_dm_blocks_warm_bridge_and_direct_state(tmp_path):
    """P1 & P1b: WARM_BRIDGE / nexus DIRECT must still return can_dm=False if DM history is one-sided."""
    recent_ts = _iso_days_ago(20)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.executescript(
        """
        CREATE TABLE people_ledger (id INTEGER PRIMARY KEY, gh TEXT UNIQUE, linkedin TEXT, notes TEXT DEFAULT '');
        CREATE TABLE targets (
            person_id INTEGER PRIMARY KEY, state TEXT NOT NULL,
            cooldown_until TEXT, awaiting_recip INTEGER DEFAULT 0, tier TEXT DEFAULT 'tier_a_peer'
        );
        CREATE TABLE linkedin_connections (
            url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL
        );
        """
    )
    con.execute("INSERT INTO people_ledger(id,gh,linkedin) VALUES (1,'direct-gh','direct-li')")
    con.execute("INSERT INTO targets(person_id,state,awaiting_recip) VALUES (1,'DIRECT',0)")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/direct-li", "direct-li", "Direct Person", "Corp", "VP", 3, 0, recent_ts, 30.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        eid = graph.find_entity(conn, "linkedin", "direct-li")
        assert eid is not None
        # P1b: DIRECT + 3/0 LinkedIn downgraded to VALUE_SHIPPED and blocked
        pol = graph.check_contact_policy(conn, eid)
        assert pol["can_dm"] is False
        assert "linkedin" in pol["reciprocity"]["one_sided_channels"]
        assert "do not stack DMs" in pol["reciprocity"]["reason"]

        # P1: Even if manually forced to WARM_BRIDGE, check_reciprocity still blocks one-sided DMs
        graph.set_state(conn, eid, "WARM_BRIDGE")
        pol2 = graph.check_contact_policy(conn, eid)
        assert pol2["can_dm"] is False
        assert "do not stack DMs" in pol2["reciprocity"]["reason"]


def test_probe_p2_resync_downgrades_warm_bridge_when_dms_turn_lopsided(tmp_path):
    """P2: Balanced 20/15 WARM_BRIDGE mutates to lopsided 14/1 -> re-sync downgrades state and blocks DM."""
    recent_ts = _iso_days_ago(10)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.execute(
        "CREATE TABLE linkedin_connections("
        "url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT, "
        "dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL)"
    )
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/flip-li", "flip-li", "Flip Contact", "Co", "Eng", 20, 15, recent_ts, 60.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        eid = graph.find_entity(conn, "linkedin", "flip-li")
        assert graph.check_contact_policy(conn, eid)["can_dm"] is True
        assert graph.check_reciprocity(conn, eid)["state"] == "WARM_BRIDGE"

        # Mutate nexus row to lopsided 14/1
        con2 = sqlite3.connect(nexus_path)
        con2.execute("UPDATE linkedin_connections SET dm_sent=14, dm_recv=1 WHERE slug='flip-li'")
        con2.commit()
        con2.close()

        sync_z0id.sync_from_z0id(conn, nexus_path)
        pol = graph.check_contact_policy(conn, eid)
        assert pol["can_dm"] is False
        assert pol["reciprocity"]["state"] == "VALUE_SHIPPED"
        assert "linkedin" in pol["reciprocity"]["one_sided_channels"]


def test_probe_p3_reply_clears_awaiting_recip_while_older_dm_does_not(tmp_path):
    """P3: 1/0 sets AWAITING_RECIP; a newer 1/1 reply clears it to WARM_BRIDGE."""
    three_days_ago = _iso_days_ago(3)
    today_ts = _iso_days_ago(0)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.execute(
        "CREATE TABLE linkedin_connections("
        "url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT, "
        "dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL)"
    )
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/reply-li", "reply-li", "Reply Contact", "Co", "PM", 1, 0, three_days_ago, 20.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        eid = graph.find_entity(conn, "linkedin", "reply-li")
        pol1 = graph.check_contact_policy(conn, eid)
        assert pol1["can_dm"] is False
        assert pol1["reciprocity"]["state"] == "AWAITING_RECIP"

        # Now they reply today (1/1, newer timestamp)
        con2 = sqlite3.connect(nexus_path)
        con2.execute(
            "UPDATE linkedin_connections SET dm_sent=1, dm_recv=1, last_dm_at=? WHERE slug='reply-li'",
            (today_ts,),
        )
        con2.commit()
        con2.close()

        sync_z0id.sync_from_z0id(conn, nexus_path)
        pol2 = graph.check_contact_policy(conn, eid)
        assert pol2["can_dm"] is True
        assert pol2["reciprocity"]["state"] == "WARM_BRIDGE"


def test_probe_p4_awaiting_recip_timer_not_reset_on_resync(tmp_path):
    """P4: Re-syncing a 30-day-old AWAITING_RECIP row preserves state_changed_at so auto-cooldown fires."""
    thirty_days_ago = _iso_days_ago(30)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.executescript(
        """
        CREATE TABLE people_ledger (id INTEGER PRIMARY KEY, gh TEXT UNIQUE, notes TEXT DEFAULT '');
        CREATE TABLE targets (
            person_id INTEGER PRIMARY KEY, state TEXT NOT NULL,
            cooldown_until TEXT, awaiting_recip INTEGER DEFAULT 0, tier TEXT DEFAULT 'tier_a_peer'
        );
        """
    )
    con.execute("INSERT INTO people_ledger(id,gh) VALUES (1,'waiting-dev')")
    con.execute("INSERT INTO targets(person_id,state,awaiting_recip) VALUES (1,'WARM_BRIDGE',1)")
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        eid = graph.find_entity(conn, "github", "waiting-dev")
        # Backdate state_changed_at to 30 days ago
        conn.execute("UPDATE targets SET state_changed_at=? WHERE entity_id=?", (thirty_days_ago, eid))
        conn.commit()

        # Re-sync must NOT reset state_changed_at to now
        sync_z0id.sync_from_z0id(conn, nexus_path)
        stored_ts = conn.execute("SELECT state_changed_at FROM targets WHERE entity_id=?", (eid,)).fetchone()[0]
        assert stored_ts == thirty_days_ago

        # check_reciprocity must now trigger the 14-day auto-cooldown!
        recip = graph.check_reciprocity(conn, eid)
        assert recip["state"] == "COOLDOWN_30D"
        assert recip["can_dm"] is False


def test_probe_p5_facebook_names_never_swap_or_collide_and_verified_fb_id_binds(tmp_path):
    """P5: Adding 'Alice Smith' next to 'Alice-Smith' never swaps history or keys; bare resolve excludes FB."""
    recent_date = _date_days_ago(10)
    stale_date = _date_days_ago(700)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.execute(
        "CREATE TABLE fb_contacts("
        "name TEXT, fb_id TEXT DEFAULT '', is_friend INTEGER, friends_since TEXT, "
        "dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, small_group_chats INTEGER, "
        "history_incomplete INTEGER, warmth_score REAL)"
    )
    con.execute(
        "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("Alice-Smith", "", 1, "2015-01-01", 30, 20, recent_date, 2, 0, 65.0),
    )
    con.execute(
        "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("Verified Friend", "10000424242", 1, "2016-01-01", 10, 8, recent_date, 1, 0, 55.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        hyphen_eid_before = _find_fb_entity_by_name(conn, "Alice-Smith")
        assert hyphen_eid_before is not None
        assert graph.check_contact_policy(conn, hyphen_eid_before)["can_dm"] is True

        # Verified fb_id DOES bind facebook:<fb_id>, but bare resolve excludes facebook platform
        ver_eid = graph.find_entity(conn, "facebook", "10000424242")
        assert ver_eid is not None
        assert graph.resolve(conn, "10000424242") is None
        assert graph.resolve(conn, "facebook:10000424242") == ver_eid

        # Now insert "Alice Smith" (sorts BEFORE "Alice-Smith"!) and re-sync
        con2 = sqlite3.connect(nexus_path)
        con2.execute(
            "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("Alice Smith", "", 1, "2018-01-01", 2, 0, stale_date, 0, 0, 10.0),
        )
        con2.commit()
        con2.close()

        sync_z0id.sync_from_z0id(conn, nexus_path)
        hyphen_eid_after = _find_fb_entity_by_name(conn, "Alice-Smith")
        space_eid = _find_fb_entity_by_name(conn, "Alice Smith")
        assert hyphen_eid_after == hyphen_eid_before
        assert space_eid is not None and space_eid != hyphen_eid_after
        # History stayed on Alice-Smith; Alice Smith stays blocked (2/0 stale)
        assert graph.check_contact_policy(conn, hyphen_eid_after)["can_dm"] is True
        assert graph.check_contact_policy(conn, space_eid)["can_dm"] is False


def test_probe_p6_no_merge_without_proof_on_same_person_or_matched_entity_id(tmp_path):
    """P6: Empty evidence_url same_person and unproved matched_entity_id NEVER merge entities."""
    recent_ts = _iso_days_ago(15)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.executescript(
        """
        CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT);
        CREATE TABLE graph_edges (src TEXT, dst TEXT, kind TEXT, weight REAL, evidence_url TEXT);
        CREATE TABLE linkedin_connections (
            url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL, matched_entity_id TEXT
        );
        CREATE TABLE x_contacts (
            account_id TEXT, handle TEXT, is_following INTEGER, is_follower INTEGER, is_mutual INTEGER,
            replies_sent INTEGER, mentions_sent INTEGER, dm_total INTEGER, dm_sent INTEGER, dm_recv INTEGER,
            dm_bidirectional INTEGER, last_interaction_at TEXT, warmth_score REAL, matched_entity_id TEXT
        );
        """
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:noproof-a','person','NoProof A','https://github.com/noproof-a','s')"
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:li:noproof-b','person','NoProof B','https://www.linkedin.com/in/noproof-b','s')"
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:unproved-target','person','Unproved Target','https://github.com/unproved-target','s')"
    )
    # Unproved same_person (empty evidence_url) + urn: only evidence_url -> MUST NOT merge
    con.execute("INSERT INTO graph_edges VALUES ('person:gh:noproof-a','person:li:noproof-b','same_person',1.0,'')")
    # Unproved matched_entity_id on LinkedIn and X -> MUST NOT merge
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            "https://www.linkedin.com/in/li-guess",
            "li-guess",
            "LI Guess",
            "Co",
            "Eng",
            5,
            5,
            recent_ts,
            40.0,
            "person:gh:unproved-target",
        ),
    )
    con.execute(
        "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("5555", "x_guess", 1, 1, 1, 2, 0, 10, 5, 5, 1, recent_ts, 30.0, "person:gh:unproved-target"),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        rep = sync_z0id.sync_from_z0id(conn, nexus_path)
        assert rep["entities_merged"] == 0
        # Second sync must STILL not merge (guards against fallback URL fabrication on same_person!)
        rep2 = sync_z0id.sync_from_z0id(conn, nexus_path)
        assert rep2["entities_merged"] == 0
        ev_stored = conn.execute("SELECT evidence_url FROM graph_edges WHERE kind='same_person'").fetchone()[0]
        assert ev_stored.startswith("urn:")
        e_a = graph.find_entity(conn, "github", "noproof-a")
        e_b = graph.find_entity(conn, "linkedin", "noproof-b")
        assert e_a is not None and e_b is not None and e_a != e_b

        e_target = graph.find_entity(conn, "github", "unproved-target")
        e_li = graph.find_entity(conn, "linkedin", "li-guess")
        e_x = graph.find_entity(conn, "x", "x_guess")
        assert len({e_target, e_li, e_x}) == 3


def test_owner_missing_does_not_pick_wrong_person_or_persist_meta(tmp_path, monkeypatch):
    """Negative control: without WAVELENGTH_OWNER or tier=owner, owner_entity stays None."""
    monkeypatch.delenv("WAVELENGTH_OWNER", raising=False)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.executescript(
        """
        CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT);
        CREATE TABLE graph_edges (src TEXT, dst TEXT, kind TEXT, weight REAL, evidence_url TEXT);
        """
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:hub-person','person','Hub Person','https://github.com/hub-person','s')"
    )
    con.execute("INSERT INTO entities VALUES ('person:gh:peer-1','person','Peer 1','https://github.com/peer-1','s')")
    con.execute("INSERT INTO entities VALUES ('person:gh:peer-2','person','Peer 2','https://github.com/peer-2','s')")
    con.execute(
        "INSERT INTO graph_edges VALUES ('person:gh:hub-person','person:gh:peer-1','follows',1.0,'https://github.com/peer-1')"
    )
    con.execute(
        "INSERT INTO graph_edges VALUES ('person:gh:hub-person','person:gh:peer-2','follows',1.0,'https://github.com/peer-2')"
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        assert graph.owner_entity(conn) is None
        assert conn.execute("SELECT value FROM schema_meta WHERE key='owner_entity_id'").fetchone() is None


def test_zeroed_dm_clears_stale_sync_touch_and_preserves_user_touch_and_savepoint_rollback(tmp_path):
    """Zeroing DM counts removes sync:dm touch (case-sensitive GLOB) and merge_entities honors outer rollback."""
    recent_ts = _iso_days_ago(5)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.execute(
        "CREATE TABLE linkedin_connections("
        "url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT, "
        "dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL)"
    )
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/clear-li", "clear-li", "Clear User", "Co", "Eng", 5, 5, recent_ts, 40.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        eid = graph.find_entity(conn, "linkedin", "clear-li")
        # Add a manual user touch starting with capitalized "Sync:" — must NOT be deleted by GLOB 'sync:*'
        graph.record_touch(conn, eid, "linkedin", "out", "dm", "Sync: manual note from call")
        assert conn.execute("SELECT COUNT(*) FROM touches WHERE entity_id=?", (eid,)).fetchone()[0] == 2

        # Zero out DM counts in nexus and re-sync -> sync:dm touch cleared, manual "Sync:" preserved
        con2 = sqlite3.connect(nexus_path)
        con2.execute("UPDATE linkedin_connections SET dm_sent=0, dm_recv=0, last_dm_at='' WHERE slug='clear-li'")
        con2.commit()
        con2.close()

        sync_z0id.sync_from_z0id(conn, nexus_path)
        summaries = [r[0] for r in conn.execute("SELECT summary FROM touches WHERE entity_id=?", (eid,)).fetchall()]
        assert summaries == ["Sync: manual note from call"]

        # Nested SAVEPOINT atomicity check: merge inside open transaction rolls back both earlier write & merge
        e1 = graph.get_or_create(conn, "github", "sp-keep", "REL_ME_RECIPROCAL", name="SP Keep")
        e2 = graph.get_or_create(conn, "github", "sp-drop", "REL_ME_RECIPROCAL", name="SP Drop")
        with pytest.raises(RuntimeError, match="boom"):
            with conn:
                conn.execute("UPDATE entities SET bio='uncommitted' WHERE id=?", (e1,))
                graph.merge_entities(conn, e1, e2)
                raise RuntimeError("boom")
        assert graph.get_entity(conn, e1)["bio"] == ""
        assert graph.get_entity(conn, e2) is not None

        # commit=False also honors outer rollback even as the very first statement in `with conn:`
        with pytest.raises(RuntimeError, match="boom2"):
            with conn:
                graph.merge_entities(conn, e1, e2, commit=False)
                raise RuntimeError("boom2")
        assert graph.get_entity(conn, e2) is not None


# --- Pass 2 Adversarial Regression Tests (Blockers 1-8, Moderates 1-7, Minors 1-2) ---


def test_pass2_b1_identical_fb_names_stay_separate_and_malformed_fb_id_rejected(tmp_path):
    """Pass 2 Blocker 1: Two identical FB names stay separate entities; malformed fb_id '12/3' != '123'."""
    recent_date = _date_days_ago(10)
    stale_date = _date_days_ago(700)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.execute(
        "CREATE TABLE fb_contacts("
        "name TEXT, fb_id TEXT DEFAULT '', is_friend INTEGER, friends_since TEXT, "
        "dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, small_group_chats INTEGER, "
        "history_incomplete INTEGER, warmth_score REAL)"
    )
    con.execute(
        "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("Alex Lee", "", 1, "2015-01-01", 2, 0, stale_date, 0, 0, 10.0),
    )
    con.execute(
        "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("Alex Lee", "", 1, "2016-01-01", 20, 15, recent_date, 1, 0, 60.0),
    )
    con.execute(
        "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("Bad ID", "12/3", 1, "2017-01-01", 5, 5, recent_date, 0, 0, 40.0),
    )
    con.execute(
        "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("Good ID", "123", 1, "2017-01-01", 5, 5, recent_date, 0, 0, 40.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)
        alex_ids = [
            int(r[0]) for r in conn.execute("SELECT id FROM entities WHERE name='Alex Lee' ORDER BY id").fetchall()
        ]
        assert len(alex_ids) == 2
        pols = [graph.check_contact_policy(conn, eid)["can_dm"] for eid in alex_ids]
        assert pols == [False, True]

        # Malformed '12/3' did NOT bind or collide with valid '123'
        good_eid = graph.find_entity(conn, "facebook", "123")
        bad_eid = conn.execute("SELECT id FROM entities WHERE name='Bad ID'").fetchone()[0]
        assert good_eid is not None and bad_eid != good_eid
        assert graph.identities_of(conn, bad_eid) == []


def test_pass2_b2_bare_https_and_empty_proof_identities_never_merge_or_fabricate_proof(tmp_path):
    """Pass 2 Blocker 2: Bare 'https://' never merges; empty-proof identity rows are skipped."""
    recent_ts = _iso_days_ago(10)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.executescript(
        """
        CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT);
        CREATE TABLE identities (person_id TEXT, platform TEXT, handle_or_url TEXT, proof TEXT);
        CREATE TABLE graph_edges (src TEXT, dst TEXT, kind TEXT, weight REAL, evidence_url TEXT);
        CREATE TABLE linkedin_connections (
            url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL
        );
        """
    )
    con.execute("INSERT INTO entities VALUES ('person:gh:bare-a','person','Bare A','https://github.com/bare-a','s')")
    con.execute(
        "INSERT INTO entities VALUES ('person:li:bare-b','person','Bare B','https://www.linkedin.com/in/bare-b','s')"
    )
    con.execute("INSERT INTO graph_edges VALUES ('person:gh:bare-a','person:li:bare-b','same_person',1.0,'https://')")
    con.execute("INSERT INTO entities VALUES ('person:gh:gh-only','person','GH Only','https://github.com/gh-only','s')")
    con.execute("INSERT INTO identities VALUES ('person:gh:gh-only','linkedin','li-unproved','')")
    con.execute("INSERT INTO identities VALUES ('person:gh:gh-only','facebook','fb-unproved','')")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/li-unproved", "li-unproved", "LI Unproved", "Co", "Eng", 5, 5, recent_ts, 50.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        rep = sync_z0id.sync_from_z0id(conn, nexus_path)
        assert rep["entities_merged"] == 0
        assert graph.find_entity(conn, "github", "bare-a") != graph.find_entity(conn, "linkedin", "bare-b")
        assert graph.find_entity(conn, "github", "gh-only") != graph.find_entity(conn, "linkedin", "li-unproved")
        assert graph.find_entity(conn, "facebook", "fb-unproved") is None


def test_pass2_b3_b4_b5_awaiting_cooldown_cross_channel_order_and_draft_warning(tmp_path):
    """Pass 2 Blockers 3, 4, 5 + Mod 5:
    - 4/4 -> 5/4 outbound increment does NOT clear AWAITING_RECIP.
    - VALUE_SHIPPED + awaiting_recip=1 stays AWAITING_RECIP even with older balanced DMs.
    - Active future COOLDOWN_30D cannot be bypassed by newer balanced X DMs or awaiting_recip re-sync.
    - Cooldown deadline selection is order-independent (later cooldown wins).
    - Cross-channel LI 1/0 (4d) + X 3/2 (2d) yields identical result when platforms are swapped.
    - Drafting on a one-sided channel warns even when another channel is warm.
    """
    from wavelength import service

    t_20d = _iso_days_ago(20)
    t_4d = _iso_days_ago(4)
    t_2d = _iso_days_ago(2)
    t_1d = _iso_days_ago(1)
    cd_near = (datetime.now(timezone.utc) + timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cd_far = (datetime.now(timezone.utc) + timedelta(days=25)).strftime("%Y-%m-%dT%H:%M:%SZ")

    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.executescript(
        """
        CREATE TABLE people_ledger (
            id INTEGER PRIMARY KEY, gh TEXT UNIQUE, x TEXT DEFAULT '',
            linkedin TEXT DEFAULT '', notes TEXT DEFAULT ''
        );
        CREATE TABLE targets (
            person_id INTEGER PRIMARY KEY, state TEXT NOT NULL,
            cooldown_until TEXT, awaiting_recip INTEGER DEFAULT 0, tier TEXT DEFAULT 'tier_a_peer'
        );
        CREATE TABLE linkedin_connections (
            url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL
        );
        CREATE TABLE x_contacts (
            account_id TEXT, handle TEXT, is_following INTEGER, is_follower INTEGER, is_mutual INTEGER,
            replies_sent INTEGER, mentions_sent INTEGER, dm_total INTEGER, dm_sent INTEGER, dm_recv INTEGER,
            dm_bidirectional INTEGER, last_interaction_at TEXT, warmth_score REAL
        );
        """
    )
    # B3a: 4/4 -> 5/4 while AWAITING_RECIP
    con.execute("INSERT INTO people_ledger(id,gh,linkedin) VALUES (1,'b3a-gh','b3a-li')")
    con.execute("INSERT INTO targets(person_id,state,awaiting_recip) VALUES (1,'WARM_BRIDGE',1)")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/b3a-li", "b3a-li", "B3A", "Co", "Eng", 4, 4, t_4d, 40.0),
    )
    # B3b: VALUE_SHIPPED + awaiting_recip=1 + older balanced DMs
    con.execute("INSERT INTO people_ledger(id,gh,linkedin) VALUES (2,'b3b-gh','b3b-li')")
    con.execute("INSERT INTO targets(person_id,state,awaiting_recip) VALUES (2,'VALUE_SHIPPED',1)")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/b3b-li", "b3b-li", "B3B", "Co", "Eng", 6, 6, t_20d, 50.0),
    )
    # B4: Future COOLDOWN_30D + unanswered 1/0 LI + newer balanced X
    con.execute("INSERT INTO people_ledger(id,gh,x,linkedin) VALUES (3,'b4-gh','b4_x','b4-li')")
    con.execute(
        "INSERT INTO targets(person_id,state,cooldown_until,awaiting_recip) VALUES (3,'COOLDOWN_30D',?,0)", (cd_far,)
    )
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/b4-li", "b4-li", "B4", "Co", "Eng", 1, 0, t_4d, 20.0),
    )
    con.execute(
        "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("4001", "b4_x", 1, 1, 1, 1, 0, 10, 5, 5, 1, t_1d, 40.0),
    )
    # B5 pair: LI 1/0 (4d) + X 3/2 (2d) vs swapped LI 3/2 (2d) + X 1/0 (4d)
    con.execute("INSERT INTO people_ledger(id,gh,x,linkedin) VALUES (4,'b5a-gh','b5a_x','b5a-li')")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/b5a-li", "b5a-li", "B5A", "Co", "Eng", 1, 0, t_4d, 20.0),
    )
    con.execute(
        "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("5001", "b5a_x", 1, 1, 1, 1, 0, 5, 3, 2, 1, t_2d, 30.0),
    )
    con.execute("INSERT INTO people_ledger(id,gh,x,linkedin) VALUES (5,'b5b-gh','b5b_x','b5b-li')")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/b5b-li", "b5b-li", "B5B", "Co", "Eng", 3, 2, t_2d, 30.0),
    )
    con.execute(
        "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("5002", "b5b_x", 1, 1, 1, 1, 0, 1, 1, 0, 0, t_4d, 20.0),
    )
    # B5 draft warning: LinkedIn warm + X older one-sided (7/0, 20d ago)
    con.execute("INSERT INTO people_ledger(id,gh,x,linkedin) VALUES (6,'b5c-gh','b5c_x','b5c-li')")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/b5c-li", "b5c-li", "B5C", "Co", "Eng", 10, 10, t_2d, 55.0),
    )
    con.execute(
        "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("5003", "b5c_x", 1, 1, 1, 0, 0, 7, 7, 0, 0, t_20d, 10.0),
    )
    # DNC note preservation
    con.execute(
        "INSERT INTO people_ledger(id,gh,x,linkedin,notes) "
        "VALUES (7,'dnc-note-gh','','dnc-note-li','Keep original opt-out reason')"
    )
    con.execute("INSERT INTO targets(person_id,state,awaiting_recip) VALUES (7,'HARD_STOP',0)")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/dnc-note-li", "dnc-note-li", "DNC Note", "Co", "Eng", 10, 10, t_2d, 60.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus_path)

        # B3a: increment outbound 4/4 -> 5/4 with newer timestamp; must STILL stay AWAITING_RECIP!
        con2 = sqlite3.connect(nexus_path)
        con2.execute("UPDATE linkedin_connections SET dm_sent=5, dm_recv=4, last_dm_at=? WHERE slug='b3a-li'", (t_1d,))
        # Also test order-independent cooldown deadline: replace cd_far with cd_near; cd_far must still win!
        con2.execute("UPDATE targets SET cooldown_until=? WHERE person_id=3", (cd_near,))
        con2.commit()
        con2.close()
        sync_z0id.sync_from_z0id(conn, nexus_path)

        p_b3a = graph.check_contact_policy(conn, graph.find_entity(conn, "github", "b3a-gh"))
        assert p_b3a["can_dm"] is False and p_b3a["reciprocity"]["state"] == "AWAITING_RECIP"

        p_b3b = graph.check_contact_policy(conn, graph.find_entity(conn, "github", "b3b-gh"))
        assert p_b3b["can_dm"] is False and p_b3b["reciprocity"]["state"] == "AWAITING_RECIP"

        p_b4 = graph.check_contact_policy(conn, graph.find_entity(conn, "github", "b4-gh"))
        assert p_b4["can_dm"] is False
        assert p_b4["reciprocity"]["state"] == "COOLDOWN_30D"
        assert p_b4["reciprocity"]["cooldown_until"] == cd_far

        # B5: platform order symmetry
        p_b5a = graph.check_contact_policy(conn, graph.find_entity(conn, "github", "b5a-gh"))
        p_b5b = graph.check_contact_policy(conn, graph.find_entity(conn, "github", "b5b-gh"))
        assert p_b5a["can_dm"] is False and p_b5b["can_dm"] is False
        assert p_b5a["reciprocity"]["state"] == p_b5b["reciprocity"]["state"] == "AWAITING_RECIP"

        # B5: channel-specific draft warning
        d_x = service.draft_dm(conn, {"handle": "b5c_x", "platform": "x"})
        assert "one-sided" in d_x["reciprocity_warning"] and "linkedin" in d_x["reciprocity_warning"]
        d_li = service.draft_dm(conn, {"handle": "b5c-li", "platform": "linkedin"})
        assert d_li["reciprocity_warning"] == ""

        # Mod 5: DNC note preserved despite warm DM sync
        dnc_eid = graph.find_entity(conn, "github", "dnc-note-gh")
        note = conn.execute("SELECT note FROM targets WHERE entity_id=?", (dnc_eid,)).fetchone()[0]
        assert note == "Keep original opt-out reason"

        # Mod 5: auto-cooldown from expired AWAITING_RECIP stays COOLDOWN_30D after re-sync!
        b3b_eid = graph.find_entity(conn, "github", "b3b-gh")
        conn.execute("UPDATE targets SET state_changed_at=? WHERE entity_id=?", (_iso_days_ago(30), b3b_eid))
        conn.commit()
        assert graph.check_reciprocity(conn, b3b_eid)["state"] == "COOLDOWN_30D"
        sync_z0id.sync_from_z0id(conn, nexus_path)
        assert graph.check_reciprocity(conn, b3b_eid)["state"] == "COOLDOWN_30D"


def test_pass2_b6_b7_b8_dnc_handle_evolution_pii_channel_and_warm_invalidation(tmp_path):
    """Pass 2 Blockers 6, 7, 8 + Moderates 1, 2, 3, 4, 6, 7 + Minors 1, 2."""
    import shlex

    recent_ts = _iso_days_ago(10)
    stale_370d = _iso_days_ago(370)
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.executescript(
        """
        CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT);
        CREATE TABLE graph_edges (src TEXT, dst TEXT, kind TEXT, weight REAL, evidence_url TEXT);
        CREATE TABLE people_ledger (id INTEGER PRIMARY KEY, gh TEXT UNIQUE, linkedin TEXT DEFAULT '');
        CREATE TABLE targets (person_id INTEGER PRIMARY KEY, state TEXT NOT NULL, tier TEXT DEFAULT 'tier_a_peer');
        CREATE TABLE linkedin_connections (
            url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL
        );
        CREATE TABLE x_contacts (
            account_id TEXT, handle TEXT, is_following INTEGER, is_follower INTEGER, is_mutual INTEGER,
            replies_sent INTEGER, dm_total INTEGER, dm_sent INTEGER, dm_recv INTEGER,
            last_interaction_at TEXT, warmth_score REAL
        );
        CREATE TABLE fb_contacts (
            name TEXT, is_friend INTEGER, friends_since TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, small_group_chats INTEGER, warmth_score REAL
        );
        CREATE TABLE touches (person_id INTEGER, channel TEXT, kind TEXT);
        CREATE TABLE observed_touches (person_gh TEXT, channel TEXT, kind TEXT);
        """
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:owner-1','person','Owner One','https://github.com/owner-1','s')"
    )
    con.execute("INSERT INTO people_ledger VALUES (1,'owner-1','')")
    con.execute("INSERT INTO targets VALUES (1,'DIRECT','owner')")

    # B6a: Curated multi-handle ledger row WITHOUT a targets row -> must still merge GH + LI!
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:notarget-gh','person','NoTarget','https://github.com/notarget-gh','s')"
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:li:notarget-li','person','NoTarget','https://www.linkedin.com/in/notarget-li','s')"
    )
    con.execute("INSERT INTO people_ledger VALUES (2,'notarget-gh','notarget-li')")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/notarget-li", "notarget-li", "NoTarget", "Co", "Eng", 5, 5, recent_ts, 40.0),
    )

    # B6b: Numeric X account without dm_bidirectional column (Mod 2: balanced dm_sent>0 & dm_recv>0 synced!)
    con.execute(
        "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?)", ("777001", "", 0, 0, 0, 0, 10, 5, 5, recent_ts, 30.0)
    )
    # Named X without auxiliary signals (Mod 2) + mutual -> one-way transition (Mod 3)
    con.execute(
        "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?)", ("777002", "quiet_named", 0, 0, 0, 0, 0, 0, 0, "", 1.0)
    )
    con.execute(
        "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("777003", "ex_mutual", 1, 1, 1, 2, 0, 0, 0, recent_ts, 20.0),
    )

    # B7 + Mod 6: Email canary in touches.channel + minimal schema + undated event dedup
    con.execute("INSERT INTO touches VALUES (2,'leak@example.com','pr')")
    con.execute("INSERT INTO observed_touches VALUES ('notarget-gh','github','comment')")

    # B8: Balanced LI contact that will drop to 0/0, plus stale 370d manual warm check
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/drop-zero", "drop-zero", "Drop Zero", "Co", "Eng", 10, 10, recent_ts, 50.0),
    )
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/stale-370", "stale-370", "Stale 370", "Co", "Eng", 10, 10, stale_370d, 50.0),
    )

    # Mod 1: valid same_person preserves evidence_url
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:sp-url-a','person','SP URL','https://github.com/sp-url-a','s')"
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:li:sp-url-b','person','SP URL','https://www.linkedin.com/in/sp-url-b','s')"
    )
    con.execute(
        "INSERT INTO graph_edges VALUES ('person:gh:sp-url-a','person:li:sp-url-b','same_person',1.0,'https://example.org/proof/sp')"
    )

    # Mod 3 + Minor 2: FB friend with two-word name -> valid CLI draft command; unfriending removes edge
    con.execute(
        "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?)",
        ("Two Word", 1, "2018-01-01", 8, 8, _date_days_ago(5), 1, 50.0),
    )
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        # Pre-mark notarget-gh as DO_NOT_CONTACT before sync (tests B6a!)
        nt_pre = graph.get_or_create(conn, "github", "notarget-gh", "REL_ME_RECIPROCAL", name="NoTarget")
        graph.set_state(conn, nt_pre, "DO_NOT_CONTACT", "manual opt-out")

        sync_z0id.sync_from_z0id(conn, nexus_path)
        sync_z0id.sync_from_z0id(conn, nexus_path)  # Also tests undated observed_touch dedup!

        # B6a: merged & DNC enforced on LinkedIn too + Mod 1 ledger proof upgraded from Z0ID_NEXUS_ENTITY
        nt_li = graph.find_entity(conn, "linkedin", "notarget-li")
        assert nt_li == nt_pre
        assert graph.check_contact_policy(conn, nt_li)["blocked_by"] == "DO_NOT_CONTACT"
        li_proof = conn.execute(
            "SELECT proof FROM identities WHERE platform='linkedin' AND handle='notarget-li'"
        ).fetchone()[0]
        assert li_proof == "Z0ID_LEDGER_LINK"

        # Mod 1: same_person evidence_url preserved on merged entity
        sp_eid = graph.find_entity(conn, "github", "sp-url-a")
        assert sp_eid == graph.find_entity(conn, "linkedin", "sp-url-b")
        sp_proofs = [i["proof"] for i in graph.identities_of(conn, sp_eid)]
        assert any("https://example.org/proof/sp" in p for p in sp_proofs)

        # Mod 2: balanced numeric X without dm_bidirectional + quiet named X synced
        num_eid = graph.find_entity(conn, "x", "id:777001")
        assert num_eid is not None
        assert graph.find_entity(conn, "x", "quiet_named") is not None

        # B6b: mark numeric X account DNC, then give it a handle -> MUST stay same entity & DNC!
        graph.set_state(conn, num_eid, "DO_NOT_CONTACT", "blocked numeric")

        # B7 + Mod 6: PII channel skipped, undated observed_touch did NOT duplicate across 2 syncs
        assert conn.execute("SELECT COUNT(*) FROM touches WHERE channel LIKE '%@%'").fetchone()[0] == 0
        obs_cnt = conn.execute(
            "SELECT COUNT(*) FROM touches WHERE entity_id=? AND kind='comment'", (nt_pre,)
        ).fetchone()[0]
        assert obs_cnt == 1

        # Minor 2: Atlas draft command for two-word name-only FB contact parses cleanly in CLI!
        doc1 = atlas.export_atlas(conn, limit=0)
        assert "leak@example.com" not in json.dumps(doc1)
        fb_opp = next(it for it in doc1["items"] if it["id"].startswith("opp:warm:") and "Two Word" in it["name"])
        cmd_str = fb_opp["next_action"].split("`")[1]
        argv = shlex.split(cmd_str)
        assert argv[0] == "wavelength"
        assert cli.main(["--db", str(wdb), *argv[1:]]) == 0

        # B8: manually setting 370-day-old contact to WARM_BRIDGE still blocks!
        stale_eid = graph.find_entity(conn, "linkedin", "stale-370")
        graph.set_state(conn, stale_eid, "WARM_BRIDGE")
        assert graph.check_contact_policy(conn, stale_eid)["can_dm"] is False
        assert graph.check_contact_policy(conn, stale_eid)["reciprocity"]["stale"] is True

        # Now mutate nexus (keeping owner-1 active first to test Mod 3 edge cleanup cleanly):
        # - 777001 gains handle 'evolved_x' (B6b)
        # - drop-zero drops to 0/0 (B8)
        # - ex_mutual loses mutual -> one-way follow only (Mod 3)
        # - Two Word unfriended (Mod 3)
        con2 = sqlite3.connect(nexus_path)
        con2.execute("UPDATE x_contacts SET handle='evolved_x' WHERE account_id='777001'")
        con2.execute("UPDATE linkedin_connections SET dm_sent=0, dm_recv=0, last_dm_at='' WHERE slug='drop-zero'")
        con2.execute("UPDATE x_contacts SET is_mutual=0, is_following=1, replies_sent=0 WHERE handle='ex_mutual'")
        con2.execute("UPDATE fb_contacts SET is_friend=0, small_group_chats=0 WHERE name='Two Word'")
        con2.commit()
        con2.close()

        sync_z0id.sync_from_z0id(conn, nexus_path)

        # B6b verified: evolved handle stayed on blocked entity
        assert graph.find_entity(conn, "x", "evolved_x") == num_eid
        assert graph.check_contact_policy(conn, num_eid)["blocked_by"] == "DO_NOT_CONTACT"

        # B8 verified: 0/0 downgraded WARM_BRIDGE -> UNTOUCHED, can_dm=False, Atlas opp gone!
        dz_eid = graph.find_entity(conn, "linkedin", "drop-zero")
        dz_pol = graph.check_contact_policy(conn, dz_eid)
        assert dz_pol["can_dm"] is False and dz_pol["reciprocity"]["state"] == "UNTOUCHED"
        doc2 = atlas.export_atlas(conn, limit=0)
        assert not any(it["id"] == f"opp:warm:{dz_eid}" for it in doc2["items"])

        # Mod 3 verified: ex_mutual lost x_mutual edge & warm_only path; Two Word lost facebook_friend edge
        owner1_eid = graph.find_entity(conn, "github", "owner-1")
        ex_m_eid = graph.find_entity(conn, "x", "ex_mutual")
        tw_eid = _find_fb_entity_by_name(conn, "Two Word")
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='x_mutual'",
                (owner1_eid, ex_m_eid),
            ).fetchone()[0]
            == 0
        )
        assert graph.find_warm_paths(conn, owner1_eid, ex_m_eid, max_hops=2, warm_only=True) == []
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='facebook_friend'",
                (owner1_eid, tw_eid),
            ).fetchone()[0]
            == 0
        )

        # Mod 3 numeric X 0/0 cleanup: drop numeric-only X DMs to 0/0 removes old touch & warm edge
        con_num = sqlite3.connect(nexus_path)
        con_num.execute(
            "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("888001", "", 0, 0, 0, 0, 8, 4, 4, recent_ts, 30.0),
        )
        con_num.commit()
        con_num.close()
        sync_z0id.sync_from_z0id(conn, nexus_path)
        n8_eid = graph.find_entity(conn, "x", "id:888001")
        assert n8_eid is not None and graph.check_contact_policy(conn, n8_eid)["can_dm"] is True
        con_num2 = sqlite3.connect(nexus_path)
        con_num2.execute("UPDATE x_contacts SET dm_total=0, dm_sent=0, dm_recv=0 WHERE account_id='888001'")
        con_num2.commit()
        con_num2.close()
        sync_z0id.sync_from_z0id(conn, nexus_path)
        assert graph.check_contact_policy(conn, n8_eid)["can_dm"] is False
        assert conn.execute("SELECT COUNT(*) FROM touches WHERE entity_id=?", (n8_eid,)).fetchone()[0] == 0
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='x_dm_warm'",
                (owner1_eid, n8_eid),
            ).fetchone()[0]
            == 0
        )

        # Mod 4 verified: removing owner tier clears stale cached owner_entity_id
        con3 = sqlite3.connect(nexus_path)
        con3.execute("UPDATE targets SET tier='tier_a_peer' WHERE person_id=1")
        con3.commit()
        con3.close()
        sync_z0id.sync_from_z0id(conn, nexus_path)
        assert graph.owner_entity(conn) is None

        # Mod 4 env-vs-ledger conflict: WAVELENGTH_OWNER takes precedence over conflicting tier='owner'
        env_owner_eid = graph.get_or_create(conn, "github", "env-owner", "REL_ME_RECIPROCAL", name="Env Owner")
        con4 = sqlite3.connect(nexus_path)
        con4.execute("UPDATE targets SET tier='owner' WHERE person_id=1")
        con4.commit()
        con4.close()
        import os

        old_env = os.environ.get("WAVELENGTH_OWNER")
        os.environ["WAVELENGTH_OWNER"] = "env-owner"
        try:
            sync_z0id.sync_from_z0id(conn, nexus_path)
            assert graph.owner_entity(conn) == env_owner_eid
            stored_meta = conn.execute("SELECT value FROM schema_meta WHERE key='owner_entity_id'").fetchone()[0]
            assert int(stored_meta) == env_owner_eid
        finally:
            if old_env is None:
                os.environ.pop("WAVELENGTH_OWNER", None)
            else:
                os.environ["WAVELENGTH_OWNER"] = old_env
        # Check warm_only path excludes unverified same_person (Mod 7) and ranks warm before 205 connected (Minor 1)
        src_p = graph.get_or_create(conn, "github", "path-src", "REL_ME_RECIPROCAL", name="Path Src")
        dst_p = graph.get_or_create(conn, "github", "path-dst", "REL_ME_RECIPROCAL", name="Path Dst")
        graph.add_edge(conn, src_p, dst_p, "same_person", "urn:z0id:nexus-edge:same_person:unverified")
        assert graph.find_warm_paths(conn, src_p, dst_p, max_hops=2, warm_only=True) == []

        # Minor 1: 205 connected paths + 1 warm path -> limit=1 MUST return the warm path!
        src2 = graph.get_or_create(conn, "github", "rank-src", "REL_ME_RECIPROCAL", name="Rank Src")
        dst2 = graph.get_or_create(conn, "github", "rank-dst", "REL_ME_RECIPROCAL", name="Rank Dst")
        for i in range(205):
            mid = graph.get_or_create(conn, "github", f"mid-conn-{i}", "REL_ME_RECIPROCAL", name=f"Mid {i}")
            graph.add_edge(conn, src2, mid, "linkedin_1st", "https://example.org/c")
            graph.add_edge(conn, mid, dst2, "linkedin_1st", "https://example.org/c")
        warm_mid = graph.get_or_create(conn, "github", "mid-warm", "REL_ME_RECIPROCAL", name="Mid Warm")
        graph.add_edge(conn, src2, warm_mid, "linkedin_dm_warm", "https://example.org/w")
        graph.add_edge(conn, warm_mid, dst2, "linkedin_dm_warm", "https://example.org/w")
        best1 = graph.find_warm_paths(conn, src2, dst2, max_hops=3, limit=1, warm_only=False)
        assert len(best1) == 1 and best1[0]["warmth_tier"] == "warm"


def test_pass3_merge_preserves_active_cooldown_and_conflicting_owner_preserves_dnc(tmp_path):
    """Pass 3 catches:
    1. Merging AWAITING_RECIP + active COOLDOWN_30D never drops cooldown_until even on a newer reply.
    2. Conflicting tier='owner' rows (or tier='owner' + DNC) never erase DO_NOT_CONTACT.
    """
    recent_ts = _iso_days_ago(2)
    future_cd = (datetime.now(timezone.utc) + timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    nexus_path = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus_path)
    con.executescript(
        """
        CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT);
        CREATE TABLE graph_edges (src TEXT, dst TEXT, kind TEXT, weight REAL, evidence_url TEXT);
        CREATE TABLE people_ledger (id INTEGER PRIMARY KEY, gh TEXT UNIQUE, linkedin TEXT DEFAULT '');
        CREATE TABLE targets (
            person_id INTEGER PRIMARY KEY, state TEXT NOT NULL,
            cooldown_until TEXT, awaiting_recip INTEGER DEFAULT 0, tier TEXT DEFAULT 'tier_a_peer'
        );
        CREATE TABLE linkedin_connections (
            url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL
        );
        """
    )
    # 1. Pair to merge via valid same_person where one has AWAITING_RECIP and the other has active COOLDOWN_30D
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:cd-await','person','CD Await','https://github.com/cd-await','s')"
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:li:cd-cool','person','CD Cool','https://www.linkedin.com/in/cd-cool','s')"
    )
    con.execute(
        "INSERT INTO graph_edges VALUES "
        "('person:gh:cd-await','person:li:cd-cool','same_person',1.0,'https://github.com/cd-await')"
    )
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        ("https://www.linkedin.com/in/cd-cool", "cd-cool", "CD Cool", "Co", "Eng", 5, 5, recent_ts, 50.0),
    )

    # 2. Two conflicting tier='owner' rows where row 1 has DO_NOT_CONTACT + warm LinkedIn DMs!
    con.execute("INSERT INTO people_ledger VALUES (10,'dnc-owner-a','dnc-owner-a-li')")
    con.execute("INSERT INTO targets VALUES (10,'HARD_STOP',NULL,0,'owner')")
    con.execute(
        "INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)",
        (
            "https://www.linkedin.com/in/dnc-owner-a-li",
            "dnc-owner-a-li",
            "DNC Owner A",
            "Co",
            "Eng",
            10,
            10,
            recent_ts,
            60.0,
        ),
    )
    con.execute("INSERT INTO people_ledger VALUES (11,'other-owner-b','')")
    con.execute("INSERT INTO targets VALUES (11,'DIRECT',NULL,0,'owner')")
    con.commit()
    con.close()

    wdb = tmp_path / "wavelength.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        # Pre-seed separate AWAITING_RECIP and active COOLDOWN_30D entities before sync merges them!
        ea = graph.get_or_create(conn, "github", "cd-await", "REL_ME_RECIPROCAL", name="CD Await")
        eb = graph.get_or_create(conn, "linkedin", "cd-cool", "REL_ME_RECIPROCAL", name="CD Cool")
        graph.set_state(conn, ea, "AWAITING_RECIP", "waiting on gh")
        conn.execute("UPDATE targets SET state_changed_at=? WHERE entity_id=?", (_iso_days_ago(5), ea))
        graph.set_state(conn, eb, "COOLDOWN_30D", "cooldown on li")
        conn.execute("UPDATE targets SET cooldown_until=? WHERE entity_id=?", (future_cd, eb))
        conn.commit()

        sync_z0id.sync_from_z0id(conn, nexus_path)

        # Merged entity MUST still be blocked by the active future cooldown and NOT appear as an Atlas warm opp!
        merged = graph.find_entity(conn, "github", "cd-await")
        assert merged == graph.find_entity(conn, "linkedin", "cd-cool")
        pol = graph.check_contact_policy(conn, merged)
        assert pol["can_dm"] is False
        assert pol["reciprocity"]["state"] == "COOLDOWN_30D"
        assert pol["reciprocity"]["cooldown_until"] == future_cd

        # Conflicting owner rows MUST preserve DO_NOT_CONTACT and leave owner ambiguous (None)
        dnc_a = graph.find_entity(conn, "github", "dnc-owner-a")
        pol_a = graph.check_contact_policy(conn, dnc_a)
        assert pol_a["can_dm"] is False and pol_a["blocked_by"] == "DO_NOT_CONTACT"
        assert graph.owner_entity(conn) is None

        doc = atlas.export_atlas(conn, limit=0)
        assert not any(it["id"] in (f"opp:warm:{merged}", f"opp:warm:{dnc_a}") for it in doc["items"])


def test_pass3_full_schema_synthetic_email_canary_zero_leaks_in_db_and_atlas(tmp_path):
    """Pass 3 catch: synthetic email canaries across every synced nexus table never enter DB or Atlas."""
    nexus = tmp_path / "nexus.db"
    con = sqlite3.connect(nexus)
    con.executescript(
        """
        CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT, meta_json TEXT);
        CREATE TABLE identities (person_id TEXT, platform TEXT, handle_or_url TEXT, proof TEXT);
        CREATE TABLE graph_edges (src TEXT, dst TEXT, kind TEXT, weight REAL, evidence_url TEXT);
        CREATE TABLE people_ledger (
            id INTEGER PRIMARY KEY, gh TEXT, yt TEXT, x TEXT, website TEXT, linkedin TEXT, notes TEXT
        );
        CREATE TABLE targets (
            person_id INTEGER PRIMARY KEY, state TEXT, cooldown_until TEXT, awaiting_recip INTEGER, tier TEXT
        );
        CREATE TABLE linkedin_connections (
            url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL
        );
        CREATE TABLE x_contacts (
            account_id TEXT, handle TEXT, is_following INTEGER, is_follower INTEGER, is_mutual INTEGER,
            replies_sent INTEGER, mentions_sent INTEGER, dm_total INTEGER, dm_sent INTEGER, dm_recv INTEGER,
            dm_bidirectional INTEGER, last_interaction_at TEXT, warmth_score REAL
        );
        CREATE TABLE fb_contacts (
            name TEXT, fb_id TEXT, is_friend INTEGER, friends_since TEXT,
            dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT,
            small_group_chats INTEGER, history_incomplete INTEGER, warmth_score REAL
        );
        CREATE TABLE touches (person_id INTEGER, channel TEXT, repo TEXT, kind TEXT, url TEXT, ts TEXT);
        CREATE TABLE observed_touches (
            person_gh TEXT, entity_id TEXT, channel TEXT, repo TEXT, kind TEXT, url TEXT, observed_at TEXT
        );
        CREATE TABLE owed_queue (who TEXT, thread_url TEXT, repo TEXT, status TEXT);
        CREATE TABLE repo_intel (repo TEXT, stars INTEGER, lang TEXT, description TEXT, policy_tier TEXT);
        CREATE TABLE repo_playbooks (
            repo TEXT, max_open_prs INTEGER, rules_json TEXT, bans_json TEXT, archetype TEXT
        );
        CREATE TABLE early_repo_radar (
            repo TEXT, org TEXT, stars INTEGER, score REAL, description TEXT, created_at TEXT, discovered_at TEXT
        );
        CREATE TABLE dev_pulse (login TEXT, ring TEXT, velocity_score REAL, commits_30d INTEGER);
        CREATE TABLE dev_goals (login TEXT, repo TEXT, title TEXT);
        CREATE TABLE fork_ecosystem (
            parent_repo TEXT, full_name TEXT, stars INTEGER, ahead_estimate INTEGER, pushed_at TEXT
        );
        """
    )
    con.execute(
        "INSERT INTO entities VALUES "
        "('person:gh:e1_c1@example.com','person','l_c2@example.com',"
        "'https://example.org/u_c3@example.com','s','{\"bio\":\"b_c4@example.com\"}')"
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:clean1','person','Clean One','https://github.com/clean1','s','{}')"
    )
    con.execute(
        "INSERT INTO entities VALUES ('person:gh:clean2','person','Clean Two','https://github.com/clean2','s','{}')"
    )
    con.execute(
        "INSERT INTO identities VALUES ('person:gh:clean1','p_c5@example.com','clean-h','proof_c6@example.com')"
    )
    con.execute("INSERT INTO identities VALUES ('person:gh:clean1','github','h_c7@example.com','proof-ok')")
    con.execute(
        "INSERT INTO graph_edges VALUES "
        "('person:gh:clean1','person:gh:clean2','k_c8@example.com',1.0,'https://example.org/ev_c9@example.com')"
    )
    con.execute(
        "INSERT INTO people_ledger VALUES "
        "(1,'clean1','yt_c10@example.com','x_c11@example.com',"
        "'https://example.org/w_c12@example.com','li_c13@example.com','n_c14@example.com')"
    )
    con.execute("INSERT INTO targets VALUES (1,'COOLDOWN_30D','cd_c15@example.com',0,'tier_a')")
    con.execute(
        "INSERT INTO linkedin_connections VALUES "
        "('https://www.linkedin.com/in/li-ok','li-ok','fn_c16@example.com','co_c17@example.com',"
        "'pos_c18@example.com',5,5,'2026-12-20T00:00:00Z',50.0)"
    )
    con.execute(
        "INSERT INTO linkedin_connections VALUES "
        "('https://www.linkedin.com/in/li_c19@example.com','li_c19@example.com',"
        "'LI Bad','Co','Eng',5,5,'2026-12-20T00:00:00Z',50.0)"
    )
    con.execute(
        "INSERT INTO x_contacts VALUES ('102','x_c20@example.com',1,1,1,1,0,10,5,5,1,'2026-12-20T00:00:00Z',30.0)"
    )
    con.execute(
        "INSERT INTO fb_contacts VALUES "
        "('fb_c21@example.com','id_c22@example.com',1,'fs_c23@example.com',5,5,'2026-12-20',1,0,40.0)"
    )
    con.execute(
        "INSERT INTO touches VALUES "
        "(1,'tc_c24@example.com','tr_c25@example.com','tk_c26@example.com',"
        "'https://example.org/tu_c27@example.com','2026-12-20T00:00:00Z')"
    )
    con.execute(
        "INSERT INTO observed_touches VALUES "
        "('clean1','','oc_c28@example.com','or_c29@example.com','ok_c30@example.com',"
        "'https://example.org/ou_c31@example.com','2026-12-20T00:00:00Z')"
    )
    con.execute(
        "INSERT INTO owed_queue VALUES ('ow_c32@example.com','https://github.com/org/repo/issues/1','or2_c33@example.com','open')"
    )
    con.execute(
        "INSERT INTO repo_intel VALUES "
        "('org/ri_c34@example.com',10,'rl_c35@example.com','rd_c36@example.com','rt_c37@example.com')"
    )
    con.execute(
        "INSERT INTO repo_playbooks VALUES "
        "('org/rp_c38@example.com',1,'[\"r_c39@example.com\"]','[\"b_c40@example.com\"]','a_c41@example.com')"
    )
    con.execute(
        "INSERT INTO early_repo_radar VALUES "
        "('org/er_c42@example.com','eo_c43@example.com',10,5.0,"
        "'ed_c44@example.com','ec_c45@example.com','ed2_c46@example.com')"
    )
    con.execute("INSERT INTO dev_pulse VALUES ('dp_c47@example.com','dr_c48@example.com',5.0,10)")
    con.execute("INSERT INTO dev_goals VALUES ('dg_c49@example.com','dgr_c50@example.com','dgt_c51@example.com')")
    con.execute(
        "INSERT INTO fork_ecosystem VALUES ('org/fp_c52@example.com','org/ff_c53@example.com',5,1,'ft_c54@example.com')"
    )
    con.commit()
    con.close()

    wdb = tmp_path / "w.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, nexus)
        for (tbl,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE '%fts%'"
        ).fetchall():
            for row in conn.execute(f"SELECT * FROM {tbl}").fetchall():
                raw = repr(dict(row))
                assert "@example.com" not in raw and "%40example.com" not in raw, f"DB leak in {tbl}: {raw}"
        doc = atlas.export_atlas(conn, limit=0, include_all_creators=True)
        blob = json.dumps(doc)
        assert "@example.com" not in blob and "%40example.com" not in blob


def test_pass4_fb_delete_reinsert_multi_account_order_x_handle_reuse_dates_draft_reply_paths_and_cooldown(tmp_path):
    """Regression coverage for all 8 Pass 4 review findings."""
    import shlex

    recent_3d = _iso_days_ago(3)
    recent_100d = _iso_days_ago(100)
    recent_date = _date_days_ago(10)

    # 1. [BLOCKER] Facebook DELETE + re-insert in new order (Bea, Carol, Dan) preserves Carol's DNC!
    fb_nexus = tmp_path / "fb_nexus.db"
    con = sqlite3.connect(fb_nexus)
    con.execute(
        "CREATE TABLE fb_contacts("
        "name TEXT PRIMARY KEY, is_friend INTEGER, friends_since TEXT, "
        "dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, small_group_chats INTEGER, warmth_score REAL)"
    )
    con.execute("INSERT INTO fb_contacts VALUES ('Carol',1,'2015-01-01',10,10,?,1,60.0)", (recent_date,))
    con.execute("INSERT INTO fb_contacts VALUES ('Dan',1,'2015-01-01',10,10,?,1,60.0)", (recent_date,))
    con.commit()
    con.close()

    wdb = tmp_path / "w1.db"
    db.init_db(wdb)
    with db.connect(wdb) as conn:
        sync_z0id.sync_from_z0id(conn, fb_nexus)
        carol_eid = _find_fb_entity_by_name(conn, "Carol")
        graph.set_state(conn, carol_eid, "DO_NOT_CONTACT", "opted out")

        # Rebuild table from scratch with Bea inserted BEFORE Carol (shifts every rowid!)
        con2 = sqlite3.connect(fb_nexus)
        con2.execute("DELETE FROM fb_contacts")
        con2.execute("INSERT INTO fb_contacts VALUES ('Bea',1,'2016-01-01',10,10,?,1,60.0)", (recent_date,))
        con2.execute("INSERT INTO fb_contacts VALUES ('Carol',1,'2015-01-01',10,10,?,1,60.0)", (recent_date,))
        con2.execute("INSERT INTO fb_contacts VALUES ('Dan',1,'2015-01-01',10,10,?,1,60.0)", (recent_date,))
        con2.commit()
        con2.close()

        sync_z0id.sync_from_z0id(conn, fb_nexus)
        bea_eid = _find_fb_entity_by_name(conn, "Bea")
        carol_eid2 = _find_fb_entity_by_name(conn, "Carol")
        assert carol_eid2 == carol_eid and bea_eid != carol_eid
        assert graph.check_contact_policy(conn, carol_eid2)["blocked_by"] == "DO_NOT_CONTACT"
        assert graph.check_contact_policy(conn, carol_eid2)["can_dm"] is False
        assert graph.check_contact_policy(conn, bea_eid)["can_dm"] is True

    # 2. [MODERATE] Two LinkedIn accounts on one proven person: order-independent (A then B == B then A)
    for order_name, li_pair in (
        (
            "ab",
            [
                ("https://www.linkedin.com/in/li-a", "li-a", "Multi", "Co", "Eng", 10, 0, recent_3d, 30.0),
                ("https://www.linkedin.com/in/li-b", "li-b", "Multi", "Co", "Eng", 2, 2, recent_100d, 40.0),
            ],
        ),
        (
            "ba",
            [
                ("https://www.linkedin.com/in/li-b", "li-b", "Multi", "Co", "Eng", 2, 2, recent_100d, 40.0),
                ("https://www.linkedin.com/in/li-a", "li-a", "Multi", "Co", "Eng", 10, 0, recent_3d, 30.0),
            ],
        ),
        (
            "a_zero",
            [
                ("https://www.linkedin.com/in/li-a", "li-a", "Multi", "Co", "Eng", 10, 0, recent_3d, 30.0),
                ("https://www.linkedin.com/in/li-b", "li-b", "Multi", "Co", "Eng", 0, 0, "", 1.0),
            ],
        ),
    ):
        nx = tmp_path / f"multi_{order_name}.db"
        c = sqlite3.connect(nx)
        c.executescript(
            """
            CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT);
            CREATE TABLE identities (person_id TEXT, platform TEXT, handle_or_url TEXT, proof TEXT);
            CREATE TABLE linkedin_connections (
                url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT,
                dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL
            );
            """
        )
        c.execute("INSERT INTO entities VALUES ('person:gh:multi','person','Multi','https://github.com/multi','s')")
        c.execute("INSERT INTO identities VALUES ('person:gh:multi','linkedin','li-a','stitch_v1:HIGH')")
        c.execute("INSERT INTO identities VALUES ('person:gh:multi','linkedin','li-b','stitch_v1:HIGH')")
        for r in li_pair:
            c.execute("INSERT INTO linkedin_connections VALUES (?,?,?,?,?,?,?,?,?)", r)
        c.commit()
        c.close()

        wd = tmp_path / f"w_{order_name}.db"
        db.init_db(wd)
        with db.connect(wd) as conn:
            sync_z0id.sync_from_z0id(conn, nx)
            pol = graph.check_contact_policy(conn, graph.find_entity(conn, "github", "multi"))
            assert pol["can_dm"] is False and pol["reciprocity"]["state"] == "AWAITING_RECIP"

    # 3. [MODERATE] Reused X handle does NOT merge two different numeric accounts (111 vs 222)
    x_nx = tmp_path / "x_reuse.db"
    cx = sqlite3.connect(x_nx)
    cx.execute(
        "CREATE TABLE x_contacts("
        "account_id TEXT, handle TEXT, is_following INTEGER, is_follower INTEGER, is_mutual INTEGER, "
        "replies_sent INTEGER, dm_total INTEGER, dm_sent INTEGER, dm_recv INTEGER, "
        "last_interaction_at TEXT, warmth_score REAL)"
    )
    cx.execute("INSERT INTO x_contacts VALUES ('111','old_name',1,1,1,1,4,2,2,?,30.0)", (recent_3d,))
    cx.execute("INSERT INTO x_contacts VALUES ('222','other_name',1,1,1,1,4,2,2,?,30.0)", (recent_3d,))
    # Also test [MINOR] local path leak in linkedin_connections.slug and x_contacts.handle
    syn_home = "/" + "Users" + "/alice"
    cx.execute("INSERT INTO x_contacts VALUES ('333',?,1,0,0,0,0,0,0,'',1.0)", (f"{syn_home}/secret",))
    cx.execute(
        "CREATE TABLE linkedin_connections("
        "url TEXT, slug TEXT, full_name TEXT, company TEXT, position TEXT, "
        "dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, warmth_score REAL)"
    )
    cx.execute(
        "INSERT INTO linkedin_connections VALUES ('',?,'Path Leak','Co','Eng',5,5,?,30.0)",
        (f"{syn_home}/li_secret", recent_3d),
    )
    cx.commit()
    cx.close()

    wx = tmp_path / "wx.db"
    db.init_db(wx)
    with db.connect(wx) as conn:
        sync_z0id.sync_from_z0id(conn, x_nx)
        e111 = graph.find_entity(conn, "x", "old_name")
        e222 = graph.find_entity(conn, "x", "other_name")
        assert e111 is not None and e222 is not None and e111 != e222
        # Verify zero home-path leak in DB or Atlas
        atlas_blob = json.dumps(atlas.export_atlas(conn, limit=0))
        assert syn_home not in atlas_blob
        assert syn_home.lower() not in atlas_blob
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM identities WHERE lower(handle) LIKE ?",
                (f"%{syn_home.lower()}%",),
            ).fetchone()[0]
            == 0
        )

        # Account 111 renames to new_name; account 222 takes old_name -> MUST stay 2 separate entities!
        cx2 = sqlite3.connect(x_nx)
        cx2.execute("UPDATE x_contacts SET handle='new_name' WHERE account_id='111'")
        cx2.execute("UPDATE x_contacts SET handle='old_name' WHERE account_id='222'")
        cx2.commit()
        cx2.close()

        rep = sync_z0id.sync_from_z0id(conn, x_nx)
        assert rep["entities_merged"] == 0
        assert graph.find_entity(conn, "x", "new_name") == e111
        assert graph.find_entity(conn, "x", "old_name") == e222

    # 4. [MODERATE] Invalid & future dates must NEVER count as warm/recent
    for bad_date in ("0000-00-00", "2027-02-30", "2026-13-01T00:00:00Z", "2099-01-01"):
        cls = graph.classify_dm_history(3, 3, bad_date)
        assert cls["can_dm"] is False and cls["stale"] is True

    # 5-8. [MODERATE] Atlas draft command quoting/platforms, public GitHub reply != DM, auto-timeout cooldown preserved
    wm = tmp_path / "wm.db"
    db.init_db(wm)
    with db.connect(wm) as conn:
        # Unsupported website platform with shell metacharacters -> safe quoted #id draft command!
        web_eid = graph.get_or_create(
            conn, "website", "https://acme.example/$(id)", "REL_ME_RECIPROCAL", name="Web Only"
        )
        graph.set_state(conn, web_eid, "WARM_BRIDGE")
        doc = atlas.export_atlas(conn, limit=0)
        web_opp = next(it for it in doc["items"] if it["id"] == f"opp:warm:{web_eid}")
        cmd_str = web_opp["next_action"].split("`")[1]
        assert "$(id)" not in cmd_str
        argv = shlex.split(cmd_str)
        assert argv[0] == "wavelength" and cli.main(["--db", str(wm), *argv[1:]]) == 0

        # Public GitHub outbound reply does NOT block PUBLIC_RECIP as one-sided DM
        pub_eid = graph.get_or_create(conn, "github", "pub-reply", "REL_ME_RECIPROCAL", name="Pub Reply")
        graph.set_state(conn, pub_eid, "PUBLIC_RECIP")
        conn.execute(
            "INSERT INTO touches(entity_id, channel, direction, kind, summary, url, occurred_at) "
            "VALUES (?, 'github', 'out', 'reply', 'PR follow-up', 'https://github.com/acme/w/pull/1', ?)",
            (pub_eid, recent_3d),
        )
        conn.commit()
        pub_pol = graph.check_contact_policy(conn, pub_eid)
        assert pub_pol["can_dm"] is True and pub_pol["reciprocity"]["one_sided_channels"] == []

        # Auto-timeout of AWAITING_RECIP preserves a longer 90-day merged cooldown!
        cd90 = (datetime.now(timezone.utc) + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
        a_eid = graph.get_or_create(conn, "github", "cd90-a", "REL_ME_RECIPROCAL", name="CD90 A")
        b_eid = graph.get_or_create(conn, "linkedin", "cd90-b", "REL_ME_RECIPROCAL", name="CD90 B")
        graph.set_state(conn, a_eid, "AWAITING_RECIP")
        conn.execute("UPDATE targets SET state_changed_at=? WHERE entity_id=?", (_iso_days_ago(30), a_eid))
        graph.set_state(conn, b_eid, "COOLDOWN_30D")
        conn.execute("UPDATE targets SET cooldown_until=? WHERE entity_id=?", (cd90, b_eid))
        conn.commit()
        graph.merge_entities(conn, a_eid, b_eid)
        r_cd = graph.check_reciprocity(conn, a_eid)
        assert r_cd["state"] == "COOLDOWN_30D" and r_cd["cooldown_until"] == cd90


def test_pass5_undated_sync_fb_holds_verified_dual_x_and_id_deep_link(tmp_path):
    """Regression tests for all 4 Pass 5 findings."""
    from wavelength import service

    recent_3d = _iso_days_ago(3)
    recent_date = _date_days_ago(5)

    # 1. [BLOCKER] End-to-end sync of invalid/undated/future DM dates on FB & X -> can_dm=False, stale=True
    bad_dates = ("0000-00-00", "2027-02-30", "2026-13-01T00:00:00Z", "", "garbage", "2099-01-01")
    nx_dates = tmp_path / "nx_dates.db"
    c = sqlite3.connect(nx_dates)
    c.execute(
        "CREATE TABLE fb_contacts("
        "name TEXT, is_friend INTEGER, friends_since TEXT, dm_sent INTEGER, dm_recv INTEGER, "
        "last_dm_at TEXT, small_group_chats INTEGER, warmth_score REAL)"
    )
    c.execute(
        "CREATE TABLE x_contacts("
        "account_id TEXT, handle TEXT, is_following INTEGER, is_follower INTEGER, is_mutual INTEGER, "
        "replies_sent INTEGER, dm_total INTEGER, dm_sent INTEGER, dm_recv INTEGER, "
        "last_interaction_at TEXT, warmth_score REAL)"
    )
    for i, d in enumerate(bad_dates):
        c.execute(
            "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?)", (f"FB TwoWay {i}", 1, "2020-01-01", 5, 5, d, 0, 40.0)
        )
        c.execute(
            "INSERT INTO fb_contacts VALUES (?,?,?,?,?,?,?,?)", (f"FB Inbound {i}", 1, "2020-01-01", 0, 4, d, 0, 40.0)
        )
        c.execute(
            "INSERT INTO x_contacts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"50{i}", f"x_bad_{i}", 1, 1, 1, 0, 8, 4, 4, d, 30.0),
        )
    c.commit()
    c.close()

    wd = tmp_path / "w_dates.db"
    db.init_db(wd)
    with db.connect(wd) as conn:
        sync_z0id.sync_from_z0id(conn, nx_dates)
        for i in range(len(bad_dates)):
            for nm in (f"FB TwoWay {i}", f"FB Inbound {i}"):
                eid = _find_fb_entity_by_name(conn, nm)
                pol = graph.check_contact_policy(conn, eid)
                assert pol["can_dm"] is False and pol["reciprocity"]["stale"] is True, f"{nm}: {pol}"
            xeid = graph.find_entity(conn, "x", f"x_bad_{i}")
            xpol = graph.check_contact_policy(conn, xeid)
            assert xpol["can_dm"] is False and xpol["reciprocity"]["stale"] is True, f"x_bad_{i}: {xpol}"

    # 2. [MAJOR] Facebook DO_NOT_CONTACT preserved on fb_id arrival, duplicate names, and shifted rowids
    nx_fb = tmp_path / "nx_fb_holds.db"
    cf = sqlite3.connect(nx_fb)
    cf.execute(
        "CREATE TABLE fb_contacts("
        "name TEXT, fb_id TEXT DEFAULT '', is_friend INTEGER, friends_since TEXT, "
        "dm_sent INTEGER, dm_recv INTEGER, last_dm_at TEXT, small_group_chats INTEGER, warmth_score REAL)"
    )
    cf.execute("INSERT INTO fb_contacts VALUES ('Solo Carry','',1,'2015-01-01',10,10,?,1,60.0)", (recent_date,))
    cf.execute("INSERT INTO fb_contacts VALUES ('Dup Hold','',1,'2015-01-01',10,10,?,1,60.0)", (recent_date,))
    cf.commit()
    cf.close()

    wf = tmp_path / "w_fb_holds.db"
    db.init_db(wf)
    with db.connect(wf) as conn:
        sync_z0id.sync_from_z0id(conn, nx_fb)
        solo_eid = _find_fb_entity_by_name(conn, "Solo Carry")
        dup_eid = _find_fb_entity_by_name(conn, "Dup Hold")
        graph.set_state(conn, solo_eid, "DO_NOT_CONTACT", "solo opted out")
        graph.set_state(conn, dup_eid, "DO_NOT_CONTACT", "dup opted out")

        # (a) fb_id appears on Solo Carry; (b) second Dup Hold appears
        cf2 = sqlite3.connect(nx_fb)
        cf2.execute("UPDATE fb_contacts SET fb_id='1000999' WHERE name='Solo Carry'")
        cf2.execute("INSERT INTO fb_contacts VALUES ('Dup Hold','',1,'2018-01-01',8,8,?,0,50.0)", (recent_date,))
        cf2.commit()
        cf2.close()

        sync_z0id.sync_from_z0id(conn, nx_fb)
        assert graph.find_entity(conn, "facebook", "1000999") == solo_eid
        assert conn.execute("SELECT COUNT(*) FROM entities WHERE name='Solo Carry'").fetchone()[0] == 1
        assert graph.check_contact_policy(conn, solo_eid)["blocked_by"] == "DO_NOT_CONTACT"
        for (eid,) in conn.execute("SELECT id FROM entities WHERE name='Dup Hold'").fetchall():
            assert graph.check_contact_policy(conn, int(eid))["blocked_by"] == "DO_NOT_CONTACT"

        # (c) Rebuild duplicate table with another row inserted ahead (shifts rowids!) -> STILL blocked!
        cf3 = sqlite3.connect(nx_fb)
        cf3.execute("DELETE FROM fb_contacts")
        cf3.execute("INSERT INTO fb_contacts VALUES ('Aardvark','',1,'2019-01-01',5,5,?,0,40.0)", (recent_date,))
        cf3.execute("INSERT INTO fb_contacts VALUES ('Dup Hold','',1,'2018-01-01',7,7,?,0,50.0)", (recent_date,))
        cf3.execute("INSERT INTO fb_contacts VALUES ('Dup Hold','',1,'2015-01-01',10,10,?,1,60.0)", (recent_date,))
        cf3.commit()
        cf3.close()
        sync_z0id.sync_from_z0id(conn, nx_fb)
        for (eid,) in conn.execute("SELECT id FROM entities WHERE name='Dup Hold'").fetchall():
            assert graph.check_contact_policy(conn, int(eid))["can_dm"] is False

    # 3. [MODERATE] Verified dual X accounts on a single DO_NOT_CONTACT person stay merged & blocked
    nx_dx = tmp_path / "nx_dual_x.db"
    cd = sqlite3.connect(nx_dx)
    cd.executescript(
        """
        CREATE TABLE entities (id TEXT PRIMARY KEY, kind TEXT, label TEXT, url TEXT, source TEXT);
        CREATE TABLE identities (person_id TEXT, platform TEXT, handle_or_url TEXT, proof TEXT);
        CREATE TABLE people_ledger (id INTEGER PRIMARY KEY, gh TEXT, x TEXT);
        CREATE TABLE targets (person_id INTEGER PRIMARY KEY, state TEXT);
        CREATE TABLE x_contacts (
            account_id TEXT, handle TEXT, is_following INTEGER, is_follower INTEGER, is_mutual INTEGER,
            replies_sent INTEGER, dm_total INTEGER, dm_sent INTEGER, dm_recv INTEGER,
            last_interaction_at TEXT, warmth_score REAL
        );
        """
    )
    cd.execute(
        "INSERT INTO entities VALUES ('person:gh:dual-dnc','person','Dual DNC','https://github.com/dual-dnc','s')"
    )
    cd.execute("INSERT INTO identities VALUES ('person:gh:dual-dnc','x','dual_x_one','REL_ME_RECIPROCAL')")
    cd.execute("INSERT INTO identities VALUES ('person:gh:dual-dnc','x','dual_x_two','REL_ME_RECIPROCAL')")
    cd.execute("INSERT INTO people_ledger VALUES (1,'dual-dnc','dual_x_one')")
    cd.execute("INSERT INTO targets VALUES (1,'HARD_STOP')")
    cd.execute("INSERT INTO x_contacts VALUES ('801','dual_x_one',1,1,1,1,10,5,5,?,40.0)", (recent_3d,))
    cd.execute("INSERT INTO x_contacts VALUES ('802','dual_x_two',1,1,1,1,10,5,5,?,40.0)", (recent_3d,))
    cd.commit()
    cd.close()

    wdx = tmp_path / "w_dual_x.db"
    db.init_db(wdx)
    with db.connect(wdx) as conn:
        sync_z0id.sync_from_z0id(conn, nx_dx)
        e_gh = graph.find_entity(conn, "github", "dual-dnc")
        assert graph.find_entity(conn, "x", "dual_x_one") == e_gh
        assert graph.find_entity(conn, "x", "dual_x_two") == e_gh
        assert graph.check_contact_policy(conn, e_gh)["blocked_by"] == "DO_NOT_CONTACT"

        # 4. [MINOR] #id draft fallback without a handle on target platform produces empty deep_link (no %23)
        web_e = graph.get_or_create(conn, "website", "https://acme.example/u", "REL_ME_RECIPROCAL", name="Web User")
        graph.set_state(conn, web_e, "WARM_BRIDGE")
        draft = service.draft_dm(conn, {"handle": f"#{web_e}", "platform": "github"})
        assert "%23" not in draft["deep_link"] and draft["deep_link"] == ""
