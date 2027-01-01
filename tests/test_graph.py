import sqlite3

import pytest

from wavelength import graph


def test_identity_requires_proof(conn):
    eid = graph.upsert_entity(conn, "Alice")
    for bad in ("", "   "):
        with pytest.raises(ValueError):
            graph.add_identity(conn, eid, "github", "alice-dev", bad)


def test_confidence_bounds(conn):
    eid = graph.upsert_entity(conn, "Alice")
    with pytest.raises(ValueError):
        graph.add_identity(conn, eid, "github", "alice-dev", "P", confidence=1.5)


def test_identity_conflict(conn):
    a = graph.upsert_entity(conn, "Alice")
    b = graph.upsert_entity(conn, "Bob")
    graph.add_identity(conn, a, "github", "alice-dev", "P")
    with pytest.raises(graph.IdentityConflict):
        graph.add_identity(conn, b, "github", "alice-dev", "P")


@pytest.mark.parametrize("warm", ["PUBLIC_RECIP", "WARM_BRIDGE"])
@pytest.mark.parametrize("hold", ["AWAITING_RECIP", "COOLDOWN_30D", "DO_NOT_CONTACT"])
@pytest.mark.parametrize("reverse", [True, False])
def test_identity_merge_respects_contact_hold(conn, warm, hold, reverse):
    a = graph.upsert_entity(conn, "Alice")
    b = graph.upsert_entity(conn, "Alice Dev")
    graph.set_state(conn, a, warm)
    graph.set_state(conn, b, hold, "Let them reply first")
    keep, drop = (b, a) if reverse else (a, b)
    graph.add_identity(conn, drop, "github", "alice-dev", "profile")
    graph.add_identity(conn, keep, "github", "alice-dev", "backlink", merge=True)
    result = graph.who(conn, "alice-dev")["reciprocity"]
    assert result["state"] == hold
    assert not result["can_dm"]
    assert conn.execute("SELECT note FROM targets WHERE entity_id=?", (keep,)).fetchone()[0] == "Let them reply first"


def test_merge_preserves_later_cooldown_deadline(conn):
    a = graph.upsert_entity(conn, "Alice")
    b = graph.upsert_entity(conn, "Alice Dev")
    for eid, year in ((a, 2098), (b, 2099)):
        graph.set_state(conn, eid, "COOLDOWN_30D")
        conn.execute("UPDATE targets SET cooldown_until=? WHERE entity_id=?", (f"{year}-01-01T00:00:00Z", eid))
    graph.merge_entities(conn, a, b)
    assert graph.check_reciprocity(conn, a)["cooldown_until"] == "2099-01-01T00:00:00Z"


def test_three_way_merge_is_order_independent_on_ties(tmp_path):
    from wavelength.db import connect, init_db

    outcomes = []
    for order in (((1, 2), (1, 3)), ((1, 3), (1, 2)), ((2, 3), (1, 2)), ((3, 2), (1, 3))):
        p = tmp_path / f"tie_{len(outcomes)}.db"
        init_db(p)
        c = connect(p)
        ids = [graph.upsert_entity(c, f"Alias {i}") for i in (1, 2, 3)]
        for eid, note in ((ids[1], "reason-2"), (ids[2], "reason-3")):
            graph.set_state(c, eid, "DO_NOT_CONTACT", note)
            c.execute("UPDATE targets SET state_changed_at='2026-12-01T00:00:00Z' WHERE entity_id=?", (eid,))
        c.commit()
        for keep_i, drop_i in order:
            graph.merge_entities(c, ids[keep_i - 1], ids[drop_i - 1])
        row = c.execute("SELECT state, cooldown_until, state_changed_at, note FROM targets WHERE entity_id=?",
                        (ids[0],)).fetchone()
        outcomes.append(tuple(row))
        c.close()
    assert len(set(outcomes)) == 1
    assert outcomes[0] == ("DO_NOT_CONTACT", None, "2026-12-01T00:00:00Z", "reason-2")


def test_merge_prefers_non_empty_note_over_blank_on_tie(conn):
    a = graph.upsert_entity(conn, "Alice")
    b = graph.upsert_entity(conn, "Alice Alt")
    graph.set_state(conn, a, "DO_NOT_CONTACT", "")
    graph.set_state(conn, b, "DO_NOT_CONTACT", "opted out via email")
    conn.execute("UPDATE targets SET state_changed_at='2026-12-01T00:00:00Z' WHERE entity_id IN (?, ?)", (a, b))
    conn.commit()
    graph.merge_entities(conn, a, b)
    assert conn.execute("SELECT note FROM targets WHERE entity_id=?", (a,)).fetchone()[0] == "opted out via email"


def test_merge_warm_states_tie_is_order_independent(tmp_path):
    from wavelength.db import connect, init_db

    states = []
    for order in (((1, 2), (1, 3)), ((1, 3), (1, 2))):
        p = tmp_path / f"warm_{len(states)}.db"
        init_db(p)
        c = connect(p)
        ids = [graph.upsert_entity(c, f"Warm {i}") for i in (1, 2, 3)]
        graph.set_state(c, ids[1], "PUBLIC_RECIP", "comment")
        graph.set_state(c, ids[2], "WARM_BRIDGE", "dm reply")
        c.execute("UPDATE targets SET state_changed_at='2026-12-01T00:00:00Z' WHERE entity_id IN (?, ?)",
                  (ids[1], ids[2]))
        c.commit()
        for keep_i, drop_i in order:
            graph.merge_entities(c, ids[keep_i - 1], ids[drop_i - 1])
        row = c.execute("SELECT state, note FROM targets WHERE entity_id=?", (ids[0],)).fetchone()
        states.append(tuple(row))
        c.close()
    assert states[0] == states[1] == ("WARM_BRIDGE", "dm reply")


def test_who_read_before_merge_does_not_demote_warm_state(conn):
    warm = graph.upsert_entity(conn, "Alice")
    alias = graph.upsert_entity(conn, "Alice Alt")
    graph.set_state(conn, warm, "WARM_BRIDGE", "replied on github")
    graph.add_identity(conn, alias, "github", "alice-alt", "profile")
    assert graph.who(conn, "alice-alt")["reciprocity"]["state"] == "UNTOUCHED"
    assert conn.execute("SELECT 1 FROM targets WHERE entity_id=?", (alias,)).fetchone() is None
    graph.merge_entities(conn, warm, alias)
    recip = graph.check_reciprocity(conn, warm)
    assert recip["state"] == "WARM_BRIDGE" and recip["can_dm"] is True


def test_search_and_who(seeded):
    assert any(r["name"] == "Carol ML" for r in graph.search(seeded, "carol"))
    card = graph.who(seeded, "carol-ml")
    assert card["found"] and {i["platform"] for i in card["identities"]} == {"github", "x", "youtube"}
    assert set(card) >= {"found", "entity", "identities", "reciprocity", "warm_paths", "active_repos", "owed_threads"}


def test_who_missing(conn):
    assert graph.who(conn, "nobody")["found"] is False


def test_warm_path_has_evidence(seeded):
    a, c = graph.resolve(seeded, "alice-dev"), graph.resolve(seeded, "carol-ml")
    paths = graph.find_warm_paths(seeded, a, c)
    assert paths and paths[0]["hops"] == 2 and all(u.startswith("https://") for u in paths[0]["evidence_urls"])


def test_path_does_not_reverse_a_follow(conn):
    a, b, c = [graph.upsert_entity(conn, name) for name in ("Alice", "Bob", "Carol")]
    graph.add_edge(conn, a, b, "reviewed", "https://example.org/review")
    graph.add_edge(conn, c, b, "follows", "https://example.org/follow")
    path, = graph.find_warm_paths(conn, a, c)
    assert path["summary"] == "Alice -[reviewed]-> Bob <-[follows]- Carol"
    assert path["evidence_urls"] == ["https://example.org/review", "https://example.org/follow"]


def test_edge_needs_evidence(conn):
    a = graph.upsert_entity(conn, "A")
    b = graph.upsert_entity(conn, "B")
    with pytest.raises((ValueError, sqlite3.Error)):
        graph.add_edge(conn, a, b, "follows", "")


def test_reciprocity_machine(conn):
    eid = graph.get_or_create(conn, "github", "dave-codes", "P", name="Dave")
    assert graph.check_reciprocity(conn, eid)["state"] == "UNTOUCHED"
    graph.record_touch(conn, eid, "github", "out", "dm", "hello")
    r = graph.check_reciprocity(conn, eid)
    assert r["state"] == "AWAITING_RECIP"
    graph.record_touch(conn, eid, "github", "in", "reply", "thanks")
    assert graph.check_reciprocity(conn, eid)["can_dm"] is True
    graph.set_state(conn, eid, "DO_NOT_CONTACT")
    assert graph.check_reciprocity(conn, eid)["can_dm"] is False


def test_touch_summary_capped(conn):
    eid = graph.get_or_create(conn, "github", "dave-codes", "P")
    graph.record_touch(conn, eid, "github", "out", "dm", "x" * 1000)
    assert conn.execute("SELECT max(length(summary)) FROM touches").fetchone()[0] <= 280


def test_owed(seeded):
    items = graph.owed_items(seeded)
    assert items[0]["who"] == "bob-builds"
    assert graph.set_owed_status(seeded, items[0]["thread_url"], "done")
    assert graph.owed_items(seeded) == []
