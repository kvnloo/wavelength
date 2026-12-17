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
