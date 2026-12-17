"""Synthetic demo data for trying Wavelength. Every name here is fictional."""

from __future__ import annotations

import sqlite3

from . import graph, playbooks, pulse
from .db import utcnow


def seed_demo(conn: sqlite3.Connection) -> dict[str, int]:
    alice = graph.get_or_create(conn, "github", "alice-dev", "GH_API_PROFILE", name="Alice Dev",
                                confidence=1.0, url="https://github.com/alice-dev", bio="Builds CLI tools")
    bob = graph.get_or_create(conn, "github", "bob-builds", "GH_API_PROFILE", name="Bob Builds",
                              confidence=1.0, url="https://github.com/bob-builds", bio="Maintainer of acme-labs/widget")
    carol = graph.get_or_create(conn, "github", "carol-ml", "GH_API_PROFILE", name="Carol ML",
                                confidence=1.0, url="https://github.com/carol-ml", bio="Machine learning creator")
    graph.add_identity(conn, carol, "x", "carol_ml", graph.PROOF_REL_ME, 0.95, "https://x.com/carol_ml")
    graph.add_identity(conn, carol, "youtube", "UCdemo0carol0ml0000000", graph.PROOF_YT_BACKLINK, 0.8,
                       "https://www.youtube.com/channel/UCdemo0carol0ml0000000")
    graph.add_edge(conn, alice, bob, "follows", "https://github.com/alice-dev?tab=following")
    graph.add_edge(conn, bob, carol, "collaborated", "https://github.com/acme-labs/widget/pull/7")
    graph.record_touch(conn, bob, "github", "out", "review", "reviewed widget#7",
                       "https://github.com/acme-labs/widget/pull/7")
    graph.record_touch(conn, bob, "github", "in", "comment", "thanked in thread")
    graph.add_owed(conn, "bob-builds", "https://github.com/acme-labs/widget/pull/9", "acme-labs/widget", bob,
                   "requested changes")
    playbooks.store_playbook(
        conn, "acme-labs/widget", 2, "main", ["Run the test suite before opening a PR."],
        ["generated boilerplate"], ["bob-builds"], ["Testing", "Motivation"],
        "https://github.com/acme-labs/widget/blob/main/CONTRIBUTING.md")
    for i, kind in enumerate(("commit", "commit", "pr", "review")):
        pulse.record_activity(conn, "bob-builds", "acme-labs/widget", kind, f"demo{i}", utcnow())
    pulse.record_activity(conn, "carol-ml", "acme-labs/tensors", "commit", "demo9", utcnow())
    with conn:
        conn.execute("INSERT OR REPLACE INTO early_repo_radar(repo, org, stars, score, url, description,"
                     " created_at, discovered_at) VALUES ('acme-labs/newtool', 'acme-labs', 42, 61.5,"
                     " 'https://github.com/acme-labs/newtool', 'A brand new demo tool', ?, ?)",
                     (utcnow(), utcnow()))
    pulse.compute_pulse(conn)
    return {"entities": 3}
