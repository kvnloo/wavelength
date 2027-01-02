"""Opt-in public commons: share only what anyone could verify themselves.

A bundle contains creator-to-GitHub proof links, public repo playbooks and org watchlists.
It never contains touches, notes, owed threads, reciprocity state, archive imports or names.
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from . import config, graph, playbooks
from .db import get_meta, set_meta, utcnow

SCHEMA = "wavelength-commons/1"
IMPORT_PREFIX = "COMMONS:"
IMPORT_CONFIDENCE_CAP = 0.6
_HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,99}$")
_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9._-]{1,100}$")
_PLATFORMS = {"x", "linkedin", "youtube", "bluesky", "mastodon"}


def export_commons(conn: sqlite3.Connection) -> dict[str, Any]:
    marks = ",".join("?" * len(graph.PUBLIC_PROOFS))
    rows = conn.execute(
        f"SELECT gh.handle AS github, o.platform, o.handle, o.url, o.proof, o.confidence"
        f" FROM identities o JOIN identities gh ON gh.entity_id = o.entity_id AND gh.platform = 'github'"
        f" WHERE o.platform != 'github' AND o.proof IN ({marks}) ORDER BY gh.handle, o.platform",
        graph.PUBLIC_PROOFS).fetchall()
    links = [{"github": r["github"], "platform": r["platform"], "handle": r["handle"], "url": r["url"],
              "proof": r["proof"], "confidence": r["confidence"]} for r in rows]
    books = []
    private = {r[0].split(":", 1)[1] for r in conn.execute(
        "SELECT key FROM schema_meta WHERE key LIKE ? OR key LIKE ?",
        (playbooks.PRIVATE_REPO_KEY + "%", playbooks.SOURCE_PRIVATE_KEY + "%"))}
    for r in conn.execute("SELECT * FROM repo_playbooks WHERE source_url != '' ORDER BY repo"):
        headings, _, owners, public = playbooks.split_sections(r["sections_json"])
        # A URL and no private mark prove nothing: GitHub must have said the repo is public.
        if not public or r["repo"].lower() in private:
            continue
        # Only what was read from the repo itself: bans and metadata from a synced source stay home.
        # Redact again here: rows stored by earlier versions were not sanitized.
        books.append({"repo": r["repo"], "max_open_prs": r["max_open_prs"],
                      "default_branch": r["default_branch"],
                      "rules": playbooks.public_texts(json.loads(r["rules_json"])),
                      "bans": playbooks.public_texts(
                          [b for b in json.loads(r["bans_json"]) if b in owners["learned"]]),
                      "sections": playbooks.public_texts(headings),
                      "source_url": r["source_url"]})
    return {"schema": SCHEMA, "version": config.VERSION, "exported_at": utcnow(),
            "proof_links": links, "playbooks": books,
            "watchlist_orgs": json.loads(get_meta(conn, "watchlist_orgs", "[]"))}


def import_commons(conn: sqlite3.Connection, bundle: dict[str, Any] | str) -> dict[str, int]:
    """Merge a commons bundle. Imported proofs are tagged and capped so they never re-export."""
    data = json.loads(bundle) if isinstance(bundle, str) else bundle
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"not a {SCHEMA} bundle")
    stats = {"proof_links": 0, "playbooks": 0, "orgs": 0, "rejected": 0}
    for link in data.get("proof_links", []):
        ok = (isinstance(link, dict) and link.get("proof") in graph.PUBLIC_PROOFS
              and link.get("platform") in _PLATFORMS
              and _HANDLE.match(str(link.get("github", ""))) and _HANDLE.match(str(link.get("handle", ""))))
        if not ok:
            stats["rejected"] += 1
            continue
        conf = min(float(link.get("confidence", 0.5)), IMPORT_CONFIDENCE_CAP)
        eid = graph.get_or_create(conn, "github", link["github"], IMPORT_PREFIX + "GITHUB_HANDLE",
                                  confidence=0.3, url=f"https://github.com/{link['github']}")
        try:
            graph.add_identity(conn, eid, link["platform"], link["handle"], IMPORT_PREFIX + link["proof"],
                               max(conf, 0.01), str(link.get("url", ""))[:300])
            stats["proof_links"] += 1
        except graph.IdentityConflict:
            stats["rejected"] += 1
    for book in data.get("playbooks", []):
        if not isinstance(book, dict) or not _REPO.match(str(book.get("repo", ""))):
            stats["rejected"] += 1
            continue
        if playbooks.get_playbook(conn, book["repo"])["found"]:
            continue
        playbooks.store_playbook(
            conn, book["repo"], book.get("max_open_prs"), book.get("default_branch", "main"),
            [str(x)[:300] for x in book.get("rules", [])][:25], [str(x)[:100] for x in book.get("bans", [])][:15],
            [], [x[:100] for x in book.get("sections", []) if isinstance(x, str)][:20],
            str(book.get("source_url", ""))[:300])
        stats["playbooks"] += 1
    orgs = {o for o in data.get("watchlist_orgs", []) if isinstance(o, str) and re.fullmatch(r"[A-Za-z0-9-]{1,39}", o)}
    known = set(json.loads(get_meta(conn, "watchlist_orgs", "[]")))
    set_meta(conn, "watchlist_orgs", json.dumps(sorted(known | orgs)))
    stats["orgs"] = len(orgs - known)
    return stats
