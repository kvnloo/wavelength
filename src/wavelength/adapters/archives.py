"""Privacy-safe archive importers: metadata and edges only.

Message bodies, DMs and email addresses are never read into the database. DM records are
detected, counted and skipped.
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path
from typing import Any

from .. import graph, pulse
from ..urls import classify_url, profile_url

DM_MARKERS = {"dmconversation", "direct_message", "directmessage", "messagecreate", "dm", "messages",
              "message", "conversation_id"}
HANDLE_KEYS = ("handle", "username", "screen_name", "acct", "actor", "user", "target", "did")
PROOF_LINKEDIN = "LINKEDIN_EXPORT"
PROOF_ARCHIVE = "ARCHIVE_IMPORT"


def import_linkedin_connections(conn: sqlite3.Connection, path: str | Path) -> dict[str, int]:
    """Import LinkedIn's ``Connections.csv``. Email addresses are dropped, never stored."""
    text = Path(path).read_text(encoding="utf-8-sig")
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.lower().startswith("first name")), None)
    if start is None:
        raise ValueError("no header row found; is this LinkedIn's Connections.csv?")
    me = graph.owner_entity(conn)
    added = skipped = 0
    for row in csv.DictReader(io.StringIO("\n".join(lines[start:]))):
        low = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        parsed = classify_url(low.get("url", ""))
        name = f"{low.get('first name', '')} {low.get('last name', '')}".strip()
        if not parsed or parsed[0] != "linkedin" or not name:
            skipped += 1
            continue
        bio = " @ ".join(x for x in (low.get("position", ""), low.get("company", "")) if x)
        eid = graph.get_or_create(conn, "linkedin", parsed[1], PROOF_LINKEDIN, name=name,
                                  confidence=0.9, url=low["url"], bio=bio)
        if me and me != eid:
            graph.add_edge(conn, me, eid, "connected", low["url"])
        added += 1
    return {"added": added, "skipped": skipped}


def _is_dm(rec: dict[str, Any]) -> bool:
    keys = {k.lower() for k in rec}
    kind = str(rec.get("type", rec.get("kind", ""))).lower()
    return bool(keys & DM_MARKERS) or "dm" in kind or "message" in kind


def _handle_of(rec: dict[str, Any]) -> str:
    for key in HANDLE_KEYS:
        val = rec.get(key)
        if isinstance(val, dict):
            val = val.get("handle") or val.get("username") or val.get("screen_name")
        if isinstance(val, str) and val.strip():
            return val.strip().lstrip("@")
    return ""


def import_jsonl(conn: sqlite3.Connection, path: str | Path, platform: str) -> dict[str, int]:
    """Import follow/like/repost/mention records for ``x``, ``mastodon`` or ``bluesky``.

    Each line is a JSON object with a ``type`` (follow, like, repost, mention) and a handle.
    Any record that looks like a DM is skipped, and text fields are never read.
    """
    me = graph.owner_entity(conn)
    stats = {"edges": 0, "skipped_dm": 0, "skipped_other": 0}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            stats["skipped_other"] += 1
            continue
        if not isinstance(rec, dict):
            stats["skipped_other"] += 1
            continue
        if _is_dm(rec):
            stats["skipped_dm"] += 1
            continue
        kind = str(rec.get("type", rec.get("kind", "follow"))).lower()
        handle = _handle_of(rec)
        if not handle or kind not in {"follow", "like", "repost", "mention", "reply"}:
            stats["skipped_other"] += 1
            continue
        eid = graph.get_or_create(conn, platform, handle, PROOF_ARCHIVE, confidence=0.5,
                                  url=profile_url(platform, handle))
        if me and me != eid:
            ref = rec.get("url") or profile_url(platform, handle) or f"archive:{platform}"
            graph.add_edge(conn, me, eid, kind, str(ref))
            stats["edges"] += 1
    return stats


def import_hpi_json(conn: sqlite3.Connection, path: str | Path) -> dict[str, int]:
    """Import a JSON list exported from HPI (``hpi query ... --output json``).

    Objects with ``platform`` and ``handle`` become people. Objects with ``user``, ``repo`` and
    ``dt`` become activity rows. Anything else is ignored.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("expected a JSON list")
    people = events = 0
    for rec in data:
        if not isinstance(rec, dict):
            continue
        if rec.get("platform") and rec.get("handle"):
            graph.get_or_create(conn, str(rec["platform"]), str(rec["handle"]), "HPI_EXPORT",
                                name=str(rec.get("name") or ""), confidence=0.6,
                                url=str(rec.get("url") or ""))
            people += 1
        elif rec.get("user") and rec.get("repo") and rec.get("dt"):
            when = str(rec["dt"])[:19].replace(" ", "T") + "Z"
            pulse.record_activity(conn, str(rec["user"]), str(rec["repo"]), str(rec.get("kind", "commit")),
                                  str(rec.get("ref", "")), when)
            events += 1
    return {"people": people, "events": events}
