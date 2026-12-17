"""Shared read/draft operations used by the CLI, MCP server and HTTP API."""

from __future__ import annotations

import sqlite3
from typing import Any

from . import config, graph
from .adapters import beeper

PLATFORMS = {"github", "x", "linkedin", "bluesky", "mastodon", "email"}


def _lookup_card(conn: sqlite3.Connection, handle: str, platform: str, source_platform: str = "") -> dict[str, Any]:
    """Resolve an entity from its source handle, target platform, github, or any platform."""
    candidates: list[str] = []
    for p in (source_platform.lower(), platform, "github"):
        if p and p not in candidates:
            candidates.append(p)
    for p in candidates:
        card = graph.who(conn, handle, p)
        if card["found"]:
            return card
    eid = graph.resolve(conn, handle, platform)
    if eid is not None:
        idents = graph.identities_of(conn, eid)
        if idents:
            return graph.who(conn, idents[0]["handle"], idents[0]["platform"])
    return graph.who(conn, handle, platform)


def draft_dm(conn: sqlite3.Connection, payload: dict[str, Any]) -> dict[str, Any]:
    """Build a draft, deep link and Beeper URI, plus a reciprocity warning. Never sends."""
    handle = str(payload.get("handle", "")).strip().lstrip("@")
    platform = str(payload.get("platform") or "github").lower()
    source_platform = str(payload.get("source_platform") or "").strip().lower()
    if not handle:
        raise ValueError("handle is required")
    if platform not in PLATFORMS:
        raise ValueError(f"unsupported platform {platform!r}")
    card = _lookup_card(conn, handle, platform, source_platform)
    recipient, name = handle, handle
    if card["found"]:
        name = card["entity"]["name"]
        reachable = {i["platform"]: i["handle"] for i in card["identities"]}
        recipient = reachable.get(platform, handle)
    pr = payload.get("pr_number")
    draft = beeper.build_draft(
        name,
        str(payload.get("repo") or ""),
        pr,
        str(payload.get("pr_title") or ""),
        str(payload.get("context") or ""),
        config.owner(),
    )
    warning = ""
    if not card["found"]:
        warning = "unknown contact: no verified identity yet; ship value publicly first"
    elif not card["reciprocity"]["can_dm"]:
        warning = card["reciprocity"]["reason"]
    return {
        "platform": platform,
        "recipient": recipient,
        "draft": draft,
        "deep_link": beeper.deep_link(platform, recipient, draft),
        "beeper_uri": beeper.beeper_uri(platform, recipient, draft),
        "reciprocity_warning": warning,
    }
