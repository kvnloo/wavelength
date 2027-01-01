"""Shared read/draft operations used by the CLI, MCP server and HTTP API."""

from __future__ import annotations

import sqlite3
from typing import Any

from . import config, graph
from .adapters import beeper

PLATFORMS = {"github", "x", "linkedin", "facebook", "bluesky", "mastodon", "email"}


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
    has_platform_handle = True
    if card["found"]:
        name = card["entity"]["name"]
        reachable = {i["platform"]: i["handle"] for i in card["identities"]}
        if platform in reachable:
            recipient = reachable[platform]
        elif handle.startswith("#"):
            recipient = name
            has_platform_handle = False
        else:
            recipient = handle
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
    else:
        recip = card["reciprocity"]
        ch_info = recip.get("channels", {}).get(platform)
        rec_chs = recip.get("recommended_channels", [])
        alt = f"; use {', '.join(rec_chs)} instead" if rec_chs else ""
        if platform in recip.get("one_sided_channels", []) or (ch_info and ch_info.get("one_sided")):
            sent = ch_info.get("sent", 0) if ch_info else 0
            recv = ch_info.get("recv", 0) if ch_info else 0
            warning = f"do not stack DMs on {platform}: one-sided outbound history ({sent} sent / {recv} recv){alt}"
        elif ch_info and ch_info.get("stale") and platform not in rec_chs:
            last_d = ch_info["last_at"][:10] if ch_info.get("last_at") else "unknown date"
            warning = f"stale history on {platform} (last {last_d}){alt}"
    return {
        "platform": platform,
        "recipient": recipient,
        "draft": draft,
        "deep_link": beeper.deep_link(platform, recipient, draft) if has_platform_handle else "",
        "beeper_uri": beeper.beeper_uri(platform, recipient, draft) if has_platform_handle else "",
        "reciprocity_warning": warning,
    }
