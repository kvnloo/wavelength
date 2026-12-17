"""Feed adapter: Atom, RSS and RSSHub routes, plus YouTube Takeout CSV and OPML imports."""

from __future__ import annotations

import csv
import re
import sqlite3
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import graph
from ..urls import classify_url

ATOM = "{http://www.w3.org/2005/Atom}"
MEDIA = "{http://search.yahoo.com/mrss/}"
YT = "{http://www.youtube.com/xml/schemas/2015}"
_GH_PROFILE = re.compile(
    r"https?://(?:www\.)?github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})(?=[/\s)\"'<>]|$)(?!/[A-Za-z0-9_.-])", re.I
)
Fetcher = Callable[[str], bytes]


def rsshub_url(route: str, base: str = "https://rsshub.app") -> str:
    """Build a RSSHub URL, e.g. ``rsshub_url("/youtube/channel/UC123")``. Point ``base`` at your own instance."""
    return base.rstrip("/") + "/" + route.lstrip("/")


def fetch_url(url: str) -> bytes:
    if not url.startswith(("http://", "https://")):
        raise ValueError("feed URL must be http(s)")
    req = urllib.request.Request(url, headers={"User-Agent": "wavelength"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        return resp.read()


def _text(el: ET.Element | None) -> str:
    return (el.text or "").strip() if el is not None else ""


def parse_feed(data: bytes | str) -> dict[str, Any]:
    """Parse Atom 1.0 or RSS 2.0 into ``{title, link, entries[]}``."""
    root = ET.fromstring(data)
    if root.tag == f"{ATOM}feed":
        link = next((e.get("href", "") for e in root.findall(f"{ATOM}link")
                     if e.get("rel", "alternate") == "alternate"), "")
        entries = []
        for e in root.findall(f"{ATOM}entry"):
            href = next((x.get("href", "") for x in e.findall(f"{ATOM}link")
                         if x.get("rel", "alternate") == "alternate"), "")
            desc = _text(e.find(f"{MEDIA}group/{MEDIA}description")) or _text(e.find(f"{ATOM}content")) \
                or _text(e.find(f"{ATOM}summary"))
            entries.append({"title": _text(e.find(f"{ATOM}title")), "link": href,
                            "published": _text(e.find(f"{ATOM}published")) or _text(e.find(f"{ATOM}updated")),
                            "author": _text(e.find(f"{ATOM}author/{ATOM}name")), "text": desc})
        return {"title": _text(root.find(f"{ATOM}title")), "link": link,
                "channel_id": _text(root.find(f"{YT}channelId")), "entries": entries}
    channel = root.find("channel")
    if channel is None:
        raise ValueError("not an Atom or RSS feed")
    entries = [{"title": _text(i.find("title")), "link": _text(i.find("link")),
                "published": _text(i.find("pubDate")), "author": _text(i.find("author")),
                "text": _text(i.find("description"))} for i in channel.findall("item")]
    return {"title": _text(channel.find("title")), "link": _text(channel.find("link")),
            "channel_id": "", "entries": entries}


def github_profiles_in(text: str) -> list[str]:
    """GitHub profile links (``github.com/<user>``, not repos) found in free text."""
    from ..urls import _RESERVED
    seen = []
    for m in _GH_PROFILE.finditer(text):
        login = m.group(1).lower()
        if login not in _RESERVED and login not in seen:
            seen.append(login)
    return seen


def ingest_feed(conn: sqlite3.Connection, url: str, fetch: Fetcher = fetch_url) -> dict[str, Any]:
    """Register a feed as a creator entity and link it to GitHub profiles found in its entries.

    A YouTube channel feed whose video descriptions link a GitHub profile gets a
    ``YT_DESCRIPTION_BACKLINK`` identity on that GitHub user's entity.
    """
    feed = parse_feed(fetch(url))
    channel_id = feed["channel_id"]
    if not channel_id:
        m = re.search(r"channel_id=(UC[\w-]+)", url)
        channel_id = m.group(1) if m else ""
    platform, handle = ("youtube", channel_id) if channel_id else ("feed", url)
    title = feed["title"] or handle
    linked: dict[str, list[str]] = {}
    for entry in feed["entries"]:
        for login in github_profiles_in(entry["text"] + " " + entry["link"]):
            linked.setdefault(login, []).append(entry["link"] or url)
    result = {"feed": title, "entries": len(feed["entries"]), "linked_github": []}
    if platform == "youtube" and len(linked) == 1:
        ((login, evidence),) = linked.items()
        conf = 0.8 if len(evidence) >= 3 else 0.6
        eid = graph.get_or_create(conn, "github", login, "GH_PROFILE_LINK", confidence=0.5,
                                  url=f"https://github.com/{login}")
        graph.add_identity(conn, eid, "youtube", channel_id, graph.PROOF_YT_BACKLINK, conf,
                           f"https://www.youtube.com/channel/{channel_id}", merge=True)
        result["linked_github"].append(login)
    else:
        graph.get_or_create(conn, platform, handle, "FEED_FETCHED", name=title, kind="creator",
                            confidence=0.7, url=feed["link"] or url)
    return result


def import_youtube_subscriptions(conn: sqlite3.Connection, path: str | Path) -> int:
    """Import a YouTube Takeout ``subscriptions.csv`` or an OPML export. Returns channels added."""
    p = Path(path)
    channels: list[tuple[str, str]] = []
    if p.suffix.lower() in {".opml", ".xml"}:
        for o in ET.parse(p).getroot().iter("outline"):
            m = re.search(r"channel_id=(UC[\w-]+)", o.get("xmlUrl", ""))
            if m:
                channels.append((m.group(1), o.get("title") or o.get("text") or m.group(1)))
    else:
        with p.open(newline="", encoding="utf-8-sig") as fh:
            for row in csv.DictReader(fh):
                low = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
                cid = low.get("channel id") or low.get("channel_id") or ""
                if not cid and low.get("channel url"):
                    parsed = classify_url(low["channel url"])
                    cid = parsed[1] if parsed else ""
                if cid:
                    channels.append((cid, low.get("channel title") or low.get("title") or cid))
    for cid, title in channels:
        graph.get_or_create(conn, "youtube", cid, "YT_TAKEOUT_EXPORT", name=title, kind="creator",
                            confidence=1.0, url=f"https://www.youtube.com/channel/{cid}")
    return len(channels)
