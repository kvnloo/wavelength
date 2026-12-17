"""rel=me adapter: verify reciprocal profile links (IndieWeb style) before trusting them.

Also reads microformats2 JSON and JSON Feed documents, which is what ``granary`` emits.
"""

from __future__ import annotations

import json
import sqlite3
import urllib.request
from collections.abc import Callable
from html.parser import HTMLParser
from urllib.parse import urljoin

from .. import graph
from ..urls import classify_url, norm_url

Fetcher = Callable[[str], str]


def fetch_html(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        raise ValueError("URL must be http(s)")
    req = urllib.request.Request(url, headers={"User-Agent": "wavelength"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        return resp.read(2_000_000).decode("utf-8", "replace")


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.me: list[str] = []
        self.all: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in ("a", "link"):
            return
        a = dict(attrs)
        href = a.get("href")
        if not href:
            return
        self.all.append(href)
        if "me" in (a.get("rel") or "").lower().split():
            self.me.append(href)


def extract_rel_me(html: str, base_url: str = "") -> list[str]:
    """URLs marked ``rel="me"`` on ``<a>`` and ``<link>`` elements."""
    parser = _Links()
    parser.feed(html)
    return list(dict.fromkeys(urljoin(base_url, h) for h in parser.me))


def extract_links(html: str, base_url: str = "") -> list[str]:
    parser = _Links()
    parser.feed(html)
    return list(dict.fromkeys(urljoin(base_url, h) for h in parser.all))


def links_from_json(doc: str | dict) -> list[str]:
    """Pull identity links from mf2 JSON (``rels.me``) or JSON Feed (``author(s).url``)."""
    data = json.loads(doc) if isinstance(doc, str) else doc
    links = list(data.get("rels", {}).get("me", []))
    authors = list(data.get("authors", []))
    if isinstance(data.get("author"), dict):
        authors.append(data["author"])
    links += [a["url"] for a in authors if isinstance(a, dict) and a.get("url")]
    return list(dict.fromkeys(links))


def is_reciprocal(a_url: str, b_url: str, fetch: Fetcher = fetch_html) -> bool:
    """True when page A marks B as rel=me AND page B links back to A."""
    try:
        a_me = {norm_url(u) for u in extract_rel_me(fetch(a_url), a_url)}
        if norm_url(b_url) not in a_me:
            return False
        b_all = {norm_url(u) for u in extract_links(fetch(b_url), b_url)}
    except (OSError, ValueError):
        return False
    return norm_url(a_url) in b_all


def _identity_for(url: str) -> tuple[str, str]:
    return classify_url(url) or ("web", norm_url(url))


def ingest_relme(conn: sqlite3.Connection, seed_url: str, fetch: Fetcher = fetch_html) -> dict[str, list[str]]:
    """Verify every rel=me link on ``seed_url``; bind the reciprocal ones to one entity."""
    seed_platform, seed_handle = _identity_for(seed_url)
    verified, rejected = [], []
    try:
        candidates = extract_rel_me(fetch(seed_url), seed_url)
    except (OSError, ValueError):
        candidates = []
    entity: int | None = None
    for url in candidates:
        if norm_url(url) == norm_url(seed_url):
            continue
        if not is_reciprocal(seed_url, url, fetch):
            rejected.append(url)
            continue
        platform, handle = _identity_for(url)
        if entity is None:
            entity = graph.get_or_create(conn, seed_platform, seed_handle, graph.PROOF_REL_ME,
                                         confidence=0.95, url=seed_url)
        graph.add_identity(conn, entity, seed_platform, seed_handle, graph.PROOF_REL_ME, 0.95, seed_url, merge=True)
        graph.add_identity(conn, entity, platform, handle, graph.PROOF_REL_ME, 0.95, url, merge=True)
        verified.append(url)
    return {"verified": verified, "rejected": rejected}
