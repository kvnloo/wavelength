"""Day-0 early repo radar: find young, promising repos in orgs you choose to watch."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adapters.github import GitHubClient, GitHubError
from .db import get_meta, set_meta, utcnow

MIRROR_TEXT = re.compile(r"\b(read[- ]only mirror|mirror of|subtree split|monorepo split|auto[- ]?synced?)\b", re.I)
MIRROR_NAME = re.compile(r"(^|[-_.])(mirror|sync|split)([-_.]|$)", re.I)
BOT_OWNER = re.compile(r"(\[bot\]|-bot)$", re.I)


def load_orgs(path: str | Path) -> list[str]:
    """Read ``{"orgs": [...]}`` (or a bare list) and return clean org names."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw = data.get("orgs", []) if isinstance(data, dict) else data
    orgs = [o.strip() for o in raw if isinstance(o, str) and re.fullmatch(r"[A-Za-z0-9-]{1,39}", o.strip())]
    return list(dict.fromkeys(orgs))


def is_noise(repo: dict[str, Any]) -> str | None:
    """Return why a repo is excluded (bot, mirror, fork, archived) or ``None``."""
    owner = (repo.get("owner") or {}).get("login", "")
    if BOT_OWNER.search(owner) or (repo.get("owner") or {}).get("type") == "Bot":
        return "bot"
    if repo.get("fork") or repo.get("archived") or repo.get("disabled"):
        return "fork-or-archived"
    if MIRROR_NAME.search(repo.get("name", "")) or MIRROR_TEXT.search(repo.get("description") or ""):
        return "mirror"
    return None


def score_repo(repo: dict[str, Any], now: datetime | None = None) -> float:
    """Newer, starred, licensed repos with open issues to help on rank higher."""
    now = now or datetime.now(timezone.utc)
    created = datetime.strptime(repo["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    age_days = max((now - created).total_seconds() / 86400, 0.0)
    score = 40.0 * math.exp(-age_days / 7.0)
    score += 15.0 * math.log10(1 + repo.get("stargazers_count", 0))
    score += 5.0 * math.log10(1 + repo.get("forks_count", 0))
    score += min(repo.get("open_issues_count", 0), 10) * 0.5
    score += 3.0 if repo.get("license") else 0.0
    score += 2.0 if repo.get("topics") else 0.0
    return round(score, 2)


def discover(client: GitHubClient, org: str, conn: sqlite3.Connection | None = None, window_days: int = 30,
             now: datetime | None = None) -> list[dict[str, Any]]:
    """Fetch an org's newest repos. Returns ``[]`` when GitHub reports nothing changed (ETag)."""
    now = now or datetime.now(timezone.utc)
    params = {"sort": "created", "direction": "desc", "per_page": 30, "type": "public"}
    try:
        repos = client.get_json(f"/orgs/{org}/repos", params, conn=conn)
    except GitHubError as exc:
        if exc.status != 404:
            raise
        repos = client.get_json(f"/users/{org}/repos", params, conn=conn)
    found = []
    for r in repos or []:
        created = datetime.strptime(r["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if (now - created).days > window_days or is_noise(r):
            continue
        found.append({"repo": r["full_name"], "org": org, "stars": r.get("stargazers_count", 0),
                      "score": score_repo(r, now), "url": r.get("html_url", ""),
                      "description": r.get("description") or "", "created_at": r["created_at"]})
    return found


def save(conn: sqlite3.Connection, items: list[dict[str, Any]]) -> int:
    stamp = utcnow()
    with conn:
        conn.executemany(
            "INSERT INTO early_repo_radar(repo, org, stars, score, url, description, created_at,"
            " discovered_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(repo) DO UPDATE SET"
            " stars=excluded.stars, score=excluded.score, description=excluded.description",
            [(i["repo"], i["org"], i["stars"], i["score"], i["url"], i["description"],
              i["created_at"], stamp) for i in items])
    return len(items)


def scan(
    conn: sqlite3.Connection, client: GitHubClient, orgs: list[str], window_days: int = 30
) -> list[dict[str, Any]]:
    """Scan every watched org, persist results and remember the watchlist."""
    all_items: list[dict[str, Any]] = []
    for org in orgs:
        all_items.extend(discover(client, org, conn=conn, window_days=window_days))
    save(conn, all_items)
    known = set(json.loads(get_meta(conn, "watchlist_orgs", "[]")))
    set_meta(conn, "watchlist_orgs", json.dumps(sorted(known | set(orgs))))
    return sorted(all_items, key=lambda i: -i["score"])


def radar_items(conn: sqlite3.Connection, limit: int = 30) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT repo, org, stars, score, url, description, discovered_at FROM early_repo_radar"
                        " ORDER BY score DESC, repo LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]
