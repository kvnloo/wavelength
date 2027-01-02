"""Momentum ranking, commit-goal DAGs and fork ecosystem deltas."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from . import graph
from .db import utcnow

WEIGHTS = {"commit": 1.0, "pr": 3.0, "review": 2.0, "issue": 1.0, "release": 4.0}
HALF_LIFE_DAYS = 14.0
LABELS = ((25.0, "hot"), (10.0, "active"), (3.0, "warming"))


def record_activity(conn: sqlite3.Connection, handle: str, repo: str, kind: str, ref: str = "",
                    occurred_at: str | None = None, platform: str = "github") -> None:
    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO activity(handle, platform, repo, kind, ref, occurred_at)"
            " VALUES (?,?,?,?,?,?)",
            (handle.lower().lstrip("@"), platform, repo, kind, ref, occurred_at or utcnow()))


def _label(score: float) -> str:
    return next((name for floor, name in LABELS if score >= floor), "quiet")


def compute_pulse(conn: sqlite3.Connection, window_days: int = 30, persist: bool = True,
                  now: datetime | None = None) -> list[dict[str, Any]]:
    """Rank people by recency-weighted activity inside the window."""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=window_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = conn.execute("SELECT handle, platform, repo, kind, occurred_at FROM activity WHERE occurred_at >= ?",
                        (cutoff,)).fetchall()
    people: dict[str, dict[str, Any]] = {}
    for r in rows:
        when = datetime.strptime(r["occurred_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age = max((now - when).total_seconds() / 86400, 0.0)
        p = people.setdefault(r["handle"], {"score": 0.0, "repos": set(), "commits": 0, "kinds": {}})
        p["score"] += WEIGHTS.get(r["kind"], 0.5) * 0.5 ** (age / HALF_LIFE_DAYS)
        if r["platform"] == "github" and graph.repo_slug(r["repo"]):
            p["repos"].add(r["repo"])
        p["commits"] += r["kind"] == "commit"
        p["kinds"][r["kind"]] = p["kinds"].get(r["kind"], 0) + 1
    items = []
    for handle, p in people.items():
        score = round(p["score"] + 0.5 * len(p["repos"]), 2)
        parts = ", ".join(f"{n} {k}" for k, n in sorted(p["kinds"].items()))
        items.append({
            "handle": handle, "label": _label(score), "score": score,
            "active_repos": sorted(p["repos"]), "recent_commits": p["commits"],
            "summary": f"{parts} in the last {window_days} days across {len(p['repos'])} repos",
        })
    items.sort(key=lambda i: (-i["score"], i["handle"]))
    if persist:
        stamp = utcnow()
        with conn:
            conn.execute("DELETE FROM dev_pulse")
            conn.executemany(
                "INSERT INTO dev_pulse(handle, label, score, active_repos_json, recent_commits,"
                " summary, computed_at) VALUES (?,?,?,?,?,?,?)",
                [(i["handle"], i["label"], i["score"], json.dumps(i["active_repos"]),
                  i["recent_commits"], i["summary"], stamp) for i in items])
    return items


def pulse_items(conn: sqlite3.Connection, limit: int = 30) -> list[dict[str, Any]]:
    """Stored pulse rows. Empty repos or summaries are filled from touches and edges, without writing."""
    rows = conn.execute("SELECT * FROM dev_pulse ORDER BY score DESC, handle LIMIT ?", (limit,)).fetchall()
    items = []
    for r in rows:
        stored, summary = json.loads(r["active_repos_json"]), r["summary"]
        # The cache may hold repos from other platforms, so only entries with GitHub evidence are shown.
        verified = graph.pulse_repos(conn, r["handle"])
        known = {repo.lower() for repo in verified}
        repos = [x for x in graph.valid_repos(stored) if x.lower() in known]
        # A derived summary written from a bad repo list is derived again.
        if repos != stored and summary.startswith("GitHub: "):
            summary = ""
        repos = repos or verified[:10]
        if not summary:
            eid = graph.find_entity(conn, "github", r["handle"])
            if eid is not None:
                summary = graph.github_activity_summary(conn, eid, repos)
        items.append({"handle": r["handle"], "label": r["label"], "score": r["score"], "active_repos": repos,
                      "recent_commits": r["recent_commits"], "summary": summary})
    return items


# --- commit goal DAG --------------------------------------------------------------------------

def add_goal(conn: sqlite3.Connection, title: str, repo: str = "", handle: str = "") -> int:
    with conn:
        cur = conn.execute("INSERT INTO dev_goals(title, repo, handle, created_at) VALUES (?,?,?,?)",
                           (title, repo, handle, utcnow()))
    return int(cur.lastrowid)


def link_commits(conn: sqlite3.Connection, repo: str, parent_sha: str, child_sha: str,
                 goal_id: int | None = None) -> None:
    if parent_sha == child_sha:
        raise ValueError("a commit cannot depend on itself")
    with conn:
        conn.execute("INSERT OR REPLACE INTO commit_dep_edges(repo, parent_sha, child_sha, goal_id)"
                     " VALUES (?,?,?,?)", (repo, parent_sha, child_sha, goal_id))


def goal_dag(conn: sqlite3.Connection, goal_id: int) -> dict[str, Any]:
    """Topological order, depth and cycle check for the commits behind a goal."""
    goal = conn.execute("SELECT * FROM dev_goals WHERE id=?", (goal_id,)).fetchone()
    if goal is None:
        raise KeyError(f"no goal {goal_id}")
    edges = [(r["parent_sha"], r["child_sha"]) for r in conn.execute(
        "SELECT parent_sha, child_sha FROM commit_dep_edges WHERE goal_id=?", (goal_id,))]
    nodes = {n for e in edges for n in e}
    indeg = dict.fromkeys(nodes, 0)
    children: dict[str, list[str]] = {n: [] for n in nodes}
    for p, c in edges:
        indeg[c] += 1
        children[p].append(c)
    level = {n: 0 for n in nodes if indeg[n] == 0}
    queue, order = sorted(level), []
    while queue:
        node = queue.pop(0)
        order.append(node)
        for c in sorted(children[node]):
            level[c] = max(level.get(c, 0), level[node] + 1)
            indeg[c] -= 1
            if indeg[c] == 0:
                queue.append(c)
    return {"goal": goal["title"], "status": goal["status"], "commits": len(nodes), "order": order,
            "depth": (max(level.values()) + 1) if level and not len(order) < len(nodes) else 0,
            "cyclic": len(order) < len(nodes)}


# --- forks ------------------------------------------------------------------------------------

def record_forks(conn: sqlite3.Connection, repo: str, forks: list[dict[str, Any]],
                 observed_at: str | None = None) -> int:
    stamp = observed_at or utcnow()
    with conn:
        conn.executemany(
            "INSERT OR REPLACE INTO fork_ecosystem(repo, fork_repo, stars, ahead_by, pushed_at, observed_at)"
            " VALUES (?,?,?,?,?,?)",
            [(repo, f["fork_repo"], int(f.get("stars", 0)), f.get("ahead_by"),
              f.get("pushed_at", ""), stamp) for f in forks])
    return len(forks)


def fork_deltas(conn: sqlite3.Connection, repo: str) -> list[dict[str, Any]]:
    """Compare the two most recent snapshots of a repo's forks."""
    stamps = [r[0] for r in conn.execute(
        "SELECT DISTINCT observed_at FROM fork_ecosystem WHERE repo=? ORDER BY observed_at DESC LIMIT 2",
        (repo,))]
    if not stamps:
        return []
    latest = {r["fork_repo"]: r for r in conn.execute(
        "SELECT * FROM fork_ecosystem WHERE repo=? AND observed_at=?", (repo, stamps[0]))}
    prev = {}
    if len(stamps) > 1:
        prev = {r["fork_repo"]: r for r in conn.execute(
            "SELECT * FROM fork_ecosystem WHERE repo=? AND observed_at=?", (repo, stamps[1]))}
    out = []
    for name, row in latest.items():
        old = prev.get(name)
        out.append({
            "fork": name, "stars": row["stars"], "new": old is None,
            "stars_delta": row["stars"] - (old["stars"] if old else 0),
            "ahead_delta": (row["ahead_by"] or 0) - ((old["ahead_by"] or 0) if old else 0),
            "pushed_at": row["pushed_at"],
        })
    out.sort(key=lambda d: (-d["ahead_delta"], -d["stars_delta"], d["fork"]))
    return out
