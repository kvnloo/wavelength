"""Shared read/draft operations used by the CLI, MCP server and HTTP API."""

from __future__ import annotations

import re
import sqlite3
import stat
from collections.abc import Mapping
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path
from typing import Any

from . import config, graph, guardrails, playbooks, policy_pipeline, z0id_signals
from .adapters import beeper
from .adapters.github import GitHubClient, GitHubError
from .db import SCHEMA_VERSION, get_meta, utc_datetime
from .model_router import classify_failure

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
    repo_tag = str(payload.get("repo") or "").strip()
    if card["found"] and card.get("project_pauses"):
        tags = [p["project_tag"] for p in card["project_pauses"]]
        if not repo_tag or graph.norm_project_tag(repo_tag) in tags:
            warning = "; ".join(filter(None, [f"project paused: {', '.join(tags)}", warning]))
    return {
        "platform": platform,
        "recipient": recipient,
        "draft": draft,
        "deep_link": beeper.deep_link(platform, recipient, draft) if has_platform_handle else "",
        "beeper_uri": beeper.beeper_uri(platform, recipient, draft) if has_platform_handle else "",
        "reciprocity_warning": warning,
    }


_NODE_ENTITY = re.compile(r"(?:person|creator|opp:warm):([0-9]{1,18})")


def _node_target(conn: sqlite3.Connection, node_id: str) -> tuple[int | None, str]:
    """Map an Atlas node id to ``(entity_id, repo)``. A repo's entity is its owner, if known."""
    if match := _NODE_ENTITY.fullmatch(node_id):
        entity_id = int(match[1])
        if graph.get_entity(conn, entity_id) is None:
            raise ValueError(f"unknown node {node_id!r}")
        return entity_id, ""
    if node_id.startswith("repo:"):
        repo = policy_pipeline.normalize_repo(node_id.removeprefix("repo:"))
        return graph.find_entity(conn, "github", repo.split("/")[0]), repo
    raise ValueError(f"unsupported node id {node_id!r}")


def node_pauses(conn: sqlite3.Connection, node_id: str) -> dict[str, Any]:
    entity_id, repo = _node_target(conn, node_id)
    pauses = graph.list_project_pauses(conn, entity_id=entity_id) if entity_id is not None else []
    if not repo:
        return {"node_id": node_id, "project_pauses": pauses}
    tag = graph.norm_project_tag(repo)
    return {
        "node_id": node_id,
        "project_pauses": [p for p in pauses if p["project_tag"] == tag],
        "repo_paused": conn.execute(
            "SELECT 1 FROM repo_guard_state WHERE repo_key=? AND scope_key=? AND state='project_paused'",
            (repo, guardrails.PAUSE_SCOPE),
        ).fetchone() is not None,
    }


def pause_node_project(
    conn: sqlite3.Connection, node_id: str, project_tag: str = "", *, reason: str = "", resume: bool = False,
) -> dict[str, Any]:
    """Pause or resume from an Atlas node.

    A person or creator gets a ``project_pauses`` row. A repo is blocked from new queue admission, and also
    gets a ``project_pauses`` row when its owner is a known entity.
    """
    entity_id, repo = _node_target(conn, node_id)
    tag = graph.norm_project_tag(project_tag or repo)
    if entity_id is not None:
        if resume:
            graph.resume_project(conn, entity_id, tag)
        else:
            graph.pause_project(conn, entity_id, tag, reason=reason)
    if repo:
        guardrails.set_repo_guard_state(
            conn, repo, "active" if resume else "project_paused", scope_key=guardrails.PAUSE_SCOPE, reason=reason,
        )
    return {**node_pauses(conn, node_id), "project_tag": tag, "paused": not resume, "entity_id": entity_id}


def policy_status(conn: sqlite3.Connection, repo: str | None = None, *, now=None) -> dict:
    now = utc_datetime(now)

    def describe(snapshot):
        return {**asdict(snapshot), "fresh": policy_pipeline.is_policy_fresh(snapshot, now)}

    if repo is not None:
        snapshot = policy_pipeline.get_policy_snapshot(conn, repo)
        return {"found": True, **describe(snapshot)} if snapshot else {
            "found": False, "repo_key": policy_pipeline.normalize_repo(repo), "fresh": False,
        }
    return {"items": [
        describe(policy_pipeline.snapshot_from_row(row))
        for row in conn.execute("SELECT * FROM repo_policy_snapshots ORDER BY repo_key")
    ]}


def doctor_report(conn: sqlite3.Connection, *, now=None) -> dict:
    now = utc_datetime(now)
    path = Path(conn.execute("PRAGMA database_list").fetchone()["file"])
    modes = {}
    if path.is_file():
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(path) + suffix)
            try:
                modes[suffix or "db"] = oct(stat.S_IMODE(candidate.stat().st_mode))
            except FileNotFoundError:
                continue
    policies = policy_status(conn, now=now)["items"]
    repo_keys = {
        row[0] for row in conn.execute(
            "SELECT lower(repo) FROM repo_playbooks UNION SELECT lower(repo) FROM repo_intel "
            "UNION SELECT repo_key FROM repo_policy_snapshots UNION SELECT repo_key FROM action_queue"
        ) if row[0]
    }
    verified = sum(item["fresh"] for item in policies)
    audit_time = max((utc_datetime(item["verified_at"]) for item in policies if item["verified_at"]), default=None)
    decided = conn.execute(
        "SELECT max(updated_at) FROM action_queue WHERE status IN ('approved','rejected','deferred','completed')"
    ).fetchone()[0]
    if decided:
        decided_at = utc_datetime(decided)
        audit_time = max(audit_time, decided_at) if audit_time else decided_at
    outcome_fresh = bool(audit_time and now - timedelta(hours=24) < audit_time <= now)
    breakers = [
        dict(row) for row in conn.execute(
            "SELECT lane_name, consecutive_failures, last_error_class, reset_at, updated_at FROM circuit_breakers "
            "WHERE state='open' AND (reset_at IS NULL OR reset_at>?) ORDER BY lane_name", (now.isoformat(),),
        )
    ]
    debt = get_reply_debt_summary(conn, limit=0)
    version = get_meta(conn, "schema_version")
    private_files = bool(modes) and all(mode == "0o600" for mode in modes.values())
    return {
        "ok": (version == SCHEMA_VERSION and private_files and outcome_fresh and not breakers
               and verified == len(repo_keys) and debt["open_total"] <= 5),
        "db_path": str(path),
        "schema_version": version,
        "file_modes": modes,
        "last_outcome_at": audit_time.isoformat() if audit_time else None,
        "outcome_fresh": outcome_fresh,
        "policy_coverage": {"tracked": len(repo_keys), "fresh_verified": verified},
        "reply_debt": debt,
        "open_breakers": breakers,
    }


def audit_policy_stage1a(conn: sqlite3.Connection, repo: str, source_path: str, source_sha: str, **options) -> dict:
    return asdict(policy_pipeline.record_stage1a_discovery(conn, repo, source_path, source_sha, **options))


def audit_policy_stage1b(conn: sqlite3.Connection, repo: str, documents: Mapping[str, str], **options) -> dict:
    return asdict(policy_pipeline.extract_policy_stage1b(conn, repo, documents, **options))


def get_open_pr_count(client: GitHubClient, repo: str, author: str = "") -> int:
    """Read a GitHub search count scoped to the contribution author and repository."""
    repo = policy_pipeline.normalize_repo(repo)
    author = author or config.owner().removeprefix("github:")
    if not author:
        raise ValueError("Set WAVELENGTH_OWNER or supply the PR author for a live count")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", author):
        raise ValueError("A GitHub login is required for a live count")
    result = client.get_json("/search/issues", {"q": f"repo:{repo} is:pr is:open author:{author}", "per_page": 1})
    if not isinstance(result, dict) or result.get("incomplete_results") or type(result.get("total_count")) is not int:
        raise ValueError("GitHub did not return a complete open PR count")
    return result["total_count"]


def evaluate_action_preflight(
    conn: sqlite3.Connection, repo: str, *, title: str | None = None, body: str = "",
    action_kind: str = "autonomous_pr", open_prs: int | None = None,
    client: GitHubClient | None = None, pr_author: str = "", **options,
) -> dict:
    if client is not None and open_prs is None:
        try:
            open_prs = get_open_pr_count(client, repo, pr_author)
        except (GitHubError, OSError) as exc:
            decision = guardrails.GuardDecision(
                False, "open_pr_count_failed", classify_failure(http_status=getattr(exc, "status", None)),
                ("open_pr_count_failed",), "Retry when the forge can supply a current open pull request count.",
            )
            return asdict(decision) if title is None else {
                "ok": False, "problems": [decision.wait_reason], "warnings": [], "admission": asdict(decision),
            }
    if title is not None:
        return playbooks.preflight_pr(conn, repo, title, body, open_prs, action_kind=action_kind, **options)
    return asdict(guardrails.evaluate_admission(
        conn, repo, action_kind=action_kind, open_prs=open_prs, body=body, **options,
    ))


def get_reply_debt_summary(conn: sqlite3.Connection, repo: str | None = None, *, limit: int = 50) -> dict:
    where, args = "status='open'", ()
    if repo is not None:
        where += " AND lower(repo)=?"
        args = (policy_pipeline.normalize_repo(repo),)
    rows = conn.execute(
        f"SELECT lower(repo) AS repo, count(*) AS count FROM owed_queue WHERE {where} "
        "GROUP BY lower(repo) ORDER BY repo", args,
    ).fetchall()
    items = conn.execute(
        f"SELECT id, who, repo, thread_url, created_at, updated_at FROM owed_queue WHERE {where} "
        "ORDER BY updated_at DESC, id DESC LIMIT ?", (*args, max(0, min(200, limit))),
    )
    return {"open_total": sum(row["count"] for row in rows), "by_repo": [dict(row) for row in rows],
            "items": [dict(row) for row in items]}


def list_action_queue(
    conn: sqlite3.Connection, repo: str | None = None, *, status: str | None = None, limit: int = 50,
) -> dict:
    conditions, values = [], []
    if repo is not None:
        conditions.append("repo_key=?")
        values.append(policy_pipeline.normalize_repo(repo))
    if status is not None:
        if status not in {"proposed", "approved", "rejected", "deferred", "completed", "expired"}:
            raise ValueError("Invalid queue status")
        conditions.append("status=?")
        values.append(status)
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    rows = conn.execute(
        f"SELECT * FROM action_queue{where} ORDER BY id DESC LIMIT ?", (*values, max(0, min(200, limit))),
    )
    return {"items": [guardrails.action_from_row(row) for row in rows]}


def propose_queued_action(conn: sqlite3.Connection, repo: str, **options) -> dict:
    return guardrails.propose_action(conn, repo, **options)


def build_daily_digest_summary(conn: sqlite3.Connection, limit: int = 5) -> dict:
    return {"items": guardrails.build_daily_digest(conn, limit)}


def decide_queued_action(
    conn: sqlite3.Connection, action_id: int, status: str, *, head_sha: str = "", open_prs: int | None = None,
) -> dict:
    return guardrails.decide_action(conn, action_id, status, head_sha=head_sha, open_prs=open_prs)


def set_guard_state(conn: sqlite3.Connection, repo: str, state: str, **options) -> dict:
    guardrails.set_repo_guard_state(conn, repo, state, **options)
    return {"repo_key": policy_pipeline.normalize_repo(repo), "state": state, "scope_key": options.get("scope_key", "")}


def import_z0id_derived_signals(conn: sqlite3.Connection, records: list[dict]) -> dict:
    if not isinstance(records, list):
        raise ValueError("The derived export must be a JSON list")
    return {"imported": z0id_signals.import_derived_signals(conn, records)}
