"""Local admission, transactional reservations, and a human decision queue."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from .db import immediate, utc_datetime
from .model_router import assert_cross_family_review, normalize_model_family
from .policy_pipeline import get_policy_snapshot, is_policy_fresh, normalize_repo
from .z0id_signals import reject_raw_content

_MAX_LOC = 150
_MAX_FILES = 4
_MAX_DIGEST = 5


_PROSE_TERMS = (
    "delve", "leverage", "seamlessly", "tapestry", "holistic", "pivotal", "paramount", "cutting-edge",
    "synergy", "supercharge", "game-changer", "robust", "elevate", "hope this finds you well",
    "huge fan of your", "I did not run the full testsuite", "clean on the touched lines", "Not verified:",
)


def lint_human_prose(text: str) -> list[str]:
    violations = [name for char, name in (("\u2014", "em-dash"), ("\u2013", "en-dash")) if char in text]
    for term in _PROSE_TERMS:
        if re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", text, re.I):
            violations.append(term)
    return violations


@dataclass(frozen=True)
class GuardDecision:
    allowed: bool
    decision_code: str
    error_class: str | None = None
    blockers: tuple[str, ...] = ()
    wait_reason: str = ""


def _blocked(code: str, reason: str, error_class: str = "policy_gate") -> GuardDecision:
    return GuardDecision(False, code, error_class, (code,), reason)


def _nonnegative(value: int, name: str) -> None:
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a nonnegative integer")


def _text(value: str, name: str, *, required: bool = False, limit: int = 1000) -> str:
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f"Invalid {name}")
    return value.strip()


# A manual pause has its own scope, so resuming it can never clear a hard stop or a cooldown.
PAUSE_SCOPE = "@pause"


def set_repo_guard_state(
    conn: sqlite3.Connection, repo: str, state: str, *, scope_key: str = "",
    cooldown_until: datetime | str | None = None, reason: str = "", now: datetime | str | None = None,
) -> None:
    repo = normalize_repo(repo)
    scope_key = _text(scope_key, "scope key")
    reason = _text(reason, "reason")
    if state not in {"active", "cooldown", "project_paused", "hard_stop"}:
        raise ValueError("Invalid guard state")
    now = utc_datetime(now)
    expires = utc_datetime(cooldown_until) if cooldown_until is not None else None
    if state == "cooldown" and (expires is None or expires <= now):
        raise ValueError("Cooldown requires a future expiry")
    if state != "cooldown" and expires is not None:
        raise ValueError("Only cooldown may specify an expiry")
    with immediate(conn):
        conn.execute(
            "INSERT INTO repo_guard_state VALUES (?,?,?,?,?,?) ON CONFLICT(repo_key, scope_key) DO UPDATE SET "
            "state=excluded.state, cooldown_until=excluded.cooldown_until, reason=excluded.reason, "
            "updated_at=excluded.updated_at",
            (repo, scope_key, state, expires.isoformat() if expires else None, reason, now.isoformat()),
        )


def acquire_lane_lock(
    conn: sqlite3.Connection, repo: str, artifact_key: str, owner: str, *,
    ttl_seconds: int = 3600, now: datetime | str | None = None,
) -> bool:
    repo = normalize_repo(repo)
    artifact_key = _text(artifact_key, "artifact key")
    owner = _text(owner, "lock owner", required=True)
    _nonnegative(ttl_seconds, "lock TTL")
    if not 0 < ttl_seconds <= 86400:
        raise ValueError("Lock TTL must be between 1 and 86400 seconds")
    now = utc_datetime(now)
    stamp = now.isoformat()
    with immediate(conn):
        return bool(conn.execute(
            "INSERT INTO lane_locks VALUES (?,?,?,?,?) ON CONFLICT(repo_key, artifact_key) DO UPDATE SET "
            "owner=excluded.owner, acquired_at=excluded.acquired_at, expires_at=excluded.expires_at "
            "WHERE lane_locks.owner=excluded.owner OR lane_locks.expires_at<=excluded.acquired_at",
            (repo, artifact_key, owner, stamp, (now + timedelta(seconds=ttl_seconds)).isoformat()),
        ).rowcount)


def release_lane_lock(conn: sqlite3.Connection, repo: str, artifact_key: str, owner: str) -> bool:
    values = (normalize_repo(repo), _text(artifact_key, "artifact key"), _text(owner, "lock owner", required=True))
    with immediate(conn):
        return bool(conn.execute(
            "DELETE FROM lane_locks WHERE repo_key=? AND artifact_key=? AND owner=?", values,
        ).rowcount)


def _burst_used(conn: sqlite3.Connection, repo: str, now: datetime) -> bool:
    return conn.execute(
        "SELECT 1 FROM action_attempts WHERE repo_key=? AND action_kind!='reply_debt' AND created_at>? LIMIT 1",
        (repo, (now - timedelta(hours=24)).isoformat()),
    ).fetchone() is not None


def record_action_attempt(
    conn: sqlite3.Connection, repo: str, artifact_key: str, action_kind: str, *,
    now: datetime | str | None = None,
) -> bool:
    """Reserve the repo's cold-action slot, or record a reply without using it."""
    repo = normalize_repo(repo)
    artifact_key = _text(artifact_key, "artifact key")
    action_kind = _text(action_kind, "action kind", required=True)
    now = utc_datetime(now)
    with immediate(conn):
        if action_kind != "reply_debt" and _burst_used(conn, repo, now):
            return False
        conn.execute("INSERT INTO action_attempts VALUES (?,?,?,?)", (repo, artifact_key, action_kind, now.isoformat()))
        return True


def evaluate_admission(
    conn: sqlite3.Connection, repo: str, *, action_kind: str, artifact_key: str = "", head_sha: str = "",
    loc_changed: int = 0, files_changed: int = 0, open_prs: int | None = 0, max_owed_debt: int = 5,
    expected_source_sha: str | None = None, now: datetime | str | None = None, lock_owner: str = "",
    title: str = "", body: str = "",
) -> GuardDecision:
    repo = normalize_repo(repo)
    artifact_key = _text(artifact_key, "artifact key")
    action_kind = _text(action_kind, "action kind", required=True)
    head_sha = _text(head_sha, "head SHA", limit=128)
    counts = {"loc_changed": loc_changed, "files_changed": files_changed, "max_owed_debt": max_owed_debt}
    for name, value in counts.items():
        _nonnegative(value, name)
    if open_prs is not None:
        _nonnegative(open_prs, "open_prs")
    now = utc_datetime(now)
    state_rows = conn.execute(
        "SELECT state, cooldown_until, reason FROM repo_guard_state "
        "WHERE repo_key=? AND scope_key IN ('', ?, ?) ORDER BY "
        "CASE state WHEN 'hard_stop' THEN 0 WHEN 'project_paused' THEN 1 ELSE 2 END",
        (repo, PAUSE_SCOPE, artifact_key),
    )
    for row in state_rows:
        state = row["state"]
        if state == "cooldown" and row["cooldown_until"] and now < utc_datetime(row["cooldown_until"]):
            return _blocked(state, row["reason"] or "Wait for the repository cooldown to expire.")
        if state in {"project_paused", "hard_stop"}:
            return _blocked(state, row["reason"] or "The repository or artifact is paused.")

    if action_kind != "reply_debt":
        total, repo_total = conn.execute(
            "SELECT count(*), count(CASE WHEN lower(repo)=? THEN 1 END) FROM owed_queue WHERE status='open'", (repo,)
        ).fetchone()
        if repo_total or total > max_owed_debt:
            return _blocked("owed_debt", "Resolve outstanding replies before starting new work.")

    snapshot = get_policy_snapshot(conn, repo)
    if snapshot is None:
        return _blocked("policy_missing", "Audit the repository's full contribution policy.")
    if snapshot.stage == "stage1a_unverified":
        return _blocked("policy_unverified", "Discovery metadata requires a full-text audit.")
    if expected_source_sha is not None and snapshot.source_sha != expected_source_sha:
        return _blocked("policy_sha_drift", "The contribution policy changed. Refresh the audit.")
    if not is_policy_fresh(snapshot, now):
        return _blocked("policy_stale", "Refresh the repository's contribution policy audit.")
    if snapshot.ai_allowed == "no":
        return _blocked("ai_banned", "The repository prohibits AI contributions.")
    if action_kind == "autonomous_pr" and (
        snapshot.autonomous_pr_allowed != "yes" or snapshot.ai_allowed == "restricted"
        or (snapshot.ai_allowed == "unknown" and "ai_allowed" in snapshot.evidence)
    ):
        return _blocked("autonomous_pr_disallowed", "Verify that the policy permits this autonomous pull request.")
    if snapshot.human_prose_required == "yes":
        violations = [f"{name}: {item}" for name, value in (("title", title), ("body", body))
                      for item in lint_human_prose(value)]
        if violations:
            return _blocked("human_prose_lint", "; ".join(violations))
    if any(pattern.casefold() in (title + "\n" + body).casefold() for pattern in snapshot.banned_patterns):
        return _blocked("banned_pattern", "Remove wording prohibited by the contribution policy.")
    if loc_changed > _MAX_LOC or files_changed > _MAX_FILES:
        return _blocked("size_envelope", "Keep the change within 150 lines and four files.")
    if snapshot.pr_cap is not None and action_kind != "reply_debt":
        if open_prs is None:
            return _blocked("open_prs_unknown", "Supply a current open pull request count.")
        if open_prs >= snapshot.pr_cap:
            return _blocked("pr_cap", "Wait for an open pull request slot.", "forge_acceptance")
    if action_kind != "reply_debt" and _burst_used(conn, repo, now):
        return _blocked("repo_burst_24h", "Wait 24 hours after the last cold action attempt.")
    if not head_sha:
        return _blocked("head_sha_missing", "Supply the current head SHA.")
    if conn.execute(
        "SELECT 1 FROM lane_locks WHERE repo_key=? AND artifact_key=? AND expires_at>? AND owner!=?",
        (repo, artifact_key, now.isoformat(), lock_owner),
    ).fetchone():
        return _blocked("lane_locked", "Wait for the other worker's lease to expire.")
    return GuardDecision(True, "allowed")


def _evidence_json(evidence: dict | list) -> str:
    if not isinstance(evidence, (dict, list)) or not evidence:
        raise ValueError("Separate user evidence and target evidence are required")
    reject_raw_content(evidence)
    encoded = json.dumps(evidence, allow_nan=False, sort_keys=True)
    if len(encoded) > 8000:
        raise ValueError("Evidence must be bounded metadata")
    return encoded


def _validate_review(author: str, reviewer: str, verdict: str) -> None:
    if verdict not in {"", "pending", "approved", "rejected", "deferred"}:
        raise ValueError("Invalid review verdict")
    if verdict == "approved":
        assert_cross_family_review(author, reviewer)


def action_from_row(row: sqlite3.Row) -> dict:
    action = dict(row)
    for name in ("user_evidence", "target_evidence"):
        action[name] = json.loads(action.pop(name + "_json"))
    return action


def _get_action(conn: sqlite3.Connection, action_id: int) -> dict:
    row = conn.execute("SELECT * FROM action_queue WHERE id=?", (action_id,)).fetchone()
    if row is None:
        raise ValueError("Action does not exist")
    return action_from_row(row)


def _wait_from_evidence(action_kind: str, user_evidence: dict | list, target_evidence: dict | list) -> str:
    user = user_evidence if isinstance(user_evidence, dict) else {}
    target = target_evidence if isinstance(target_evidence, dict) else {}
    if user.get("prior_unanswered_outreach") is True:
        return "Wait for a response to the previous outreach."
    if target.get("affiliation_status") in ("stale", "unverified"):
        return "Verify the target's current affiliation before outreach."
    if target.get("tool_claim_status") in ("topical", "unverified"):
        return "Verify the tool claim before relying on it."
    if action_kind == "publish_lesson" and user.get("lesson_run_status") != "passed":
        return "Run the lesson before proposing publication."
    return ""


def propose_action(
    conn: sqlite3.Connection, repo: str, *, action_kind: str, primary_action: str, alternative_action: str,
    user_evidence: dict | list, target_evidence: dict | list, artifact_key: str = "", target_url: str = "",
    head_sha: str = "", why_beats_alternative: str = "", wait_reason: str = "", author_family: str = "",
    reviewer_family: str = "", review_verdict: str = "", loc_changed: int = 0, files_changed: int = 0,
    open_prs: int | None = None, expected_source_sha: str | None = None, now: datetime | str | None = None,
) -> dict:
    repo = normalize_repo(repo)
    primary_action = _text(primary_action, "primary action", required=True)
    alternative_action = _text(alternative_action, "alternative action", required=True)
    if primary_action == alternative_action:
        raise ValueError("The primary action and alternative must differ")
    why_beats_alternative = _text(why_beats_alternative, "rationale")
    wait_reason = _text(wait_reason, "wait reason") or _wait_from_evidence(action_kind, user_evidence, target_evidence)
    artifact_key, head_sha = _text(artifact_key, "artifact key"), _text(head_sha, "head SHA", limit=128)
    action_kind = _text(action_kind, "action kind", required=True)
    target_url = _text(target_url, "target URL")
    if target_url:
        url = urlsplit(target_url)
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            raise ValueError("Target URL must be an HTTPS URL without credentials")
    _validate_review(author_family, reviewer_family, review_verdict)
    user_json, target_json = _evidence_json(user_evidence), _evidence_json(target_evidence)
    now = utc_datetime(now)
    with immediate(conn):
        decision = evaluate_admission(
            conn, repo, action_kind=action_kind, artifact_key=artifact_key, head_sha=head_sha,
            loc_changed=loc_changed, files_changed=files_changed, open_prs=open_prs,
            expected_source_sha=expected_source_sha, now=now, title=primary_action,
        )
        if not decision.allowed:
            wait_reason = wait_reason or decision.wait_reason
        if not (why_beats_alternative or wait_reason):
            raise ValueError("A rationale or wait reason is required")
        snapshot = get_policy_snapshot(conn, repo)
        proposal = {
            "repo_key": repo, "artifact_key": artifact_key, "action_kind": action_kind, "target_url": target_url,
            "head_sha": head_sha, "primary_action": primary_action, "alternative_action": alternative_action,
            "why_beats_alternative": why_beats_alternative, "wait_reason": wait_reason, "user_evidence_json": user_json,
            "target_evidence_json": target_json, "author_family": normalize_model_family(author_family),
            "reviewer_family": normalize_model_family(reviewer_family), "review_verdict": review_verdict,
            "loc_changed": loc_changed, "files_changed": files_changed, "open_prs": open_prs,
            "policy_sha": snapshot.source_sha if snapshot else "",
        }
        if artifact_key:
            previous = conn.execute(
                "SELECT * FROM action_queue WHERE repo_key=? AND artifact_key=? AND action_kind=? "
                "AND status IN ('proposed','deferred') ORDER BY id DESC LIMIT 1", (repo, artifact_key, action_kind),
            ).fetchone()
            if previous and previous["status"] == "proposed" and all(
                previous[key] == value for key, value in proposal.items()
            ):
                return action_from_row(previous)
            conn.execute(
                "UPDATE action_queue SET status='expired', updated_at=? WHERE repo_key=? AND artifact_key=? "
                "AND action_kind=? AND status IN ('proposed','deferred')",
                (now.isoformat(), repo, artifact_key, action_kind),
            )
        proposal.update(status="proposed", created_at=now.isoformat(), updated_at=now.isoformat())
        columns = ", ".join(proposal)
        placeholders = ", ".join("?" for _ in proposal)
        action_id = conn.execute(
            f"INSERT INTO action_queue ({columns}) VALUES ({placeholders})", tuple(proposal.values()),
        ).lastrowid
        return _get_action(conn, action_id)


def decide_action(
    conn: sqlite3.Connection, action_id: int, status: str, *, head_sha: str = "",
    open_prs: int | None = None, now: datetime | str | None = None,
) -> dict:
    _nonnegative(action_id, "action id")
    if status not in {"approved", "rejected", "deferred"}:
        raise ValueError("Decision must be approved, rejected, or deferred")
    now = utc_datetime(now)
    with immediate(conn):
        action = _get_action(conn, action_id)
        if action["status"] not in {"proposed", "deferred", status}:
            raise ValueError("Action has already been decided")
        if status == "approved":
            if not head_sha or head_sha != action["head_sha"]:
                raise ValueError("Supply the unchanged current head SHA to approve")
            if action["wait_reason"]:
                raise ValueError("Resolve the wait reason and propose the action again")
            _validate_review(action["author_family"], action["reviewer_family"], action["review_verdict"])
            result = evaluate_admission(
                conn, action["repo_key"], action_kind=action["action_kind"], artifact_key=action["artifact_key"],
                head_sha=head_sha, loc_changed=action["loc_changed"], files_changed=action["files_changed"],
                open_prs=open_prs, expected_source_sha=action["policy_sha"], now=now, title=action["primary_action"],
            )
            if not result.allowed:
                raise ValueError(result.wait_reason)
        conn.execute("UPDATE action_queue SET status=?, updated_at=? WHERE id=?", (status, now.isoformat(), action_id))
        return _get_action(conn, action_id)


def build_daily_digest(conn: sqlite3.Connection, limit: int = _MAX_DIGEST) -> list[dict]:
    _nonnegative(limit, "digest limit")
    items = []
    for row in conn.execute(
        "SELECT * FROM action_queue WHERE status='proposed' "
        "ORDER BY (action_kind='reply_debt') DESC, (wait_reason='') DESC, (action_kind='publish_lesson') DESC, "
        "id DESC"
    ):
        if len(items) >= min(limit, _MAX_DIGEST):
            break
        action = action_from_row(row)
        _validate_review(action["author_family"], action["reviewer_family"], action["review_verdict"])
        _evidence_json(action["user_evidence"])
        _evidence_json(action["target_evidence"])
        if not (action["primary_action"] and action["alternative_action"]
                and (action["why_beats_alternative"] or action["wait_reason"])):
            raise ValueError("Digest item lacks an action, an alternative, or a reason")
        items.append(action)
    return items
