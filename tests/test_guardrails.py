import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from wavelength import graph
from wavelength.db import SCHEMA_VERSION, connect, get_meta, init_db
from wavelength.guardrails import (
    acquire_lane_lock,
    build_daily_digest,
    decide_action,
    evaluate_admission,
    propose_action,
    record_action_attempt,
    release_lane_lock,
    set_repo_guard_state,
)
from wavelength.model_router import SameFamilyReviewError
from wavelength.policy_pipeline import extract_policy_stage1b

REPO = "example-org/sample-lib"
AT = datetime(2026, 1, 2, tzinfo=timezone.utc)
DOC = "AI contributions are allowed.\nAutonomous PRs are allowed.\nKeep at most 2 open PRs.\n"


@pytest.fixture
def policy(conn):
    return extract_policy_stage1b(conn, REPO, {"CONTRIBUTING.md": DOC}, now=AT, ttl_hours=72)


def admit(conn, **options):
    defaults = {"action_kind": "autonomous_pr", "artifact_key": "pr:1", "head_sha": "abc", "now": AT}
    return evaluate_admission(conn, REPO.upper(), **(defaults | options))


def propose(conn, **options):
    defaults = {
        "action_kind": "autonomous_pr", "artifact_key": "pr:1", "head_sha": "abc", "now": AT, "open_prs": 0,
        "primary_action": "Publish a runnable lesson", "alternative_action": "Bookmark the project",
        "why_beats_alternative": "A runnable lesson lets readers reproduce the result.",
        "user_evidence": {"interest": "saved examples"},
        "target_evidence": {"tool_claim_status": "verified", "example": "passes the smoke test"},
        "author_family": "openai_codex", "reviewer_family": "claude", "review_verdict": "approved",
    }
    return propose_action(conn, REPO, **(defaults | options))


def test_migration_preserves_v1_data_and_modes(tmp_path):
    from wavelength.db import _schema_sql

    path = tmp_path / "wavelength.db"
    with sqlite3.connect(path) as legacy:
        legacy.executescript(_schema_sql().split("CREATE TABLE IF NOT EXISTS repo_policy_snapshots")[0])
        legacy.execute("INSERT INTO schema_meta VALUES ('schema_version','1')")
        legacy.execute("INSERT INTO repo_intel(repo, updated_at) VALUES (?,?)", (REPO, AT.isoformat()))
    legacy.close()
    with connect(path) as upgraded:
        assert get_meta(upgraded, "schema_version") == SCHEMA_VERSION
        assert upgraded.execute("SELECT repo FROM repo_intel").fetchone()[0] == REPO
        for suffix in ("", "-wal", "-shm"):
            assert (path.parent / (path.name + suffix)).stat().st_mode & 0o777 == 0o600
        assert init_db(path) == path
        with pytest.raises(sqlite3.IntegrityError):
            upgraded.execute("INSERT INTO action_attempts VALUES (?, '', 'cold', ?)", (REPO.upper(), AT.isoformat()))
    upgraded.close()


@pytest.mark.parametrize(("change", "code"), [
    ({"head_sha": ""}, "head_sha_missing"),
    ({"loc_changed": 151}, "size_envelope"),
    ({"files_changed": 5}, "size_envelope"),
    ({"open_prs": 2}, "pr_cap"),
    ({"open_prs": None}, "open_prs_unknown"),
    ({"expected_source_sha": "changed"}, "policy_sha_drift"),
    ({"now": AT + timedelta(days=3)}, "policy_stale"),
])
def test_policy_head_and_size_gates(conn, policy, change, code):
    assert admit(conn, **change).decision_code == code


def test_missing_and_banned_policy(conn):
    assert admit(conn).decision_code == "policy_missing"
    extract_policy_stage1b(conn, REPO, {"AI-POLICY.md": "AI-generated contributions are banned."}, now=AT)
    assert admit(conn).decision_code == "ai_banned"


def test_autonomy_requires_explicit_permission(conn):
    extract_policy_stage1b(conn, REPO, {"AI-POLICY.md": "AI contributions are allowed."}, now=AT)
    assert admit(conn).decision_code == "autonomous_pr_disallowed"
    assert admit(conn, action_kind="review").allowed


def test_banned_wording_precedes_draft_defaults(conn):
    extract_policy_stage1b(
        conn, REPO, {"CONTRIBUTING.md": DOC + 'Banned pattern: "automatic footer"\n'}, now=AT,
    )
    assert admit(conn, body="Automatic Footer").decision_code == "banned_pattern"


def test_owed_first_same_repo_and_global(conn, policy):
    assert admit(conn, loc_changed=150, files_changed=4, open_prs=1).allowed
    graph.add_owed(conn, "alice-dev", "https://example.com/threads/1", REPO.upper())
    assert admit(conn).decision_code == "owed_debt"
    assert admit(conn, action_kind="reply_debt").allowed
    with conn:
        conn.execute("UPDATE owed_queue SET repo='example-org/another-lib'")
    assert admit(conn, max_owed_debt=1).allowed
    assert not admit(conn, max_owed_debt=0).allowed


def test_nondestructive_scope_and_timed_guard(conn, policy):
    set_repo_guard_state(conn, REPO, "project_paused", scope_key="pr:1", now=AT)
    assert admit(conn).decision_code == "project_paused"
    assert admit(conn, artifact_key="pr:2").allowed
    set_repo_guard_state(conn, REPO.upper(), "active", scope_key="pr:1", now=AT)
    set_repo_guard_state(conn, REPO, "cooldown", cooldown_until=AT + timedelta(hours=1), now=AT)
    assert admit(conn).decision_code == "cooldown"
    assert admit(conn, now=AT + timedelta(hours=1)).allowed
    set_repo_guard_state(conn, REPO, "hard_stop", now=AT)
    assert not admit(conn, action_kind="reply_debt").allowed


def test_locks_owner_ttl_and_burst(conn, policy):
    assert acquire_lane_lock(conn, REPO.upper(), "pr:1", "worker-a", ttl_seconds=10, now=AT)
    assert not acquire_lane_lock(conn, REPO, "pr:1", "worker-b", now=AT)
    assert not release_lane_lock(conn, REPO, "pr:1", "worker-b")
    assert admit(conn).decision_code == "lane_locked"
    assert admit(conn, lock_owner="worker-a").allowed
    assert admit(conn, artifact_key="pr:2").allowed
    assert acquire_lane_lock(conn, REPO, "pr:1", "worker-b", now=AT + timedelta(seconds=10))
    assert release_lane_lock(conn, REPO, "pr:1", "worker-b")
    assert record_action_attempt(conn, REPO, "pr:1", "reply_debt", now=AT)
    assert admit(conn).allowed
    assert record_action_attempt(conn, REPO, "pr:1", "autonomous_pr", now=AT)
    assert not record_action_attempt(conn, REPO.upper(), "pr:2", "autonomous_pr", now=AT)
    assert admit(conn).decision_code == "repo_burst_24h"
    assert admit(conn, now=AT + timedelta(hours=24)).allowed


def test_attempt_reservation_serializes_workers(db_path):
    def reserve(number):
        conn = connect(db_path)
        try:
            return record_action_attempt(conn, REPO, f"pr:{number}", "review", now=AT)
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(reserve, [1, 2])) == [False, True]


def test_digest_review_and_transitions(conn, policy):
    with pytest.raises(SameFamilyReviewError):
        propose(conn, reviewer_family="gpt-4")
    with pytest.raises(ValueError, match="evidence"):
        propose(conn, target_evidence={})
    for i in range(6):
        propose(conn, artifact_key=f"pr:{i}")
    assert len(build_daily_digest(conn, 20)) == 5
    action = build_daily_digest(conn, 1)[0]
    assert action["user_evidence"] != action["target_evidence"]
    with pytest.raises(ValueError, match="SHA"):
        decide_action(conn, action["id"], "approved", now=AT, head_sha="changed", open_prs=0)
    assert decide_action(conn, action["id"], "deferred", now=AT)["status"] == "deferred"
    assert decide_action(conn, action["id"], "approved", now=AT, head_sha="abc", open_prs=0)["status"] == "approved"
    assert conn.execute("SELECT count(*) FROM action_attempts").fetchone()[0] == 0
    with pytest.raises(ValueError, match="decided"):
        decide_action(conn, action["id"], "rejected", now=AT)
    with conn:
        conn.execute("UPDATE action_queue SET reviewer_family='codex' WHERE status='proposed'")
    with pytest.raises(SameFamilyReviewError):
        build_daily_digest(conn)


def test_approval_checks_current_policy_and_debt(conn, policy):
    action = propose(conn)
    extract_policy_stage1b(conn, REPO, {"CONTRIBUTING.md": DOC + "\nChanged."}, now=AT)
    with pytest.raises(ValueError, match="policy changed"):
        decide_action(conn, action["id"], "approved", now=AT, head_sha="abc", open_prs=0)
    graph.add_owed(conn, "bob-maintainer", "https://example.com/threads/2", REPO)
    assert propose(conn)["wait_reason"] == admit(conn).wait_reason


def test_product_slice_runnable_lesson_and_credits(conn, policy):
    lesson = propose(
        conn, action_kind="publish_lesson", artifact_key="lesson:1",
        user_evidence={
            "lesson_run_status": "passed", "artifact": "examples/temperature.py",
            "contributors": [{"name": "alice-dev", "work": "provided calibration data"}],
            "pending_work": ["document saturation behavior"],
        },
        target_evidence={
            "tool_claim_status": "verified", "tool": "sample-lib",
            "proof_ref": "https://example.com/sample-lib/releases/1",
            "verified_claim": "Reads the documented temperature fixture.",
        },
    )
    propose(conn, primary_action="Suggest a documentation example")
    digest = build_daily_digest(conn)
    assert digest[0]["id"] == lesson["id"]
    assert digest[0]["primary_action"] == "Publish a runnable lesson"
    assert digest[0]["user_evidence"]["contributors"][0]["work"] == "provided calibration data"
    assert digest[0]["user_evidence"]["pending_work"] == ["document saturation behavior"]
    assert digest[0]["target_evidence"]["proof_ref"] == "https://example.com/sample-lib/releases/1"


def test_product_slice_changed_verified_facts_replace_waiting_proposal(conn, policy):
    options = {"action_kind": "publish_lesson", "user_evidence": {"lesson_run_status": "passed"}}
    topical = {"tool_claim_status": "topical", "tool": "sample-lib"}
    candidate = propose(conn, **options, target_evidence=topical)
    assert "Verify the tool claim" in candidate["wait_reason"]
    assert propose(conn, **options, target_evidence=topical)["id"] == candidate["id"]
    verified = topical | {"tool_claim_status": "verified", "proof_ref": "test-run:42"}
    new = propose(conn, **options, target_evidence=verified, primary_action="Publish the tested example")
    assert new["id"] != candidate["id"] and not new["wait_reason"]
    assert build_daily_digest(conn) == [new]
    assert conn.execute("SELECT status FROM action_queue WHERE id=?", (candidate["id"],)).fetchone()[0] == "expired"


@pytest.mark.parametrize(("evidence", "reason"), [
    ({"target_evidence": {"affiliation_status": "stale"}}, "current affiliation"),
    ({"user_evidence": {"prior_unanswered_outreach": True}}, "previous outreach"),
])
def test_product_slice_stale_affiliation_or_unanswered_outreach_waits(conn, policy, evidence, reason):
    action = propose(conn, **evidence)
    assert reason in action["wait_reason"]
    with pytest.raises(ValueError, match="wait reason"):
        decide_action(conn, action["id"], "approved", now=AT, head_sha="abc", open_prs=0)


def test_human_prose_lint_details():
    from wavelength.guardrails import lint_human_prose

    assert lint_human_prose("A plain sentence.") == []
    assert lint_human_prose("A \u2014 B \u2013 leverage; Not verified:") == [
        "em-dash", "en-dash", "leverage", "Not verified:",
    ]
