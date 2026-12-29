from datetime import datetime, timedelta, timezone

import pytest

from wavelength.guardrails import evaluate_admission
from wavelength.policy_pipeline import (
    extract_policy_stage1b,
    get_policy_snapshot,
    is_policy_fresh,
    record_stage1a_discovery,
)

REPO = "example-org/sample-lib"
AT = datetime(2026, 1, 2, tzinfo=timezone.utc)


def test_discovery_is_not_authority(conn):
    snapshot = record_stage1a_discovery(conn, REPO.upper(), "CONTRIBUTING.md", "abcd", now=AT)
    assert snapshot == get_policy_snapshot(conn, REPO)
    assert snapshot.ai_allowed == "unknown"
    assert not is_policy_fresh(snapshot, AT)
    decision = evaluate_admission(conn, REPO, action_kind="autonomous_pr", head_sha="abc", now=AT)
    assert decision.decision_code == "policy_unverified"


def test_full_text_audit_evidence_and_drift(conn):
    documents = {
        "CONTRIBUTING.md": (
            "# Contributing\nKeep at most 2 open pull requests.\n"
            "Open an issue before submitting a PR.\nSign the CLA.\n\nLong unrelated paragraph stays transient.\n"
        ),
        "AGENTS.md": "AI-generated contributions are prohibited.\nHuman-written prose is required.\n",
        ".github/AI-POLICY.md": "Autonomous PRs are not allowed.\nDisclose use of AI in the PR body.\n",
        ".github/PULL_REQUEST_TEMPLATE/change.md": 'Banned pattern: "automated footer"\n',
    }
    snapshot = extract_policy_stage1b(conn, REPO.upper(), documents, now=AT, ttl_hours=2)
    assert snapshot == get_policy_snapshot(conn, REPO)
    assert snapshot.stage == "stage1b_verified"
    assert snapshot.ai_allowed == snapshot.autonomous_pr_allowed == "no"
    assert snapshot.evidence["ai_allowed"] == [
        {"source": "AGENTS.md", "line": 1, "snippet": "AI-generated contributions are prohibited."}
    ]
    assert snapshot.disclosure_required == snapshot.issue_first == snapshot.human_prose_required == "yes"
    assert snapshot.cla_or_dco == "cla"
    assert snapshot.pr_cap == 2
    assert snapshot.banned_patterns == ("automated footer",)
    assert is_policy_fresh(snapshot, AT, snapshot.source_sha)
    assert not is_policy_fresh(snapshot, AT - timedelta(seconds=1))
    assert not is_policy_fresh(snapshot, AT + timedelta(hours=2))
    assert not is_policy_fresh(snapshot, AT, "previous")
    dump = "\n".join(conn.iterdump())
    assert "Long unrelated paragraph" not in dump
    reversed_docs = dict(reversed(tuple(documents.items())))
    assert extract_policy_stage1b(conn, REPO, reversed_docs, now=AT).source_sha == snapshot.source_sha
    documents["CONTRIBUTING.md"] += "\nAn extra line\n"
    assert extract_policy_stage1b(conn, REPO, documents, now=AT).source_sha != snapshot.source_sha


@pytest.mark.parametrize("claim", ["AI generated code is banned.", "We welcome contributors."])
def test_unbacked_ai_ban_is_ignored(conn, claim):
    def extractor(payload):
        assert "public_file_snippets" in payload
        return {"ai_allowed": {"value": "no", "source": "AGENTS.md", "line": 1, "snippet": claim}}

    snapshot = extract_policy_stage1b(conn, REPO, {"AGENTS.md": "We welcome contributors."}, llm_callback=extractor)
    assert snapshot.ai_allowed == "unknown"
    assert "ai_allowed" not in snapshot.evidence


def test_examples_and_conflicting_policy_are_not_categorical_bans(conn):
    snapshot = extract_policy_stage1b(conn, REPO, {"AI-POLICY.md": (
        '~~~text\nAI contributions are prohibited.\n~~~\n'
        '<!--\nAI contributions are prohibited.\n-->\n'
        '> AI contributions are prohibited.\n'
        'AI contributions are allowed.\nAI contributions are prohibited.\n'
    )})
    assert snapshot.ai_allowed == "unknown"
    assert {quote["line"] for quote in snapshot.evidence["ai_allowed"]} == {8, 9}


def test_restriction_has_evidence_and_private_citation_is_discarded(conn):
    snapshot = extract_policy_stage1b(conn, REPO, {
        "AI-POLICY.md": "AI tools are permitted only for tests.\nAI tools are limited to " + "sk-" + "example.\n",
    })
    assert snapshot.ai_allowed == "restricted"
    assert [row["line"] for row in snapshot.evidence["ai_allowed"]] == [1]


def test_callback_can_cite_a_standalone_sentence_in_a_longer_line(conn):
    snippet = "AI contributions are prohibited."
    document = f"Please read the requirements. {snippet}"

    def cite(payload):
        assert payload["repo"] == REPO
        return {"ai_allowed": {"value": "no", "source": "AGENTS.md", "line": 1, "snippet": snippet}}

    snapshot = extract_policy_stage1b(conn, REPO, {"AGENTS.md": document}, llm_callback=cite)
    assert snapshot.ai_allowed == "no"
    assert snapshot.evidence["ai_allowed"] == [{"source": "AGENTS.md", "line": 1, "snippet": snippet}]


def test_discovery_preserves_fresh_verified_policy(conn):
    verified = extract_policy_stage1b(conn, REPO, {"AGENTS.md": "AI contributions are allowed."}, now=AT)
    assert record_stage1a_discovery(conn, REPO, "AGENTS.md", "new", now=AT) == verified
    assert get_policy_snapshot(conn, REPO) == verified
