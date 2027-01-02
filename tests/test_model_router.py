import io
import json
from urllib.error import HTTPError

import pytest

from wavelength.model_router import (
    CircuitBreaker,
    ModelLaneUnavailable,
    OpenAICompatibleT0Runner,
    SameFamilyReviewError,
    T0PrivacyBoundaryError,
    assert_cross_family_review,
    build_t0_payload,
    classify_failure,
)


def test_public_payload():
    assert build_t0_payload({"repo": "example-org/sample-lib"}) == {"repo": "example-org/sample-lib"}


@pytest.mark.parametrize("payload", [
    {"private": "value"},
    {"issue_title": "contact " + "name" + "@" + "example.com"},
    {"issue_body_public": "/" + "Users" + "/example-user/file"},
    {"labels": ["ghp_" + "secret"]},
    {"labels": [{"unknown": "value"}]},
    {"issue_body_public": "Ask " + "@" + "alice-dev"},
    {"issue_body_public": "Node " + ".".join(["192", "168", "42", "10"])},
])
def test_payload_rejects_private_values(payload):
    with pytest.raises(T0PrivacyBoundaryError):
        build_t0_payload(payload)


def test_tier_and_family_boundaries():
    with pytest.raises(T0PrivacyBoundaryError):
        build_t0_payload({}, "T1")
    for author, reviewer in [("claude", "claude"), ("gpt", "codex"), ("", "gemini")]:
        with pytest.raises(SameFamilyReviewError):
            assert_cross_family_review(author, reviewer)
    assert_cross_family_review("codex", "claude")
    assert_cross_family_review("gemini", "codex")


def test_quota_distinct_from_auth():
    assert classify_failure(exit_code=75) == "quota_backoff"
    assert classify_failure(http_status=429) == "quota_backoff"
    assert classify_failure(error_class="forge_acceptance") == "forge_acceptance"


def test_circuit_breaker_opens_on_two_failures_and_persists(conn, db_path):
    from wavelength.db import connect

    breaker = CircuitBreaker(conn, "public")
    breaker.failure("infra_auth")
    assert not breaker.is_open()
    breaker.failure("infra_auth")
    other = connect(db_path)
    try:
        assert CircuitBreaker(other, "public").is_open()
        assert not CircuitBreaker(other, "other").is_open()
    finally:
        other.close()
    breaker.reset()
    assert not breaker.is_open()


def test_runner_batches_rotates_and_checks_all_inputs_first(conn):
    requests = []

    def transport(request, *, timeout):
        assert request.full_url == "https://models.example.com/v1/chat/completions"
        assert timeout == 30
        sent = json.loads(request.data)
        requests.append(sent["model"])
        batch = json.loads(sent["messages"][1]["content"])
        content = json.dumps({"results": [item["repo"] for item in batch]})
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": content}}]}).encode())

    breaker = CircuitBreaker(conn, "public")
    breaker.failure("infra_auth")
    runner = OpenAICompatibleT0Runner(
        "https://models.example.com/v1", ["first", "second"], batch_size=2, pace_seconds=0,
        transport=transport, breaker=breaker,
    )
    items = [{"repo": f"example-org/sample-lib-{i}"} for i in range(3)]
    with pytest.raises(T0PrivacyBoundaryError):
        runner.run([*items, {"private": "x"}])
    with pytest.raises(T0PrivacyBoundaryError):
        runner.run(items, privacy_tier="T1")
    assert requests == []
    assert runner.run(items) == [item["repo"] for item in items]
    assert requests == ["first", "second"]
    assert conn.execute("SELECT consecutive_failures FROM circuit_breakers").fetchone()[0] == 0


def test_quota_backoff_skips_transport_until_reset(conn):
    from datetime import timedelta

    from wavelength.db import utc_datetime

    requests = []

    def transport(request, *, timeout):
        requests.append(request.full_url)
        raise HTTPError(request.full_url, 429, "Too Many Requests", {"Retry-After": "120"}, None)

    breaker = CircuitBreaker(conn, "public")
    runner = OpenAICompatibleT0Runner("https://models.example.com/v1", ["model"], transport=transport, breaker=breaker)
    for _ in range(2):
        with pytest.raises(ModelLaneUnavailable) as error:
            runner.run([{"repo": "example-org/sample-lib"}])
        assert error.value.exit_code == 75
        assert error.value.error_class == "quota_backoff"
    assert len(requests) == 1
    with pytest.raises(ValueError, match="not expired"):
        breaker.reset()
    later = utc_datetime() + timedelta(minutes=3)
    assert not breaker.is_open(later)
    breaker.reset(later)
    assert not breaker.is_open(later)


def test_runner_stops_sending_after_two_auth_failures(conn):
    requests = []

    def transport(request, *, timeout):
        requests.append(request.full_url)
        raise HTTPError(request.full_url, 401, "Unauthorized", {}, None)

    runner = OpenAICompatibleT0Runner(
        "https://models.example.com/v1", ["model"], transport=transport, breaker=CircuitBreaker(conn, "public"),
    )
    for _ in range(3):
        with pytest.raises(ModelLaneUnavailable) as error:
            runner.run([{"repo": "example-org/sample-lib"}])
        assert error.value.error_class == "infra_auth"
    assert len(requests) == 2


def test_phone_is_rejected_from_public_payload():
    from wavelength.model_router import T0PrivacyBoundaryError, build_t0_payload

    with pytest.raises(T0PrivacyBoundaryError):
        build_t0_payload({"issue_body_public": "+1 555 123 4567"})
