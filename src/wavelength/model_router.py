"""Public payload boundaries and provider-neutral model routing."""

from __future__ import annotations

import ipaddress
import itertools
import json
import re
import time
from datetime import timedelta
from enum import Enum
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .db import immediate, utc_datetime


class Rung(str, Enum):
    R0_CACHE_SYNC = "R0_CACHE_SYNC"
    R1A_FREE_DISCOVERY = "R1A_FREE_DISCOVERY"
    R1B_POLICY_EXTRACT = "R1B_POLICY_EXTRACT"
    R2_CHEAP_TRIAGE = "R2_CHEAP_TRIAGE"
    R3_CHEAP_REPRO = "R3_CHEAP_REPRO"
    R4_CROSS_FAMILY_VERIFY = "R4_CROSS_FAMILY_VERIFY"
    R5_HUMAN_DIGEST = "R5_HUMAN_DIGEST"


class T0PrivacyBoundaryError(ValueError):
    """A payload is not safe to send to the public lane."""


class SameFamilyReviewError(ValueError):
    """The reviewer cannot independently verify the author."""


_FIELDS = frozenset({
    "repo", "url", "default_branch", "source_path", "source_sha",
    "public_file_snippets", "issue_title", "issue_body_public", "pr_title",
    "labels", "language", "stars",
})
_PRIVATE = re.compile(
    r"/(?:Users|home)/|~/|\bgh[pousr]_|github_pat_|\bsk-|\bAKIA[0-9A-Z]{16}\b|BEGIN .* PRIVATE KEY|"
    r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|(?<!\w)@[A-Za-z0-9][A-Za-z0-9-]*", re.I,
)
_PHONE = re.compile(r"(?<![\w.])(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]?\d{4}(?!\w)")
_IPV4 = re.compile(r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\d.])")


def _nonpublic_ip(text: str) -> bool:
    for candidate in _IPV4.findall(text):
        try:
            if not ipaddress.ip_address(candidate).is_global:
                return True
        except ValueError:
            continue
    return False


def contains_private_data(text: str) -> bool:
    return bool(_PRIVATE.search(text) or _PHONE.search(text) or _nonpublic_ip(text))


def build_t0_payload(payload: dict, privacy_tier: str = "T0") -> dict:
    if privacy_tier != "T0" or not isinstance(payload, dict) or set(payload) - _FIELDS:
        raise T0PrivacyBoundaryError("Only allowlisted public fields may cross the T0 boundary")

    def checked(value, depth=0):
        if isinstance(value, str):
            if contains_private_data(value):
                raise T0PrivacyBoundaryError("Private content in public payload")
        elif isinstance(value, list):
            if depth >= 4:
                raise T0PrivacyBoundaryError("Public payload lists must have bounded nesting")
            return [checked(item, depth + 1) for item in value]
        elif isinstance(value, dict):
            raise T0PrivacyBoundaryError("Nested objects are not allowed")
        elif value is not None and not isinstance(value, (int, float, bool)):
            raise T0PrivacyBoundaryError("Unsupported payload value")
        return value

    return {key: checked(value) for key, value in payload.items()}


def normalize_model_family(model: str) -> str:
    name = model.lower() if isinstance(model, str) else ""
    for family, patterns in (
        ("claude", ("claude", "anthropic")),
        ("openai_codex", ("openai", "codex", "gpt", "o1", "o3", "o4")),
        ("gemini", ("gemini", "google")),
        ("llama_oss", ("llama", "meta")),
        ("qwen", ("qwen",)),
        ("deepseek", ("deepseek",)),
        ("mistral", ("mistral", "mixtral")),
    ):
        if any(re.search(r"(?:^|[/_:.-])" + re.escape(p), name) for p in patterns):
            return family
    return ""


def assert_cross_family_review(author: str, reviewer: str) -> None:
    a, b = normalize_model_family(author), normalize_model_family(reviewer)
    if not a or not b or a == b:
        raise SameFamilyReviewError("Known distinct model families are required")


def classify_failure(exit_code=None, http_status=None, reset_at=None, error_class=None):
    if exit_code == 75 or http_status == 429 or reset_at or error_class == "quota_backoff":
        return "quota_backoff"
    if error_class in {"policy_gate", "forge_acceptance", "infra_auth", "privacy_boundary"}:
        return error_class
    return "infra_auth"


class ModelLaneUnavailable(RuntimeError):
    def __init__(self, error_class):
        super().__init__(f"Model lane unavailable: {error_class}")
        self.error_class = error_class
        self.exit_code = 75 if error_class == "quota_backoff" else 1


class CircuitBreaker:
    def __init__(self, conn, lane_name):
        self.conn, self.lane_name = conn, lane_name

    def is_open(self, now=None):
        row = self.conn.execute(
            "SELECT state, reset_at FROM circuit_breakers WHERE lane_name=?", (self.lane_name,)
        ).fetchone()
        return bool(row and row[0] == "open" and (not row[1] or utc_datetime(now) < utc_datetime(row[1])))

    def error_class(self):
        row = self.conn.execute(
            "SELECT last_error_class FROM circuit_breakers WHERE lane_name=?", (self.lane_name,)
        ).fetchone()
        return row[0] if row and row[0] else "infra_auth"

    def failure(self, error_class, error="", reset_at=None, *, now=None):
        now = utc_datetime(now)
        if error_class == "quota_backoff" and reset_at is None:
            reset_at = now + timedelta(minutes=1)
        reset_at = utc_datetime(reset_at).isoformat() if reset_at is not None else None
        now = now.isoformat()
        with immediate(self.conn):
            self.conn.execute(
                "INSERT INTO circuit_breakers(lane_name, consecutive_failures, state, "
                "last_error_class, last_error, reset_at, updated_at) VALUES (?,1,"
                "CASE WHEN ? IS NULL THEN 'closed' ELSE 'open' END,?,?,?,?) "
                "ON CONFLICT(lane_name) DO UPDATE SET consecutive_failures=consecutive_failures+1, "
                "state=CASE WHEN consecutive_failures+1>=2 OR excluded.reset_at IS NOT NULL "
                "THEN 'open' ELSE state END, last_error_class=excluded.last_error_class, "
                "last_error=excluded.last_error, reset_at=CASE "
                "WHEN circuit_breakers.state='open' AND circuit_breakers.reset_at IS NULL THEN NULL "
                "WHEN circuit_breakers.reset_at>excluded.updated_at AND "
                "(excluded.reset_at IS NULL OR circuit_breakers.reset_at>excluded.reset_at) "
                "THEN circuit_breakers.reset_at ELSE excluded.reset_at END, updated_at=excluded.updated_at",
                (self.lane_name, reset_at, error_class, error, reset_at, now),
            )

    def reset(self, now=None):
        now = utc_datetime(now)
        with immediate(self.conn):
            row = self.conn.execute(
                "SELECT reset_at FROM circuit_breakers WHERE lane_name=?", (self.lane_name,)
            ).fetchone()
            if row and row[0] and now < utc_datetime(row[0]):
                raise ValueError("Backoff has not expired")
            self.conn.execute(
                "UPDATE circuit_breakers SET state='closed', consecutive_failures=0, reset_at=NULL, "
                "last_error_class='', last_error='', updated_at=? WHERE lane_name=?", (now.isoformat(), self.lane_name)
            )

    def success(self):
        now = utc_datetime().isoformat()
        with immediate(self.conn):
            self.conn.execute(
                "UPDATE circuit_breakers SET state='closed', consecutive_failures=0, reset_at=NULL, "
                "last_error_class='', last_error='', updated_at=? WHERE lane_name=? AND "
                "(state='closed' OR (reset_at IS NOT NULL AND reset_at<=?))",
                (now, self.lane_name, now),
            )


class OpenAICompatibleT0Runner:
    def __init__(self, base_url, models, batch_size=5, pace_seconds=0.5, api_key=None, transport=urlopen,
                 breaker=None):
        if isinstance(models, str) or not models or batch_size < 1 or pace_seconds < 0:
            raise ValueError("A model and valid batch settings are required")
        endpoint = urlsplit(base_url)
        if (endpoint.scheme not in {"http", "https"} or not endpoint.hostname or endpoint.username
                or endpoint.password or endpoint.query or endpoint.fragment):
            raise ValueError("A valid model base URL is required")
        if api_key and endpoint.scheme != "https" and endpoint.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("An API key requires HTTPS or a localhost endpoint")
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.models = itertools.cycle(models)
        self.batch_size, self.pace_seconds = batch_size, pace_seconds
        self.api_key, self.transport = api_key, transport
        self.breaker = breaker

    def run(self, items, *, privacy_tier="T0"):
        if privacy_tier != "T0":
            raise T0PrivacyBoundaryError("The public model lane requires T0 data")
        validated = [build_t0_payload(item, privacy_tier) for item in items]
        results = []
        for offset in range(0, len(validated), self.batch_size):
            if self.breaker and self.breaker.is_open():
                raise ModelLaneUnavailable(self.breaker.error_class())
            if offset:
                time.sleep(self.pace_seconds)
            batch = validated[offset:offset + self.batch_size]
            data = json.dumps({
                "model": next(self.models),
                "messages": [
                    {
                        "role": "system",
                        "content": "Use the supplied public fields only. Return a JSON object with a results list "
                                   "containing one result per item in input order.",
                    },
                    {"role": "user", "content": json.dumps(batch)},
                ],
                "response_format": {"type": "json_object"},
            }).encode()
            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = "Bearer " + self.api_key
            try:
                with self.transport(Request(self.url, data=data, headers=headers), timeout=30) as response:
                    outer = json.load(response)
                parsed = json.loads(outer["choices"][0]["message"]["content"])
                if not isinstance(parsed, dict) or not isinstance(parsed.get("results"), list):
                    raise ValueError("Expected a JSON object with a results list")
                if len(parsed["results"]) != len(batch):
                    raise ValueError("Batch result count mismatch")
            except (HTTPError, URLError, OSError, ValueError, KeyError, IndexError, TypeError) as exc:
                error_class = classify_failure(http_status=getattr(exc, "code", None))
                reset_at = None
                if error_class == "quota_backoff" and getattr(exc, "headers", None):
                    retry_after = exc.headers.get("Retry-After", "")
                    if retry_after.isascii() and retry_after.isdigit() and len(retry_after) < 8:
                        reset_at = utc_datetime() + timedelta(seconds=int(retry_after))
                if self.breaker:
                    self.breaker.failure(error_class, type(exc).__name__, reset_at)
                raise ModelLaneUnavailable(error_class) from exc
            if self.breaker:
                self.breaker.success()
            results.extend(parsed["results"])
        return results
