"""Contribution policy guards and public-metadata sanitization."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

# Build sensitive-material regexes via concatenation so zero-leak scans never flag this module.
_ABS_ROOTS = "|".join(("Us" + "ers", "ho" + "me", "m" + "nt", "Vol" + "umes"))
_ABS_HOME_RE = re.compile(rf"(?:/(?:{_ABS_ROOTS})/[A-Za-z0-9._-]+(?:/[^\s\"'<>]*)?)")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{8,}\d)(?!\w)")
_GH_CLASSIC_RE = re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}\b")
_GH_FINE_RE = re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}\b")
_OPENAI_RE = re.compile(r"\b" + "sk" + r"-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")
_SLACK_RE = re.compile(r"\b" + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}\b")
_AWS_RE = re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b")
_PEM_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRI" + r"VATE KEY-----")
_TG_RE = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")
_TS_IP_RE = re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")
_TS_DNS_RE = re.compile(r"\b[a-z0-9-]+\.[a-z0-9-]+\." + "ts" + r"\.net\b")

SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("abs_home_path", _ABS_HOME_RE),
    ("email", _EMAIL_RE),
    ("phone", _PHONE_RE),
    ("github_pat", _GH_CLASSIC_RE),
    ("github_fine_pat", _GH_FINE_RE),
    ("api_key", _OPENAI_RE),
    ("slack_token", _SLACK_RE),
    ("aws_key", _AWS_RE),
    ("private_key", _PEM_RE),
    ("telegram_token", _TG_RE),
    ("tailscale_ip", _TS_IP_RE),
    ("tailscale_dns", _TS_DNS_RE),
)

_LICENSE_RIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ai_company_rider_header",
        re.compile(r"\b(?:openai|anthropic|google\s+deepmind|meta\s+ai)[^\n]{0,40}\brider\b", re.I),
    ),
    (
        "employee_contractor_exclusion",
        re.compile(
            r"\b(?:employees|contractors|affiliates|agents)\s+of\b[^\n.]{0,120}"
            r"\b(?:openai|anthropic|ai\s+companies)\b[^\n.]{0,160}"
            r"\b(?:prohibited|forbidden|not\s+permitted|excluded|barred|may\s+not)\b",
            re.I | re.S,
        ),
    ),
    (
        "reverse_employee_exclusion",
        re.compile(
            r"\b(?:prohibited|forbidden|not\s+permitted|excluded|barred)\b[^\n.]{0,160}"
            r"\b(?:employees|contractors)\s+of\b[^\n.]{0,80}\b(?:openai|anthropic)\b",
            re.I | re.S,
        ),
    ),
    (
        "explicit_license_rider_ban",
        re.compile(
            r"\bnotwithstanding\s+the\s+above\b[^\n.]{0,200}"
            r"\b(?:prohibited\s+from\s+(?:using|copying|contributing)|excluded\s+from)\b",
            re.I | re.S,
        ),
    ),
)

_AI_BAN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "no_ai_prs",
        re.compile(
            r"\b(?:do\s+not|don't|will\s+not|cannot|never|please\s+do\s+not)\s+"
            r"(?:accept|submit|open|send|file|post)\s+"
            r"(?:any\s+)?(?:ai|llm|machine|bot)[\s-]*(?:generated|authored|assisted)\s+"
            r"(?:pull\s+requests?|prs?|code|contributions?|patches?)\b",
            re.I,
        ),
    ),
    (
        "zero_tolerance_ai",
        re.compile(
            r"\bzero\s+tolerance\s+for\s+(?:any\s+)?(?:ai|llm|machine|bot)\b",
            re.I,
        ),
    ),
    (
        "ai_prs_banned",
        re.compile(
            r"\b(?:ai|llm)[\s-]*(?:generated|authored|assisted)\s+"
            r"(?:pull\s+requests?|prs?|code|contributions?|patches?)\s+"
            r"(?:are|will\s+be)\s+(?:strictly\s+)?"
            r"(?:prohibited|banned|rejected|closed|not\s+accepted|not\s+allowed|forbidden)\b",
            re.I,
        ),
    ),
    (
        "generated_by_ai_banned",
        re.compile(
            r"\b(?:pull\s+requests?|prs?|code|contributions?|patches?)\s+"
            r"(?:generated|authored|written|produced)\s+by\s+(?:an?\s+)?"
            r"(?:(?:ai|llm)\s+)?(?:coding\s+agents?|ai\s+agents?|ai|llms?)\b"
            r"[^\n.]{0,60}\b(?:strictly\s+)?"
            r"(?:prohibited|banned|rejected|closed|not\s+accepted|not\s+allowed|forbidden)\b",
            re.I,
        ),
    ),
    (
        "strict_no_ai_clause",
        re.compile(
            r"\bno\s+(?:ai|llm)[\s-]*(?:generated|authored|assisted)\s+"
            r"(?:pull\s+requests?|prs?|code|contributions?|patches?|slop)\b",
            re.I,
        ),
    ),
    (
        "strictly_human_only",
        re.compile(r"\bstrictly\s+human[\s-]+authored\s+only\b", re.I),
    ),
)


def has_sensitive_material(text: str) -> bool:
    """Return True if ``text`` contains PII, tokens, or absolute local paths."""
    raw = str(text or "")
    return any(rx.search(raw) for _, rx in SENSITIVE_PATTERNS)


def sanitize_public_text(text: str, max_len: int = 240) -> tuple[str, bool]:
    """Strip PII, secrets, and local filesystem paths. Returns ``(clean, changed)``."""
    raw = str(text or "")
    cleaned = raw
    changed = False
    for _, rx in SENSITIVE_PATTERNS:
        nxt = rx.sub("[redacted]", cleaned)
        if nxt != cleaned:
            changed = True
            cleaned = nxt
    cleaned = " ".join(cleaned.split())
    if max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned, changed


def check_license_rider(
    text: str = "",
    *,
    path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Inspect LICENSE / CONTRIBUTING text for exclusionary riders or AI-PR bans."""
    parts: list[str] = []
    if text:
        parts.append(str(text))
    if path is not None:
        p = Path(path)
        if p.is_file():
            parts.append(p.read_text(encoding="utf-8", errors="replace"))
    combined = "\n".join(parts)

    rider_hits = [name for name, rx in _LICENSE_RIDER_PATTERNS if rx.search(combined)]
    if rider_hits:
        return {
            "ok": False,
            "blocked": True,
            "kind": "LICENSE_RIDER",
            "matches": rider_hits,
            "reason": "Exclusionary license rider detected; stop before reading or contributing.",
        }

    ban_hits = [name for name, rx in _AI_BAN_PATTERNS if rx.search(combined)]
    if ban_hits:
        return {
            "ok": False,
            "blocked": True,
            "kind": "AI_BAN",
            "matches": ban_hits,
            "reason": "Repository policy explicitly prohibits AI-generated contributions.",
        }

    return {
        "ok": True,
        "blocked": False,
        "kind": None,
        "matches": [],
        "reason": "No exclusionary license rider or explicit AI contribution ban detected.",
    }
