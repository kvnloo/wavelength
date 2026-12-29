"""Extract and store policy facts with bounded, source-backed evidence."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

from .db import immediate, utc_datetime
from .model_router import T0PrivacyBoundaryError, build_t0_payload

_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+", re.ASCII)
_SOURCE = re.compile(
    r"(?:(?:\.github|docs)/)?(?:CONTRIBUTING|AGENTS|AI-POLICY|PULL_REQUEST_TEMPLATE)\.md"
    r"|(?:(?:\.github|docs)/)?PULL_REQUEST_TEMPLATE/[a-z0-9_.-]+\.md",
    re.I | re.ASCII,
)
_AI = r"(?:ai(?:[- ](?:generated|assisted))?(?: contributions| code| content| pull requests| prs)?|"
_AI += r"(?:the )?use of ai|ai tools|llm[- ]generated (?:code|content|contributions))"
_CAP = re.compile(
    r"(?:at most|no more than|max(?:imum)?(?: of)?|limit(?:ed)? to)\s+(\d+)\s+open\s+(?:prs|pull requests)\b",
)
_RULES = {
    "ai_allowed": {
        "no": rf"^(?:no|we do not accept|do not use|never use)\s+{_AI}$"
              rf"|^{_AI}\s+(?:is|are)\s+(?:not accepted|not allowed|prohibited|forbidden|banned)$",
        "restricted": rf"^{_AI}\s+(?:is|are)\s+(?:only allowed|allowed only|permitted only)\b"
                      rf"|^{_AI}\s+(?:is|are)\s+(?:restricted|limited) to\b",
        "yes": rf"^{_AI}\s+(?:is|are)\s+(?:allowed|permitted|welcome)$|^we accept {_AI}$",
    },
    "autonomous_pr_allowed": {
        "no": r"^(?:no|do not (?:open|submit)|we do not accept) autonomous (?:prs|pull requests)$"
              r"|^autonomous (?:prs|pull requests) are (?:not allowed|prohibited|forbidden)$",
        "yes": r"^autonomous (?:prs|pull requests) are (?:allowed|permitted)$",
    },
    "disclosure_required": {
        "yes": r"^(?:you must |please )?disclose (?:any )?(?:the )?(?:use of ai|ai (?:use|assistance))\b"
               r"|^ai disclosure is required$",
        "no": r"^ai disclosure is (?:optional|not required)$",
    },
    "issue_first": {
        "yes": r"^(?:you must |please )?(?:open|file) an issue before (?:opening|submitting) a (?:pr|pull request)$"
               r"|^an issue is required before (?:opening|submitting) a (?:pr|pull request)$",
        "no": r"^an issue is not required before (?:opening|submitting) a (?:pr|pull request)$",
    },
    "human_prose_required": {
        "yes": r"^(?:all )?(?:pr |pull request )?(?:prose|descriptions) must be (?:human[- ]written|written by humans)$"
               r"|^human[- ]written prose is required$",
        "no": r"^human[- ]written prose is (?:optional|not required)$",
    },
}
_CLA = {
    "either": r"\b(?:a )?cla or (?:a )?dco\b",
    "both": r"\b(?:a )?cla and (?:a )?dco\b",
    "cla": r"^(?:you must |please )?sign (?:the|a) cla$|^(?:a )?cla is required$",
    "dco": r"^(?:a )?dco is required$|^sign off (?:every|all) commits$",
    "none": r"^neither (?:a )?cla nor (?:a )?dco is required$",
}


@dataclass(frozen=True)
class RepoPolicySnapshot:
    repo_key: str
    stage: str
    source_path: str
    source_sha: str
    fetched_at: str
    verified_at: str | None = None
    ttl_hours: float = 24
    ai_allowed: str = "unknown"
    autonomous_pr_allowed: str = "unknown"
    disclosure_required: str = "unknown"
    cla_or_dco: str = "unknown"
    issue_first: str = "unknown"
    human_prose_required: str = "unknown"
    pr_cap: int | None = None
    banned_patterns: tuple[str, ...] = ()
    evidence: dict[str, list[dict]] = field(default_factory=dict)


def normalize_repo(repo: str) -> str:
    if not isinstance(repo, str) or not _REPO.fullmatch(repo.strip()) or repo.strip().endswith(("/.", "/..")):
        raise ValueError("Repository must be in owner/name form")
    return repo.strip().lower()


def _source_path(path: str) -> str:
    if not isinstance(path, str) or not _SOURCE.fullmatch(path):
        raise ValueError("Expected a repository-relative contribution policy or pull request template path")
    return path


def _ttl(value: float) -> float:
    if type(value) not in (int, float) or not 0 < value <= 24 * 365:
        raise ValueError("Policy TTL must be positive and at most one year")
    return value


def _store(conn: sqlite3.Connection, snapshot: RepoPolicySnapshot) -> RepoPolicySnapshot:
    values = asdict(snapshot)
    for name in ("banned_patterns", "evidence"):
        values[name + "_json"] = json.dumps(values.pop(name))
    fields = ", ".join(values)
    placeholders = ", ".join("?" for _ in values)
    updates = ", ".join(f"{name}=excluded.{name}" for name in values if name != "repo_key")
    with conn:
        conn.execute(
            f"INSERT INTO repo_policy_snapshots ({fields}) VALUES ({placeholders}) "
            f"ON CONFLICT(repo_key) DO UPDATE SET {updates}", tuple(values.values()),
        )
    return snapshot


def record_stage1a_discovery(
    conn: sqlite3.Connection, repo: str, source_path: str, source_sha: str,
    *, now: datetime | str | None = None, ttl_hours: float = 24,
) -> RepoPolicySnapshot:
    repo = normalize_repo(repo)
    source_path = _source_path(source_path)
    if not isinstance(source_sha, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", source_sha):
        raise ValueError("A source revision is required")
    build_t0_payload({"repo": repo, "source_path": source_path, "source_sha": source_sha})
    candidate = RepoPolicySnapshot(
        repo, "stage1a_unverified", source_path, source_sha, utc_datetime(now).isoformat(), ttl_hours=_ttl(ttl_hours),
    )
    with immediate(conn):
        existing = get_policy_snapshot(conn, repo)
        if is_policy_fresh(existing, now):
            return existing
        return _store(conn, candidate)


def snapshot_from_row(row: sqlite3.Row) -> RepoPolicySnapshot:
    data = dict(row)
    data["banned_patterns"] = tuple(json.loads(data.pop("banned_patterns_json")))
    data["evidence"] = json.loads(data.pop("evidence_json"))
    return RepoPolicySnapshot(**data)


def get_policy_snapshot(conn: sqlite3.Connection, repo: str) -> RepoPolicySnapshot | None:
    row = conn.execute(
        "SELECT * FROM repo_policy_snapshots WHERE repo_key=?", (normalize_repo(repo),)
    ).fetchone()
    return snapshot_from_row(row) if row is not None else None


def is_policy_fresh(
    snapshot: RepoPolicySnapshot | None, now: datetime | str | None = None, expected_sha: str | None = None,
) -> bool:
    if (snapshot is None or snapshot.stage != "stage1b_verified" or not snapshot.verified_at
            or not snapshot.source_sha or (expected_sha is not None and snapshot.source_sha != expected_sha)):
        return False
    fetched = utc_datetime(snapshot.fetched_at)
    verified = utc_datetime(snapshot.verified_at)
    return fetched <= verified <= utc_datetime(now) < fetched + timedelta(hours=snapshot.ttl_hours)


def _facts(line: str) -> dict:
    line = line.strip(" -*>\t").removeprefix("[ ] ").strip()
    normalized = " ".join(line.lower().replace("**", "").rstrip(".;").split())
    facts = {}
    for name, rules in _RULES.items():
        for value, pattern in rules.items():
            if re.search(pattern, normalized):
                facts[name] = value
                break
    for value, pattern in _CLA.items():
        if re.search(pattern, normalized) and (value in {"cla", "dco", "none"} or re.search(
            r"^(?:you must |please )?sign\b|\bis required$", normalized
        )):
            facts["cla_or_dco"] = value
            break
    cap = _CAP.search(normalized)
    if cap and len(cap[1]) <= 6:
        facts["pr_cap"] = int(cap[1])
    ban = re.fullmatch(
        r'(?:do not include|disallowed phrases?:?|banned pattern:)\s+["\x60]([^"\x60]+)["\x60]', line, re.I,
    )
    if ban:
        facts["banned_patterns"] = ban[1].strip()
    return facts


def _policy_lines(text: str):
    """Skip fenced examples, HTML comments and Markdown quotations."""
    fence = None
    in_comment = False
    for number, raw in enumerate(text.splitlines(), 1):
        if "<!--" in raw or in_comment:
            in_comment = "-->" not in raw[raw.find("<!--") if "<!--" in raw else 0:]
            continue
        line = raw.strip()
        marker = re.match(r"^(\x60{3,}|~{3,})", line)
        if marker:
            if fence is None:
                fence = marker[1]
            elif marker[1].startswith(fence) and line == marker[1]:
                fence = None
            continue
        if fence is None and not line.startswith((">", "#")):
            yield number, line


def _evidence(source: str, line: int, snippet: str) -> dict | None:
    if not snippet or len(snippet) > 280:
        return None
    try:
        build_t0_payload({"source_path": source, "public_file_snippets": [snippet]})
    except T0PrivacyBoundaryError:
        return None
    return {"source": source, "line": line, "snippet": snippet}


def extract_policy_stage1b(
    conn: sqlite3.Connection, repo: str, documents: Mapping[str, str], *,
    now: datetime | str | None = None, ttl_hours: float = 24,
    llm_callback: Callable[[dict], Mapping] | None = None,
) -> RepoPolicySnapshot:
    """Parse full texts locally. An optional model may suggest cited facts for validation."""
    repo = normalize_repo(repo)
    if not isinstance(documents, Mapping) or not documents:
        raise ValueError("At least one full policy document is required")
    checked = {}
    for source, document in documents.items():
        path = _source_path(source)
        if not isinstance(document, str):
            raise ValueError("Policy documents must be text")
        checked[path] = document
    if not any(document.strip() for document in checked.values()):
        raise ValueError("At least one policy document must contain text")
    checked = dict(sorted(checked.items()))
    paths = list(checked)
    source_sha = hashlib.sha256(json.dumps(checked, ensure_ascii=True).encode()).hexdigest()
    timestamp = utc_datetime(now).isoformat()
    candidates: dict[str, dict] = {}
    lines = {}

    def record(name, value, citation):
        if citation and value != "":
            citations = candidates.setdefault(name, {}).setdefault(value, [])
            if citation not in citations and len(citations) < 5:
                citations.append(citation)

    for source, document in checked.items():
        lines[source] = dict(_policy_lines(document))
        for number, snippet in lines[source].items():
            facts = _facts(snippet)
            if facts:
                citation = _evidence(source, number, snippet)
                for name, value in facts.items():
                    record(name, value, citation)
    if llm_callback:
        policy_terms = re.compile(
            r"\b(?:ai|llm|autonomous|cla|dco|issue|pr|pull request|prose|banned|disclose|disclosure)\b", re.I,
        )
        snippets = [
            f"{source}:{number}: {snippet}"
            for source in paths for number, snippet in lines[source].items()
            if policy_terms.search(snippet) and _evidence(source, number, snippet)
        ][:100]
        suggestions = llm_callback(build_t0_payload({
            "repo": repo, "source_path": paths[0], "source_sha": source_sha, "public_file_snippets": snippets,
        }))
        if not isinstance(suggestions, Mapping):
            raise ValueError("Policy extractor must return a mapping")
        # The callback selects evidence. The local parser validates the quoted assertion.
        for name, suggestion in suggestions.items():
            if not isinstance(suggestion, dict):
                continue
            source, number = suggestion.get("source"), suggestion.get("line")
            if not isinstance(source, str) or type(number) is not int:
                continue
            line = lines.get(source, {}).get(number, "")
            snippet = suggestion.get("snippet")
            if snippet and snippet in [line, *re.split(r"(?<=[.!?])\s+", line)]:
                value = _facts(snippet).get(name)
                if value is not None and value == suggestion.get("value"):
                    record(name, value, _evidence(source, number, snippet))

    facts, evidence = {}, {}
    for name, values in candidates.items():
        if name == "banned_patterns":
            facts[name] = tuple(sorted(values))
            evidence[name] = [quote for quotes in values.values() for quote in quotes]
        elif len(values) == 1:
            facts[name], evidence[name] = next(iter(values.items()))
        else:
            evidence[name] = [quote for quotes in values.values() for quote in quotes]
    return _store(conn, RepoPolicySnapshot(
        repo, "stage1b_verified", paths[0], source_sha, timestamp, timestamp, _ttl(ttl_hours),
        evidence=evidence, **facts,
    ))
