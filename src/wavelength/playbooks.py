"""Per-repo contribution playbooks: parse CONTRIBUTING and PR templates, preflight your PR."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from .db import get_meta, set_meta, utcnow
from .policy import check_license_rider, check_repo_policy, policy_tier_block, sanitize_public_text

_CAP = re.compile(
    r"(?:no more than|at most|maximum(?: of)?|max(?:imum)?|limit(?:ed)? to|up to)\s+(\d+)\s+"
    r"(?:\w+\s+)?(?:open\s+)?(?:pull requests|prs|pull-requests)", re.I)
_BAN = re.compile(
    r"(?:do not|don't|please do not|we do not|we don't|never|no)\s+"
    r"(?:submit|open|send|accept|use|create|file|post)?\s*([^.;\n]{4,80})", re.I)
_RULE = re.compile(r"\b(must|should|required|please|always|make sure|ensure)\b", re.I)
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
_REVIEWER = re.compile(r"(?<![\w.+-])@([A-Za-z0-9][A-Za-z0-9-]{0,38})")
_SKIP_SECTIONS = {"description", "summary", "what", "why", "changes"}
_CONTRIBUTING_PATHS = ("CONTRIBUTING.md", ".github/CONTRIBUTING.md", "docs/CONTRIBUTING.md")
_AI_POLICY_PATHS = ("AI_POLICY.md", "docs/dev/AI_Policy.md")
_AGENT_DOC_PATHS = ("AGENTS.md", "CLAUDE.md")
# Agent docs are mostly code style; only lines about AI or contributions belong in a playbook.
_AGENT_DOC_LINE = re.compile(
    r"\b(?:AI|LLMs?|agents?|copilot|claude|chatgpt|generative|pull[- ]requests?|PRs?|contribut\w*|"
    r"disclos\w*|co-authored-by)\b", re.I)
# The blocks ``learn_playbook`` can detect itself, so a fresh read may replace them.
POLICY_BANS = ("AI_BAN", "LICENSE_RIDER")
# Marks a repo GitHub reported as private; its playbook is never exported.
PRIVATE_REPO_KEY = "private_repo:"


def _clean(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip(" -*>\t")).strip()


def public_texts(items: list[Any]) -> list[str]:
    """Strings with emails, local paths and secrets redacted."""
    return [clean for x in items if isinstance(x, str) and (clean := sanitize_public_text(x, max_len=0)[0])]


def public_value(value: Any) -> Any:
    """``value`` with every string inside it redacted."""
    if isinstance(value, str):
        return sanitize_public_text(value, max_len=0)[0]
    if isinstance(value, list):
        return [public_value(x) for x in value]
    if isinstance(value, dict):
        return {k: public_value(v) for k, v in value.items()}
    return value


def parse_contributing(text: str) -> dict[str, Any]:
    """Extract rules, bans, an open-PR cap and mentioned reviewers from CONTRIBUTING text."""
    rules, bans = [], []
    cap = None
    m = _CAP.search(text)
    if m:
        cap = int(m.group(1))
    for raw in text.splitlines():
        line = _clean(raw)
        if not line or line.startswith("#") or len(line) > 300:
            continue
        # Redact before matching: a ban phrase stops at "." and would keep half an email address.
        line = sanitize_public_text(line, max_len=0)[0]
        ban = _BAN.match(line) or (_BAN.search(line) if line.lower().startswith(("we ", "please ")) else None)
        if ban:
            phrase = ban.group(1).strip(" .,:").lower()
            if phrase and phrase not in bans:
                bans.append(phrase)
        elif _RULE.search(line) and line not in rules:
            rules.append(line)
    reviewers = list(dict.fromkeys(_REVIEWER.findall(text)))
    return {"max_open_prs": cap, "rules": rules[:25], "bans": bans[:15], "reviewers": reviewers[:10]}


def parse_pr_template(text: str) -> list[str]:
    """Return the section headings a PR body is expected to contain."""
    sections = []
    for line in text.splitlines():
        m = _HEADING.match(line)
        if m:
            title = re.sub(r"[*_`]", "", m.group(1)).strip()
            if title and title.lower() not in sections:
                sections.append(title)
    return sections


def _json_list(raw: str | None) -> list[Any]:
    try:
        parsed = json.loads(raw or "[]")
    except ValueError:
        return []
    return parsed if isinstance(parsed, list) else []


def store_playbook(conn: sqlite3.Connection, repo: str, max_open_prs: int | None = None,
                   default_branch: str = "main", rules: list[str] | None = None,
                   bans: list[str] | None = None, reviewers: list[str] | None = None,
                   sections: list[str] | None = None, source_url: str = "") -> None:
    """Replace the playbook for ``repo`` in every casing. Blocks a fresh read cannot detect are kept."""
    repo = repo.strip()
    with conn:
        prior = _variants(conn, repo)
        audited = [b for r in prior for b in policy_bans(r["bans_json"]) if b not in POLICY_BANS]
        bans = list(dict.fromkeys([*audited, *public_texts(bans or [])]))
        conn.execute("DELETE FROM repo_playbooks WHERE LOWER(repo)=LOWER(?)", (repo,))
        _insert(conn, {
            "repo": canonical_repo(conn, prior[0]["repo"] if prior else repo), "max_open_prs": max_open_prs,
            "default_branch": default_branch or "main", "rules_json": json.dumps(public_texts(rules or [])),
            "bans_json": json.dumps(bans), "reviewers_json": json.dumps(public_texts(reviewers or [])),
            "sections_json": json.dumps(public_texts(sections or [])), "source_url": source_url,
            "updated_at": utcnow()})


def policy_bans(bans_json: str | None) -> list[str]:
    """The structured block markers inside a stored ``bans_json``, of every blocking tier."""
    return [b for b in _json_list(bans_json) if isinstance(b, str) and policy_tier_block(b)]


def canonical_repo(conn: sqlite3.Connection, repo: str) -> str:
    """The casing ``repo_intel`` uses for ``repo``, else ``repo`` unchanged."""
    row = conn.execute("SELECT repo FROM repo_intel WHERE LOWER(repo)=LOWER(?) ORDER BY updated_at DESC, repo LIMIT 1",
                       (repo,)).fetchone()
    return row[0] if row else repo


def _variants(conn: sqlite3.Connection, repo: str) -> list[dict[str, Any]]:
    """Stored rows for ``repo`` in any casing, newest first."""
    return [dict(r) for r in conn.execute(
        "SELECT * FROM repo_playbooks WHERE LOWER(repo)=LOWER(?) ORDER BY updated_at DESC, repo", (repo,))]


def _merge_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Fold case variants, newest first: rules and bans are unioned, other empty fields come from older rows."""
    merged = dict(rows[0])
    for older in rows[1:]:
        for col, value in older.items():
            if merged[col] in (None, "", "[]"):
                merged[col] = value
    for col in ("rules_json", "bans_json"):
        items = [x for r in rows for x in _json_list(r[col]) if isinstance(x, str)]
        if col == "bans_json":
            items.sort(key=lambda b: policy_tier_block(b) is None)  # stable: blocks first
        merged[col] = json.dumps(list(dict.fromkeys(items)))
    return merged


def _insert(conn: sqlite3.Connection, row: dict[str, Any]) -> None:
    conn.execute(f"INSERT INTO repo_playbooks({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                 list(row.values()))


def normalize_repo_case(conn: sqlite3.Connection, repo: str | None = None, casing: str = "") -> int:
    """Keep one ``repo_playbooks`` row per repo, merging case variants. The caller owns the transaction.

    The row takes ``casing`` if given, else the ``repo_intel`` casing, else the newest row's.
    """
    if repo is None:
        names = {r[0].lower(): r[0] for r in conn.execute("SELECT repo FROM repo_playbooks ORDER BY repo")}
    else:
        names = {repo.lower(): repo}
    changed = 0
    for key in names:
        rows = _variants(conn, key)
        if not rows:
            continue
        name = casing or canonical_repo(conn, rows[0]["repo"])
        if len(rows) == 1 and rows[0]["repo"] == name:
            continue
        merged = dict(_merge_rows(rows), repo=name)
        conn.execute("DELETE FROM repo_playbooks WHERE LOWER(repo)=?", (key,))
        _insert(conn, merged)
        changed += 1
    return changed


def _playbook_row(conn: sqlite3.Connection, repo: str) -> dict[str, Any] | None:
    rows = _variants(conn, repo.strip())
    return _merge_rows(rows) if rows else None


def get_playbook(conn: sqlite3.Connection, repo: str) -> dict[str, Any]:
    row = _playbook_row(conn, repo)
    if row is None:
        return {"found": False, "repo": repo, "max_open_prs": None, "default_branch": "main",
                "rules": [], "bans": [], "reviewers": [], "updated_at": ""}
    return {"found": True, "repo": row["repo"], "max_open_prs": row["max_open_prs"],
            "default_branch": row["default_branch"], "rules": json.loads(row["rules_json"]),
            "bans": json.loads(row["bans_json"]), "reviewers": json.loads(row["reviewers_json"]),
            "updated_at": row["updated_at"]}


def learn_playbook(conn: sqlite3.Connection, client: Any, repo: str) -> dict[str, Any]:
    """Fetch CONTRIBUTING, AI-policy, agent docs and the PR template, then store the parsed playbook."""
    info = client.get_json(f"/repos/{repo}") or {}
    branch = info.get("default_branch", "main")

    def fetch(path: str) -> str:
        return client.get_text(f"/repos/{repo}/contents/{path}")

    def first(paths: tuple[str, ...]) -> tuple[str, str]:
        return next(((path, text) for path in paths if (text := fetch(path))), ("", ""))

    contributing_path, contributing = first(_CONTRIBUTING_PATHS)
    _, template = first((".github/PULL_REQUEST_TEMPLATE.md", "PULL_REQUEST_TEMPLATE.md",
                         "docs/PULL_REQUEST_TEMPLATE.md"))
    ai_docs = [(path, text) for path in _AI_POLICY_PATHS if (text := fetch(path))]
    agent_docs = [(path, text) for path in _AGENT_DOC_PATHS if (text := fetch(path))]

    # AI policy first: it is the most specific, and rules and bans are capped.
    base = parse_contributing(contributing)
    parsed = [parse_contributing(text) for _, text in ai_docs] + [base]
    parsed += [parse_contributing("\n".join(x for x in text.splitlines() if _AGENT_DOC_LINE.search(x)))
               for _, text in agent_docs]
    # Only the AI and agent docs are classified. CONTRIBUTING files that restrict some models, or
    # welcome AI pull requests, read as outright bans to the classifier.
    blocks = [check_license_rider(text) for _, text in ai_docs + agent_docs]
    markers = [b["kind"] for b in blocks if b["blocked"]]

    rules = list(dict.fromkeys(r for p in parsed for r in p["rules"]))[:25]
    bans = list(dict.fromkeys([*markers, *(b for p in parsed for b in p["bans"])]))[:15]
    cap = next((p["max_open_prs"] for p in [base, *parsed] if p["max_open_prs"] is not None), None)
    source_path = contributing_path or next((path for path, _ in ai_docs + agent_docs), "")
    source = f"https://github.com/{repo}/blob/{branch}/{source_path}" if source_path else ""
    marker = PRIVATE_REPO_KEY + repo.strip().lower()
    if info.get("private") is True:
        set_meta(conn, marker, "1")
    elif info.get("private") is False:
        with conn:
            conn.execute("DELETE FROM schema_meta WHERE key=?", (marker,))
    if get_meta(conn, marker, ""):
        source = ""
    # Reviewers come from CONTRIBUTING only: "@path" in agent docs is a file import, not a person.
    store_playbook(conn, repo, cap, branch, rules, bans, base["reviewers"], parse_pr_template(template), source)
    return get_playbook(conn, repo)


def preflight_pr(conn: sqlite3.Connection, repo: str, title: str, body: str,
                 open_prs: int | None = None) -> dict[str, Any]:
    """Check a draft PR against the stored playbook before you open it."""
    problems: list[str] = []
    warnings: list[str] = []
    row = _playbook_row(conn, repo)
    if not title.strip():
        problems.append("PR title is empty")
    # The same verdict callers see as ``repo_policy``, which also reads audits in ``repo_intel``.
    verdict = check_repo_policy(conn, repo)
    if verdict["blocked"]:
        problems.append(f"repo policy blocks this contribution: {verdict['kind']} ({verdict['reason']})")
    if row is None:
        warnings.append("no playbook stored for this repo; read CONTRIBUTING first")
        return {"ok": not problems, "problems": problems, "warnings": warnings}
    haystack = f"{title}\n{body}".lower()
    for ban in json.loads(row["bans_json"]):
        if not policy_tier_block(ban) and ban.lower() in haystack:
            problems.append(f"repo bans: {ban}")
    cap = row["max_open_prs"]
    if cap is not None and open_prs is not None and open_prs >= cap:
        problems.append(f"open PR cap reached ({open_prs}/{cap})")
    body_low = body.lower()
    for section in json.loads(row["sections_json"]):
        if not isinstance(section, str):
            continue  # synced rows store metadata objects such as {"archetype": ...} here
        if section.lower() not in _SKIP_SECTIONS and section.lower() not in body_low:
            problems.append(f"missing required section: {section}")
    if cap is not None and open_prs is None:
        warnings.append(f"repo allows {cap} open PRs; pass open_prs to enforce it")
    return {"ok": not problems, "problems": problems, "warnings": warnings}
