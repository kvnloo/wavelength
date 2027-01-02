"""Per-repo contribution playbooks: parse CONTRIBUTING and PR templates, preflight your PR."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from .db import utcnow
from .policy import check_license_rider, policy_tier_block

_CAP = re.compile(
    r"(?:no more than|at most|maximum(?: of)?|max(?:imum)?|limit(?:ed)? to|up to)\s+(\d+)\s+"
    r"(?:\w+\s+)?(?:open\s+)?(?:pull requests|prs|pull-requests)", re.I)
_BAN = re.compile(
    r"(?:do not|don't|please do not|we do not|we don't|never|no)\s+"
    r"(?:submit|open|send|accept|use|create|file|post)?\s*([^.;\n]{4,80})", re.I)
_RULE = re.compile(r"\b(must|should|required|please|always|make sure|ensure)\b", re.I)
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
_REVIEWER = re.compile(r"@([A-Za-z0-9][A-Za-z0-9-]{0,38})")
_SKIP_SECTIONS = {"description", "summary", "what", "why", "changes"}
_CONTRIBUTING_PATHS = ("CONTRIBUTING.md", ".github/CONTRIBUTING.md", "docs/CONTRIBUTING.md")
_AI_POLICY_PATHS = ("AI_POLICY.md", "docs/dev/AI_Policy.md")
_AGENT_DOC_PATHS = ("AGENTS.md", "CLAUDE.md")
# Agent docs are mostly code style; only lines about AI or contributions belong in a playbook.
_AGENT_DOC_LINE = re.compile(
    r"\b(?:AI|LLMs?|agents?|copilot|claude|chatgpt|generative|pull[- ]requests?|PRs?|contribut\w*|"
    r"disclos\w*|co-authored-by)\b", re.I)
# Stored as ban entries; ``policy.check_repo_policy`` reads these as structured blocks.
POLICY_BANS = ("AI_BAN", "LICENSE_RIDER")


def _clean(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip(" -*>\t")).strip()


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


def store_playbook(conn: sqlite3.Connection, repo: str, max_open_prs: int | None = None,
                   default_branch: str = "main", rules: list[str] | None = None,
                   bans: list[str] | None = None, reviewers: list[str] | None = None,
                   sections: list[str] | None = None, source_url: str = "") -> None:
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO repo_playbooks(repo, max_open_prs, default_branch, rules_json, bans_json,"
            " reviewers_json, sections_json, source_url, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (repo.lower(), max_open_prs, default_branch or "main", json.dumps(rules or []),
             json.dumps(bans or []), json.dumps(reviewers or []), json.dumps(sections or []),
             source_url, utcnow()))
        normalize_repo_case(conn, repo)


def policy_bans(bans_json: str | None) -> list[str]:
    """The structured block markers inside a stored ``bans_json``."""
    try:
        bans = json.loads(bans_json or "[]")
    except ValueError:
        return []
    return [b for b in bans if b in POLICY_BANS] if isinstance(bans, list) else []


def normalize_repo_case(conn: sqlite3.Connection, repo: str | None = None) -> int:
    """Lowercase ``repo_playbooks`` keys, merging case variants. The caller owns the transaction.

    The newest row wins; fields it leaves empty come from older rows, and block markers are kept.
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in conn.execute("SELECT * FROM repo_playbooks").fetchall():
        groups.setdefault(row["repo"].lower(), []).append(dict(row))
    if repo is not None:
        groups = {k: v for k, v in groups.items() if k == repo.lower()}
    changed = 0
    for key, rows in groups.items():
        if len(rows) == 1 and rows[0]["repo"] == key:
            continue
        rows.sort(key=lambda r: (r["updated_at"], r["repo"] == key), reverse=True)
        merged = dict(rows[0], repo=key)
        for older in rows[1:]:
            for col, value in older.items():
                if merged[col] in (None, "", "[]"):
                    merged[col] = value
        markers = [b for r in rows for b in policy_bans(r["bans_json"])]
        if markers:
            merged["bans_json"] = json.dumps(list(dict.fromkeys([*markers, *json.loads(merged["bans_json"])])))
        conn.executemany("DELETE FROM repo_playbooks WHERE repo=?", [(r["repo"],) for r in rows])
        conn.execute(f"INSERT INTO repo_playbooks({', '.join(merged)}) VALUES ({', '.join('?' * len(merged))})",
                     list(merged.values()))
        changed += 1
    return changed


def _playbook_row(conn: sqlite3.Connection, repo: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM repo_playbooks WHERE LOWER(repo)=LOWER(?)"
        " ORDER BY updated_at DESC, repo=LOWER(repo) DESC LIMIT 1", (repo.strip(),)).fetchone()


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
    if row is None:
        warnings.append("no playbook stored for this repo; read CONTRIBUTING first")
        return {"ok": not problems, "problems": problems, "warnings": warnings}
    haystack = f"{title}\n{body}".lower()
    for ban in json.loads(row["bans_json"]):
        if ban in POLICY_BANS and policy_tier_block(ban):
            problems.append(f"repo policy blocks this contribution: {ban}")
        elif ban.lower() in haystack:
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
