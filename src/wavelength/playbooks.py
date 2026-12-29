"""Per-repo contribution playbooks: parse CONTRIBUTING and PR templates, preflight your PR."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import asdict
from typing import Any

from . import guardrails
from .db import utcnow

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


def get_playbook(conn: sqlite3.Connection, repo: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM repo_playbooks WHERE repo=?", (repo.lower(),)).fetchone()
    if row is None:
        return {"found": False, "repo": repo, "max_open_prs": None, "default_branch": "main",
                "rules": [], "bans": [], "reviewers": [], "updated_at": ""}
    return {"found": True, "repo": row["repo"], "max_open_prs": row["max_open_prs"],
            "default_branch": row["default_branch"], "rules": json.loads(row["rules_json"]),
            "bans": json.loads(row["bans_json"]), "reviewers": json.loads(row["reviewers_json"]),
            "updated_at": row["updated_at"]}


def learn_playbook(conn: sqlite3.Connection, client: Any, repo: str) -> dict[str, Any]:
    """Fetch CONTRIBUTING.md and the PR template from GitHub and store the parsed playbook."""
    info = client.get_json(f"/repos/{repo}") or {}
    contributing, template, source = "", "", ""
    for path in ("CONTRIBUTING.md", ".github/CONTRIBUTING.md", "docs/CONTRIBUTING.md"):
        contributing = client.get_text(f"/repos/{repo}/contents/{path}")
        if contributing:
            source = f"https://github.com/{repo}/blob/{info.get('default_branch', 'main')}/{path}"
            break
    for path in (".github/PULL_REQUEST_TEMPLATE.md", "PULL_REQUEST_TEMPLATE.md",
                 "docs/PULL_REQUEST_TEMPLATE.md"):
        template = client.get_text(f"/repos/{repo}/contents/{path}")
        if template:
            break
    parsed = parse_contributing(contributing)
    store_playbook(conn, repo, parsed["max_open_prs"], info.get("default_branch", "main"),
                   parsed["rules"], parsed["bans"], parsed["reviewers"],
                   parse_pr_template(template), source)
    return get_playbook(conn, repo)


def preflight_pr(conn: sqlite3.Connection | None, repo: str, title: str, body: str,
                 open_prs: int | None = None, *, action_kind: str | None = None,
                 **admission_options: Any) -> dict[str, Any]:
    """Check a draft against the playbook and optionally enforce current admission."""
    problems: list[str] = []
    warnings: list[str] = []
    row = conn.execute("SELECT * FROM repo_playbooks WHERE repo=?", (repo.lower(),)).fetchone() if conn else None
    if not title.strip():
        problems.append("PR title is empty")
    if row is None:
        warnings.append("no playbook stored for this repo; read CONTRIBUTING first")
    else:
        haystack = f"{title}\n{body}".lower()
        for ban in json.loads(row["bans_json"]):
            if ban.lower() in haystack:
                problems.append(f"repo bans: {ban}")
        cap = row["max_open_prs"]
        if cap is not None and open_prs is not None and open_prs >= cap:
            problems.append(f"open PR cap reached ({open_prs}/{cap})")
        body_low = body.lower()
        for section in json.loads(row["sections_json"]):
            if section.lower() not in _SKIP_SECTIONS and section.lower() not in body_low:
                problems.append(f"missing required section: {section}")
        if cap is not None and open_prs is None:
            warnings.append(f"repo allows {cap} open PRs; pass open_prs to enforce it")
    result = {"ok": not problems, "problems": problems, "warnings": warnings}
    if conn is not None and action_kind is not None:
        admission = guardrails.evaluate_admission(
            conn, repo, action_kind=action_kind, open_prs=open_prs, title=title, body=body, **admission_options,
        )
        result["allowed"] = admission.allowed
        if not admission.allowed:
            problems.append(admission.wait_reason)
        result.update(ok=not problems, admission=asdict(admission))
    return result
