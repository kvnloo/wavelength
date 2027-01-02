"""Per-repo contribution playbooks: parse CONTRIBUTING and PR templates, preflight your PR."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import asdict
from typing import Any

from . import guardrails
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
# Marks a repo GitHub (or a synced source row) reported as private; its playbook is never exported.
PRIVATE_REPO_KEY = "private_repo:"
SOURCE_PRIVATE_KEY = "source_private:"
# Objects kept in ``sections_json`` next to the required heading strings. ``provenance`` holds the bans
# and open-PR cap of three disjoint owners: ``legacy`` (stored before owners were recorded), ``source``
# (the synced vault) and ``learned`` (the repo's own documents). A writer replaces only its own bucket,
# even when another holds the same value. ``bans_json`` and ``max_open_prs`` are the union and the
# minimum. ``visibility`` is set only when a document read found GitHub reporting the repo as public.
_PROVENANCE = "provenance"
_OWNERS = ("legacy", "source", "learned")
_VISIBILITY = "visibility"
# CONTRIBUTING is judged sentence by sentence. The AI-ban classifier also fires there on rules about one
# named model, on "human-only" wording that never mentions AI, and on sentences that welcome AI.
_GENERIC_AI = re.compile(r"\b(?:AI|A\.I\.|LLMs?|artificial intelligence|generative)(?!\w)", re.I)
_NAMED_MODEL = re.compile(
    r"\b(?:claude|chatgpt|gpt[\w.-]*|gemini|copilot|codex|grok|llama|mistral|deepseek|qwen|kimi)\b", re.I)
_EXAMPLES = re.compile(r"\([^)]*\)|\b(?:such as|e\.g\.|including|for (?:example|instance))\b.*", re.I)
# Wording that extends a rule past the tool it names.
_CATCH_ALL = re.compile(
    r"\b(?:(?:any|all|every)\s+(?:other|tools?|models?|assistants?|agents?)|anything|regardless|"
    r"(?:or|and)\s+(?:an)?other|(?:or|and)\s+(?:similar|otherwise|the\s+like)|"
    r"(?:tools?|assistants?)\s+like)\b", re.I)
_CLAUSE_BREAK = re.compile(r";|\bbut\b", re.I)
_BLOCK_BREAK = re.compile(r"\n\s*\n|\n(?=\s*(?:[-*+]|\d+\.)\s)|(?m:^(\s{0,3}#.*)$)")
_QUOTE_MARK = re.compile(r"^\s{0,3}>[ \t]?", re.M)
_WELCOME = re.compile(r"\bwelcom\w*", re.I)
# Match kinds that rest on a negation, so a "welcome" in the same sentence does not explain them away.
_NEGATED = {"negated_ai_contribution", "direct_no_ai_clause"}
_SENTENCE_BREAK = re.compile(r"(?<!e\.g\.)(?<!i\.e\.)(?<=[.!?])\s+")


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


def _one_tool_rule(text: str) -> bool:
    """Whether ``text`` restricts one named model or tool and nothing beyond it."""
    names = {n.lower() for n in _NAMED_MODEL.findall(_EXAMPLES.sub("", text))}
    return len(names) == 1 and not _CATCH_ALL.search(text)


def _blanket_sentences(contributing: str) -> list[str]:
    """The CONTRIBUTING sentences, unwrapped, that ban AI contributions outright."""
    found = []
    for block in _BLOCK_BREAK.split(_QUOTE_MARK.sub("", contributing)):
        sentences = _SENTENCE_BREAK.split(" ".join((block or "").split()))
        # A tool named in one clause does not narrow a ban stated in another.
        for s in (c for x in sentences for c in (_CLAUSE_BREAK.split(x) if _NAMED_MODEL.search(x) else [x])):
            if not _GENERIC_AI.search(s) or _one_tool_rule(s):
                continue
            hits = set(check_license_rider(s)["matches"])
            if hits and (hits & _NEGATED or not _WELCOME.search(s)):
                found.append(s)
    return found


def _stricter(*caps: int | None) -> int | None:
    return min((c for c in caps if c is not None), default=None)


def _combine(*many: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Bucket by bucket union of bans and minimum of caps. ``_combine()`` is the empty record."""
    return {k: {"bans": list(dict.fromkeys(b for o in many for b in o[k]["bans"])),
                "cap": _stricter(*(o[k]["cap"] for o in many))} for k in _OWNERS}


def split_row(row: dict[str, Any]) -> tuple[list[str], list[dict[str, Any]], dict[str, dict[str, Any]], bool]:
    """A stored row as (required headings, other metadata, owner buckets, publicly visible).

    Whatever ``bans_json`` or ``max_open_prs`` enforce that no bucket accounts for is ``legacy``.
    """
    headings: list[str] = []
    extra: list[dict[str, Any]] = []
    owners = _combine()
    public = False
    for item in _json_list(row["sections_json"]):
        if isinstance(item, str):
            headings.append(item)
        elif not isinstance(item, dict):
            continue
        elif _PROVENANCE in item:
            owners = {k: item[_PROVENANCE][k] for k in _OWNERS}
        elif _VISIBILITY in item:
            public = item[_VISIBILITY] == "public"
        else:
            extra.append(item)
    claimed = {b for o in owners.values() for b in o["bans"]}
    owners["legacy"]["bans"] += [b for b in _json_list(row["bans_json"]) if isinstance(b, str) and b not in claimed]
    recorded = _stricter(*(o["cap"] for o in owners.values()))
    if row["max_open_prs"] is not None and (recorded is None or row["max_open_prs"] < recorded):
        owners["legacy"]["cap"] = row["max_open_prs"]
    return headings, extra, owners, public


def _ordered_bans(bans: list[str]) -> list[str]:
    """Unique bans, structured blocks first."""
    return sorted(dict.fromkeys(bans), key=lambda b: policy_tier_block(b) is None)


def _owned_columns(headings: list[str], extra: list[dict[str, Any]], owners: dict[str, dict[str, Any]],
                   public: bool) -> dict[str, Any]:
    """The columns derived from the owner buckets."""
    items: list[Any] = [*dict.fromkeys(headings)]
    items += [x for i, x in enumerate(extra) if x not in extra[:i]]
    items.append({_PROVENANCE: owners})
    if public:
        items.append({_VISIBILITY: "public"})
    return {"max_open_prs": _stricter(*(o["cap"] for o in owners.values())),
            "bans_json": json.dumps(_ordered_bans([b for o in owners.values() for b in o["bans"]])),
            "sections_json": json.dumps(items)}


def _take_rows(conn: sqlite3.Connection, repo: str) -> dict[str, Any] | None:
    """Remove every casing of ``repo`` and return them folded into one row. Caller owns the transaction."""
    rows = _variants(conn, repo)
    if not rows:
        return None
    conn.execute("DELETE FROM repo_playbooks WHERE LOWER(repo)=LOWER(?)", (repo,))
    return _merge_rows(rows)


def store_playbook(conn: sqlite3.Connection, repo: str, max_open_prs: int | None = None,
                   default_branch: str = "main", rules: list[str] | None = None,
                   bans: list[str] | None = None, reviewers: list[str] | None = None,
                   sections: list[str] | None = None, source_url: str = "", public: bool = False) -> None:
    """Replace what was last read from documents for ``repo``, in every casing.

    Bans owned by the synced source stay. ``public`` marks the playbook exportable, so pass it only when
    GitHub reported the repository as public.
    """
    repo = repo.strip()
    with conn:
        prior = _take_rows(conn, repo)
        _, extra, owners, _ = split_row(prior) if prior else ([], [], _combine(), False)
        owners["learned"] = {"bans": public_texts(bans or []), "cap": max_open_prs}
        _insert(conn, {
            "repo": canonical_repo(conn, prior["repo"] if prior else repo),
            "default_branch": default_branch or "main", "rules_json": json.dumps(public_texts(rules or [])),
            "reviewers_json": json.dumps(public_texts(reviewers or [])),
            "source_url": source_url, "updated_at": utcnow(),
            **_owned_columns(public_texts(sections or []), extra, owners, public)})


def store_source_playbook(conn: sqlite3.Connection, repo: str, *, max_open_prs: int | None, rules: list[str],
                          bans: list[str], archetypes: list[str], source_url: str, updated_at: str) -> None:
    """Replace what the synced source owns for ``repo``. The caller owns the transaction.

    Learned and legacy bans and caps, required headings, reviewers and the branch are not the source's to
    remove. The rules now come from the source, not from the public repo, so the row stops being
    exportable until relearned.
    """
    prior = _take_rows(conn, repo)
    headings, _, owners, _ = split_row(prior) if prior else ([], [], _combine(), False)
    owners["source"] = {"bans": bans, "cap": max_open_prs}
    _insert(conn, {
        "repo": repo,
        "default_branch": prior["default_branch"] if prior else "main",
        "rules_json": json.dumps(list(dict.fromkeys(rules))),
        "reviewers_json": prior["reviewers_json"] if prior else "[]",
        "source_url": prior["source_url"] if prior else source_url, "updated_at": updated_at,
        **_owned_columns(headings, [{"archetype": a} for a in archetypes], owners, False)})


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
    """Fold case variants, newest first, never weakening a requirement.

    Rules, bans and required headings are unioned, the stricter cap wins, other empty fields come from
    older rows, and the result is public only if every variant was.
    """
    merged = dict(rows[0])
    for older in rows[1:]:
        for col, value in older.items():
            if merged[col] in (None, "", "[]"):
                merged[col] = value
    merged["rules_json"] = json.dumps(list(dict.fromkeys(
        x for r in rows for x in _json_list(r["rules_json"]) if isinstance(x, str))))
    parts = [split_row(r) for r in rows]
    merged.update(_owned_columns(
        [h for p in parts for h in p[0]], [x for p in parts for x in p[1]],
        _combine(*(p[2] for p in parts)), all(p[3] for p in parts)))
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
    # Redacted on read too: rows stored by earlier versions were not sanitized.
    return {"found": True, "repo": row["repo"], "max_open_prs": row["max_open_prs"],
            "default_branch": row["default_branch"], "rules": public_texts(_json_list(row["rules_json"])),
            "bans": public_texts(_json_list(row["bans_json"])),
            "reviewers": public_texts(_json_list(row["reviewers_json"])),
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
    # AI and agent docs are classified whole, CONTRIBUTING only by its blanket sentences.
    blocks = [check_license_rider(text)
              for text in [*(t for _, t in ai_docs + agent_docs), *_blanket_sentences(contributing)]]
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
    store_playbook(conn, repo, cap, branch, rules, bans, base["reviewers"], parse_pr_template(template), source,
                   public=info.get("private") is False and not get_meta(conn, marker, ""))
    return get_playbook(conn, repo)


def preflight_pr(conn: sqlite3.Connection | None, repo: str, title: str, body: str,
                 open_prs: int | None = None, *, action_kind: str | None = None,
                 **admission_options: Any) -> dict[str, Any]:
    """Check a draft against the playbook and optionally enforce current admission."""
    problems: list[str] = []
    warnings: list[str] = []
    row = _playbook_row(conn, repo) if conn else None
    if not title.strip():
        problems.append("PR title is empty")
    # The same verdict callers see as ``repo_policy``, which also reads audits in ``repo_intel``.
    verdict = check_repo_policy(conn, repo) if conn else {"blocked": False}
    if verdict["blocked"]:
        problems.append(f"repo policy blocks this contribution: {verdict['kind']} ({verdict['reason']})")
    if row is None:
        warnings.append("no playbook stored for this repo; read CONTRIBUTING first")
    else:
        haystack = f"{title}\n{body}".lower()
        for ban in json.loads(row["bans_json"]):
            if not policy_tier_block(ban) and ban.lower() in haystack:
                problems.append(f"repo bans: {public_value(ban)}")
        cap = row["max_open_prs"]
        if cap is not None and open_prs is not None and open_prs >= cap:
            problems.append(f"open PR cap reached ({open_prs}/{cap})")
        body_low = body.lower()
        for section in json.loads(row["sections_json"]):
            if not isinstance(section, str):
                continue  # synced rows store metadata objects such as {"archetype": ...} here
            if section.lower() not in _SKIP_SECTIONS and section.lower() not in body_low:
                problems.append(f"missing required section: {public_value(section)}")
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
