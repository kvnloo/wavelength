"""GitHub adapter: profile and social accounts, PRs, follows, notifications.

Uses ``GITHUB_TOKEN`` if set, otherwise the ``gh`` CLI, otherwise anonymous requests.
Standard library only. Inject ``transport`` to test without a network.
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import sqlite3
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from .. import config, graph, pulse
from ..db import utcnow

API = "https://api.github.com"
Transport = Callable[[str, str, dict[str, str], bytes | None], tuple[int, dict[str, str], bytes]]

PROVIDERS = {"TWITTER": "x", "LINKEDIN": "linkedin", "MASTODON": "mastodon",
             "YOUTUBE": "youtube", "BLUESKY": "bluesky"}
OWED_REASONS = {"mention", "review_requested", "assign", "comment", "team_mention", "author"}

PROFILE_QUERY = """
query($login: String!) {
  user(login: $login) {
    login name bio url websiteUrl
    socialAccounts(first: 20) { nodes { provider displayName url } }
  }
}"""


class GitHubError(RuntimeError):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


def _urllib_transport(method: str, url: str, headers: dict[str, str],
                      body: bytes | None) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (https only)
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


class GitHubClient:
    def __init__(self, token: str | None = None, transport: Transport | None = None,
                 use_gh: bool = True):
        self.token = config.github_token() if token is None else token
        self.transport = transport
        self.use_gh = bool(use_gh and not self.token and transport is None and shutil.which("gh"))

    # -- low level --
    def _gh(self, args: list[str]) -> bytes:
        proc = subprocess.run(["gh", "api", *args], capture_output=True, check=False, timeout=60)
        if proc.returncode != 0:
            msg = proc.stderr.decode("utf-8", "replace")
            raise GitHubError(msg.strip() or "gh api failed", 404 if "404" in msg else 0)
        return proc.stdout

    def request(self, path: str, params: dict[str, Any] | None = None, accept: str = "",
                etag: str = "") -> tuple[int, dict[str, str], bytes]:
        url = path if path.startswith("http") else API + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        if self.use_gh:
            args = [url.replace(API, "")]
            if accept:
                args += ["-H", f"Accept: {accept}"]
            return 200, {}, self._gh(args)
        headers = {"Accept": accept or "application/vnd.github+json", "User-Agent": "wavelength",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if etag:
            headers["If-None-Match"] = etag
        status, resp_headers, data = (self.transport or _urllib_transport)("GET", url, headers, None)
        if status >= 400:
            raise GitHubError(f"GitHub {status} for {url}", status)
        return status, resp_headers, data

    def get_json(self, path: str, params: dict[str, Any] | None = None,
                 conn: sqlite3.Connection | None = None) -> Any:
        """GET JSON. With ``conn``, uses ETags: returns ``None`` on 304 Not Modified."""
        key = path + ("?" + urllib.parse.urlencode(params) if params else "")
        etag = ""
        if conn is not None:
            row = conn.execute("SELECT etag FROM http_etags WHERE url=?", (key,)).fetchone()
            etag = row[0] if row else ""
        status, headers, data = self.request(path, params, etag=etag)
        if status == 304:
            return None
        if conn is not None and headers.get("etag"):
            with conn:
                conn.execute("INSERT OR REPLACE INTO http_etags(url, etag, fetched_at) VALUES (?,?,?)",
                             (key, headers["etag"], utcnow()))
        return json.loads(data or b"null")

    def get_text(self, path: str) -> str:
        """Fetch a file through the contents API. Returns ``""`` when it does not exist."""
        try:
            _, _, data = self.request(path, accept="application/vnd.github.raw+json")
        except GitHubError as exc:
            if exc.status == 404 or "404" in str(exc):
                return ""
            raise
        return data.decode("utf-8", "replace")

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        variables = variables or {}
        if self.use_gh:
            args = ["graphql", "-f", f"query={query}"]
            for k, v in variables.items():
                args += ["-F", f"{k}={v}"]
            out = json.loads(self._gh(args))
        else:
            headers = {"Content-Type": "application/json", "User-Agent": "wavelength"}
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            body = json.dumps({"query": query, "variables": variables}).encode()
            status, _, data = (self.transport or _urllib_transport)("POST", f"{API}/graphql", headers, body)
            if status >= 400:
                raise GitHubError(f"GitHub GraphQL {status}", status)
            out = json.loads(data)
        if out.get("errors"):
            raise GitHubError(str(out["errors"])[:300])
        return out.get("data") or {}


# --- ingestion --------------------------------------------------------------------------------

def ingest_profile(conn: sqlite3.Connection, client: GitHubClient, login: str) -> int:
    """Create the entity for a GitHub user and bind their declared social accounts."""
    user = client.graphql(PROFILE_QUERY, {"login": login}).get("user")
    if not user:
        raise GitHubError(f"no such GitHub user: {login}", 404)
    eid = graph.get_or_create(conn, "github", user["login"], "GH_API_PROFILE", name=user.get("name") or user["login"],
                              confidence=1.0, url=user["url"], bio=user.get("bio") or "")
    for acct in (user.get("socialAccounts") or {}).get("nodes", []):
        platform = PROVIDERS.get(acct.get("provider", ""))
        if not platform:
            continue
        from ..urls import classify_url
        parsed = classify_url(acct["url"])
        if not parsed or parsed[0] != platform:
            continue
        graph.add_identity(conn, eid, platform, parsed[1], graph.PROOF_GH_SOCIAL, 0.9, acct["url"], merge=True)
    return eid


def _pr_repo(item: dict[str, Any]) -> str:
    return item.get("repository_url", "").replace(f"{API}/repos/", "")


def ingest_prs(conn: sqlite3.Connection, client: GitHubClient, login: str, limit: int = 30) -> int:
    """Record a user's recent pull requests as activity."""
    data = client.get_json("/search/issues", {"q": f"author:{login} type:pr", "sort": "created",
                                              "per_page": min(limit, 100)}) or {}
    count = 0
    for item in data.get("items", [])[:limit]:
        pulse.record_activity(conn, login, _pr_repo(item), "pr", str(item.get("number", "")),
                              item.get("created_at"))
        count += 1
    return count


def ingest_following(conn: sqlite3.Connection, client: GitHubClient, login: str, limit: int = 100) -> int:
    """Add ``follows`` edges from a user to the accounts they follow."""
    src = graph.get_or_create(conn, "github", login, "GH_API_PROFILE", confidence=1.0,
                              url=f"https://github.com/{login}")
    users = client.get_json(f"/users/{login}/following", {"per_page": min(limit, 100)}) or []
    for u in users[:limit]:
        dst = graph.get_or_create(conn, "github", u["login"], "GH_API_PROFILE", confidence=1.0, url=u["html_url"])
        graph.add_edge(conn, src, dst, "follows", f"https://github.com/{login}?tab=following")
    return len(users[:limit])


def _html_url(api_url: str) -> str:
    m = re.match(rf"{re.escape(API)}/repos/([^/]+/[^/]+)/(pulls|issues)/(\d+)", api_url or "")
    if not m:
        return ""
    return f"https://github.com/{m.group(1)}/{'pull' if m.group(2) == 'pulls' else 'issues'}/{m.group(3)}"


def ingest_notifications(conn: sqlite3.Connection, client: GitHubClient, me: str = "") -> int:
    """Turn unread GitHub notifications that ask something of you into ``owed_queue`` rows."""
    me = (me or config.owner()).lower()
    items = client.get_json("/notifications", {"participating": "true", "per_page": 50}) or []
    count = 0
    for n in items:
        if n.get("reason") not in OWED_REASONS:
            continue
        subject = n.get("subject", {})
        url = _html_url(subject.get("url", ""))
        if not url:
            continue
        actor = (n.get("repository", {}).get("owner", {}) or {}).get("login", "")
        if subject.get("latest_comment_url"):
            comment = client.get_json(subject["latest_comment_url"]) or {}
            actor = (comment.get("user") or {}).get("login", actor)
        if not actor or actor.lower() == me:
            continue
        eid = graph.find_entity(conn, "github", actor)
        graph.add_owed(conn, actor, url, n.get("repository", {}).get("full_name", ""), eid,
                       note=subject.get("title", ""))
        count += 1
    return count


def decode_contents(payload: dict[str, Any]) -> str:
    """Decode a contents-API JSON payload (base64) to text."""
    if payload.get("encoding") == "base64":
        return base64.b64decode(payload.get("content", "")).decode("utf-8", "replace")
    return payload.get("content", "")
