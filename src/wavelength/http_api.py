"""Localhost-only JSON API and optional static Radial Atlas host.

Binds 127.0.0.1 / localhost / ::1 only, checks Host and Origin, CORS for localhost only.
"""

from __future__ import annotations

import json
import mimetypes
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from . import atlas, config, graph, playbooks, policy, pulse, radar, service
from .db import connect, resolve_path, stats, utc_datetime

DEFAULT_PORT = 7742
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}
MAX_BODY = 64 * 1024

FEEDBACK_TAGS = ("Feels like me", "Wrong reason", "Too much work", "Not now", "Dismiss theme", "Pause project")
_SEG = r"[A-Za-z0-9_.-]{1,100}"
NODE_ID = re.compile(rf"(?:person|creator|opp:(?:warm|goal|owed)):[0-9]{{1,18}}|repo:{_SEG}/{_SEG}")
# Every route that writes requires a JSON content type, which a cross-origin page cannot send without preflight.
JSON_ONLY = {"/api/queue/decide", "/api/preflight", "/api/v1/pause-project", "/api/v1/feedback"}

MIME_OVERRIDES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".png": "image/png",
    ".ico": "image/x-icon",
}


def _hostname(netloc: str) -> str:
    return netloc.rsplit(":", 1)[0] if not netloc.startswith("[") else netloc.split("]")[0] + "]"


def _origin_ok(origin: str) -> bool:
    p = urlparse(origin)
    return p.scheme in {"http", "https"} and (p.hostname or "") in LOCAL_HOSTS | {"::1"}


def _limit(
    qs: dict[str, list[str]],
    default: int,
    cap: int = 200,
    *,
    allow_zero: bool = False,
) -> int:
    try:
        val = int(qs.get("limit", [default])[0])
        if allow_zero and val <= 0:
            return 0
        return max(1, min(val, cap))
    except ValueError:
        return default


def _resolve_static(atlas_root: Path, url_path: str) -> tuple[int, Path | None]:
    """Resolve a request path under atlas_root with strict traversal protection."""
    decoded = unquote(url_path)
    if "\x00" in decoded or "\\" in decoded:
        return 403, None
    rel = decoded.lstrip("/")
    if not rel or rel.endswith("/"):
        rel = f"{rel}index.html"
    parts = Path(rel).parts
    if any(part in {"..", "."} for part in parts):
        return 403, None
    candidate = (atlas_root / rel).resolve()
    try:
        candidate.relative_to(atlas_root)
    except ValueError:
        return 403, None
    if candidate.is_dir():
        candidate = (candidate / "index.html").resolve()
        try:
            candidate.relative_to(atlas_root)
        except ValueError:
            return 403, None
    if not candidate.is_file():
        return 404, None
    return 200, candidate


def _append_feedback(db_path: str | None, event: dict) -> dict:
    """Append one Atlas feedback event to ``feedback.jsonl`` beside the database (mode 0600)."""
    ts = event.get("ts")
    if (set(event) != {"node_id", "tag", "action", "ts"}
            or not isinstance(event["node_id"], str) or not NODE_ID.fullmatch(event["node_id"])
            or event["tag"] not in FEEDBACK_TAGS or event["action"] not in ("add", "remove")
            or not isinstance(ts, str) or len(ts) > 32):
        raise ValueError("Invalid feedback event")
    utc_datetime(ts)
    path = resolve_path(db_path).with_name("feedback.jsonl")
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "ab") as log:
        log.write(json.dumps(event, separators=(",", ":")).encode() + b"\n")
    return {"ok": True}


def make_handler(db_path: str | None, atlas_dir: str | os.PathLike[str] | None = None):
    atlas_root = Path(atlas_dir).resolve() if atlas_dir else None

    class Handler(BaseHTTPRequestHandler):
        server_version = f"wavelength/{config.VERSION}"

        def log_message(self, *args) -> None:  # keep stdout clean
            pass

        # -- plumbing --
        def _cors(self) -> None:
            origin = self.headers.get("Origin", "")
            if origin and _origin_ok(origin):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def _send(self, status: int, payload: dict, extra_headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self._cors()
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, path: Path) -> None:
            data = path.read_bytes()
            ctype = (
                MIME_OVERRIDES.get(path.suffix.lower())
                or mimetypes.guess_type(path.name)[0]
                or "application/octet-stream"
            )
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self._cors()
            self.end_headers()
            self.wfile.write(data)

        def _guard(self) -> bool:
            if _hostname(self.headers.get("Host", "")) not in LOCAL_HOSTS:
                self._send(403, {"error": "forbidden host"})
                return False
            origin = self.headers.get("Origin", "")
            if origin and not _origin_ok(origin):
                self._send(403, {"error": "forbidden origin"})
                return False
            return True

        def do_OPTIONS(self) -> None:  # noqa: N802
            if not self._guard():
                return
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if not self._guard():
                return
            url = urlparse(self.path)
            qs = parse_qs(url.query)

            is_api = url.path == "/health" or url.path.startswith("/api/")
            is_live_atlas = (
                atlas_root is not None
                and url.path == "/data/atlas.json"
                and qs.get("static", ["0"])[0] != "1"
            )

            if not is_api and not is_live_atlas and atlas_root is not None:
                code, target = _resolve_static(atlas_root, url.path)
                if code == 200 and target is not None:
                    return self._send_file(target)
                return self._send(code, {"error": "forbidden path" if code == 403 else "not found"})

            try:
                conn = connect(db_path)
            except FileNotFoundError as exc:
                return self._send(503, {"error": str(exc)})
            try:
                if is_live_atlas:
                    payload = atlas.export_atlas(
                        conn,
                        _limit(qs, 0, cap=50000, allow_zero=True),
                        include_all_creators=qs.get("include_all_creators", ["1"])[0] != "0",
                    )
                    return self._send(200, payload, {"Cache-Control": "no-store"})
                status, payload = self._route_get(conn, url.path, qs)
                self._send(status, payload, {"Cache-Control": "no-store"})
            except ValueError as exc:
                self._send(400, {"error": str(exc)})
            except Exception as exc:
                self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
            finally:
                conn.close()

        def _route_get(self, conn, path: str, qs: dict[str, list[str]]) -> tuple[int, dict]:
            repo = qs.get("repo", [None])[0]
            if path == "/api/health":
                report = service.doctor_report(conn)
                return (200 if report["ok"] else 503), report
            if path == "/api/v1/pauses":
                return 200, service.node_pauses(conn, qs.get("node_id", [""])[0])
            if path == "/api/policy":
                return 200, service.policy_status(conn, repo)
            if path == "/api/reply-debt":
                return 200, service.get_reply_debt_summary(conn, repo, limit=_limit(qs, 50))
            if path == "/api/queue":
                return 200, service.list_action_queue(conn, repo, status=qs.get("status", [None])[0],
                                                      limit=_limit(qs, 50))
            if path == "/api/digest":
                return 200, service.build_daily_digest_summary(conn, _limit(qs, 5, cap=5))
            if path == "/health":
                s = stats(conn)
                return 200, {
                    "ok": True,
                    "version": config.VERSION,
                    "db_path": str(resolve_path(db_path)),
                    "entities": s["entities"],
                    "identities": s["identities"],
                    "atlas_enabled": atlas_root is not None,
                }
            if path == "/api/v1/atlas":
                return 200, atlas.export_atlas(
                    conn,
                    _limit(qs, 500, cap=50000, allow_zero=True),
                    include_all_creators=qs.get("include_all_creators", ["0"])[0] == "1",
                )
            m = re.fullmatch(r"/api/v1/policy/([^/]+)", path)
            if m:
                plat = qs.get("platform", ["github"])[0]
                eid = graph.resolve(conn, unquote(m.group(1)), platform=plat)
                if eid is None:
                    return 200, {"found": False, "allowed": False,
                                 "can_dm": False, "blocked_by": "UNKNOWN_ENTITY"}
                res = graph.check_contact_policy(conn, eid, project_tag=qs.get("project_tag", [""])[0])
                res["found"] = True
                return 200, res
            m = re.fullmatch(r"/api/v1/who/([^/]+)", path)
            if m:
                return 200, graph.who(conn, unquote(m.group(1)), qs.get("platform", ["github"])[0])
            m = re.fullmatch(r"/api/v1/repo/([^/]+)/([^/]+)/playbook", path)
            if m:
                name = f"{unquote(m.group(1))}/{unquote(m.group(2))}"
                return 200, {**playbooks.get_playbook(conn, name), "repo_policy": policy.check_repo_policy(conn, name)}
            if path == "/api/v1/owed":
                return 200, {"items": graph.owed_items(conn, _limit(qs, 50))}
            if path == "/api/v1/radar":
                return 200, {"items": radar.radar_items(conn, _limit(qs, 30))}
            if path == "/api/v1/pulse":
                return 200, {"items": pulse.pulse_items(conn, _limit(qs, 30))}
            return 404, {"error": "not found"}

        def do_POST(self) -> None:  # noqa: N802
            if not self._guard():
                return
            path = urlparse(self.path).path
            if path != "/api/v1/draft-dm" and path not in JSON_ONLY:
                return self._send(404, {"error": "not found"})
            if path in JSON_ONLY and self.headers.get_content_type() != "application/json":
                return self._send(415, {"error": "expected application/json"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0:
                    raise ValueError("invalid content length")
                if length > MAX_BODY:
                    return self._send(413, {"error": "body too large"})
                payload = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(payload, dict):
                    raise ValueError("body must be a JSON object")
                if path == "/api/v1/feedback":
                    return self._send(200, _append_feedback(db_path, payload), {"Cache-Control": "no-store"})
                conn = connect(db_path)
                try:
                    if path == "/api/queue/decide":
                        allowed = {"action_id", "status", "head_sha", "open_prs"}
                        if set(payload) - allowed:
                            raise ValueError("Unexpected decision fields")
                        result = service.decide_queued_action(
                            conn, payload.get("action_id"), payload.get("status"),
                            head_sha=payload.get("head_sha", ""), open_prs=payload.get("open_prs"),
                        )
                    elif path == "/api/v1/pause-project":
                        if set(payload) - {"node_id", "project_tag", "reason", "resume"}:
                            raise ValueError("Unexpected pause fields")
                        node_id, tag = payload.get("node_id"), payload.get("project_tag", "")
                        if not isinstance(node_id, str) or not isinstance(tag, str):
                            raise ValueError("node_id and project_tag must be strings")
                        result = service.pause_node_project(
                            conn, node_id, tag, reason=str(payload.get("reason", "")),
                            resume=payload.get("resume") is True,
                        )
                    elif path == "/api/preflight":
                        allowed = {"repo", "title", "body", "action_kind", "artifact_key", "head_sha",
                                   "loc_changed", "files_changed", "open_prs", "expected_source_sha"}
                        if set(payload) - allowed or "repo" not in payload:
                            raise ValueError("Invalid preflight fields")
                        result = service.evaluate_action_preflight(conn, **payload)
                    else:
                        result = service.draft_dm(conn, payload)
                finally:
                    conn.close()
            except FileNotFoundError as exc:
                return self._send(503, {"error": str(exc)})
            except (TypeError, ValueError) as exc:
                return self._send(400, {"error": str(exc)})
            except Exception as exc:
                return self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
            self._send(200, result, {"Cache-Control": "no-store"})

    return Handler


def make_server(
    db_path: str | None = None,
    port: int = DEFAULT_PORT,
    host: str = "127.0.0.1",
    atlas_dir: str | os.PathLike[str] | None = None,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Wavelength only binds to localhost")
    return ThreadingHTTPServer((host, port), make_handler(db_path, atlas_dir=atlas_dir))


def serve(
    db_path: str | None = None,
    port: int = DEFAULT_PORT,
    atlas_dir: str | os.PathLike[str] | None = None,
) -> None:
    server = make_server(db_path, port, atlas_dir=atlas_dir)
    suffix = " (with Radial Atlas UI)" if atlas_dir else ""
    print(f"wavelength listening on http://127.0.0.1:{server.server_address[1]}{suffix}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
