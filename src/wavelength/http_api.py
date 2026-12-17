"""Localhost-only JSON API. Binds 127.0.0.1, checks Host and Origin, CORS for localhost only."""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from . import config, graph, playbooks, pulse, radar, service
from .db import connect, resolve_path, stats

DEFAULT_PORT = 7742
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}
MAX_BODY = 64 * 1024


def _hostname(netloc: str) -> str:
    return netloc.rsplit(":", 1)[0] if not netloc.startswith("[") else netloc.split("]")[0] + "]"


def _origin_ok(origin: str) -> bool:
    p = urlparse(origin)
    return p.scheme in {"http", "https"} and (p.hostname or "") in LOCAL_HOSTS | {"::1"}


def _limit(qs: dict[str, list[str]], default: int) -> int:
    try:
        return max(1, min(int(qs.get("limit", [default])[0]), 200))
    except ValueError:
        return default


def make_handler(db_path: str | None):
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

        def _send(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self._cors()
            self.end_headers()
            self.wfile.write(body)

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
            try:
                conn = connect(db_path)
            except FileNotFoundError as exc:
                return self._send(503, {"error": str(exc)})
            try:
                self._send(*self._route_get(conn, url.path, qs))
            except Exception as exc:
                self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
            finally:
                conn.close()

        def _route_get(self, conn, path: str, qs: dict[str, list[str]]) -> tuple[int, dict]:
            if path == "/health":
                s = stats(conn)
                return 200, {"ok": True, "version": config.VERSION, "db_path": str(resolve_path(db_path)),
                             "entities": s["entities"], "identities": s["identities"]}
            m = re.fullmatch(r"/api/v1/who/([^/]+)", path)
            if m:
                return 200, graph.who(conn, unquote(m.group(1)), qs.get("platform", ["github"])[0])
            m = re.fullmatch(r"/api/v1/repo/([^/]+)/([^/]+)/playbook", path)
            if m:
                return 200, playbooks.get_playbook(conn, f"{unquote(m.group(1))}/{unquote(m.group(2))}")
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
            if urlparse(self.path).path != "/api/v1/draft-dm":
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length > MAX_BODY:
                    return self._send(413, {"error": "body too large"})
                payload = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(payload, dict):
                    raise ValueError("body must be a JSON object")
                conn = connect(db_path)
                try:
                    result = service.draft_dm(conn, payload)
                finally:
                    conn.close()
            except (ValueError, json.JSONDecodeError) as exc:
                return self._send(400, {"error": str(exc)})
            except Exception as exc:
                return self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
            self._send(200, result)

    return Handler


def make_server(db_path: str | None = None, port: int = DEFAULT_PORT, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Wavelength only binds to localhost")
    return ThreadingHTTPServer((host, port), make_handler(db_path))


def serve(db_path: str | None = None, port: int = DEFAULT_PORT) -> None:
    server = make_server(db_path, port)
    print(f"wavelength listening on http://127.0.0.1:{server.server_address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
