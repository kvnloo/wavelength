"""Stdio MCP server (JSON-RPC 2.0, newline-delimited). Standard library only."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any, TextIO

from . import config, graph, playbooks, pulse, radar, service
from .db import connect

PROTOCOL = "2024-11-05"


def _schema(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required or []}


_S = {"type": "string"}
_I = {"type": "integer"}
TOOLS: dict[str, tuple[str, dict[str, Any]]] = {
    "wavelength_doctor": ("Check local database freshness, policy coverage, reply debt and breakers.", _schema({})),
    "wavelength_policy_status": ("Inspect verified contribution policy and freshness.", _schema({"repo": _S})),
    "wavelength_reply_debt": ("Summarize open replies, optionally scoped to a repository.",
                              _schema({"repo": _S, "limit": _I})),
    "wavelength_daily_digest": ("List up to five local proposals for review.", _schema({"limit": _I})),
    "wavelength_preflight_action": (
        "Evaluate policy, reply debt and local guardrails before a proposed action.",
        _schema({"repo": _S, "action_kind": _S, "artifact_key": _S, "head_sha": _S, "loc_changed": _I,
                 "files_changed": _I, "open_prs": _I, "expected_source_sha": _S, "title": _S, "body": _S},
                ["repo", "action_kind", "head_sha"]),
    ),
    "wavelength_who": ("Collaborator card: identities with proof, reciprocity, warm paths, owed threads.",
                       _schema({"handle": _S, "platform": _S}, ["handle"])),
    "wavelength_search": ("Full-text search over people, creators and orgs.",
                          _schema({"query": _S, "kind": _S, "limit": _I}, ["query"])),
    "wavelength_path": ("Warm introduction paths between two people (platform:handle or handle).",
                        _schema({"src": _S, "dst": _S, "max_hops": _I}, ["src", "dst"])),
    "wavelength_owed": ("Replies you owe people.", _schema({"limit": _I})),
    "wavelength_radar": ("Newly created repos worth a look in watched orgs.", _schema({"limit": _I})),
    "wavelength_pulse": ("Who is most active right now.", _schema({"limit": _I})),
    "wavelength_playbook": ("A repo's contribution rules; optionally preflight a draft PR.",
                            _schema({"repo": _S, "title": _S, "body": _S, "open_prs": _I}, ["repo"])),
    "wavelength_draft_dm_context": ("Draft, deep link and reciprocity warning for a DM. Never sends.",
                                    _schema({"handle": _S, "platform": _S, "repo": _S, "pr_number": _I,
                                             "pr_title": _S, "context": _S}, ["handle"])),
    "wavelength_add_proof": ("Bind another platform identity to a person, with mandatory proof.",
                             _schema({"handle": _S, "platform": _S, "other_platform": _S,
                                      "other_handle": _S, "proof": _S, "confidence": {"type": "number"},
                                      "url": _S}, ["handle", "other_platform", "other_handle", "proof"])),
}


def _path(conn, a: dict[str, Any]):
    src, dst = graph.resolve(conn, a["src"]), graph.resolve(conn, a["dst"])
    if src is None or dst is None:
        return {"found": False, "paths": []}
    paths = graph.find_warm_paths(conn, src, dst, int(a.get("max_hops", 4)))
    return {"found": bool(paths), "paths": paths}


def _playbook(conn, a: dict[str, Any]):
    out = playbooks.get_playbook(conn, a["repo"])
    if a.get("title") is not None or a.get("body") is not None:
        out["preflight"] = playbooks.preflight_pr(conn, a["repo"], a.get("title", ""), a.get("body", ""),
                                                  a.get("open_prs"))
    return out


def _add_proof(conn, a: dict[str, Any]):
    platform = a.get("platform", "github")
    eid = graph.find_entity(conn, platform, a["handle"])
    if eid is None:
        raise ValueError(f"unknown identity {platform}:{a['handle']}")
    graph.add_identity(conn, eid, a["other_platform"], a["other_handle"], a["proof"],
                       float(a.get("confidence", 0.8)), a.get("url", ""))
    return {"ok": True, "entity_id": eid}


HANDLERS: dict[str, Callable[[Any, dict[str, Any]], Any]] = {
    "wavelength_doctor": lambda c, a: service.doctor_report(c),
    "wavelength_policy_status": lambda c, a: service.policy_status(c, a.get("repo")),
    "wavelength_reply_debt": lambda c, a: service.get_reply_debt_summary(c, a.get("repo"), limit=a.get("limit", 50)),
    "wavelength_daily_digest": lambda c, a: service.build_daily_digest_summary(c, a.get("limit", 5)),
    "wavelength_preflight_action": lambda c, a: service.evaluate_action_preflight(c, **a),
    "wavelength_who": lambda c, a: graph.who(c, a["handle"], a.get("platform", "github")),
    "wavelength_search": lambda c, a: {"items": graph.search(c, a["query"], a.get("kind"), int(a.get("limit", 20)))},
    "wavelength_path": _path,
    "wavelength_owed": lambda c, a: {"items": graph.owed_items(c, int(a.get("limit", 50)))},
    "wavelength_radar": lambda c, a: {"items": radar.radar_items(c, int(a.get("limit", 30)))},
    "wavelength_pulse": lambda c, a: {"items": pulse.pulse_items(c, int(a.get("limit", 30)))},
    "wavelength_playbook": _playbook,
    "wavelength_draft_dm_context": lambda c, a: service.draft_dm(c, a),
    "wavelength_add_proof": _add_proof,
}


def _ok(rid: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _err(rid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def handle_message(msg: dict[str, Any], db_path: str | None = None) -> dict[str, Any] | None:
    """Process one JSON-RPC message. Returns ``None`` for notifications."""
    rid, method = msg.get("id"), msg.get("method")
    if method is None:
        return _err(rid, -32600, "invalid request")
    if rid is None:
        return None  # notification, e.g. notifications/initialized
    if method == "initialize":
        asked = (msg.get("params") or {}).get("protocolVersion") or PROTOCOL
        return _ok(rid, {"protocolVersion": asked, "capabilities": {"tools": {}},
                         "serverInfo": {"name": "wavelength", "version": config.VERSION}})
    if method == "ping":
        return _ok(rid, {})
    if method == "tools/list":
        return _ok(rid, {"tools": [{"name": n, "description": d, "inputSchema": s}
                                   for n, (d, s) in TOOLS.items()]})
    if method == "tools/call":
        params = msg.get("params") or {}
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in HANDLERS:
            return _err(rid, -32602, f"unknown tool {name!r}")
        try:
            conn = connect(db_path)
            try:
                result = HANDLERS[name](conn, args)
            finally:
                conn.close()
            return _ok(rid, {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]})
        except Exception as exc:  # tool errors are reported in-band per the MCP spec
            return _ok(rid, {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                             "isError": True})
    return _err(rid, -32601, f"method not found: {method}")


def serve(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout, db_path: str | None = None) -> None:
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            reply = handle_message(msg, db_path) if isinstance(msg, dict) else _err(None, -32600, "invalid request")
        except json.JSONDecodeError:
            reply = _err(None, -32700, "parse error")
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()


def main() -> None:
    import os
    serve(db_path=os.environ.get("WAVELENGTH_DB") or None)


if __name__ == "__main__":
    main()
