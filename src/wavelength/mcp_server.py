"""Stdio MCP server (JSON-RPC 2.0, newline-delimited). Standard library only."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any, TextIO

from . import config, graph, playbooks, policy, pulse, radar, service
from .db import connect

PROTOCOL = "2024-11-05"


def _schema(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required or []}


_S = {"type": "string"}
_I = {"type": "integer"}
_B = {"type": "boolean"}
_N = {"type": "number"}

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
    "wavelength_who": (
        "Collaborator card: identities with proof, reciprocity, project pauses, warm paths, owed threads.",
        _schema({"handle": _S, "platform": _S}, ["handle"]),
    ),
    "wavelength_search": (
        "Full-text search over people, creators and orgs.",
        _schema({"query": _S, "kind": _S, "limit": _I}, ["query"]),
    ),
    "wavelength_path": (
        "Warm introduction paths between two people (platform:handle or handle; src defaults to owner). "
        "Set warm_only=true to exclude one-way follows/interest edges.",
        _schema({"src": _S, "dst": _S, "max_hops": _I, "warm_only": _B}, ["dst"]),
    ),
    "wavelength_owed": ("Replies you owe people.", _schema({"limit": _I})),
    "wavelength_radar": ("Newly created repos worth a look in watched orgs.", _schema({"limit": _I})),
    "wavelength_pulse": ("Who is most active right now.", _schema({"limit": _I})),
    "wavelength_playbook": (
        "A repo's contribution rules; optionally preflight a draft PR.",
        _schema({"repo": _S, "title": _S, "body": _S, "open_prs": _I}, ["repo"]),
    ),
    "wavelength_repo_collaborators": (
        "Who to work with around a repo: owner/repo, owner, or a name fragment. Read-only, with repo rules.",
        _schema({"scope": _S, "limit": _I}, ["scope"]),
    ),
    "wavelength_draft_dm_context": (
        "Draft, deep link and reciprocity warning for a DM. Never sends.",
        _schema(
            {"handle": _S, "platform": _S, "repo": _S, "pr_number": _I, "pr_title": _S, "context": _S},
            ["handle"],
        ),
    ),
    "wavelength_add_proof": (
        "Bind another platform identity to a person, with mandatory proof.",
        _schema(
            {
                "handle": _S,
                "platform": _S,
                "other_platform": _S,
                "other_handle": _S,
                "proof": _S,
                "confidence": _N,
                "url": _S,
            },
            ["handle", "other_platform", "other_handle", "proof"],
        ),
    ),
    "wavelength_check_policy": (
        "Check global reciprocity, scoped project pauses, and optional license-rider / AI-ban text.",
        _schema(
            {
                "handle": _S,
                "platform": _S,
                "repo": _S,
                "project_tag": _S,
                "license_text": _S,
                "license_path": _S,
            }
        ),
    ),
    "wavelength_record_interaction": (
        "Record metadata-only touch (never message bodies) and optionally add a warm graph edge.",
        _schema(
            {
                "handle": _S,
                "platform": _S,
                "channel": _S,
                "direction": _S,
                "kind": _S,
                "summary": _S,
                "url": _S,
                "edge_to": _S,
                "edge_kind": _S,
                "edge_weight": _N,
            },
            ["handle", "channel", "direction", "kind"],
        ),
    ),
    "wavelength_add_by_handle": (
        "Idempotently add or resolve an entity by platform and handle.",
        _schema(
            {
                "platform": _S,
                "handle": _S,
                "name": _S,
                "kind": _S,
                "bio": _S,
                "url": _S,
                "proof": _S,
            },
            ["platform", "handle"],
        ),
    ),
    "wavelength_pause_project": (
        "Pause (or resume) a specific project tag for a collaborator without global DO_NOT_CONTACT.",
        _schema(
            {
                "handle": _S,
                "platform": _S,
                "project_tag": _S,
                "reason": _S,
                "resume": _B,
            },
            ["handle", "project_tag"],
        ),
    ),
}


def _path(conn, a: dict[str, Any]):
    src_ref = a.get("src")
    src = graph.resolve(conn, src_ref) if src_ref else graph.owner_entity(conn)
    dst = graph.resolve(conn, a["dst"])
    if src is None or dst is None:
        return {"found": False, "paths": []}
    paths = graph.find_warm_paths(
        conn, src, dst, int(a.get("max_hops", 4)), warm_only=bool(a.get("warm_only", False))
    )
    return {"found": bool(paths), "paths": paths}


def _playbook(conn, a: dict[str, Any]):
    out = playbooks.get_playbook(conn, a["repo"])
    # Audited repos carry a verdict in repo_intel even without a stored playbook.
    out["repo_policy"] = policy.check_repo_policy(conn, a["repo"])
    if a.get("title") is not None or a.get("body") is not None:
        out["preflight"] = playbooks.preflight_pr(
            conn, a["repo"], a.get("title", ""), a.get("body", ""), a.get("open_prs")
        )
    return out


def _add_proof(conn, a: dict[str, Any]):
    platform = a.get("platform", "github")
    eid = graph.find_entity(conn, platform, a["handle"])
    if eid is None:
        raise ValueError(f"unknown identity {platform}:{a['handle']}")
    graph.add_identity(
        conn,
        eid,
        a["other_platform"],
        a["other_handle"],
        a["proof"],
        float(a.get("confidence", 0.8)),
        a.get("url", ""),
    )
    return {"ok": True, "entity_id": eid}


def _check_policy(conn, a: dict[str, Any]):
    out: dict[str, Any] = {"allowed": True, "blocked_by": None}
    if a.get("handle"):
        platform = a.get("platform", "github")
        eid = graph.resolve(conn, a["handle"], platform=platform)
        if eid is None:
            out.update({"found": False, "allowed": False, "can_dm": False, "blocked_by": "UNKNOWN_ENTITY"})
        else:
            out.update(graph.check_contact_policy(conn, eid, project_tag=a.get("project_tag", "")))
            out["found"] = True
    repo = str(a.get("repo") or "").strip()
    if not repo and "/" in str(a.get("project_tag") or ""):
        repo = str(a.get("project_tag") or "").strip()
    if repo:
        rp = policy.check_repo_policy(conn, repo)
        out["repo_policy"] = rp
        if rp["blocked"]:
            out["allowed"] = False
            out["blocked_by"] = out.get("blocked_by") or rp["kind"]
    if a.get("license_text") or a.get("license_path"):
        lic = policy.check_license_rider(a.get("license_text", ""), path=a.get("license_path"))
        out["license_check"] = lic
        if lic["blocked"]:
            out["allowed"] = False
            out["blocked_by"] = out.get("blocked_by") or lic["kind"]
    return out


def _record_interaction(conn, a: dict[str, Any]):
    platform = a.get("platform", "github")
    eid = graph.resolve(conn, a["handle"], platform=platform)
    if eid is None:
        raise ValueError(f"unknown identity {platform}:{a['handle']}")
    summary, _ = policy.sanitize_public_text(a.get("summary", ""), max_len=graph.SUMMARY_MAX)
    url = str(a.get("url", "")).strip()
    tid = graph.record_touch(
        conn,
        eid,
        channel=a["channel"],
        direction=a["direction"],
        kind=a["kind"],
        summary=summary,
        url=url,
    )
    edge_added = False
    if a.get("edge_to"):
        other = graph.resolve(conn, a["edge_to"], platform=platform)
        if other is None:
            raise ValueError(f"unknown edge_to target {a['edge_to']!r}")
        ev = url or f"urn:wavelength:touch:{tid}"
        graph.add_edge(
            conn,
            eid,
            other,
            a.get("edge_kind") or a["kind"],
            ev,
            float(a.get("edge_weight", 1.0)),
        )
        edge_added = True
    return {
        "ok": True,
        "entity_id": eid,
        "touch_id": tid,
        "edge_added": edge_added,
        "reciprocity": graph.check_reciprocity(conn, eid),
    }


def _add_by_handle(conn, a: dict[str, Any]):
    return graph.add_by_handle(
        conn,
        a["platform"],
        a["handle"],
        name=a.get("name", ""),
        kind=a.get("kind", "person"),
        bio=a.get("bio", ""),
        url=a.get("url", ""),
        proof=a.get("proof", "MANUAL_HANDLE_ENTRY"),
    )


def _pause_project(conn, a: dict[str, Any]):
    platform = a.get("platform", "github")
    eid = graph.resolve(conn, a["handle"], platform=platform)
    if eid is None:
        raise ValueError(f"unknown identity {platform}:{a['handle']}")
    if a.get("resume"):
        removed = graph.resume_project(conn, eid, a["project_tag"])
        return {
            "entity_id": eid,
            "project_tag": graph.norm_project_tag(a["project_tag"]),
            "paused": False,
            "removed": removed,
        }
    return graph.pause_project(conn, eid, a["project_tag"], reason=a.get("reason", ""))


HANDLERS: dict[str, Callable[[Any, dict[str, Any]], Any]] = {
    "wavelength_doctor": lambda c, a: service.doctor_report(c),
    "wavelength_policy_status": lambda c, a: service.policy_status(c, a.get("repo")),
    "wavelength_reply_debt": lambda c, a: service.get_reply_debt_summary(c, a.get("repo"), limit=a.get("limit", 50)),
    "wavelength_daily_digest": lambda c, a: service.build_daily_digest_summary(c, a.get("limit", 5)),
    "wavelength_preflight_action": lambda c, a: service.evaluate_action_preflight(c, **a),
    "wavelength_who": lambda c, a: graph.who(c, a["handle"], a.get("platform", "github")),
    "wavelength_search": lambda c, a: {
        "items": graph.search(c, a["query"], a.get("kind"), int(a.get("limit", 20)))
    },
    "wavelength_path": _path,
    "wavelength_owed": lambda c, a: {"items": graph.owed_items(c, int(a.get("limit", 50)))},
    "wavelength_radar": lambda c, a: {"items": radar.radar_items(c, int(a.get("limit", 30)))},
    "wavelength_pulse": lambda c, a: {"items": pulse.pulse_items(c, int(a.get("limit", 30)))},
    "wavelength_playbook": _playbook,
    "wavelength_repo_collaborators": lambda c, a: graph.repo_collaborators(c, a["scope"], int(a.get("limit", 20))),
    "wavelength_draft_dm_context": lambda c, a: service.draft_dm(c, a),
    "wavelength_add_proof": _add_proof,
    "wavelength_check_policy": _check_policy,
    "wavelength_record_interaction": _record_interaction,
    "wavelength_add_by_handle": _add_by_handle,
    "wavelength_pause_project": _pause_project,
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
        return _ok(
            rid,
            {
                "protocolVersion": asked,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "wavelength", "version": config.VERSION},
            },
        )
    if method == "ping":
        return _ok(rid, {})
    if method == "tools/list":
        return _ok(
            rid,
            {"tools": [{"name": n, "description": d, "inputSchema": s} for n, (d, s) in TOOLS.items()]},
        )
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
            return _ok(
                rid,
                {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True},
            )
    return _err(rid, -32601, f"method not found: {method}")


def serve(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout, db_path: str | None = None) -> None:
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            reply = (
                handle_message(msg, db_path)
                if isinstance(msg, dict)
                else _err(None, -32600, "invalid request")
            )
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
