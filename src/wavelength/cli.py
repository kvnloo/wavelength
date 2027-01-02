"""Command line interface: ``wavelength <command>``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import (
    __version__,
    atlas,
    commons,
    demo,
    digest,
    graph,
    playbooks,
    policy,
    pulse,
    radar,
    service,
    sync_z0id,
)
from .adapters import archives, feeds, relme
from .adapters.github import GitHubClient
from .adapters.github import ingest_following as gh_following
from .adapters.github import ingest_notifications as gh_notifications
from .adapters.github import ingest_profile as gh_profile
from .adapters.github import ingest_prs as gh_prs
from .db import connect, init_db, resolve_path, stats


def _out(obj: Any) -> None:
    print(json.dumps(obj, indent=2))


def _build() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wavelength", description="Local-first, proof-backed social graph.")
    p.add_argument("--version", action="version", version=f"wavelength {__version__}")
    p.add_argument("--db", default=None, help="database path (default: $WAVELENGTH_DATA_DIR/wavelength.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create the database")
    s.add_argument("--demo", action="store_true", help="load synthetic demo data")
    s = sub.add_parser("who", help="collaborator card")
    s.add_argument("handle")
    s.add_argument("--platform", default="github")
    s = sub.add_parser("search", help="full-text search")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=20)
    s = sub.add_parser("path", help="warm introduction paths")
    s.add_argument("src")
    s.add_argument("dst")
    s.add_argument("--max-hops", type=int, default=4)
    s.add_argument("--warm-only", action="store_true", help="exclude one-way follow/interest edges")
    s = sub.add_parser("owed", help="replies you owe")
    s.add_argument("--limit", type=int, default=50)
    s = sub.add_parser("radar", help="early repo radar")
    s.add_argument("--limit", type=int, default=30)
    s.add_argument("--scan", metavar="ORGS_JSON", help="scan the orgs in this JSON file first")
    s = sub.add_parser("pulse", help="who is active")
    s.add_argument("--limit", type=int, default=30)
    s.add_argument("--recompute", action="store_true")
    s = sub.add_parser("playbook", help="repo contribution playbook")
    s.add_argument("repo")
    s.add_argument("--learn", action="store_true", help="fetch CONTRIBUTING.md from GitHub")
    s.add_argument("--preflight-title")
    s.add_argument("--preflight-body", default="")
    s.add_argument("--head-sha", default="")
    _preflight_options(s)

    sub.add_parser("doctor", help="report database health, policy coverage, reply debt and model breakers")
    pf = sub.add_parser("preflight", help="evaluate repository admission for an action")
    pf.add_argument("repo")
    pf.add_argument("--title")
    pf.add_argument("--body", default="")
    pf.add_argument("--head-sha", required=True)
    _preflight_options(pf)

    policy = sub.add_parser("policy", help="inspect or audit repository contribution policy")
    policy_sub = policy.add_subparsers(dest="operation", required=True)
    show = policy_sub.add_parser("show")
    show.add_argument("repo", nargs="?")
    discover = policy_sub.add_parser("audit-stage1a", help="record unverified source metadata")
    discover.add_argument("repo")
    discover.add_argument("source_path")
    discover.add_argument("source_sha")
    discover.add_argument("--ttl-hours", type=float, default=24)
    extract = policy_sub.add_parser("audit-stage1b", help="audit full public contribution documents")
    extract.add_argument("repo")
    extract.add_argument("documents", help="JSON mapping of repository-relative policy paths to full text")
    extract.add_argument("--ttl-hours", type=float, default=24)

    guard = sub.add_parser("guard", help="change local repository admission state")
    guard_sub = guard.add_subparsers(dest="operation", required=True)
    for operation in ("pause", "cooldown", "hard-stop", "clear"):
        command = guard_sub.add_parser(operation)
        command.add_argument("repo")
        command.add_argument("--scope-key", default="", help="optional artifact key")
        command.add_argument("--reason", default="")
        if operation == "cooldown":
            command.add_argument("--until", required=True, help="expiry timestamp in ISO 8601 format")

    queue = sub.add_parser("queue", help="manage proposed actions and local decisions")
    queue_sub = queue.add_subparsers(dest="operation", required=True)
    listing = queue_sub.add_parser("list")
    listing.add_argument("--repo")
    listing.add_argument("--status", choices=["proposed", "approved", "rejected", "deferred", "completed", "expired"])
    listing.add_argument("--limit", type=int, default=50)
    proposal = queue_sub.add_parser("propose")
    proposal.add_argument("repo")
    proposal.add_argument("path", help="JSON file with action, target, alternatives and evidence")
    digest = queue_sub.add_parser("digest")
    digest.add_argument("--limit", type=int, default=5)
    for operation in ("approve", "reject", "defer"):
        command = queue_sub.add_parser(operation)
        command.add_argument("action_id", type=int)
        if operation == "approve":
            command.add_argument("--head-sha", required=True)
            command.add_argument("--open-prs", type=int)

    z0id = sub.add_parser("z0id-import", help="import a consented, derived-only signal export")
    z0id.add_argument("path")


    s = sub.add_parser("repo", help="collaborators around a repo, owner or name fragment")
    s.add_argument("scope")
    s.add_argument("--limit", type=int, default=20)

    ing = sub.add_parser("ingest", help="pull data from a source")
    isub = ing.add_subparsers(dest="source", required=True)
    g = isub.add_parser("github")
    g.add_argument("login")
    g.add_argument("--following", action="store_true")
    g.add_argument("--prs", action="store_true")
    g.add_argument("--notifications", action="store_true")
    f = isub.add_parser("feed")
    f.add_argument("url")
    a = isub.add_parser("archive")
    a.add_argument("path")
    a.add_argument("--format", choices=["linkedin", "jsonl", "hpi", "youtube-subs"], required=True)
    a.add_argument("--platform", default="x", help="platform for jsonl archives")
    r = isub.add_parser("relme")
    r.add_argument("url")

    s = sub.add_parser("draft", help="draft a DM (never sends)")
    s.add_argument("handle")
    s.add_argument("--platform", default="github")
    s.add_argument("--repo", default="")
    s.add_argument("--pr", type=int, default=None)
    s.add_argument("--title", default="")
    s.add_argument("--context", default="")
    s = sub.add_parser("serve", help="localhost HTTP API and optional Radial Atlas frontend")
    s.add_argument("--port", type=int, default=7742)
    s.add_argument("--atlas-dir", default=None, help="bundled Radial Atlas directory to serve on localhost")
    sub.add_parser("mcp", help="MCP server on stdio")
    sub.add_parser("stats", help="row counts")
    s = sub.add_parser("add-by-handle", help="idempotently add or resolve an entity by platform and handle")
    s.add_argument("platform")
    s.add_argument("handle")
    s.add_argument("--name", default="")
    s.add_argument("--kind", default="person", choices=["person", "org", "creator", "channel", "repo"])
    s.add_argument("--bio", default="")
    s.add_argument("--url", default="")
    s.add_argument("--proof", default="MANUAL_HANDLE_ENTRY")

    s = sub.add_parser("pause-project", help="pause or resume a single project tag for a collaborator")
    s.add_argument("handle")
    s.add_argument("project_tag")
    s.add_argument("--platform", default="github")
    s.add_argument("--reason", default="")
    s.add_argument("--resume", action="store_true")

    s = sub.add_parser("check-policy", help="check contact policy, scoped project pauses, or license rider")
    s.add_argument("handle", nargs="?", default="")
    s.add_argument("--platform", default="github")
    s.add_argument("--project-tag", default="")
    s.add_argument("--license-path", default="")

    s = sub.add_parser("sync-z0id", help="read-only zero-PII sync from a private z0id Nexus SQLite database")
    s.add_argument("--nexus-db", required=True)
    s.add_argument("--wide-db", default=None)
    s.add_argument("--rsi-db", default=None)

    s = sub.add_parser("digest", help="event-driven quiet-hours digest with zero-delta & Rule 16 breaker")
    s.add_argument("--quiet-start", type=int, default=23)
    s.add_argument("--quiet-end", type=int, default=8)
    s.add_argument("--force", action="store_true")
    s.add_argument("--allow-p0", action="store_true")
    s.add_argument("--no-commit", action="store_true")
    s.add_argument("--loop-name", default="social-rsi-digest")
    s.add_argument("--reset-breaker", action="store_true")

    s = sub.add_parser("export-atlas", help="export Radial Atlas JSON (metadata only, mode 0600)")
    s.add_argument("--out", default="-")
    s.add_argument("--limit", type=int, default=500)
    s.add_argument("--include-all-creators", action="store_true")
    s = sub.add_parser("export-commons", help="write a zero-PII public bundle")
    s.add_argument("--out", default="-")
    s = sub.add_parser("import-commons", help="merge a public bundle")
    s.add_argument("path")
    return p


def _preflight_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--action-kind", default="autonomous_pr")
    parser.add_argument("--artifact-key", default="")
    parser.add_argument("--expected-source-sha")
    parser.add_argument("--loc-changed", type=int, default=0)
    parser.add_argument("--files-changed", type=int, default=0)
    counts = parser.add_mutually_exclusive_group()
    counts.add_argument("--open-prs", type=int, help="recorded current open PR count")
    counts.add_argument("--live-open-prs", action="store_true", help="fetch the current count from GitHub")
    parser.add_argument("--pr-author", default="", help="GitHub login for the live count; defaults to owner")


def _json_file(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _preflight(conn, args, title: str | None, body: str) -> dict:
    return service.evaluate_action_preflight(
        conn, args.repo, title=title, body=body, action_kind=args.action_kind, artifact_key=args.artifact_key,
        head_sha=args.head_sha, loc_changed=args.loc_changed, files_changed=args.files_changed, open_prs=args.open_prs,
        expected_source_sha=args.expected_source_sha, client=GitHubClient() if args.live_open_prs else None,
        pr_author=args.pr_author,
    )


def _policy(conn, args) -> dict:
    if args.operation == "show":
        return service.policy_status(conn, args.repo)
    if args.operation == "audit-stage1a":
        return service.audit_policy_stage1a(
            conn, args.repo, args.source_path, args.source_sha, ttl_hours=args.ttl_hours,
        )
    return service.audit_policy_stage1b(conn, args.repo, _json_file(args.documents), ttl_hours=args.ttl_hours)


def _queue(conn, args) -> dict:
    if args.operation == "list":
        return service.list_action_queue(conn, args.repo, status=args.status, limit=args.limit)
    if args.operation == "propose":
        payload = _json_file(args.path)
        if not isinstance(payload, dict) or "repo" in payload:
            raise ValueError("Proposal file must be an object without a repo field")
        return service.propose_queued_action(conn, args.repo, **payload)
    if args.operation == "digest":
        return service.build_daily_digest_summary(conn, args.limit)
    status = {"approve": "approved", "reject": "rejected", "defer": "deferred"}[args.operation]
    return service.decide_queued_action(
        conn, args.action_id, status, head_sha=getattr(args, "head_sha", ""), open_prs=getattr(args, "open_prs", None),
    )


def _ingest(args: argparse.Namespace, conn) -> Any:
    if args.source == "github":
        client = GitHubClient()
        res: dict[str, Any] = {"identities": gh_profile(conn, client, args.login)}
        if args.following:
            res["following"] = gh_following(conn, client, args.login)
        if args.prs:
            res["prs"] = gh_prs(conn, client, args.login)
        if args.notifications:
            res["owed"] = gh_notifications(conn, client, args.login)
        return res
    if args.source == "feed":
        return feeds.ingest_feed(conn, args.url)
    if args.source == "relme":
        return relme.ingest_relme(conn, args.url)
    if args.format == "linkedin":
        return archives.import_linkedin_connections(conn, args.path)
    if args.format == "jsonl":
        return archives.import_jsonl(conn, args.path, args.platform)
    if args.format == "hpi":
        return archives.import_hpi_json(conn, args.path)
    return {"subscriptions": feeds.import_youtube_subscriptions(conn, args.path)}


def _dispatch(args: argparse.Namespace) -> int:
    cmd = args.cmd
    if cmd == "init":
        path = init_db(args.db)
        if args.demo:
            with connect(args.db) as conn:
                demo.seed_demo(conn)
        print(f"initialized {path}")
        return 0
    if cmd == "mcp":
        from . import mcp_server
        mcp_server.serve(db_path=args.db)
        return 0
    if cmd == "serve":
        from . import http_api
        http_api.serve(args.db, args.port, atlas_dir=args.atlas_dir)
        return 0
    if not resolve_path(args.db).exists():
        print(f"no database at {resolve_path(args.db)}; run `wavelength init`", file=sys.stderr)
        return 2
    conn = connect(args.db)
    try:
        if cmd == "who":
            _out(graph.who(conn, args.handle, args.platform))
        elif cmd == "search":
            _out(graph.search(conn, args.query, None, args.limit))
        elif cmd == "path":
            a, b = graph.resolve(conn, args.src), graph.resolve(conn, args.dst)
            _out(graph.find_warm_paths(conn, a, b, args.max_hops, warm_only=args.warm_only) if a and b else [])
        elif cmd == "owed":
            _out(graph.owed_items(conn, args.limit))
        elif cmd == "radar":
            if args.scan:
                radar.scan(conn, GitHubClient(), radar.load_orgs(args.scan))
            _out(radar.radar_items(conn, args.limit))
        elif cmd == "pulse":
            if args.recompute:
                pulse.compute_pulse(conn)
            _out(pulse.pulse_items(conn, args.limit))
        elif cmd == "playbook":
            if args.learn:
                playbooks.learn_playbook(conn, GitHubClient(), args.repo)
            out = playbooks.get_playbook(conn, args.repo)
            if args.preflight_title is not None:
                out["preflight"] = _preflight(conn, args, args.preflight_title, args.preflight_body)
            _out(out)
        elif cmd == "repo":
            _out(graph.repo_collaborators(conn, args.scope, args.limit))
        elif cmd == "preflight":
            result = _preflight(conn, args, args.title, args.body)
            _out(result)
            return 0 if result.get("ok", result.get("allowed")) else 1
        elif cmd == "doctor":
            _out(service.doctor_report(conn))
        elif cmd == "policy":
            _out(_policy(conn, args))
        elif cmd == "guard":
            state = {"pause": "project_paused", "cooldown": "cooldown", "hard-stop": "hard_stop",
                     "clear": "active"}[args.operation]
            _out(service.set_guard_state(
                conn, args.repo, state, scope_key=args.scope_key, cooldown_until=getattr(args, "until", None),
                reason=args.reason,
            ))
        elif cmd == "queue":
            _out(_queue(conn, args))
        elif cmd == "z0id-import":
            _out(service.import_z0id_derived_signals(conn, _json_file(args.path)))
        elif cmd == "ingest":
            _out(_ingest(args, conn))
        elif cmd == "draft":
            _out(service.draft_dm(conn, {"handle": args.handle, "platform": args.platform,
                                         "repo": args.repo, "pr_number": args.pr,
                                         "pr_title": args.title, "context": args.context}))
        elif cmd == "stats":
            _out(stats(conn))
        elif cmd == "add-by-handle":
            _out(graph.add_by_handle(
                conn,
                args.platform,
                args.handle,
                name=args.name,
                kind=args.kind,
                bio=args.bio,
                url=args.url,
                proof=args.proof,
            ))
        elif cmd == "pause-project":
            eid = graph.resolve(conn, args.handle, platform=args.platform)
            if eid is None:
                raise ValueError(f"unknown identity {args.platform}:{args.handle}")
            if args.resume:
                _out({
                    "entity_id": eid,
                    "project_tag": graph.norm_project_tag(args.project_tag),
                    "paused": False,
                    "removed": graph.resume_project(conn, eid, args.project_tag),
                })
            else:
                _out(graph.pause_project(conn, eid, args.project_tag, reason=args.reason))
        elif cmd == "check-policy":
            res_pol: dict[str, Any] = {}
            if args.handle:
                eid = graph.resolve(conn, args.handle, platform=args.platform)
                if eid is None:
                    res_pol.update({
                        "found": False,
                        "allowed": False,
                        "can_dm": False,
                        "blocked_by": "UNKNOWN_ENTITY",
                    })
                else:
                    res_pol.update(graph.check_contact_policy(conn, eid, project_tag=args.project_tag))
                    res_pol["found"] = True
            if args.license_path:
                res_pol["license_check"] = policy.check_license_rider("", path=args.license_path)
            _out(res_pol)
        elif cmd == "sync-z0id":
            _out(sync_z0id.sync_from_z0id(
                conn, args.nexus_db, wide_db_path=args.wide_db, rsi_db_path=args.rsi_db
            ))
        elif cmd == "digest":
            if args.reset_breaker:
                _out(digest.reset_loop_breaker(conn, args.loop_name))
            else:
                _out(digest.compute_digest(
                    conn,
                    quiet_start=args.quiet_start,
                    quiet_end=args.quiet_end,
                    force=args.force,
                    allow_p0_breakthrough=args.allow_p0,
                    loop_name=args.loop_name,
                    commit_state=not args.no_commit,
                ))
        elif cmd == "export-atlas":
            text = json.dumps(
                atlas.export_atlas(conn, args.limit, include_all_creators=args.include_all_creators),
                indent=2,
            )
            if args.out == "-":
                print(text)
            else:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(text + "\n", encoding="utf-8")
                try:
                    os.chmod(out_path, 0o600)
                except OSError:
                    pass
        elif cmd == "export-commons":
            text = json.dumps(commons.export_commons(conn), indent=2)
            if args.out == "-":
                print(text)
            else:
                with open(args.out, "w", encoding="utf-8") as fh:
                    fh.write(text + "\n")
        elif cmd == "import-commons":
            with open(args.path, encoding="utf-8") as fh:
                _out(commons.import_commons(conn, fh.read()))
    finally:
        conn.close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build().parse_args(argv)
    try:
        return _dispatch(args)
    except (TypeError, ValueError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
