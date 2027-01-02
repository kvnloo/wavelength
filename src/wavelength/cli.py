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
                out["preflight"] = playbooks.preflight_pr(conn, args.repo, args.preflight_title,
                                                          args.preflight_body)
            _out(out)
        elif cmd == "repo":
            _out(graph.repo_collaborators(conn, args.scope, args.limit))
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
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
