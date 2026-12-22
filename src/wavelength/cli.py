"""Command line interface: ``wavelength <command>``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__, atlas, commons, demo, graph, playbooks, pulse, radar, service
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
    s = sub.add_parser("export-atlas", help="export Radial Atlas JSON (metadata only, mode 0600)")
    s.add_argument("--out", default="-")
    s.add_argument("--limit", type=int, default=500)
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
            _out(graph.find_warm_paths(conn, a, b, args.max_hops) if a and b else [])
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
        elif cmd == "ingest":
            _out(_ingest(args, conn))
        elif cmd == "draft":
            _out(service.draft_dm(conn, {"handle": args.handle, "platform": args.platform,
                                         "repo": args.repo, "pr_number": args.pr,
                                         "pr_title": args.title, "context": args.context}))
        elif cmd == "stats":
            _out(stats(conn))
        elif cmd == "export-atlas":
            text = json.dumps(atlas.export_atlas(conn, args.limit), indent=2)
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
