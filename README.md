# Wavelength

Wavelength is single-player, local-first infrastructure for your own Nexus SQLite graph and [Radial Atlas](https://github.com/kvnloo/radial-atlas) frontend. It keeps one SQLite file on your machine that links the same person across GitHub, X, LinkedIn, YouTube, Bluesky and Mastodon, and it only links two accounts when there is a public proof that they belong together.

You can explore your active repos, cross-platform friends, creators, and collaboration opportunities on a radial map, ask who someone is, see warm paths, track owed replies, and check whether a DM is polite right now. It speaks MCP and localhost HTTP, and it never sends a message — it drafts one and hands you a deep link.

Python 3.10 or newer, no required Python runtime dependencies, AGPL-3.0-or-later.

## What it does

- **People and creators.** One entity per person, with every identity attached to it. An identity needs a proof string (a reciprocal `rel=me` link, a GitHub profile social account, a backlink in a YouTube description). No proof, no link.
- **Radial Atlas frontend.** Four ring-1 surfaces (**Repos**, **People**, **Creators**, **Opportunities**) with **Surface**, **Warmth**, and **Velocity** lenses, curved cross-link silk bridges on selection, sortable Portfolio table, and mobile-first layout.
- **Warm paths.** Shortest chains between you and someone else, each hop with an evidence URL you can open.
- **Reciprocity.** A small state machine (untouched, value shipped, public reciprocation, awaiting reply, 30 day cooldown, do not contact) that tells you whether a DM is polite right now.
- **Owed threads.** Issues and PRs where someone is waiting on you.
- **Radar and pulse.** New repos in orgs you watch, and who has been active lately, with recency decay.
- **Playbooks.** Per-repo contribution rules parsed from CONTRIBUTING and the PR template, plus a preflight check for a draft PR.

## Architecture: single-player IaC + opt-in commons

Raw personal data and the graph are kept in separate places:

```
platform exports (Facebook, X, LinkedIn, ...)
        |
        v
z0id: private local data vault. Raw files and message text stay here.
        |
        |  derived signals only: names, counts, dates
        v
Wavelength: the graph, reciprocity state and Radial Atlas
```

- **z0id owns the data.** Raw exports, full message text and anything used for personal training live in z0id, a separate private project on your own machine. Wavelength is not a place to archive them.
- **Wavelength connects to it.** It works from derived signals, such as how many messages went each way and when the last one was. Message text does not cross over.
- **The proof rule still applies.** Some exports, Facebook's included, identify people only by name. A name is not proof, so those people stay separate and a name match is only ever an unconfirmed suggestion.
- **The connection is yours to run.** `wavelength sync-z0id` copies derived metadata from a local z0id database, one way. You can also use `ingest archive` for the formats it supports. z0id is optional. See [ARCHITECTURE.md](ARCHITECTURE.md).

The stack itself has three parts:

1. **Single-player local stack.** SQLite (`wavelength.db`, mode `0600`) + Radial Atlas UI + MCP server + localhost HTTP API on your own machine. Nothing leaves the machine.
2. **Public commons (opt in).** `wavelength export-commons` writes a zero-PII bundle containing only public proof links and public playbooks. A playbook is included only after `wavelength playbook <repo> --learn` has seen GitHub report the repo as public, and a later z0id sync of that repo withholds it until you learn it again. Others can `import-commons` it; imported links are tagged, capped at low confidence, and never re-exported.
3. **Multiplayer lives elsewhere.** Wavelength is intentionally single-player. When you are ready to collaborate live with people from your graph, briefing cards hand off to companion multiplayer apps such as [Ripple](https://github.com/kvnloo/ripple) and [Hermes Meetings](https://github.com/kvnloo/hermes-meetings).

## Do not rebuild the plumbing

Wavelength stores and reasons about the graph. Visualization, fetching and bridging are offloaded to tools that already do them well.

| Job | Tool | How Wavelength uses it |
|---|---|---|
| Radial map & briefing UI | [Radial Atlas](https://github.com/kvnloo/radial-atlas) (`atlas/`) | Adapter pinned to `kvnloo/radial-atlas`, bundled via `bundle.mjs` |
| Chat access (WhatsApp, Signal, X DMs and more) | Beeper Desktop API/MCP, mautrix bridges | Read-only chat lookup and `beeper://` draft handoff |
| Feeds for sites with none | RSSHub, plain Atom/RSS | `ingest feed <url>` |
| Identity links | granary, `rel=me` / IndieWeb | `ingest relme <url>` checks both directions |
| Personal data archives | HPI, CSV exports | `ingest archive --format hpi`, `linkedin`, `jsonl`, `youtube-subs` |
| Fuzzy duplicate people | Splink (optional extra `[resolve]`) | Candidate matching before you merge |
| Browsing the database | Datasette | Point it at `wavelength.db` (or `deploy/docker-compose.yml --profile datasette`) |

## Quickstart

One-command local setup with the Radial Atlas UI on `http://127.0.0.1:7742`:

```bash
./deploy/up.sh --demo
```

Or use the CLI directly:

```bash
pip install wavelength-db
export WAVELENGTH_OWNER=your-github-login     # optional
wavelength init --demo                        # synthetic data to play with
wavelength who carol-ml
wavelength path alice-dev carol-ml
wavelength export-atlas --out atlas/data/atlas.json
wavelength draft bob-builds --repo acme-labs/widget --pr 7 --title "Fix widget"
```

Use your own data instead of the demo:

```bash
wavelength init
wavelength ingest github your-login --following --prs
wavelength ingest relme https://your-site.example/
wavelength ingest feed "https://www.youtube.com/feeds/videos.xml?channel_id=UC..."
wavelength radar --scan examples/orgs.example.json
wavelength playbook acme-labs/widget --learn
wavelength repo widget                       # who to work with around a repo, owner or name fragment
```

GitHub calls use `GITHUB_TOKEN` or `GH_TOKEN` if set, otherwise the `gh` CLI if it is installed.

Other commands: `search`, `owed`, `pulse`, `stats`, `export-atlas`, `export-commons`, `import-commons`. See [deploy/README.md](deploy/README.md) for Docker Compose, `launchd`, and `systemd` setup.

Configuration:

| Variable | Default | Meaning |
|---|---|---|
| `WAVELENGTH_OWNER` | empty | Your own handle, used in drafts and to mark yourself in the graph |
| `WAVELENGTH_DATA_DIR` | `~/.wavelength` | Where `wavelength.db` lives (file mode `0600`) |

## MCP

Add it to any MCP client:

```json
{ "mcpServers": { "wavelength": { "command": "wavelength-mcp" } } }
```

Tools: `wavelength_who`, `wavelength_search`, `wavelength_path`, `wavelength_owed`, `wavelength_radar`, `wavelength_pulse`, `wavelength_playbook`, `wavelength_draft_dm_context`, `wavelength_add_proof`, `wavelength_repo_collaborators`, `wavelength_check_policy`, `wavelength_record_interaction`, `wavelength_add_by_handle`, `wavelength_pause_project`, `wavelength_doctor`, `wavelength_policy_status`, `wavelength_reply_debt`, `wavelength_daily_digest`, `wavelength_preflight_action`. The server speaks JSON-RPC 2.0 over stdio.

## HTTP API & Radial Atlas Host

`wavelength serve` listens on `127.0.0.1:7742`. It refuses other hosts and only sends CORS headers to localhost origins. Pass `--atlas-dir atlas/dist` to serve the bundled Radial Atlas UI alongside live `/api/v1/atlas` and `/data/atlas.json` from your SQLite graph.

```
GET  /health
GET  /api/v1/atlas?limit=500
GET  /api/v1/who/{login}?platform=github
GET  /api/v1/repo/{owner}/{name}/playbook
GET  /api/v1/owed?limit=50
GET  /api/v1/radar?limit=30
GET  /api/v1/pulse?limit=30
GET  /api/queue?status=proposed
GET  /api/reply-debt
GET  /api/digest
POST /api/queue/decide     {"action_id","status","head_sha","open_prs"}
POST /api/v1/pause-project {"node_id","project_tag","reason","resume"}
POST /api/v1/draft-dm      {"handle","platform","repo","pr_number","pr_title","context"}
```

[ARCHITECTURE.md](ARCHITECTURE.md) lists every route and which table each one writes.

## Privacy

- Everything is stored locally. Wavelength makes network calls only when you run an `ingest` or `radar` command.
- Raw exports and message text belong in z0id, not here. See [Architecture](#architecture-single-player-iac--opt-in-commons).
- Message bodies are never stored. A touch is a channel, a direction, a kind and a summary capped at 280 characters.
- Archive imports and Radial Atlas exports skip direct messages and redact email addresses and phone numbers.
- Wavelength never sends a message. `draft` and `draft-dm` return text and links.
- The commons export contains only identity links backed by a public proof, plus public playbooks and org lists.
- The database and exported atlas files are created with mode `0600`.
- CI runs `scripts/zero_leak_check.py` (and `tests/test_zero_leak.py`) so personal handles, private paths and internal names cannot be committed.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests scripts
pytest -v
python scripts/zero_leak_check.py --history
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Tests and examples use only made-up people: `alice-dev`, `bob-builds`, `carol-ml` and `acme-labs/widget`.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE). If you run a modified version as a network service, you must offer its source to the people using it.
