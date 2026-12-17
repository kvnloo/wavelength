# Wavelength

Wavelength is a local-first map of the people you build with. It keeps one SQLite file on your machine that links the same person across GitHub, X, LinkedIn, YouTube, Bluesky and Mastodon, and it only links two accounts when there is a public proof that they belong together.

You can ask it who someone is, how you are connected to them, whether you owe them a reply, and whether it is a good moment to message them. It speaks MCP, so an agent can ask the same questions. It never sends a message. It drafts one and hands you a deep link.

Python 3.10 or newer, no required dependencies, AGPL-3.0-or-later.

## What it does

- **People and creators.** One entity per person, with every identity attached to it. An identity needs a proof string (a reciprocal `rel=me` link, a GitHub profile social account, a backlink in a YouTube description). No proof, no link.
- **Warm paths.** Shortest chains between you and someone else, each hop with an evidence URL you can open.
- **Reciprocity.** A small state machine (untouched, value shipped, public reciprocation, awaiting reply, 30 day cooldown, do not contact) that tells you whether a DM is polite right now.
- **Owed threads.** Issues and PRs where someone is waiting on you.
- **Radar and pulse.** New repos in orgs you watch, and who has been active lately, with recency decay.
- **Playbooks.** Per-repo contribution rules parsed from CONTRIBUTING and the PR template, plus a preflight check for a draft PR.

## The network effect, in three layers

1. **Local.** SQLite plus MCP on your own machine. Useful alone, and nothing leaves the machine.
2. **Public commons (opt in).** `wavelength export-commons` writes a bundle with only public proof links and public playbooks. No names, no touches, no notes, no private imports. Others can `import-commons` it. Imported links are tagged and capped at low confidence, and are never re-exported.
3. **Multiplayer.** Shared bundles let a group of people see the same verified identity links and playbooks, so each person starts with a bigger graph than they could build alone.

## Do not rebuild the plumbing

Wavelength stores and reasons about the graph. Fetching and bridging is left to tools that already do it well.

| Job | Tool | How Wavelength uses it |
|---|---|---|
| Chat access (WhatsApp, Signal, X DMs and more) | Beeper Desktop API/MCP, mautrix bridges | Read-only chat lookup and `beeper://` draft handoff |
| Feeds for sites with none | RSSHub, plain Atom/RSS | `ingest feed <url>` |
| Identity links | granary, `rel=me` / IndieWeb | `ingest relme <url>` checks both directions |
| Personal data archives | HPI, CSV exports | `ingest archive --format hpi`, `linkedin`, `jsonl`, `youtube-subs` |
| Fuzzy duplicate people | Splink (optional extra `[resolve]`) | Candidate matching before you merge |
| Browsing the database | Datasette | Point it at `wavelength.db` |

## Quickstart

```
pip install wavelength-db
export WAVELENGTH_OWNER=your-github-login     # optional
wavelength init --demo                          # synthetic data to play with
wavelength who carol-ml
wavelength path alice-dev carol-ml
wavelength draft bob-builds --repo acme-labs/widget --pr 7 --title "Fix widget"
```

Use your own data instead of the demo:

```
wavelength init
wavelength ingest github your-login --following --prs
wavelength ingest relme https://your-site.example/
wavelength ingest feed "https://www.youtube.com/feeds/videos.xml?channel_id=UC..."
wavelength radar --scan examples/orgs.example.json
wavelength playbook acme-labs/widget --learn
```

GitHub calls use `GITHUB_TOKEN` or `GH_TOKEN` if set, otherwise the `gh` CLI if it is installed.

Other commands: `search`, `owed`, `pulse`, `stats`, `export-commons`, `import-commons`.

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

Tools: `wavelength_who`, `wavelength_search`, `wavelength_path`, `wavelength_owed`, `wavelength_radar`, `wavelength_pulse`, `wavelength_playbook`, `wavelength_draft_dm_context`, `wavelength_add_proof`. The server speaks JSON-RPC 2.0 over stdio.

## HTTP API

`wavelength serve` listens on `127.0.0.1:7742`. It refuses other hosts and only sends CORS headers to localhost origins.

```
GET  /health
GET  /api/v1/who/{login}?platform=github
GET  /api/v1/repo/{owner}/{name}/playbook
GET  /api/v1/owed?limit=50
GET  /api/v1/radar?limit=30
GET  /api/v1/pulse?limit=30
POST /api/v1/draft-dm      {"handle","platform","repo","pr_number","pr_title","context"}
```

## Privacy

- Everything is stored locally. Wavelength makes network calls only when you run an `ingest` or `radar` command.
- Message bodies are never stored. A touch is a channel, a direction, a kind and a summary capped at 280 characters.
- Archive imports skip direct messages and drop email addresses.
- Wavelength never sends a message. `draft` and `draft-dm` return text and links.
- The commons export contains only identity links backed by a public proof, plus public playbooks and org lists.
- The database is created with mode `0600`.
- CI runs `scripts/zero_leak_check.py` (and `tests/test_zero_leak.py`) so personal handles, private paths and internal names cannot be committed.

## Development

```
pip install -e ".[dev]"
ruff check src tests
pytest -v
python scripts/zero_leak_check.py --history
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Tests and examples use only made-up people: `alice-dev`, `bob-builds`, `carol-ml` and `acme-labs/widget`.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE). If you run a modified version as a network service, you must offer its source to the people using it.
