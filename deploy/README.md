# Self-Hosting Wavelength (Single-Player IaC)

Wavelength is a single-player local stack:

- **SQLite graph (`wavelength.db`, mode `0600`)** — proof-backed identities, reciprocity state, playbooks, radar, pulse, and owed threads.
- **Radial Atlas UI (`atlas/`)** — bundled from [`kvnloo/radial-atlas`](https://github.com/kvnloo/radial-atlas) without copying engine source into this repository.
- **Localhost API + MCP (`127.0.0.1:7742`, stdio MCP)** — draft-only, never binds publicly, never sends messages.

Raw platform exports and message text are not part of this stack. They belong in z0id, a separate private local vault, and Wavelength receives only derived signals (names, counts, dates). See [Architecture](../README.md#architecture-single-player-iac--opt-in-commons).

Multiplayer rooms and shared live spaces are intentionally outside Wavelength; action links hand off to **Ripple** (`kvnloo/ripple`) and **Hermes Meetings** (`kvnloo/hermes-meetings`).

## Option 1: One-command native setup (macOS & Linux)

```bash
./deploy/up.sh --demo
# Opens http://127.0.0.1:7742 with live /api/v1/atlas + Radial Atlas UI
```

Use your own database instead of demo data:

```bash
./deploy/up.sh --db ~/.wavelength/wavelength.db
```

If you already have a local checkout of `kvnloo/radial-atlas` (offline build):

```bash
./deploy/up.sh --demo --atlas-engine /path/to/radial-atlas
```

## Option 2: Docker Compose (Linux host localhost)

```bash
cd deploy
WAVELENGTH_DEMO=1 docker compose up --build
# Optional read-only SQLite browser on http://127.0.0.1:8001:
docker compose --profile datasette up -d
```

## Option 3: Background service

- **macOS (`launchd`)**: copy `deploy/launchd/com.wavelength.server.plist.example` to `~/Library/LaunchAgents/com.wavelength.server.plist`, adjust paths, then `launchctl load ~/Library/LaunchAgents/com.wavelength.server.plist`.
- **Linux (`systemd --user`)**: copy `deploy/systemd/wavelength.service.example` to `~/.config/systemd/user/wavelength.service`, adjust paths, then `systemctl --user enable --now wavelength`.
