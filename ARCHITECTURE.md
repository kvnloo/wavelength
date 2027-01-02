# Architecture: one source of truth per fact

```text
<z0id-vault>/nexus.db              private vault, guarded by 17 triggers. Source of record.
        │  wavelength sync-z0id    one way, metadata only
        ▼
~/.wavelength/wavelength.db        derived graph + repo policy + action queue (SQLite, mode 0600)
        ├── wavelength serve       http_api.py (localhost only) + atlas/
        │       └── Radial Atlas UI (phone and desktop)
        ├── wavelength-mcp         mcp_server.py, 19 tools: agents, oss-factory
        └── wavelength CLI
```

The social surfaces in `kvnloo/elements` (pull request `kvnloo/elements#247`: collaborator cards,
editable drafts and Wavelength feeds) and `oss-factory` should read through the HTTP API, MCP or CLI, never their own copy.

## Who owns what

| Fact | Lives in | Written by |
| --- | --- | --- |
| People, identities, touches | vault, then derived tables | `sync-z0id`, ingest, MCP |
| Holds, bans, reply debt | derived tables | `sync-z0id`, `graph.py` |
| Per-person project pause | `project_pauses` | `graph.pause_project` (UI, MCP) |
| Repo pause, cooldown, hard stop | `repo_guard_state` | UI pause, `wavelength guard` |
| Repo policy audit | `repo_policy_snapshots` | `wavelength policy audit-*` |
| Proposals and decisions | `action_queue` | `wavelength queue`, UI Queue |
| Atlas feedback | `feedback.jsonl` beside the DB | UI |

A derived database can be rebuilt from the vault. Pauses, audits, queue decisions and feedback
exist only in `wavelength.db` and beside it, so back those up; they are not derived.

## HTTP routes

GET `/health`, `/api/health`, `/api/policy`, `/api/reply-debt`, `/api/queue`, `/api/digest`,
`/api/v1/{atlas,owed,radar,pulse,pauses}`, `/api/v1/policy/{handle}`, `/api/v1/who/{handle}`,
`/api/v1/repo/{owner}/{repo}/playbook`, `/data/atlas.json`.

POST `/api/queue/decide`, `/api/preflight`, `/api/v1/pause-project`, `/api/v1/feedback`,
`/api/v1/draft-dm`. Nothing here sends a message or touches a forge.

## Atlas UI

`atlas/` holds only Wavelength's files. The engine is `kvnloo/radial-atlas`, pinned in
`atlas/package.json`, with our changes in `atlas/engine.patch` (applied by `deploy/up.sh`).
Move the pin and regenerate the patch together. Without a live API the Queue and action
buttons do not appear.

Approving in the UI binds to the commit shown on the card. It does not ask the forge whether
that commit is still the head, so re-check before acting on an approval.
