-- Wavelength schema v4. Metadata only: raw message bodies are never stored.

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entities (
    id         INTEGER PRIMARY KEY,
    kind       TEXT NOT NULL DEFAULT 'person'
               CHECK (kind IN ('person', 'org', 'creator', 'channel', 'repo')),
    name       TEXT NOT NULL CHECK (length(trim(name)) > 0),
    bio        TEXT NOT NULL DEFAULT '',
    url        TEXT NOT NULL DEFAULT '',
    aliases    TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS entities_fts USING fts5(
    name, bio, aliases,
    content = 'entities', content_rowid = 'id',
    tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS entities_ai AFTER INSERT ON entities BEGIN
    INSERT INTO entities_fts(rowid, name, bio, aliases)
    VALUES (new.id, new.name, new.bio, new.aliases);
END;
CREATE TRIGGER IF NOT EXISTS entities_ad AFTER DELETE ON entities BEGIN
    INSERT INTO entities_fts(entities_fts, rowid, name, bio, aliases)
    VALUES ('delete', old.id, old.name, old.bio, old.aliases);
END;
CREATE TRIGGER IF NOT EXISTS entities_au AFTER UPDATE ON entities BEGIN
    INSERT INTO entities_fts(entities_fts, rowid, name, bio, aliases)
    VALUES ('delete', old.id, old.name, old.bio, old.aliases);
    INSERT INTO entities_fts(rowid, name, bio, aliases)
    VALUES (new.id, new.name, new.bio, new.aliases);
END;

-- Every identity must carry a non-empty proof and a verification time.
CREATE TABLE IF NOT EXISTS identities (
    id          INTEGER PRIMARY KEY,
    entity_id   INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    platform    TEXT NOT NULL,
    handle      TEXT NOT NULL,
    url         TEXT NOT NULL DEFAULT '',
    proof       TEXT NOT NULL CHECK (length(trim(proof)) > 0),
    confidence  REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    verified_at TEXT NOT NULL,
    UNIQUE (platform, handle)
);
CREATE INDEX IF NOT EXISTS idx_identities_entity ON identities(entity_id);

CREATE TABLE IF NOT EXISTS graph_edges (
    id           INTEGER PRIMARY KEY,
    src_id       INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    dst_id       INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    weight       REAL NOT NULL DEFAULT 1.0,
    evidence_url TEXT NOT NULL CHECK (length(trim(evidence_url)) > 0),
    created_at   TEXT NOT NULL,
    UNIQUE (src_id, dst_id, kind),
    CHECK (src_id != dst_id)
);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON graph_edges(dst_id);

-- Reciprocity state machine, one row per person you might contact.
CREATE TABLE IF NOT EXISTS targets (
    entity_id        INTEGER PRIMARY KEY REFERENCES entities(id) ON DELETE CASCADE,
    state            TEXT NOT NULL DEFAULT 'UNTOUCHED' CHECK (state IN (
        'UNTOUCHED', 'VALUE_SHIPPED', 'PUBLIC_RECIP', 'WARM_BRIDGE',
        'AWAITING_RECIP', 'COOLDOWN_30D', 'DO_NOT_CONTACT')),
    state_changed_at TEXT NOT NULL,
    cooldown_until   TEXT,
    note             TEXT NOT NULL DEFAULT ''
);

-- Interaction metadata only. There is deliberately no body column.
CREATE TABLE IF NOT EXISTS touches (
    id          INTEGER PRIMARY KEY,
    entity_id   INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    channel     TEXT NOT NULL,
    direction   TEXT NOT NULL CHECK (direction IN ('out', 'in')),
    kind        TEXT NOT NULL,
    summary     TEXT NOT NULL DEFAULT '' CHECK (length(summary) <= 280),
    url         TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_touches_entity ON touches(entity_id, occurred_at);

CREATE TABLE IF NOT EXISTS owed_queue (
    id         INTEGER PRIMARY KEY,
    entity_id  INTEGER REFERENCES entities(id) ON DELETE SET NULL,
    who        TEXT NOT NULL,
    repo       TEXT NOT NULL DEFAULT '',
    thread_url TEXT NOT NULL UNIQUE,
    status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'declined')),
    note       TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_intel (
    repo        TEXT PRIMARY KEY,
    stars       INTEGER NOT NULL DEFAULT 0,
    language    TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    topics_json TEXT NOT NULL DEFAULT '[]',
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_playbooks (
    repo           TEXT PRIMARY KEY,
    max_open_prs   INTEGER,
    default_branch TEXT NOT NULL DEFAULT 'main',
    rules_json     TEXT NOT NULL DEFAULT '[]',
    bans_json      TEXT NOT NULL DEFAULT '[]',
    reviewers_json TEXT NOT NULL DEFAULT '[]',
    sections_json  TEXT NOT NULL DEFAULT '[]',
    source_url     TEXT NOT NULL DEFAULT '',
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS early_repo_radar (
    repo          TEXT PRIMARY KEY,
    org           TEXT NOT NULL,
    stars         INTEGER NOT NULL DEFAULT 0,
    score         REAL NOT NULL DEFAULT 0,
    url           TEXT NOT NULL DEFAULT '',
    description   TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT '',
    discovered_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_radar_score ON early_repo_radar(score DESC);

CREATE TABLE IF NOT EXISTS activity (
    id          INTEGER PRIMARY KEY,
    handle      TEXT NOT NULL,
    platform    TEXT NOT NULL DEFAULT 'github',
    repo        TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    ref         TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL,
    UNIQUE (handle, platform, repo, kind, ref, occurred_at)
);
CREATE INDEX IF NOT EXISTS idx_activity_handle ON activity(handle, occurred_at);

CREATE TABLE IF NOT EXISTS dev_pulse (
    handle           TEXT PRIMARY KEY,
    label            TEXT NOT NULL,
    score            REAL NOT NULL,
    active_repos_json TEXT NOT NULL DEFAULT '[]',
    recent_commits   INTEGER NOT NULL DEFAULT 0,
    summary          TEXT NOT NULL DEFAULT '',
    computed_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dev_goals (
    id         INTEGER PRIMARY KEY,
    title      TEXT NOT NULL,
    repo       TEXT NOT NULL DEFAULT '',
    handle     TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'dropped')),
    created_at TEXT NOT NULL
);

-- child_sha builds on parent_sha. Together the rows form a commit DAG per goal.
CREATE TABLE IF NOT EXISTS commit_dep_edges (
    repo       TEXT NOT NULL,
    parent_sha TEXT NOT NULL,
    child_sha  TEXT NOT NULL,
    goal_id    INTEGER REFERENCES dev_goals(id) ON DELETE SET NULL,
    PRIMARY KEY (repo, parent_sha, child_sha)
);

CREATE TABLE IF NOT EXISTS fork_ecosystem (
    repo        TEXT NOT NULL,
    fork_repo   TEXT NOT NULL,
    stars       INTEGER NOT NULL DEFAULT 0,
    ahead_by    INTEGER,
    pushed_at   TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL,
    PRIMARY KEY (repo, fork_repo, observed_at)
);

CREATE TABLE IF NOT EXISTS http_etags (
    url        TEXT PRIMARY KEY,
    etag       TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);

-- Scoped per-project pause (distinct from global DO_NOT_CONTACT).
CREATE TABLE IF NOT EXISTS project_pauses (
    entity_id   INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    project_tag TEXT NOT NULL CHECK (length(trim(project_tag)) > 0),
    reason      TEXT NOT NULL DEFAULT '',
    paused_at   TEXT NOT NULL,
    PRIMARY KEY (entity_id, project_tag)
);
CREATE INDEX IF NOT EXISTS idx_project_pauses_tag ON project_pauses(project_tag);

-- Event-driven digest watermarks and Rule 16 circuit-breaker state.
CREATE TABLE IF NOT EXISTS digest_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Stable external source-key -> entity_id mapping for idempotent derived syncs.
CREATE TABLE IF NOT EXISTS sync_map (
    source_key TEXT PRIMARY KEY,
    entity_id  INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sync_map_entity ON sync_map(entity_id);

CREATE TABLE IF NOT EXISTS repo_policy_snapshots (
    repo_key TEXT PRIMARY KEY NOT NULL CHECK (repo_key = lower(repo_key)),
    stage TEXT NOT NULL CHECK (stage IN ('stage1a_unverified','stage1b_verified','expired','invalid')),
    source_path TEXT NOT NULL,
    source_sha TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    verified_at TEXT,
    ttl_hours REAL NOT NULL CHECK (ttl_hours > 0),
    ai_allowed TEXT NOT NULL CHECK (ai_allowed IN ('yes','no','restricted','unknown')),
    autonomous_pr_allowed TEXT NOT NULL CHECK (autonomous_pr_allowed IN ('yes','no','unknown')),
    disclosure_required TEXT NOT NULL CHECK (disclosure_required IN ('yes','no','unknown')),
    cla_or_dco TEXT NOT NULL CHECK (cla_or_dco IN ('cla','dco','either','both','none','unknown')),
    issue_first TEXT NOT NULL CHECK (issue_first IN ('yes','no','unknown')),
    human_prose_required TEXT NOT NULL CHECK (human_prose_required IN ('yes','no','unknown')),
    pr_cap INTEGER CHECK (pr_cap >= 0),
    banned_patterns_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_policy_repo ON repo_policy_snapshots(lower(repo_key));

CREATE TABLE IF NOT EXISTS repo_guard_state (
    repo_key TEXT NOT NULL CHECK (repo_key = lower(repo_key)),
    scope_key TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK (state IN ('active','cooldown','project_paused','hard_stop')),
    cooldown_until TEXT,
    reason TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repo_key, scope_key)
);

CREATE TABLE IF NOT EXISTS lane_locks (
    repo_key TEXT NOT NULL CHECK (repo_key = lower(repo_key)),
    artifact_key TEXT NOT NULL,
    owner TEXT NOT NULL,
    acquired_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (repo_key, artifact_key)
);

CREATE TABLE IF NOT EXISTS action_attempts (
    repo_key TEXT NOT NULL CHECK (repo_key = lower(repo_key)),
    artifact_key TEXT NOT NULL,
    action_kind TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempt_repo_time ON action_attempts(repo_key, created_at);

CREATE TABLE IF NOT EXISTS action_queue (
    id INTEGER PRIMARY KEY,
    repo_key TEXT NOT NULL CHECK (repo_key = lower(repo_key)),
    artifact_key TEXT NOT NULL,
    action_kind TEXT NOT NULL,
    target_url TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('proposed','approved','rejected','deferred','completed','expired')),
    primary_action TEXT NOT NULL,
    alternative_action TEXT NOT NULL,
    why_beats_alternative TEXT NOT NULL,
    wait_reason TEXT NOT NULL,
    user_evidence_json TEXT NOT NULL,
    target_evidence_json TEXT NOT NULL,
    author_family TEXT NOT NULL,
    reviewer_family TEXT NOT NULL,
    review_verdict TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    loc_changed INTEGER NOT NULL DEFAULT 0 CHECK (loc_changed >= 0),
    files_changed INTEGER NOT NULL DEFAULT 0 CHECK (files_changed >= 0),
    open_prs INTEGER CHECK (open_prs >= 0),
    policy_sha TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_queue_status ON action_queue(status, id);

CREATE TABLE IF NOT EXISTS circuit_breakers (
    lane_name TEXT PRIMARY KEY NOT NULL,
    consecutive_failures INTEGER NOT NULL CHECK (consecutive_failures >= 0),
    state TEXT NOT NULL CHECK (state IN ('closed','open')),
    last_error_class TEXT NOT NULL,
    last_error TEXT NOT NULL,
    reset_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS derived_signals (
    id INTEGER PRIMARY KEY,
    source_ref TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    relation_type TEXT NOT NULL CHECK (relation_type IN (
        'follow','prior_coauthor','collaborator','maintainer_review','public_pr','saved_item','prior_work')),
    signal_count INTEGER NOT NULL CHECK (signal_count > 0),
    observed_at TEXT NOT NULL,
    consented INTEGER NOT NULL CHECK (consented = 1),
    metadata_json TEXT NOT NULL,
    UNIQUE (source_ref, entity_key, relation_type, observed_at)
);
CREATE INDEX IF NOT EXISTS idx_signals_entity ON derived_signals(entity_key, relation_type);
