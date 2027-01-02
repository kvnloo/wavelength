import os
import sqlite3
import stat

import pytest

from wavelength import config
from wavelength.db import SCHEMA_VERSION, connect, init_db, stats


def test_init_creates_private_file(tmp_path):
    path = init_db(tmp_path / "wavelength.db")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_all_tables_exist(conn):
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for t in ("entities", "entities_fts", "identities", "graph_edges", "targets", "touches", "owed_queue",
              "repo_intel", "repo_playbooks", "early_repo_radar", "dev_pulse", "dev_goals",
              "commit_dep_edges", "fork_ecosystem", "http_etags", "schema_meta"):
        assert t in names


def test_stats(conn):
    assert stats(conn)["entities"] == 0


def test_readonly_blocks_writes(db_path):
    ro = connect(db_path, readonly=True)
    with pytest.raises(sqlite3.Error):
        ro.execute("INSERT INTO entities(name, kind) VALUES ('x', 'person')")
    ro.close()


def test_env_config(monkeypatch, tmp_path):
    monkeypatch.setenv("WAVELENGTH_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("WAVELENGTH_OWNER", raising=False)
    assert config.default_db_path() == tmp_path / "wavelength.db"
    assert config.owner() == ""
    monkeypatch.setenv("WAVELENGTH_OWNER", "alice-dev")
    assert config.owner() == "alice-dev"


def test_upgrade_v2_preserves_other_tables(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as old:
        old.executescript(
            "CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT);"
            "INSERT INTO schema_meta VALUES ('schema_version', '2');"
            "CREATE TABLE other_feature(id INTEGER PRIMARY KEY, value TEXT);"
            "INSERT INTO other_feature(value) VALUES ('kept');"
        )
    init_db(path)
    with connect(path) as upgraded:
        version = upgraded.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]
        assert version == SCHEMA_VERSION
        assert upgraded.execute("SELECT value FROM other_feature").fetchone()[0] == "kept"
        names = {row[0] for row in upgraded.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"repo_policy_snapshots", "derived_signals", "repo_guard_state", "lane_locks",
                "action_attempts", "action_queue", "circuit_breakers"} <= names


POLICY_TABLES = ("repo_policy_snapshots", "repo_guard_state", "lane_locks", "action_attempts",
                 "action_queue", "circuit_breakers", "derived_signals")
SOCIAL_TABLES = ("project_pauses", "sync_map", "digest_state")


def _table_counts(conn):
    names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    return {n: conn.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0] for n in names}


def _v3_db(path, absent, extra_sql):
    """A database stamped "3" by one branch: the other branch's tables are absent."""
    init_db(path)
    conn = sqlite3.connect(path)
    with conn:
        conn.execute("INSERT INTO entities(id, name, created_at, updated_at) VALUES (1, 'Ada', 'now', 'now')")
        conn.execute(extra_sql)
        for table in absent:
            conn.execute(f"DROP TABLE {table}")
        conn.execute("UPDATE schema_meta SET value='3' WHERE key='schema_version'")
    before = _table_counts(conn)
    conn.close()
    return before


def _assert_upgraded(path, before, added):
    conn = connect(path)
    try:
        after = _table_counts(conn)
        assert set(added) <= set(after)
        assert {table: after[table] for table in before} == before
        assert conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0] == "4"
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()


def test_migrate_from_v3_social_rsi_branch(tmp_path):
    path = tmp_path / "social.db"
    before = _v3_db(path, POLICY_TABLES,
                    "INSERT INTO project_pauses(entity_id, project_tag, paused_at) VALUES (1, 'demo', 'now')")
    _assert_upgraded(path, before, POLICY_TABLES)


def test_migrate_from_v3_policy_pipeline_branch(tmp_path):
    path = tmp_path / "policy.db"
    before = _v3_db(path, SOCIAL_TABLES,
                    "INSERT INTO circuit_breakers VALUES ('lane', 1, 'closed', '', '', NULL, 'now')")
    _assert_upgraded(path, before, SOCIAL_TABLES)
