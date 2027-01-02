import os
import sqlite3
import stat

import pytest

from wavelength import config
from wavelength.db import connect, init_db, stats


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
        assert upgraded.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0] == "3"
        assert upgraded.execute("SELECT value FROM other_feature").fetchone()[0] == "kept"
        names = {row[0] for row in upgraded.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"repo_policy_snapshots", "derived_signals", "repo_guard_state", "lane_locks",
                "action_attempts", "action_queue", "circuit_breakers"} <= names
