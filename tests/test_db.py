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
