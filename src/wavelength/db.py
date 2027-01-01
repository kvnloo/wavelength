"""SQLite access: schema creation, hardened file permissions, connections."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from urllib.parse import quote

from . import config

SCHEMA_VERSION = "2"


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_path(db_path: str | os.PathLike | None = None) -> Path:
    return Path(db_path).expanduser() if db_path else config.default_db_path()


def _schema_sql() -> str:
    return resources.files("wavelength").joinpath("schema.sql").read_text(encoding="utf-8")


def _harden(path: Path) -> None:
    """chmod 600 the database and its WAL/SHM sidecars."""
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(path) + suffix)
        if p.exists():
            os.chmod(p, 0o600)


def init_db(db_path: str | os.PathLike | None = None) -> Path:
    """Create (or upgrade in place) the database. Safe to call repeatedly."""
    path = resolve_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not path.exists():
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            conn.executescript(_schema_sql())
        except sqlite3.OperationalError as exc:
            if "fts5" in str(exc).lower():
                raise RuntimeError("This Python's sqlite3 was built without FTS5.") from exc
            raise
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
            (SCHEMA_VERSION,),
        )
        conn.commit()
    finally:
        conn.close()
    _harden(path)
    return path


def connect(db_path: str | os.PathLike | None = None, readonly: bool = False) -> sqlite3.Connection:
    path = resolve_path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"No database at {path}. Run `wavelength init` first.")
    if readonly:
        conn = sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True)
    else:
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA journal_mode=WAL")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    if not readonly:
        _harden(path)
    return conn


@contextmanager
def session(db_path: str | os.PathLike | None = None, readonly: bool = False) -> Iterator[sqlite3.Connection]:
    conn = connect(db_path, readonly=readonly)
    try:
        yield conn
    finally:
        conn.close()


def stats(conn: sqlite3.Connection) -> dict[str, int]:
    tables = ("entities", "identities", "graph_edges", "touches", "owed_queue",
              "repo_playbooks", "early_repo_radar", "dev_pulse", "activity", "project_pauses")
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}


def get_meta(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM schema_meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    with conn:
        conn.execute("INSERT OR REPLACE INTO schema_meta(key, value) VALUES (?, ?)", (key, value))
