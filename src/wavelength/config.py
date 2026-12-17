"""Environment-driven configuration. Nothing personal is hardcoded."""

from __future__ import annotations

import os
from pathlib import Path

VERSION = "0.1.0"


def owner() -> str:
    """Who "you" are in the graph: a bare GitHub login or ``platform:handle``."""
    return os.environ.get("WAVELENGTH_OWNER", "").strip()


def data_dir() -> Path:
    raw = os.environ.get("WAVELENGTH_DATA_DIR", "~/.wavelength")
    return Path(raw).expanduser()


def default_db_path() -> Path:
    return data_dir() / "wavelength.db"


def github_token() -> str:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
