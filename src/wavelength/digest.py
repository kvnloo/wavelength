"""Event-driven quiet-hours digest with zero-delta suppression and Rule 16 circuit breaker."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from typing import Any

from . import graph, pulse, radar
from .db import utcnow
from .policy import sanitize_public_text


def _state_key(name: str) -> str:
    return f"digest:{name}"


def _breaker_key(loop_name: str) -> str:
    return f"breaker:{loop_name.strip().lower()}"


def _get_state(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM digest_state WHERE key=?", (key,)).fetchone()
    return str(row[0]) if row else None


def _set_state(conn: sqlite3.Connection, key: str, value: str) -> None:
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO digest_state(key, value, updated_at) VALUES (?, ?, ?)",
            (key, value, utcnow()),
        )


def is_quiet_hour(hour: int, quiet_start: int = 23, quiet_end: int = 8) -> bool:
    """Return True if ``hour`` (0..23) falls within ``[quiet_start, quiet_end)``."""
    h = int(hour) % 24
    qs = int(quiet_start) % 24
    qe = int(quiet_end) % 24
    if qs == qe:
        return False
    if qs > qe:
        return h >= qs or h < qe
    return qs <= h < qe


def get_loop_state(conn: sqlite3.Connection, loop_name: str) -> dict[str, Any]:
    raw = _get_state(conn, _breaker_key(loop_name))
    default = {
        "loop_name": loop_name,
        "consecutive_failures": 0,
        "disabled": False,
        "last_error": "",
        "updated_at": "",
        "disabled_at": "",
    }
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {**default, **parsed}
    except ValueError:
        pass
    return default


def record_loop_outcome(
    conn: sqlite3.Connection,
    loop_name: str,
    ok: bool,
    error: str = "",
    max_consecutive_failures: int = 2,
) -> dict[str, Any]:
    """Rule 16 stop gate: 2 consecutive failures disable the repeating loop and emit an alert."""
    st = get_loop_state(conn, loop_name)
    now = utcnow()
    if ok:
        nxt = {
            "loop_name": loop_name,
            "consecutive_failures": 0,
            "disabled": False,
            "last_error": "",
            "updated_at": now,
            "disabled_at": "",
        }
        _set_state(conn, _breaker_key(loop_name), json.dumps(nxt, sort_keys=True))
        return {**nxt, "alert": False}

    clean_err, _ = sanitize_public_text(error, max_len=240)
    fails = int(st.get("consecutive_failures", 0)) + 1
    tripped = fails >= max(1, int(max_consecutive_failures))
    nxt = {
        "loop_name": loop_name,
        "consecutive_failures": fails,
        "disabled": bool(tripped),
        "last_error": clean_err,
        "updated_at": now,
        "disabled_at": now if tripped else st.get("disabled_at", ""),
    }
    _set_state(conn, _breaker_key(loop_name), json.dumps(nxt, sort_keys=True))
    return {**nxt, "alert": bool(tripped)}


def reset_loop_breaker(conn: sqlite3.Connection, loop_name: str) -> dict[str, Any]:
    """Manually re-enable a circuit-broken repeating loop after root-cause fix."""
    return record_loop_outcome(conn, loop_name, ok=True)


def _snapshot(conn: sqlite3.Connection) -> dict[str, Any]:
    owed = sorted(
        graph.owed_items(conn, limit=50, status="open"),
        key=lambda x: (x.get("thread_url", ""), x.get("who", "")),
    )
    radar_top = radar.radar_items(conn, limit=10)
    pulse_top = pulse.pulse_items(conn, limit=10)
    warm_rows = conn.execute(
        "SELECT t.entity_id, e.name, t.state FROM targets t "
        "JOIN entities e ON e.id = t.entity_id "
        "WHERE t.state IN ('PUBLIC_RECIP', 'WARM_BRIDGE') ORDER BY t.entity_id LIMIT 25"
    ).fetchall()
    warm_ready = [dict(r) for r in warm_rows]
    return {
        "owed": owed,
        "radar": radar_top,
        "pulse": pulse_top,
        "warm_ready": warm_ready,
    }


def _digest_hash(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_digest(
    conn: sqlite3.Connection,
    *,
    now_local: datetime | None = None,
    quiet_start: int = 23,
    quiet_end: int = 8,
    force: bool = False,
    allow_p0_breakthrough: bool = False,
    loop_name: str = "social-rsi-digest",
    commit_state: bool = True,
) -> dict[str, Any]:
    """Decide whether to emit a digest under quiet-hours, zero-delta, and Rule 16 guards."""
    loop_state = get_loop_state(conn, loop_name)
    if loop_state["disabled"]:
        return {
            "emit": False,
            "reason": "circuit_breaker_open",
            "loop_state": loop_state,
            "owed": [],
            "radar": [],
            "pulse": [],
            "warm_ready": [],
            "fingerprint": "",
        }

    now_dt = now_local or datetime.now().astimezone()
    quiet = is_quiet_hour(now_dt.hour, quiet_start=quiet_start, quiet_end=quiet_end)

    snap = _snapshot(conn)
    fp = _digest_hash(snap)
    p0_fp = _digest_hash([item["thread_url"] for item in snap["owed"]])

    last_fp = _get_state(conn, _state_key(f"{loop_name}:fingerprint")) or ""
    last_p0_fp = _get_state(conn, _state_key(f"{loop_name}:p0_fingerprint")) or ""

    emit = False
    reason = "zero_delta"

    if quiet and not force:
        if allow_p0_breakthrough and snap["owed"] and p0_fp != last_p0_fp:
            emit = True
            reason = "p0_breakthrough"
        else:
            emit = False
            reason = "quiet_hours"
    else:
        if force:
            emit = True
            reason = "forced"
        elif fp != last_fp:
            emit = True
            reason = "delta"
        else:
            emit = False
            reason = "zero_delta"

    if emit and commit_state:
        _set_state(conn, _state_key(f"{loop_name}:fingerprint"), fp)
        _set_state(conn, _state_key(f"{loop_name}:p0_fingerprint"), p0_fp)

    return {
        "emit": emit,
        "reason": reason,
        "quiet_hours": quiet,
        "loop_state": loop_state,
        "fingerprint": fp,
        "p0_fingerprint": p0_fp,
        **snap,
    }
