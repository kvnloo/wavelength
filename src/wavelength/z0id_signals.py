"""Import consented relationship metadata from a local derived-only export."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable, Mapping

from .db import immediate, utc_datetime
from .model_router import contains_private_data

_RAW_FIELDS = {"email", "phone", "message", "text", "secret", "token", "password", "dm", "body", "prompt",
               "transcript", "raw", "content", "messagetext", "rawcontent", "dmtext", "emailbody"}
_FIELDS = {"source_ref", "entity_key", "relation_type", "signal_count", "observed_at", "consented", "metadata"}
_RELATIONS = {"follow", "prior_coauthor", "collaborator", "maintainer_review", "public_pr", "saved_item", "prior_work"}
_INTEREST = {"follow", "saved_item", "prior_work"}
_FAMILIAR = {"prior_coauthor", "collaborator"}
_TOKEN = re.compile(r"[\w.:/@%#+=-]{1,512}", re.ASCII)


class RawTextRejectedError(ValueError):
    """Raw messages and prompts cannot enter a derived signal import."""


def reject_raw_content(value) -> None:
    """Check nested metadata keys before any data is persisted."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("Metadata keys must be strings")
            if re.sub(r"[^a-z0-9]", "", key.casefold()) in _RAW_FIELDS:
                raise RawTextRejectedError("Raw message and prompt fields are prohibited")
            reject_raw_content(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            reject_raw_content(item)


def _token(value, name: str) -> str:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise ValueError(f"{name} must be a bounded metadata identifier")
    if contains_private_data(value):
        raise RawTextRejectedError("Private content in signal metadata")
    return value


def _metadata(value) -> dict:
    if not isinstance(value, dict) or len(value) > 20:
        raise ValueError("Signal metadata must be a bounded object")
    for key, item in value.items():
        _token(key, "metadata key")
        if isinstance(item, str):
            _token(item, "metadata value")
        elif item is not None and type(item) not in (int, bool, float):
            raise ValueError("Signal metadata accepts scalar values")
    return value


def import_derived_signals(conn: sqlite3.Connection, records: Iterable[Mapping]) -> int:
    """Import one batch atomically. Reimporting an observation updates its count."""
    rows = []
    for record in records:
        if not isinstance(record, Mapping):
            raise ValueError("Each signal must be an object")
        reject_raw_content(record)
        if set(record) - _FIELDS:
            raise ValueError("Unrecognized signal fields")
        if record.get("consented") is not True:
            raise ValueError("An explicit consented=true is required")
        source = _token(record.get("source_ref"), "source_ref")
        entity = _token(record.get("entity_key"), "entity_key")
        relation = _token(record.get("relation_type"), "relation_type")
        if relation not in _RELATIONS:
            raise ValueError("Unrecognized relationship type")
        count = record.get("signal_count", 1)
        if type(count) is not int or not 0 < count <= 2**63 - 1:
            raise ValueError("signal_count must be a positive SQLite integer")
        observed = record.get("observed_at")
        if not isinstance(observed, str) or not observed:
            raise ValueError("observed_at is required")
        metadata = json.dumps(_metadata(record.get("metadata", {})), allow_nan=False)
        rows.append((source, entity, relation, count, utc_datetime(observed).isoformat(), metadata))
    with immediate(conn):
        conn.executemany(
            "INSERT INTO derived_signals(source_ref, entity_key, relation_type, signal_count, observed_at, "
            "consented, metadata_json) VALUES (?,?,?,?,?,1,?) "
            "ON CONFLICT(source_ref, entity_key, relation_type, observed_at) DO UPDATE SET "
            "signal_count=excluded.signal_count, metadata_json=excluded.metadata_json", rows,
        )
    return len(rows)


def summarize_relationship_evidence(conn: sqlite3.Connection, entity_key: str) -> dict:
    entity_key = _token(entity_key, "entity_key")
    rows = conn.execute(
        "SELECT source_ref, relation_type, signal_count, observed_at FROM derived_signals "
        "WHERE entity_key=? AND consented=1 ORDER BY observed_at DESC, id DESC", (entity_key,),
    )
    counts: dict[str, int] = {}
    sources = []
    for row in rows:
        relation = row["relation_type"]
        counts[relation] = counts.get(relation, 0) + row["signal_count"]
        sources.append({"source_ref": row["source_ref"], "relation_type": relation, "observed_at": row["observed_at"]})
    return {
        "entity_key": entity_key,
        "counts": counts,
        "sources": sources,
        "user_interest": bool(_INTEREST & counts.keys()),
        "known_person": bool(_FAMILIAR & counts.keys()),
        "reciprocity": False,
    }
