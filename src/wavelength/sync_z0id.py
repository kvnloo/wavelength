"""Read-only, zero-PII derived sync from a private z0id Nexus SQLite vault into Wavelength."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import graph
from .db import utcnow
from .policy import (
    _AUDITED_OPEN_TIERS,
    REPO_POLICY_SEVERITY,
    check_license_rider,
    has_sensitive_material,
    sanitize_public_text,
)

PRIVATE_PLATFORMS = {"email", "phone", "sms", "imessage", "whatsapp", "signal", "telegram_phone"}
URL_PLATFORMS = {"website", "url", "homepage", "blog"}
SAFE_URL_RE = re.compile(r"^https?://", re.I)
DANGEROUS_URI_RE = re.compile(r"(?:^|\s)(?:javascript|vbscript|data|file)\s*:", re.I)

KIND_MAP: dict[str, str] = {
    "person": "person",
    "channel": "channel",
    "creator": "creator",
    "repo": "repo",
    "company": "org",
    "org": "org",
    "site": "org",
    "video": "org",
    "social_post": "org",
    "skill_pack": "org",
}

STATE_MAP: dict[str, str] = {
    "HARD_STOP": "DO_NOT_CONTACT",
    "DO_NOT_CONTACT": "DO_NOT_CONTACT",
    "COOLDOWN_30D": "COOLDOWN_30D",
    "AWAITING_RECIP": "AWAITING_RECIP",
    "DIRECT": "WARM_BRIDGE",
    "WARM_BRIDGE": "WARM_BRIDGE",
    "PUBLIC_RECIP": "PUBLIC_RECIP",
    "VALUE_SHIPPED": "VALUE_SHIPPED",
    "UNSEEN": "UNTOUCHED",
    "UNTOUCHED": "UNTOUCHED",
}

STATE_SEVERITY: dict[str, int] = {
    "DO_NOT_CONTACT": 0,
    "AWAITING_RECIP": 1,
    "COOLDOWN_30D": 2,
    "WARM_BRIDGE": 3,
    "PUBLIC_RECIP": 4,
    "VALUE_SHIPPED": 5,
    "UNTOUCHED": 6,
}


def _open_readonly(path: str | os.PathLike[str]) -> sqlite3.Connection:
    resolved = Path(path).expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"z0id database not found: {resolved}")
    con = sqlite3.connect(f"file:{quote(str(resolved))}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only=ON")
    return con


def _tables(con: sqlite3.Connection) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}


def _cols(con: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in con.execute(f"PRAGMA table_info({table})").fetchall()}


def _safe_url(url: str | None) -> str:
    u = str(url or "").strip()
    if not u or not SAFE_URL_RE.match(u) or has_sensitive_material(u):
        return ""
    return u


def _parse_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x) for x in parsed]
    except ValueError:
        pass
    return []


def _effective_repo_policy_tier(raw_tier: str | None, raw_note: str | None) -> str:
    """Return effective policy tier for one source row, escalating unaudited/non-open blocking notes."""
    tier = str(raw_tier or "").strip().upper()
    if tier.startswith("POLICY:"):
        tier = tier[7:].strip()
    note = str(raw_note or "").strip()
    if note and tier not in _AUDITED_OPEN_TIERS:
        lic = check_license_rider(note)
        if lic["blocked"] and lic["kind"]:
            cand = str(lic["kind"]).upper()
            if REPO_POLICY_SEVERITY.get(cand, 0) > REPO_POLICY_SEVERITY.get(tier, -1):
                return cand
    return tier


def _merge_repo_policy_topics(
    existing_topics: list[str],
    incoming_tier: str | None,
) -> tuple[list[str], str | None]:
    """Merge a structured repo policy tier into ``topics_json``, keeping the strictest tier."""
    non_policy: list[str] = []
    best_tier: str | None = None
    best_sev = -1

    def _consider(raw_tier: str | None) -> None:
        nonlocal best_tier, best_sev
        t = str(raw_tier or "").strip().upper()
        if t.startswith("POLICY:"):
            t = t[7:].strip()
        if not t:
            return
        sev = REPO_POLICY_SEVERITY.get(t, 1)
        if sev > best_sev:
            best_sev = sev
            best_tier = t

    for item in existing_topics:
        s = str(item or "").strip()
        if not s:
            continue
        if s.lower().startswith("policy:"):
            _consider(s)
        elif s not in non_policy:
            non_policy.append(s)
    _consider(incoming_tier)
    if best_tier:
        non_policy.append(f"policy:{best_tier}")
    return non_policy, best_tier


def _sanitize_list(items: list[str], counters: dict[str, int]) -> list[str]:
    out: list[str] = []
    for item in items:
        clean, changed = sanitize_public_text(item, max_len=200)
        if changed:
            counters["redacted_fields"] += 1
        if clean:
            out.append(clean)
    return out


def _norm_ident_handle(platform: str, raw: str) -> str:
    val = str(raw or "").strip()
    if "://" in val or any(
        d in val.lower() for d in ("github.com/", "x.com/", "twitter.com/", "linkedin.com/", "youtube.com/", "youtu.be/")
    ):
        val = val.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    if platform == "github" and "github.com/" in val.lower():
        val = val.rstrip("/").split("/")[-1]
    elif platform == "x" and ("x.com/" in val.lower() or "twitter.com/" in val.lower()):
        val = val.rstrip("/").split("/")[-1]
    elif platform == "linkedin" and "linkedin.com/in/" in val.lower():
        val = val.rstrip("/").split("/in/")[-1].strip("/")
    elif platform == "linkedin" and val.lower().startswith("in/"):
        val = val[3:].strip("/")
    elif platform == "youtube" and ("youtube.com/" in val.lower() or "youtu.be/" in val.lower()):
        val = val.rstrip("/").split("/")[-1]
    return graph.norm_handle(val)


def _infer_entity_identity(source_key: str, url: str) -> tuple[str, str, str] | None:
    if source_key.startswith("person:gh:"):
        handle = source_key.split("person:gh:", 1)[1].strip()
        if handle:
            return ("github", handle, "Z0ID_NEXUS_ENTITY")
    if source_key.startswith("channel:yt:"):
        handle = source_key.split("channel:yt:", 1)[1].strip()
        if handle:
            return ("youtube", handle, "Z0ID_YT_SUBSCRIPTION")
    if source_key.startswith("person:yt:"):
        handle = source_key.split("person:yt:", 1)[1].strip()
        if handle:
            return ("youtube", handle, "Z0ID_NEXUS_ENTITY")
    if source_key.startswith("person:x:"):
        handle = source_key.split("person:x:", 1)[1].strip()
        if handle:
            return ("x", handle, "Z0ID_NEXUS_ENTITY")
    if source_key.startswith("person:li:"):
        handle = source_key.split("person:li:", 1)[1].strip()
        if handle:
            return ("linkedin", handle, "Z0ID_NEXUS_ENTITY")
    if source_key.startswith("channel:") and "youtube.com/" in url.lower():
        tail = url.rstrip("/").split("/")[-1].strip()
        if tail:
            return ("youtube", tail, "Z0ID_YT_SUBSCRIPTION")
    return None


def sync_from_z0id(
    conn: sqlite3.Connection,
    nexus_db_path: str | os.PathLike[str],
    *,
    wide_db_path: str | os.PathLike[str] | None = None,
    rsi_db_path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Sync public/derived social-graph metadata from z0id Nexus SQLite (read-only, zero-PII).

    Never reads private message body tables (e.g. ``dm_messages``) and never copies emails,
    phone numbers, tokens, or local filesystem paths into Wavelength.
    """
    src = _open_readonly(nexus_db_path)
    counters: dict[str, int] = {
        "entities": 0,
        "identities": 0,
        "edges": 0,
        "yt_follows": 0,
        "targets_synced": 0,
        "owed_synced": 0,
        "repo_intel_synced": 0,
        "playbooks_synced": 0,
        "radar_synced": 0,
        "pulse_synced": 0,
        "goals_synced": 0,
        "forks_synced": 0,
        "redacted_fields": 0,
        "skipped_pii_rows": 0,
        "wide_repos_synced": 0,
        "repo_policies_synced": 0,
        "rsi_summary_synced": 0,
    }
    now = utcnow()

    try:
        src_tables = _tables(src)
        key_to_eid: dict[str, int] = {
            r[0]: int(r[1])
            for r in conn.execute("SELECT source_key, entity_id FROM sync_map").fetchall()
        }
        ident_to_eid: dict[tuple[str, str], int] = {
            (str(r[0]).lower(), str(r[1]).lower()): int(r[2])
            for r in conn.execute("SELECT platform, handle, entity_id FROM identities").fetchall()
        }
        key_to_url: dict[str, str] = {}
        key_to_kind: dict[str, str] = {}
        repo_canonical: dict[str, str] = {}
        repo_topics_map: dict[str, list[str]] = {}
        source_policy_seen: set[str] = set()
        synced_policy_repos: set[str] = set()
        nexus_desc_repos: set[str] = set()
        nexus_open_tier_repos: set[str] = set()
        for r in conn.execute("SELECT repo, topics_json FROM repo_intel").fetchall():
            rk = str(r[0]).lower()
            repo_canonical[rk] = str(r[0])
            repo_topics_map[rk] = _parse_json_list(r[1])

        def _reset_stale_policy_topics_once(rk: str) -> None:
            if rk in source_policy_seen:
                return
            source_policy_seen.add(rk)
            repo_topics_map[rk] = [
                t for t in repo_topics_map.get(rk, []) if not str(t).strip().lower().startswith("policy:")
            ]

        def _bind_identity(
            eid: int,
            platform: str,
            raw_handle: str,
            proof: str,
            confidence: float = 0.8,
            raw_url: str = "",
        ) -> bool:
            p = str(platform or "").strip().lower()
            if not p or p in PRIVATE_PLATFORMS:
                counters["skipped_pii_rows"] += 1
                return False
            if has_sensitive_material(raw_handle) or DANGEROUS_URI_RE.search(str(raw_handle or "")):
                counters["skipped_pii_rows"] += 1
                return False
            if raw_url and DANGEROUS_URI_RE.search(str(raw_url)):
                counters["skipped_pii_rows"] += 1
                return False
            if p in URL_PLATFORMS and not _safe_url(raw_handle):
                counters["skipped_pii_rows"] += 1
                return False
            h = _norm_ident_handle(p, raw_handle)
            if not h or has_sensitive_material(h) or DANGEROUS_URI_RE.search(h):
                counters["skipped_pii_rows"] += 1
                return False
            safe_u = _safe_url(raw_url)
            clean_proof, pr_changed = sanitize_public_text(proof or "Z0ID_NEXUS_SYNC", max_len=120)
            if pr_changed:
                counters["redacted_fields"] += 1
            if not clean_proof:
                clean_proof = "Z0ID_NEXUS_SYNC"

            existing = ident_to_eid.get((p, h))
            if existing is not None and existing != eid:
                return False
            if existing is None:
                conn.execute(
                    "INSERT OR IGNORE INTO identities"
                    "(entity_id, platform, handle, url, proof, confidence, verified_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (eid, p, h, safe_u, clean_proof, confidence, now),
                )
                ident_to_eid[(p, h)] = eid
                counters["identities"] += 1
            elif safe_u:
                conn.execute(
                    "UPDATE identities SET url=COALESCE(NULLIF(?, ''), url) "
                    "WHERE platform=? AND handle=?",
                    (safe_u, p, h),
                )
            return True

        def _ensure_entity_for_key(
            source_key: str,
            label: str,
            raw_kind: str,
            raw_url: str = "",
            raw_bio: str = "",
        ) -> int | None:
            raw_label = "" if DANGEROUS_URI_RE.search(str(label or "")) else (label or source_key)
            if raw_label == "" and label:
                counters["redacted_fields"] += 1
            clean_name, name_changed = sanitize_public_text(raw_label or source_key, max_len=120)
            if name_changed:
                counters["redacted_fields"] += 1
            if not clean_name:
                clean_name = source_key[:80]
            clean_bio, bio_changed = sanitize_public_text(raw_bio, max_len=240)
            if bio_changed:
                counters["redacted_fields"] += 1
            safe_u = _safe_url(raw_url)
            if raw_url and not safe_u and has_sensitive_material(raw_url):
                counters["redacted_fields"] += 1
            kind = KIND_MAP.get(str(raw_kind or "").lower(), "person")
            key_to_url[source_key] = safe_u
            key_to_kind[source_key] = str(raw_kind or "").lower()

            eid = key_to_eid.get(source_key)
            inferred = _infer_entity_identity(source_key, safe_u)
            if eid is None and inferred is not None:
                p, h, _ = inferred
                eid = ident_to_eid.get((p.lower(), graph.norm_handle(h)))

            if eid is None:
                cur = conn.execute(
                    "INSERT INTO entities(kind, name, bio, url, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (kind, clean_name, clean_bio, safe_u, now, now),
                )
                eid = int(cur.lastrowid)
            else:
                conn.execute(
                    "UPDATE entities SET kind=?, name=?, bio=COALESCE(NULLIF(?, ''), bio), "
                    "url=COALESCE(NULLIF(?, ''), url), updated_at=? WHERE id=?",
                    (kind, clean_name, clean_bio, safe_u, now, eid),
                )

            conn.execute(
                "INSERT OR REPLACE INTO sync_map(source_key, entity_id) VALUES (?, ?)",
                (source_key, eid),
            )
            key_to_eid[source_key] = eid

            if inferred is not None:
                p, h, proof = inferred
                _bind_identity(eid, p, h, proof, 0.85, safe_u)
            return eid

        with conn:
            # 1. Entities
            if "entities" in src_tables:
                ent_cols = _cols(src, "entities")
                has_meta = "meta_json" in ent_cols
                q = (
                    "SELECT id, kind, label, url"
                    + (", meta_json" if has_meta else "")
                    + " FROM entities ORDER BY id"
                )
                for row in src.execute(q).fetchall():
                    bio = ""
                    if has_meta and row["meta_json"]:
                        try:
                            meta = json.loads(row["meta_json"])
                            if isinstance(meta, dict):
                                bio = str(meta.get("bio") or meta.get("description") or "")
                        except ValueError:
                            bio = ""
                    _ensure_entity_for_key(
                        str(row["id"]),
                        str(row["label"] or row["id"]),
                        str(row["kind"] or "person"),
                        str(row["url"] or ""),
                        bio,
                    )
                    counters["entities"] += 1

            # 2. Identities (strictly skipping private platforms & PII)
            if "identities" in src_tables:
                id_cols = _cols(src, "identities")
                handle_col = "handle_or_url" if "handle_or_url" in id_cols else "handle"
                for row in src.execute(
                    f"SELECT person_id, platform, {handle_col} AS h, proof FROM identities"
                ).fetchall():
                    pid = str(row["person_id"])
                    plat = str(row["platform"] or "").strip().lower()
                    raw_h = str(row["h"] or "").strip()
                    if (
                        plat in PRIVATE_PLATFORMS
                        or has_sensitive_material(raw_h)
                        or DANGEROUS_URI_RE.search(raw_h)
                        or (plat in URL_PLATFORMS and not _safe_url(raw_h))
                    ):
                        counters["skipped_pii_rows"] += 1
                        continue
                    eid = key_to_eid.get(pid)
                    if eid is None:
                        eid = _ensure_entity_for_key(pid, raw_h or pid, "person")
                    if eid is not None:
                        _bind_identity(
                            eid,
                            plat,
                            raw_h,
                            str(row["proof"] or "Z0ID_IDENTITY"),
                            0.85,
                            raw_h if SAFE_URL_RE.match(raw_h) else "",
                        )

            # 3. Graph edges (including all YouTube follows)
            if "graph_edges" in src_tables:
                edge_cols = _cols(src, "graph_edges")
                has_weight = "weight" in edge_cols
                has_ev = "evidence_url" in edge_cols
                q = (
                    "SELECT src, dst, kind"
                    + (", weight" if has_weight else ", 1.0 AS weight")
                    + (", evidence_url" if has_ev else ", '' AS evidence_url")
                    + " FROM graph_edges"
                )
                for row in src.execute(q).fetchall():
                    s_key = str(row["src"] or "").strip()
                    d_key = str(row["dst"] or "").strip()
                    kind = str(row["kind"] or "related").strip().lower()
                    if not s_key or not d_key or s_key == d_key:
                        continue
                    s_eid = key_to_eid.get(s_key)
                    if s_eid is None:
                        s_kind = "channel" if s_key.startswith("channel:") else "person"
                        s_eid = _ensure_entity_for_key(s_key, s_key.split(":")[-1], s_kind)
                    d_eid = key_to_eid.get(d_key)
                    if d_eid is None:
                        d_kind = "channel" if d_key.startswith("channel:") else "person"
                        d_eid = _ensure_entity_for_key(d_key, d_key.split(":")[-1], d_kind)
                    if s_eid is None or d_eid is None or s_eid == d_eid:
                        continue

                    raw_ev = str(row["evidence_url"] or "").strip()
                    ev = _safe_url(raw_ev)
                    if raw_ev and not ev and has_sensitive_material(raw_ev):
                        counters["redacted_fields"] += 1
                    if not ev:
                        ev = (
                            key_to_url.get(d_key)
                            or key_to_url.get(s_key)
                            or f"urn:z0id:nexus-edge:{kind}"
                        )
                    weight = float(row["weight"] if row["weight"] is not None else 1.0)
                    conn.execute(
                        "INSERT INTO graph_edges(src_id, dst_id, kind, weight, evidence_url, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(src_id, dst_id, kind) DO UPDATE SET "
                        "weight=MAX(graph_edges.weight, excluded.weight), "
                        "evidence_url=CASE WHEN graph_edges.evidence_url LIKE 'urn:%' "
                        "THEN excluded.evidence_url ELSE graph_edges.evidence_url END",
                        (s_eid, d_eid, kind, weight, ev, now),
                    )
                    counters["edges"] += 1
                    if kind == "follows" and (
                        d_key.startswith("channel:yt:") or key_to_kind.get(d_key) == "channel"
                    ):
                        counters["yt_follows"] += 1

            # 4. People ledger + targets reciprocity state machine (strictest state preserved)
            if "people_ledger" in src_tables and "targets" in src_tables:
                t_cols = _cols(src, "targets")
                p_cols = _cols(src, "people_ledger")
                has_cooldown = "cooldown_until" in t_cols
                has_notes = "notes" in p_cols
                has_yt = "yt" in p_cols
                has_x = "x" in p_cols
                has_li = "linkedin" in p_cols
                has_web = "website" in p_cols

                select_parts = [
                    "p.id AS pid",
                    "p.gh AS gh",
                    "t.state AS state",
                    "t.cooldown_until AS cooldown_until" if has_cooldown else "NULL AS cooldown_until",
                    "p.notes AS notes" if has_notes else "'' AS notes",
                    "p.yt AS yt" if has_yt else "'' AS yt",
                    "p.x AS x" if has_x else "'' AS x",
                    "p.linkedin AS linkedin" if has_li else "'' AS linkedin",
                    "p.website AS website" if has_web else "'' AS website",
                ]
                for row in src.execute(
                    f"SELECT {', '.join(select_parts)} "
                    "FROM people_ledger p JOIN targets t ON t.person_id = p.id"
                ).fetchall():
                    candidates: list[tuple[str, str, str, str, str]] = []
                    for plat, col, prefix, url_tmpl in (
                        ("github", "gh", "person:gh:", "https://github.com/{h}"),
                        ("x", "x", "person:x:", "https://x.com/{h}"),
                        ("youtube", "yt", "person:yt:", "https://youtube.com/@{h}"),
                        ("linkedin", "linkedin", "person:li:", "https://linkedin.com/in/{h}"),
                    ):
                        raw_val = str(row[col] or "").strip()
                        if not raw_val:
                            continue
                        if has_sensitive_material(raw_val) or DANGEROUS_URI_RE.search(raw_val):
                            counters["skipped_pii_rows"] += 1
                            continue
                        norm_h = _norm_ident_handle(plat, raw_val)
                        if not norm_h or has_sensitive_material(norm_h) or DANGEROUS_URI_RE.search(norm_h):
                            counters["skipped_pii_rows"] += 1
                            continue
                        prof_url = _safe_url(raw_val) or url_tmpl.format(h=quote(norm_h))
                        candidates.append((plat, norm_h, raw_val, f"{prefix}{norm_h}", prof_url))
                    if not candidates:
                        continue
                    eid = None
                    for plat, norm_h, _, src_key, _ in candidates:
                        eid = ident_to_eid.get((plat, norm_h)) or key_to_eid.get(src_key)
                        if eid is not None:
                            break
                    if eid is None:
                        eid = key_to_eid.get(str(row["pid"]))
                    if eid is None:
                        _, primary_h, _, primary_key, primary_url = candidates[0]
                        eid = _ensure_entity_for_key(
                            primary_key,
                            primary_h,
                            "person",
                            primary_url,
                        )
                    if eid is None:
                        continue
                    for plat, _, raw_val, _, prof_url in candidates:
                        _bind_identity(
                            eid,
                            plat,
                            raw_val,
                            "Z0ID_LEDGER_LINK",
                            0.85 if plat == "github" else 0.75,
                            prof_url,
                        )
                    if row["website"]:
                        safe_w = _safe_url(str(row["website"]))
                        if safe_w:
                            conn.execute(
                                "UPDATE entities SET url=COALESCE(NULLIF(url, ''), ?) WHERE id=?",
                                (safe_w, eid),
                            )

                    mapped_state = STATE_MAP.get(str(row["state"] or "").upper(), "UNTOUCHED")
                    clean_note, note_changed = sanitize_public_text(str(row["notes"] or ""), max_len=240)
                    if note_changed:
                        counters["redacted_fields"] += 1
                    cooldown = str(row["cooldown_until"] or "").strip() or None
                    if cooldown and has_sensitive_material(cooldown):
                        cooldown = None
                        counters["redacted_fields"] += 1

                    existing_t = conn.execute(
                        "SELECT state, note, cooldown_until FROM targets WHERE entity_id=?",
                        (eid,),
                    ).fetchone()
                    if existing_t is None:
                        conn.execute(
                            "INSERT INTO targets(entity_id, state, state_changed_at, cooldown_until, note) "
                            "VALUES (?, ?, ?, ?, ?)",
                            (eid, mapped_state, now, cooldown, clean_note),
                        )
                    else:
                        cur_state = existing_t["state"]
                        if cur_state == "DO_NOT_CONTACT":
                            final_state = "DO_NOT_CONTACT"
                        elif STATE_SEVERITY.get(mapped_state, 6) <= STATE_SEVERITY.get(cur_state, 6):
                            final_state = mapped_state
                        else:
                            final_state = mapped_state if cur_state == "UNTOUCHED" else cur_state
                        final_note = clean_note or existing_t["note"]
                        final_cd = cooldown or existing_t["cooldown_until"]
                        conn.execute(
                            "UPDATE targets SET state=?, state_changed_at=?, cooldown_until=?, note=? "
                            "WHERE entity_id=?",
                            (final_state, now, final_cd, final_note, eid),
                        )
                    counters["targets_synced"] += 1

            # 5. Owed queue
            if "owed_queue" in src_tables:
                for row in src.execute("SELECT who, thread_url, repo, status FROM owed_queue").fetchall():
                    t_url = _safe_url(str(row["thread_url"] or ""))
                    if not t_url:
                        continue
                    who_clean, who_changed = sanitize_public_text(str(row["who"] or ""), max_len=80)
                    if who_changed:
                        counters["redacted_fields"] += 1
                    repo_clean, repo_changed = sanitize_public_text(str(row["repo"] or ""), max_len=120)
                    if repo_changed:
                        counters["redacted_fields"] += 1
                    status = str(row["status"] or "open").lower()
                    if status not in ("open", "done", "declined"):
                        status = "open"
                    eid = ident_to_eid.get(("github", graph.norm_handle(who_clean)))
                    conn.execute(
                        "INSERT INTO owed_queue"
                        "(entity_id, who, repo, thread_url, status, note, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, '', ?, ?) "
                        "ON CONFLICT(thread_url) DO UPDATE SET status=excluded.status, "
                        "entity_id=COALESCE(excluded.entity_id, owed_queue.entity_id), "
                        "updated_at=excluded.updated_at",
                        (eid, who_clean or "unknown", repo_clean, t_url, status, now, now),
                    )
                    counters["owed_synced"] += 1

            # 6. Repo intel (including structured policy_tier -> topics_json policy:<TIER>)
            if "repo_intel" in src_tables:
                ri_cols = _cols(src, "repo_intel")
                lang_col = "lang" if "lang" in ri_cols else ("language" if "language" in ri_cols else "''")
                desc_col = (
                    "policy_note"
                    if "policy_note" in ri_cols
                    else ("description" if "description" in ri_cols else "''")
                )
                tier_col = (
                    "policy_tier"
                    if "policy_tier" in ri_cols
                    else ("ai_policy" if "ai_policy" in ri_cols else "''")
                )
                for row in src.execute(
                    f"SELECT repo, stars, {lang_col} AS lang, {desc_col} AS descr, {tier_col} AS policy_tier "
                    "FROM repo_intel"
                ).fetchall():
                    repo_clean, r_ch = sanitize_public_text(str(row["repo"] or ""), max_len=120)
                    if r_ch:
                        counters["redacted_fields"] += 1
                    if not repo_clean:
                        continue
                    rk = repo_clean.lower()
                    canonical_repo = repo_canonical.setdefault(rk, repo_clean)
                    lang_clean, _ = sanitize_public_text(str(row["lang"] or ""), max_len=40)
                    raw_descr = str(row["descr"] or "")
                    desc_clean, d_ch = sanitize_public_text(raw_descr, max_len=240)
                    if d_ch:
                        counters["redacted_fields"] += 1
                    if desc_clean:
                        nexus_desc_repos.add(rk)
                    tier_clean, _ = sanitize_public_text(str(row["policy_tier"] or ""), max_len=40)
                    raw_tier_norm = tier_clean.strip().upper()
                    if raw_tier_norm.startswith("POLICY:"):
                        raw_tier_norm = raw_tier_norm[7:].strip()
                    if raw_tier_norm in _AUDITED_OPEN_TIERS:
                        nexus_open_tier_repos.add(rk)
                    _reset_stale_policy_topics_once(rk)
                    eff_tier = _effective_repo_policy_tier(tier_clean, raw_descr)
                    merged_topics, best_tier = _merge_repo_policy_topics(
                        repo_topics_map.get(rk, []), eff_tier
                    )
                    repo_topics_map[rk] = merged_topics
                    if best_tier and best_tier != "UNAUDITED":
                        synced_policy_repos.add(rk)
                    conn.execute(
                        "INSERT INTO repo_intel(repo, stars, language, description, topics_json, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(repo) DO UPDATE SET stars=excluded.stars, language=excluded.language, "
                        "description=excluded.description, "
                        "topics_json=excluded.topics_json, updated_at=excluded.updated_at",
                        (
                            canonical_repo,
                            int(row["stars"] or 0),
                            lang_clean,
                            desc_clean,
                            json.dumps(merged_topics),
                            now,
                        ),
                    )
                    counters["repo_intel_synced"] += 1

            # 7. Repo playbooks
            if "repo_playbooks" in src_tables:
                pb_cols = _cols(src, "repo_playbooks")
                max_col = (
                    "max_open_prs_unvouched"
                    if "max_open_prs_unvouched" in pb_cols
                    else ("max_open_prs" if "max_open_prs" in pb_cols else "NULL")
                )
                for row in src.execute("SELECT * FROM repo_playbooks").fetchall():
                    d = dict(row)
                    repo_clean, r_ch = sanitize_public_text(str(d.get("repo") or ""), max_len=120)
                    if r_ch:
                        counters["redacted_fields"] += 1
                    if not repo_clean:
                        continue
                    rules = _sanitize_list(
                        _parse_json_list(d.get("green_patterns_json"))
                        + _parse_json_list(d.get("preflight_gates_json"))
                        + _parse_json_list(d.get("rules_json")),
                        counters,
                    )
                    bans = _sanitize_list(
                        _parse_json_list(d.get("red_autobans_json"))
                        + _parse_json_list(d.get("bans_json")),
                        counters,
                    )
                    sections: list[dict[str, Any]] = []
                    if d.get("archetype"):
                        arch_clean, _ = sanitize_public_text(str(d["archetype"]), max_len=80)
                        sections.append({"archetype": arch_clean})
                    max_open = d.get(max_col) if max_col != "NULL" else None
                    conn.execute(
                        "INSERT INTO repo_playbooks"
                        "(repo, max_open_prs, default_branch, rules_json, bans_json, "
                        "reviewers_json, sections_json, source_url, updated_at) "
                        "VALUES (?, ?, 'main', ?, ?, '[]', ?, ?, ?) "
                        "ON CONFLICT(repo) DO UPDATE SET "
                        "max_open_prs=COALESCE(excluded.max_open_prs, repo_playbooks.max_open_prs), "
                        "rules_json=excluded.rules_json, bans_json=excluded.bans_json, "
                        "sections_json=excluded.sections_json, updated_at=excluded.updated_at",
                        (
                            repo_clean,
                            int(max_open) if max_open is not None else None,
                            json.dumps(list(dict.fromkeys(rules))),
                            json.dumps(list(dict.fromkeys(bans))),
                            json.dumps(sections),
                            f"https://github.com/{quote(repo_clean, safe='/')}",
                            now,
                        ),
                    )
                    counters["playbooks_synced"] += 1

            # 8. Early repo radar
            if "early_repo_radar" in src_tables:
                rad_cols = _cols(src, "early_repo_radar")
                stars_col = "stars_now" if "stars_now" in rad_cols else ("stars" if "stars" in rad_cols else "0")
                score_col = (
                    "early_giant_score"
                    if "early_giant_score" in rad_cols
                    else ("score" if "score" in rad_cols else "0")
                )
                disc_col = (
                    "first_seen_at"
                    if "first_seen_at" in rad_cols
                    else ("discovered_at" if "discovered_at" in rad_cols else "''")
                )
                for row in src.execute(
                    f"SELECT repo, org, {stars_col} AS stars, {score_col} AS score, "
                    f"description, created_at, {disc_col} AS discovered_at FROM early_repo_radar"
                ).fetchall():
                    repo_clean, r_ch = sanitize_public_text(str(row["repo"] or ""), max_len=120)
                    if r_ch:
                        counters["redacted_fields"] += 1
                    if not repo_clean:
                        continue
                    org_clean, _ = sanitize_public_text(
                        str(row["org"] or repo_clean.split("/")[0]), max_len=80
                    )
                    desc_clean, d_ch = sanitize_public_text(str(row["description"] or ""), max_len=240)
                    if d_ch:
                        counters["redacted_fields"] += 1
                    conn.execute(
                        "INSERT INTO early_repo_radar"
                        "(repo, org, stars, score, url, description, created_at, discovered_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(repo) DO UPDATE SET stars=excluded.stars, score=excluded.score, "
                        "description=excluded.description, discovered_at=excluded.discovered_at",
                        (
                            repo_clean,
                            org_clean,
                            int(row["stars"] or 0),
                            float(row["score"] or 0.0),
                            f"https://github.com/{quote(repo_clean, safe='/')}",
                            desc_clean,
                            str(row["created_at"] or now),
                            str(row["discovered_at"] or now),
                        ),
                    )
                    counters["radar_synced"] += 1

            # 9. Dev pulse
            if "dev_pulse" in src_tables:
                dp_cols = _cols(src, "dev_pulse")
                h_col = "login" if "login" in dp_cols else "handle"
                l_col = "ring" if "ring" in dp_cols else "label"
                s_col = "velocity_score" if "velocity_score" in dp_cols else "score"
                c_col = "commits_30d" if "commits_30d" in dp_cols else "recent_commits"
                for row in src.execute(
                    f"SELECT {h_col} AS handle, {l_col} AS label, {s_col} AS score, "
                    f"{c_col} AS commits FROM dev_pulse"
                ).fetchall():
                    h_clean, h_ch = sanitize_public_text(str(row["handle"] or ""), max_len=80)
                    if h_ch:
                        counters["redacted_fields"] += 1
                    if not h_clean:
                        continue
                    conn.execute(
                        "INSERT INTO dev_pulse"
                        "(handle, label, score, active_repos_json, recent_commits, summary, computed_at) "
                        "VALUES (?, ?, ?, '[]', ?, '', ?) "
                        "ON CONFLICT(handle) DO UPDATE SET label=excluded.label, score=excluded.score, "
                        "recent_commits=excluded.recent_commits, computed_at=excluded.computed_at",
                        (
                            graph.norm_handle(h_clean),
                            str(row["label"] or "warm"),
                            float(row["score"] or 0.0),
                            int(row["commits"] or 0),
                            now,
                        ),
                    )
                    counters["pulse_synced"] += 1

            # 10. Dev goals
            if "dev_goals" in src_tables:
                dg_cols = _cols(src, "dev_goals")
                h_col = "login" if "login" in dg_cols else "handle"
                existing_goals = {
                    (str(r[0]), str(r[1]), str(r[2]))
                    for r in conn.execute("SELECT title, repo, handle FROM dev_goals").fetchall()
                }
                for row in src.execute(f"SELECT {h_col} AS handle, repo, title FROM dev_goals").fetchall():
                    title_clean, t_ch = sanitize_public_text(str(row["title"] or ""), max_len=160)
                    if t_ch:
                        counters["redacted_fields"] += 1
                    if not title_clean:
                        continue
                    repo_clean, _ = sanitize_public_text(str(row["repo"] or ""), max_len=120)
                    h_clean = graph.norm_handle(str(row["handle"] or ""))
                    tup = (title_clean, repo_clean, h_clean)
                    if tup not in existing_goals:
                        conn.execute(
                            "INSERT INTO dev_goals(title, repo, handle, status, created_at) "
                            "VALUES (?, ?, ?, 'open', ?)",
                            (title_clean, repo_clean, h_clean, now),
                        )
                        existing_goals.add(tup)
                    counters["goals_synced"] += 1

            # 11. Fork ecosystem
            if "fork_ecosystem" in src_tables:
                fe_cols = _cols(src, "fork_ecosystem")
                if {"parent_repo", "full_name"}.issubset(fe_cols):
                    for row in src.execute(
                        "SELECT parent_repo, full_name, stars, ahead_estimate, pushed_at "
                        "FROM fork_ecosystem"
                    ).fetchall():
                        parent_c, _ = sanitize_public_text(str(row["parent_repo"] or ""), max_len=120)
                        fork_c, _ = sanitize_public_text(str(row["full_name"] or ""), max_len=120)
                        if not parent_c or not fork_c:
                            continue
                        obs = str(row["pushed_at"] or now)[:10]
                        conn.execute(
                            "INSERT OR IGNORE INTO fork_ecosystem"
                            "(repo, fork_repo, stars, ahead_by, pushed_at, observed_at) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (
                                parent_c,
                                fork_c,
                                int(row["stars"] or 0),
                                int(row["ahead_estimate"]) if row["ahead_estimate"] is not None else None,
                                str(row["pushed_at"] or ""),
                                obs,
                            ),
                        )
                        counters["forks_synced"] += 1

            # Refresh aliases in bulk for FTS search
            conn.execute(
                "UPDATE entities SET aliases = COALESCE(("
                "SELECT group_concat(handle, ' ') FROM identities WHERE identities.entity_id = entities.id"
                "), '')"
            )

        # Optional secondary read-only enrichments (wide_net.db, contrib_rsi.db)
        if wide_db_path and Path(wide_db_path).expanduser().is_file():
            wcon = _open_readonly(wide_db_path)
            try:
                wtables = _tables(wcon)
                wtable = "wide_repos" if "wide_repos" in wtables else ("repos" if "repos" in wtables else None)
                if wtable:
                    wcols = _cols(wcon, wtable)
                    r_col = "full_name" if "full_name" in wcols else ("repo" if "repo" in wcols else None)
                    if r_col:
                        stars_expr = "stars" if "stars" in wcols else "0 AS stars"
                        lang_expr = (
                            "language"
                            if "language" in wcols
                            else ("lang AS language" if "lang" in wcols else "'' AS language")
                        )
                        policy_expr = (
                            "ai_policy"
                            if "ai_policy" in wcols
                            else ("policy_tier AS ai_policy" if "policy_tier" in wcols else "'' AS ai_policy")
                        )
                        note_expr = (
                            "policy_note"
                            if "policy_note" in wcols
                            else ("description AS policy_note" if "description" in wcols else "'' AS policy_note")
                        )
                        with conn:
                            for row in wcon.execute(
                                f"SELECT {r_col} AS repo, {stars_expr}, {lang_expr}, {policy_expr}, {note_expr} "
                                f"FROM {wtable}"
                            ).fetchall():
                                repo_c, r_ch = sanitize_public_text(str(row["repo"] or ""), max_len=120)
                                if r_ch:
                                    counters["redacted_fields"] += 1
                                if not repo_c:
                                    continue
                                rk = repo_c.lower()
                                canonical_repo = repo_canonical.setdefault(rk, repo_c)
                                lang_c, _ = sanitize_public_text(str(row["language"] or ""), max_len=40)
                                raw_note = str(row["policy_note"] or "")
                                note_c, n_ch = sanitize_public_text(raw_note, max_len=240)
                                if n_ch:
                                    counters["redacted_fields"] += 1
                                pol_c, _ = sanitize_public_text(str(row["ai_policy"] or ""), max_len=40)
                                pol_norm = pol_c.strip().upper()
                                if pol_norm.startswith("POLICY:"):
                                    pol_norm = pol_norm[7:].strip()
                                _reset_stale_policy_topics_once(rk)
                                eff_pol = _effective_repo_policy_tier(pol_c, raw_note)
                                merged_topics, best_tier = _merge_repo_policy_topics(
                                    repo_topics_map.get(rk, []), eff_pol
                                )
                                repo_topics_map[rk] = merged_topics
                                if best_tier and best_tier != "UNAUDITED":
                                    synced_policy_repos.add(rk)
                                note_for_desc = note_c
                                if (
                                    pol_norm in _AUDITED_OPEN_TIERS
                                    and best_tier not in _AUDITED_OPEN_TIERS
                                    and note_c
                                    and check_license_rider(note_c)["blocked"]
                                ):
                                    note_for_desc = ""
                                if rk in nexus_open_tier_repos and best_tier not in _AUDITED_OPEN_TIERS:
                                    desc_update_expr = "excluded.description"
                                elif rk in nexus_desc_repos:
                                    desc_update_expr = "COALESCE(NULLIF(repo_intel.description, ''), excluded.description)"
                                else:
                                    desc_update_expr = "excluded.description"
                                conn.execute(
                                    "INSERT INTO repo_intel"
                                    "(repo, stars, language, description, topics_json, updated_at) "
                                    "VALUES (?, ?, ?, ?, ?, ?) "
                                    "ON CONFLICT(repo) DO UPDATE SET "
                                    "stars=MAX(repo_intel.stars, excluded.stars), "
                                    "language=COALESCE(NULLIF(excluded.language, ''), repo_intel.language), "
                                    f"description={desc_update_expr}, "
                                    "topics_json=excluded.topics_json, "
                                    "updated_at=excluded.updated_at",
                                    (
                                        canonical_repo,
                                        int(row["stars"] or 0),
                                        lang_c,
                                        note_for_desc,
                                        json.dumps(merged_topics),
                                        now,
                                    ),
                                )
                                counters["wide_repos_synced"] += 1
            finally:
                wcon.close()

        counters["repo_policies_synced"] = len(synced_policy_repos)

        if rsi_db_path and Path(rsi_db_path).expanduser().is_file():
            rcon = _open_readonly(rsi_db_path)
            try:
                rtables = _tables(rcon)
                summary: dict[str, int] = {}
                for tname in ("rsi_artifacts", "rsi_outcomes"):
                    if tname in rtables:
                        summary[tname] = int(rcon.execute(f"SELECT COUNT(*) FROM {tname}").fetchone()[0])
                if summary:
                    with conn:
                        conn.execute(
                            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('z0id_rsi_summary', ?)",
                            (json.dumps(summary, sort_keys=True),),
                        )
                    counters["rsi_summary_synced"] = sum(summary.values())
            finally:
                rcon.close()

        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('last_z0id_sync_at', ?)",
                (now,),
            )
    finally:
        src.close()

    return counters
