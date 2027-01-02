"""Read-only, zero-PII derived sync from a private z0id Nexus SQLite vault into Wavelength."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from . import config, graph, playbooks
from .db import utcnow
from .policy import (
    _AUDITED_OPEN_TIERS,
    REPO_POLICY_SEVERITY,
    check_license_rider,
    has_sensitive_material,
    sanitize_public_text,
)

# repo_intel columns that carry a policy audit, as opposed to metadata such as stars.
_AUDIT_COLS = {"policy_tier", "ai_policy", "policy_note"}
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
    if any(ch.isspace() for ch in u):
        return ""
    try:
        parsed = urlsplit(u)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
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


def _consolidate_repo_intel(conn: sqlite3.Connection) -> None:
    """Fold case variants in ``repo_intel`` into one row, keeping the strictest policy. Caller owns the txn.

    Each variant's tier includes what its own description says, so dropping a description loses no block.
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for r in conn.execute(
        "SELECT repo, stars, language, description, topics_json, updated_at FROM repo_intel "
        "ORDER BY updated_at DESC, repo"
    ).fetchall():
        groups.setdefault(str(r["repo"]).lower(), []).append(dict(r))
    for key, rows in groups.items():
        if len(rows) == 1:
            continue
        topics: list[str] = []
        ranked: list[tuple[int, str]] = []
        for row in rows:
            own, tier = _merge_repo_policy_topics(_parse_json_list(row["topics_json"]), None)
            effective = _effective_repo_policy_tier(tier, row["description"])
            topics, _ = _merge_repo_policy_topics(topics + own, effective)
            rank = REPO_POLICY_SEVERITY.get(effective, 1) if effective else -1
            ranked.append((rank, row["description"]))
        described = [x for x in ranked if x[1]]
        conn.execute("DELETE FROM repo_intel WHERE LOWER(repo)=?", (key,))
        conn.execute(
            "INSERT INTO repo_intel(repo, stars, language, description, topics_json, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                rows[0]["repo"],
                max(int(r["stars"] or 0) for r in rows),
                next((r["language"] for r in rows if r["language"]), ""),
                max(described, key=lambda x: x[0])[1] if described else "",
                json.dumps(topics),
                rows[0]["updated_at"],
            ),
        )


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
        d in val.lower()
        for d in ("github.com/", "x.com/", "twitter.com/", "linkedin.com/", "youtube.com/", "youtu.be/")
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


_FB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
_SAFE_EDGE_KIND_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")


_DM_STATUS_STRICTNESS: dict[str, int] = {
    "awaiting": 0,
    "one_sided_out": 1,
    "lopsided_out": 1,
    "warm": 2,
    "inbound_recent": 2,
    "stale": 3,
    "inbound_stale": 3,
    "none": 4,
}


def _fb_source_key(
    raw_name: str,
    verified_id: str = "",
    *,
    pk_id: str = "",
    duplicate_name: bool = False,
    rowid: int | None = None,
    dup_index: int = 0,
) -> str:
    if verified_id:
        return f"person:fb:id:{verified_id}"
    if pk_id:
        return f"person:fb:pk:{pk_id}"
    digest = hashlib.sha256(str(raw_name or "").strip().encode()).hexdigest()[:16]
    if duplicate_name:
        suffix = f"r{rowid}" if rowid is not None else f"i{dup_index}"
        return f"person:fb:dup:{digest}:{suffix}"
    return f"person:fb:h:{digest}"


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
    if source_key.startswith("person:fb:id:"):
        handle = source_key.split("person:fb:id:", 1)[1].strip()
        if handle:
            return ("facebook", handle, "Z0ID_FACEBOOK_ARCHIVE")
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
        "entities_merged": 0,
        "identities": 0,
        "edges": 0,
        "yt_follows": 0,
        "targets_synced": 0,
        "touches_synced": 0,
        "linkedin_synced": 0,
        "x_contacts_synced": 0,
        "fb_contacts_synced": 0,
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
        ledger_id_to_eid: dict[int, int] = {}
        eid_to_x_acct_ids: dict[int, set[str]] = {}
        for sk, veid in key_to_eid.items():
            if sk.startswith("person:x:id:"):
                aid = sk.split("person:x:id:", 1)[1].strip()
                if aid.isdigit():
                    eid_to_x_acct_ids.setdefault(veid, set()).add(aid)
        for (ip, ih), veid in ident_to_eid.items():
            if ip == "x" and ih.startswith("id:"):
                aid = ih[3:].strip()
                if aid.isdigit():
                    eid_to_x_acct_ids.setdefault(veid, set()).add(aid)
        prev_dm_counts: dict[tuple[int, str], tuple[int, int]] = {}
        pending_dm_rows: dict[tuple[int, str], list[dict[str, Any]]] = {}
        source_dm: dict[tuple[int, str], dict[str, Any]] = {}  # the source row stored per channel
        dm_touched_eids: set[int] = set()
        targets_awaiting_eids: set[int] = set()
        targets_warm_eids: set[int] = set()
        verified_source_x_handles: set[tuple[int, str]] = set()
        for r in conn.execute(
            "SELECT entity_id, channel, summary FROM touches WHERE kind='dm' AND summary GLOB 'sync:*'"
        ).fetchall():
            m = graph._SYNC_DM_RE.match(str(r["summary"] or "").strip())
            if m:
                prev_dm_counts[(int(r["entity_id"]), str(r["channel"]).lower())] = (int(m.group(1)), int(m.group(2)))
        # Holds and outreach on file before this sync imports anything, to tell a new hold from an old one.
        prior_awaiting: set[int] = {
            int(r[0]) for r in conn.execute("SELECT entity_id FROM targets WHERE state='AWAITING_RECIP'")
        }
        prior_targets: set[int] = {int(r[0]) for r in conn.execute("SELECT entity_id FROM targets")}
        anchored_eids: set[int] = set()
        ledger_eids: set[int] = set()
        source_awaiting_eids: set[int] = set()
        deferred_holds: list[tuple[int, str, str, str | None]] = []
        source_private: dict[str, bool] = {}
        prior_outbound: dict[int, str] = {
            int(r[0]): graph.latest_outbound_ts(conn, int(r[0]))
            for r in conn.execute("SELECT DISTINCT entity_id FROM touches")
        }
        repo_canonical: dict[str, str] = {}
        repo_topics_map: dict[str, list[str]] = {}
        source_policy_seen: set[str] = set()
        synced_policy_repos: set[str] = set()
        nexus_desc_repos: set[str] = set()
        nexus_open_tier_repos: set[str] = set()
        with conn:
            _consolidate_repo_intel(conn)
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

        def _merge_entities_in_sync(e1: int, e2: int) -> int:
            if e1 == e2:
                return e1
            keep, drop = (e1, e2) if e1 < e2 else (e2, e1)
            if conn.execute("SELECT 1 FROM entities WHERE id=?", (keep,)).fetchone() is None:
                return drop
            if conn.execute("SELECT 1 FROM entities WHERE id=?", (drop,)).fetchone() is None:
                return keep
            graph.merge_entities(conn, keep, drop, commit=False)
            for k, v in list(key_to_eid.items()):
                if v == drop:
                    key_to_eid[k] = keep
            for k, v in list(ident_to_eid.items()):
                if v == drop:
                    ident_to_eid[k] = keep
            for k, v in list(ledger_id_to_eid.items()):
                if v == drop:
                    ledger_id_to_eid[k] = keep
            for (peid, pch), vals in list(prev_dm_counts.items()):
                if peid == drop:
                    cur_v = prev_dm_counts.get((keep, pch))
                    if cur_v is None:
                        prev_dm_counts[(keep, pch)] = vals
                    else:
                        prev_dm_counts[(keep, pch)] = (max(cur_v[0], vals[0]), max(cur_v[1], vals[1]))
                    del prev_dm_counts[(peid, pch)]
            if drop in dm_touched_eids:
                dm_touched_eids.discard(drop)
                dm_touched_eids.add(keep)
            for ids in (prior_awaiting, prior_targets, anchored_eids, ledger_eids, source_awaiting_eids):
                if drop in ids:
                    ids.add(keep)
                    ids.discard(drop)
            deferred_holds[:] = [(keep if h[0] == drop else h[0], *h[1:]) for h in deferred_holds]
            if drop in prior_outbound:
                prior_outbound[keep] = max(prior_outbound.pop(drop), prior_outbound.get(keep, ""))
            if drop in targets_awaiting_eids:
                targets_awaiting_eids.discard(drop)
                targets_awaiting_eids.add(keep)
            if drop in targets_warm_eids:
                targets_warm_eids.discard(drop)
                targets_warm_eids.add(keep)
            if drop in eid_to_x_acct_ids:
                eid_to_x_acct_ids.setdefault(keep, set()).update(eid_to_x_acct_ids.pop(drop))
            for veid, vh in list(verified_source_x_handles):
                if veid == drop:
                    verified_source_x_handles.discard((veid, vh))
                    verified_source_x_handles.add((keep, vh))
            for (peid, pch), rows_list in list(pending_dm_rows.items()):
                if peid == drop:
                    pending_dm_rows.setdefault((keep, pch), []).extend(rows_list)
                    del pending_dm_rows[(peid, pch)]
            counters["entities_merged"] += 1
            return keep

        def _apply_target_state(
            eid: int,
            mapped_state: str,
            note: str = "",
            cooldown: str | None = None,
            state_changed_at: str | None = None,
            *,
            allow_upgrade_from_value: bool = False,
            allow_downgrade_warm: bool = False,
            clear_awaiting_if_newer: bool = False,
        ) -> None:
            clean_note, n_ch = sanitize_public_text(note, max_len=240)
            if n_ch:
                counters["redacted_fields"] += 1
            explicit_ts = graph.norm_iso_ts(state_changed_at)
            ts_val = explicit_ts or now
            existing_t = conn.execute(
                "SELECT state, note, cooldown_until, state_changed_at FROM targets WHERE entity_id=?",
                (eid,),
            ).fetchone()
            if existing_t is None:
                conn.execute(
                    "INSERT INTO targets(entity_id, state, state_changed_at, cooldown_until, note) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (eid, mapped_state, ts_val, cooldown, clean_note),
                )
                return
            cur_state = existing_t["state"]
            cur_ts = graph.norm_iso_ts(existing_t["state_changed_at"]) or existing_t["state_changed_at"]
            # A reply clears a hold when it follows the outreach, not the sync that recorded the hold.
            hold_ts = graph.awaiting_since(conn, eid, cur_ts) if cur_state == "AWAITING_RECIP" else cur_ts
            cur_cd = graph.norm_iso_ts(existing_t["cooldown_until"]) or (existing_t["cooldown_until"] or "")
            new_cd = graph.norm_iso_ts(cooldown) or (cooldown or "")
            merged_cd = max((c for c in (cur_cd, new_cd) if c), default=None)
            active_cur_cd = bool(cur_cd and cur_cd > now)
            active_new_cd = bool(new_cd and new_cd > now)
            active_merged_cd = bool(merged_cd and merged_cd > now)

            if cur_state == "DO_NOT_CONTACT" or mapped_state == "DO_NOT_CONTACT":
                final_state = "DO_NOT_CONTACT"
            elif (cur_state == "COOLDOWN_30D" and active_cur_cd) or (
                mapped_state == "COOLDOWN_30D" and active_new_cd
            ):
                final_state = "COOLDOWN_30D"
            elif (
                cur_state == "AWAITING_RECIP"
                and clear_awaiting_if_newer
                and mapped_state in ("WARM_BRIDGE", "PUBLIC_RECIP")
                and explicit_ts
                and explicit_ts >= hold_ts
            ):
                final_state = "COOLDOWN_30D" if active_merged_cd else mapped_state
            elif (
                allow_downgrade_warm
                and cur_state in ("WARM_BRIDGE", "PUBLIC_RECIP")
                and mapped_state in ("VALUE_SHIPPED", "UNTOUCHED")
            ):
                final_state = mapped_state
            elif STATE_SEVERITY.get(mapped_state, 6) < STATE_SEVERITY.get(cur_state, 6):
                if (
                    cur_state == "VALUE_SHIPPED"
                    and mapped_state in ("WARM_BRIDGE", "PUBLIC_RECIP")
                    and not allow_upgrade_from_value
                ):
                    final_state = cur_state
                else:
                    final_state = mapped_state
            elif STATE_SEVERITY.get(mapped_state, 6) == STATE_SEVERITY.get(cur_state, 6):
                final_state = mapped_state
            else:
                final_state = mapped_state if cur_state == "UNTOUCHED" else cur_state

            if final_state != mapped_state:
                final_note = existing_t["note"]
            elif cur_state == "DO_NOT_CONTACT":
                final_note = existing_t["note"] or clean_note
            else:
                final_note = clean_note or existing_t["note"]
            final_cd = merged_cd
            if final_state != cur_state:
                final_ts = ts_val
            elif final_state in ("AWAITING_RECIP", "COOLDOWN_30D", "DO_NOT_CONTACT"):
                # Never reset hold timers on re-sync.
                final_ts = existing_t["state_changed_at"]
            elif explicit_ts and explicit_ts > cur_ts:
                final_ts = explicit_ts
            else:
                final_ts = existing_t["state_changed_at"]
            if cur_state == "AWAITING_RECIP" and final_state != cur_state:
                graph.spend_hold(conn, eid, hold_ts)
            conn.execute(
                "UPDATE targets SET state=?, state_changed_at=?, cooldown_until=?, note=? "
                "WHERE entity_id=?",
                (final_state, final_ts, final_cd, final_note, eid),
            )

        def _upsert_sync_dm_touch(
            eid: int,
            channel: str,
            sent: int,
            recv: int,
            last_at: str,
            url: str = "",
            flags: tuple[str, ...] = (),
        ) -> None:
            s_cnt, r_cnt = max(0, int(sent or 0)), max(0, int(recv or 0))
            conn.execute(
                "DELETE FROM touches WHERE entity_id=? AND channel=? AND kind='dm' AND summary GLOB 'sync:*'",
                (eid, channel),
            )
            if s_cnt == 0 and r_cnt == 0:
                return
            norm_last = graph.norm_iso_ts(last_at)
            parts = [f"sync:dm sent={s_cnt} recv={r_cnt}"]
            if norm_last:
                parts.append(f"last={norm_last}")
            if flags:
                parts.append(f"flags={','.join(sorted(set(flags)))}")
            summary, _ = sanitize_public_text(" ".join(parts), max_len=graph.SUMMARY_MAX)
            direction = "in" if r_cnt > 0 else "out"
            occ = norm_last  # empty when the source has no date: never invent one
            safe_u = _safe_url(url)
            conn.execute(
                "INSERT INTO touches(entity_id, channel, direction, kind, summary, url, occurred_at) "
                "VALUES (?, ?, ?, 'dm', ?, ?, ?)",
                (eid, channel, direction, summary, safe_u, occ),
            )
            counters["touches_synced"] += 1

        def _upsert_sync_event_touch(
            eid: int,
            channel: str,
            direction: str,
            kind: str,
            summary: str,
            url: str,
            occurred_at: str,
        ) -> None:
            raw_ch = str(channel or "").strip().lower()
            raw_kind = str(kind or "").strip().lower()
            if (
                has_sensitive_material(raw_ch)
                or DANGEROUS_URI_RE.search(raw_ch)
                or has_sensitive_material(raw_kind)
                or DANGEROUS_URI_RE.search(raw_kind)
            ):
                counters["skipped_pii_rows"] += 1
                return
            ch_clean = raw_ch if _SAFE_TOKEN_RE.fullmatch(raw_ch) else "other"
            kind_clean = raw_kind if _SAFE_TOKEN_RE.fullmatch(raw_kind) else "event"
            norm_occ = graph.norm_iso_ts(occurred_at)
            occ = norm_occ  # empty when the source has no date: never invent one
            safe_u = _safe_url(url)
            clean_s, s_ch = sanitize_public_text(summary, max_len=graph.SUMMARY_MAX)
            if s_ch:
                counters["redacted_fields"] += 1
            if norm_occ:
                exists = conn.execute(
                    "SELECT 1 FROM touches WHERE entity_id=? AND channel=? AND direction=? "
                    "AND kind=? AND url=? AND occurred_at=? LIMIT 1",
                    (eid, ch_clean, direction, kind_clean, safe_u, occ),
                ).fetchone()
            else:
                exists = conn.execute(
                    "SELECT 1 FROM touches WHERE entity_id=? AND channel=? AND direction=? "
                    "AND kind=? AND summary=? AND url=? LIMIT 1",
                    (eid, ch_clean, direction, kind_clean, clean_s, safe_u),
                ).fetchone()
            if exists is not None:
                return
            conn.execute(
                "INSERT INTO touches(entity_id, channel, direction, kind, summary, url, occurred_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (eid, ch_clean, direction, kind_clean, clean_s, safe_u, occ),
            )
            counters["touches_synced"] += 1

        def _upsert_edge(src_eid: int, dst_eid: int, kind: str, weight: float, ev: str) -> None:
            if src_eid == dst_eid:
                return
            conn.execute(
                "INSERT INTO graph_edges(src_id, dst_id, kind, weight, evidence_url, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(src_id, dst_id, kind) DO UPDATE SET "
                "weight=MAX(graph_edges.weight, excluded.weight), "
                "evidence_url=CASE WHEN graph_edges.evidence_url LIKE 'urn:%' "
                "THEN excluded.evidence_url ELSE graph_edges.evidence_url END",
                (src_eid, dst_eid, kind, float(weight), ev, now),
            )
            counters["edges"] += 1

        def _apply_dm_channel_sync(
            owner_id: int | None,
            eid: int,
            channel: str,
            warm_edge_kind: str,
            sent: int,
            recv: int,
            last_at: str,
            ev_url: str,
            weight: float,
            flags: tuple[str, ...] = (),
        ) -> dict[str, Any]:
            cls = graph.classify_dm_history(sent, recv, last_at, now_iso=now)
            pending_dm_rows.setdefault((eid, channel), []).append({
                "owner_id": owner_id,
                "warm_edge_kind": warm_edge_kind,
                "sent": max(0, int(sent or 0)),
                "recv": max(0, int(recv or 0)),
                "last_at": cls["last_at"],
                "ev_url": ev_url,
                "weight": float(weight),
                "flags": tuple(flags),
                "cls": cls,
            })
            return cls

        def _flush_pending_dm_channels() -> None:
            """Write per-(entity, channel) DM touches and warm edges once (order-independent)."""
            for (eid, channel), rows_list in sorted(pending_dm_rows.items()):
                had_prev = (eid, channel) in prev_dm_counts
                non_zero = [r for r in rows_list if r["sent"] > 0 or r["recv"] > 0]
                owner_id = next((r["owner_id"] for r in rows_list if r["owner_id"] is not None), None)
                warm_edge_kind = rows_list[0]["warm_edge_kind"]
                if not non_zero:
                    _upsert_sync_dm_touch(eid, channel, 0, 0, "", "")
                    if owner_id is not None and owner_id != eid:
                        conn.execute(
                            "DELETE FROM graph_edges WHERE src_id=? AND dst_id=? AND kind=?",
                            (owner_id, eid, warm_edge_kind),
                        )
                    if had_prev:
                        dm_touched_eids.add(eid)
                    continue

                # Order-independent pick: strictest status, then newest last_at, then highest counts.
                min_rank = min(_DM_STATUS_STRICTNESS.get(r["cls"]["status"], 9) for r in non_zero)
                strictest = [r for r in non_zero if _DM_STATUS_STRICTNESS.get(r["cls"]["status"], 9) == min_rank]
                winner = max(
                    strictest,
                    key=lambda r: (r["last_at"] or "", r["sent"], r["recv"], r["ev_url"]),
                )
                source_dm[(eid, channel)] = winner
                all_flags = tuple(sorted({f for r in non_zero for f in r["flags"]}))
                _upsert_sync_dm_touch(
                    eid,
                    channel,
                    winner["sent"],
                    winner["recv"],
                    winner["last_at"],
                    winner["ev_url"],
                    flags=all_flags,
                )
                dm_touched_eids.add(eid)
                if winner["cls"]["status"] == "warm":
                    if owner_id is not None and owner_id != eid:
                        _upsert_edge(owner_id, eid, warm_edge_kind, winner["weight"], winner["ev_url"])
                elif owner_id is not None and owner_id != eid:
                    conn.execute(
                        "DELETE FROM graph_edges WHERE src_id=? AND dst_id=? AND kind=?",
                        (owner_id, eid, warm_edge_kind),
                    )

        def _apply_source_holds() -> None:
            """Apply ledger awaiting flags once the touches are in.

            A flag that went from 0 to 1 is a new declaration and holds from now. A flag that stayed up
            cannot revive a spent hold without outreach that renews it.
            """
            for eid, base_state, note, cooldown in deferred_holds:
                redeclared = graph.source_hold(conn, eid) == "0"
                spent = graph.spent_hold(conn, eid)
                live = redeclared or not spent or graph.renewing_outreach(conn, eid, spent, now_iso=now)
                _apply_target_state(eid, "AWAITING_RECIP" if live else base_state, note, cooldown=cooldown)
                if redeclared and conn.execute(
                    "UPDATE targets SET state='AWAITING_RECIP', state_changed_at=? "
                    "WHERE entity_id=? AND state IN ('AWAITING_RECIP', 'COOLDOWN_30D')",
                    (now, eid),
                ).rowcount:
                    graph.set_hold_floor(conn, eid, now)
                    anchored_eids.add(eid)
            for eid in ledger_eids:
                graph.set_source_hold(conn, eid, eid in source_awaiting_eids)

        def _anchor_awaiting_timers() -> None:
            """Date AWAITING_RECIP holds from the real outreach. Run only once its touches are imported.

            A new hold on someone already on file only takes outreach that can still be answered; older
            history belongs to an earlier thread. On a first import the history is the evidence. A running
            hold moves back to its outreach, and forward only once it has run out and you reached out again
            after that, recently enough for a reply.
            The result is the hold floor, so later or merged history cannot backdate it.
            """
            held = conn.execute(
                "SELECT entity_id, state_changed_at FROM targets WHERE state='AWAITING_RECIP'"
            ).fetchall()
            for row in held:
                eid, stored = row["entity_id"], row["state_changed_at"]
                if eid not in prior_awaiting and eid not in anchored_eids:
                    latest = graph.latest_outbound_ts(conn, eid, floored=False)
                    known = eid in prior_targets or bool(prior_outbound.get(eid))
                    matched = latest and (not known or graph.reply_window_open(latest, now_iso=now))
                    since = latest if matched else stored
                else:
                    renewed = "" if graph.reply_window_open(stored, now_iso=now) else graph.renewing_outreach(
                        conn, eid, graph.hold_expiry(stored), now_iso=now)
                    since = renewed or graph.awaiting_since(conn, eid, stored)
                anchored_eids.add(eid)
                since = min(since, now)  # a future-dated source touch is not outreach yet
                graph.set_hold_floor(conn, eid, since)
                if since != stored:
                    conn.execute("UPDATE targets SET state_changed_at=? WHERE entity_id=?", (since, eid))

        def _hydrate_dev_pulse() -> None:
            """Fill pulse repos and summaries once every touch and edge of this sync is written."""
            for row in conn.execute("SELECT handle, summary, active_repos_json FROM dev_pulse").fetchall():
                eid = graph.find_entity(conn, "github", row["handle"])
                try:
                    stored = json.loads(row["active_repos_json"])
                except ValueError:
                    stored = []
                # Rebuilt from GitHub evidence only; nothing cached is carried forward.
                repos = graph.pulse_repos(conn, row["handle"])[:10]
                if repos != stored:
                    conn.execute(
                        "UPDATE dev_pulse SET active_repos_json=? WHERE handle=?", (json.dumps(repos), row["handle"])
                    )
                # Only replace empty or previously derived text, never a summary someone else computed.
                is_derived = row["summary"].startswith("GitHub: ")
                if eid is not None and (not row["summary"] or is_derived):
                    text, _ = sanitize_public_text(
                        graph.github_activity_summary(conn, eid, repos), max_len=graph.SUMMARY_MAX
                    )
                elif is_derived and repos != stored:
                    text = ""
                else:
                    continue
                conn.execute("UPDATE dev_pulse SET summary=? WHERE handle=?", (text, row["handle"]))

        def _reconcile_dm_targets() -> None:
            """Compute DM-derived target states once across all channels (order-independent)."""
            for eid in sorted(dm_touched_eids):
                tsum = graph.summarize_touches(conn, eid, now_iso=now)
                dm_chs = [
                    (ch, info)
                    for ch, info in tsum["channels"].items()
                    if info.get("status") not in ("public_in", "public_out")
                ]
                awaiting_chs = [(ch, info) for ch, info in dm_chs if info.get("status") == "awaiting"]
                warm_chs = [(ch, info) for ch, info in dm_chs if info.get("can_dm")]
                blocked_chs = [
                    (ch, info) for ch, info in dm_chs if info.get("one_sided") or info.get("stale")
                ]

                if awaiting_chs:
                    best_ch, best_info = max(awaiting_chs, key=lambda kv: (kv[1].get("last_at") or "", kv[0]))
                    last_d = best_info["last_at"][:10] if best_info.get("last_at") else "unknown"
                    _apply_target_state(
                        eid,
                        "AWAITING_RECIP",
                        f"{best_ch} unanswered outbound DM ({best_info['sent']}/0, last {last_d})",
                        state_changed_at=best_info.get("last_at") or now,
                    )
                    counters["targets_synced"] += 1
                elif warm_chs:
                    replied_ts: list[str] = []
                    for ch, _info in warm_chs:
                        # Source against source: ``_info`` also counts local DMs, which are no news from it.
                        # The count and its date come from one row, so a newer empty row cannot date a reply.
                        row, prev = source_dm.get((eid, ch)), prev_dm_counts.get((eid, ch))
                        seen = prev[1] if prev else 0
                        if row and row["recv"] > seen and (prev or eid not in targets_awaiting_eids):
                            replied_ts.append(row["last_at"])

                    has_two_way = any(info.get("status") == "warm" for _, info in warm_chs)
                    best_ch, best_info = max(warm_chs, key=lambda kv: (kv[1].get("last_at") or "", kv[0]))
                    last_d = best_info["last_at"][:10] if best_info.get("last_at") else "unknown"
                    target_state = "WARM_BRIDGE" if has_two_way else "PUBLIC_RECIP"
                    note_label = "two-way DM" if has_two_way else "inbound DM"
                    ts_use = max(replied_ts, default="") or best_info.get("last_at") or now
                    _apply_target_state(
                        eid,
                        target_state,
                        f"{best_ch} {note_label} ({best_info['sent']}/{best_info['recv']}, last {last_d})",
                        state_changed_at=ts_use,
                        allow_upgrade_from_value=True,
                        clear_awaiting_if_newer=any(replied_ts),
                    )
                    counters["targets_synced"] += 1
                elif blocked_chs:
                    best_ch, best_info = max(blocked_chs, key=lambda kv: (kv[1].get("last_at") or "", kv[0]))
                    last_d = best_info["last_at"][:10] if best_info.get("last_at") else "unknown"
                    _apply_target_state(
                        eid,
                        "VALUE_SHIPPED",
                        f"{best_ch} {best_info['status']} ({best_info['sent']}/{best_info['recv']}, last {last_d})",
                        state_changed_at=best_info.get("last_at") or None,
                        allow_downgrade_warm=True,
                    )
                    counters["targets_synced"] += 1
                else:
                    has_recent_pub_in = any(
                        info.get("status") == "public_in"
                        and info.get("last_at")
                        and graph._days_since(info["last_at"], now_iso=now) <= graph.STALE_RECIP_DAYS
                        for info in tsum["channels"].values()
                    )
                    if not has_recent_pub_in and eid not in targets_warm_eids:
                        _apply_target_state(
                            eid,
                            "UNTOUCHED",
                            "dm history cleared",
                            allow_downgrade_warm=True,
                        )
                        counters["targets_synced"] += 1

        def _resolve_env_owner_eid() -> int | None:
            owner_spec = config.owner()
            if not owner_spec:
                return None
            return graph.resolve(conn, owner_spec)

        def _resolve_owner_eid() -> int | None:
            env_owner = _resolve_env_owner_eid()
            if env_owner is not None:
                return env_owner
            if "targets" in src_tables and "people_ledger" in src_tables:
                t_cols_loc = _cols(src, "targets")
                p_cols_loc = _cols(src, "people_ledger")
                if "tier" in t_cols_loc:
                    sel = [
                        "p.gh AS gh" if "gh" in p_cols_loc else "'' AS gh",
                        "p.x AS x" if "x" in p_cols_loc else "'' AS x",
                        "p.linkedin AS linkedin" if "linkedin" in p_cols_loc else "'' AS linkedin",
                        "t.state AS state" if "state" in t_cols_loc else "'' AS state",
                    ]
                    rows = src.execute(
                        f"SELECT {', '.join(sel)} FROM people_ledger p "
                        "JOIN targets t ON t.person_id = p.id WHERE lower(t.tier)='owner' LIMIT 2"
                    ).fetchall()
                    if len(rows) == 1:
                        row = rows[0]
                        if STATE_MAP.get(str(row["state"] or "").upper(), "") == "DO_NOT_CONTACT":
                            return None
                        for plat, col, prefix in (
                            ("github", "gh", "person:gh:"),
                            ("x", "x", "person:x:"),
                            ("linkedin", "linkedin", "person:li:"),
                        ):
                            val = str(row[col] or "").strip()
                            if val:
                                norm_h = _norm_ident_handle(plat, val)
                                found = ident_to_eid.get((plat, norm_h)) or key_to_eid.get(f"{prefix}{norm_h}")
                                if found is not None:
                                    return found
            return None

        def _bind_identity(
            eid: int,
            platform: str,
            raw_handle: str,
            proof: str,
            confidence: float = 0.8,
            raw_url: str = "",
            *,
            merge_on_proof: bool = False,
            protected_eid: int | None = None,
        ) -> bool:
            p = str(platform or "").strip().lower()
            if (
                not p
                or p in PRIVATE_PLATFORMS
                or has_sensitive_material(p)
                or DANGEROUS_URI_RE.search(p)
                or not _SAFE_TOKEN_RE.fullmatch(p)
            ):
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
            raw_proof_s = str(proof or "").strip()
            if not raw_proof_s:
                return False
            clean_proof, pr_changed = sanitize_public_text(raw_proof_s, max_len=120)
            if pr_changed:
                counters["redacted_fields"] += 1
            if not clean_proof:
                return False

            existing = ident_to_eid.get((p, h))
            if existing is not None and existing != eid:
                if (
                    merge_on_proof
                    and raw_proof_s
                    and existing != protected_eid
                    and eid != protected_eid
                ):
                    merged = _merge_entities_in_sync(existing, eid)
                    conn.execute(
                        "UPDATE identities SET proof=CASE WHEN proof IN ('', 'Z0ID_NEXUS_ENTITY', 'Z0ID_IDENTITY') "
                        "THEN ? ELSE proof END, url=COALESCE(NULLIF(?, ''), url) "
                        "WHERE platform=? AND handle=?",
                        (clean_proof, safe_u, p, h),
                    )
                    ident_to_eid[(p, h)] = merged
                    return True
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
            else:
                if clean_proof not in ("Z0ID_NEXUS_ENTITY", "Z0ID_IDENTITY"):
                    conn.execute(
                        "UPDATE identities SET proof=CASE WHEN proof IN ('', 'Z0ID_NEXUS_ENTITY', 'Z0ID_IDENTITY') "
                        "THEN ? ELSE proof END, url=COALESCE(NULLIF(?, ''), url) "
                        "WHERE platform=? AND handle=?",
                        (clean_proof, safe_u, p, h),
                    )
                elif safe_u:
                    conn.execute(
                        "UPDATE identities SET url=COALESCE(NULLIF(?, ''), url) "
                        "WHERE platform=? AND handle=?",
                        (safe_u, p, h),
                    )
            return True

        def _safe_sync_key(source_key: str) -> str:
            if has_sensitive_material(source_key) or DANGEROUS_URI_RE.search(source_key):
                digest = hashlib.sha256(source_key.encode()).hexdigest()[:16]
                return f"redacted:{digest}"
            return source_key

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
                fallback_name, _ = sanitize_public_text(source_key, max_len=80)
                clean_name = fallback_name or "unknown"
            clean_bio, bio_changed = sanitize_public_text(raw_bio, max_len=240)
            if bio_changed:
                counters["redacted_fields"] += 1
            safe_u = _safe_url(raw_url)
            if raw_url and not safe_u and has_sensitive_material(raw_url):
                counters["redacted_fields"] += 1
            kind = KIND_MAP.get(str(raw_kind or "").lower(), "person")
            stored_key = _safe_sync_key(source_key)
            if stored_key != source_key:
                counters["redacted_fields"] += 1
            key_to_url[source_key] = safe_u
            key_to_kind[source_key] = str(raw_kind or "").lower()

            eid = key_to_eid.get(source_key) or key_to_eid.get(stored_key)
            inferred = _infer_entity_identity(source_key, safe_u)
            if eid is None and inferred is not None:
                p, h, _ = inferred
                if not has_sensitive_material(h):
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
                (stored_key, eid),
            )
            key_to_eid[source_key] = eid
            key_to_eid[stored_key] = eid

            if inferred is not None:
                p, h, proof = inferred
                _bind_identity(eid, p, h, proof, 0.85, safe_u)
            return eid

        with conn:
            # Start each running hold from what is already on file, before history imported below can move it.
            for eid, stored in conn.execute(
                "SELECT entity_id, state_changed_at FROM targets WHERE state='AWAITING_RECIP'"
            ).fetchall():
                graph.set_hold_floor(conn, eid, graph.awaiting_since(conn, eid, stored))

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

            # 2. Identities (strictly skipping private platforms & PII; proof-backed collisions merge)
            owner_eid = _resolve_owner_eid()
            if "identities" in src_tables:
                id_cols = _cols(src, "identities")
                handle_col = "handle_or_url" if "handle_or_url" in id_cols else "handle"
                for row in src.execute(
                    f"SELECT person_id, platform, {handle_col} AS h, proof FROM identities"
                ).fetchall():
                    pid = str(row["person_id"])
                    plat = str(row["platform"] or "").strip().lower()
                    raw_h = str(row["h"] or "").strip()
                    raw_proof = str(row["proof"] or "").strip()
                    if not raw_proof:
                        continue
                    if (
                        plat in PRIVATE_PLATFORMS
                        or has_sensitive_material(plat)
                        or DANGEROUS_URI_RE.search(plat)
                        or not _SAFE_TOKEN_RE.fullmatch(plat)
                        or has_sensitive_material(raw_h)
                        or DANGEROUS_URI_RE.search(raw_h)
                        or (plat in URL_PLATFORMS and not _safe_url(raw_h))
                        or (plat == "facebook" and not _FB_ID_RE.fullmatch(raw_h))
                    ):
                        counters["skipped_pii_rows"] += 1
                        continue
                    eid = key_to_eid.get(pid)
                    if eid is None:
                        eid = _ensure_entity_for_key(pid, raw_h or pid, "person")
                    if eid is not None:
                        ok = _bind_identity(
                            eid,
                            plat,
                            raw_h,
                            raw_proof,
                            0.85,
                            _safe_url(raw_h),
                            merge_on_proof=True,
                            protected_eid=owner_eid,
                        )
                        if ok and plat == "x":
                            norm_xh = _norm_ident_handle("x", raw_h)
                            bound_eid = ident_to_eid.get(("x", norm_xh))
                            if bound_eid is not None:
                                verified_source_x_handles.add((bound_eid, norm_xh))

            # 3. Graph edges: merge same_person pairs ONLY when backed by a real https?:// evidence_url
            if owner_eid is None:
                owner_eid = _resolve_owner_eid()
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
                edge_rows = src.execute(q).fetchall()
                for row in edge_rows:
                    if str(row["kind"] or "").strip().lower() != "same_person":
                        continue
                    ev_real = _safe_url(str(row["evidence_url"] or "").strip())
                    if not ev_real:
                        continue
                    s_key = str(row["src"] or "").strip()
                    d_key = str(row["dst"] or "").strip()
                    if not s_key or not d_key or s_key == d_key:
                        continue
                    s_eid = key_to_eid.get(s_key)
                    if s_eid is None:
                        s_eid = _ensure_entity_for_key(s_key, s_key.split(":")[-1], "person")
                    d_eid = key_to_eid.get(d_key)
                    if d_eid is None:
                        d_eid = _ensure_entity_for_key(d_key, d_key.split(":")[-1], "person")
                    if (
                        s_eid is not None
                        and d_eid is not None
                        and s_eid != d_eid
                        and s_eid != owner_eid
                        and d_eid != owner_eid
                    ):
                        drop_eid = max(s_eid, d_eid)
                        drop_idents = [
                            (r["platform"], r["handle"])
                            for r in conn.execute(
                                "SELECT platform, handle FROM identities WHERE entity_id=?",
                                (drop_eid,),
                            ).fetchall()
                        ]
                        merged_eid = _merge_entities_in_sync(s_eid, d_eid)
                        sp_proof, _ = sanitize_public_text(f"SAME_PERSON:{ev_real}", max_len=120)
                        cur_up = conn.execute(
                            "UPDATE identities SET proof=? WHERE entity_id=? "
                            "AND proof IN ('', 'Z0ID_NEXUS_ENTITY', 'Z0ID_IDENTITY')",
                            (sp_proof, merged_eid),
                        )
                        if cur_up.rowcount == 0 and drop_idents:
                            dp, dh = drop_idents[0]
                            row_p = conn.execute(
                                "SELECT proof FROM identities WHERE entity_id=? AND platform=? AND handle=?",
                                (merged_eid, dp, dh),
                            ).fetchone()
                            if row_p is not None and ev_real not in str(row_p["proof"] or ""):
                                combined, _ = sanitize_public_text(
                                    f"{row_p['proof']} | {ev_real}", max_len=120
                                )
                                conn.execute(
                                    "UPDATE identities SET proof=? WHERE entity_id=? AND platform=? AND handle=?",
                                    (combined, merged_eid, dp, dh),
                                )

                for row in edge_rows:
                    s_key = str(row["src"] or "").strip()
                    d_key = str(row["dst"] or "").strip()
                    kind = str(row["kind"] or "related").strip().lower()
                    if not s_key or not d_key or s_key == d_key:
                        continue
                    if (
                        has_sensitive_material(kind)
                        or DANGEROUS_URI_RE.search(kind)
                        or not _SAFE_EDGE_KIND_RE.fullmatch(kind)
                    ):
                        counters["skipped_pii_rows"] += 1
                        continue
                    raw_ev = str(row["evidence_url"] or "").strip()
                    if kind == "same_person" and _safe_url(raw_ev):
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

                    ev = _safe_url(raw_ev)
                    if raw_ev and not ev and has_sensitive_material(raw_ev):
                        counters["redacted_fields"] += 1
                    if not ev:
                        if kind == "same_person":
                            ev = "urn:z0id:nexus-edge:same_person:unverified"
                        else:
                            ev = (
                                key_to_url.get(d_key)
                                or key_to_url.get(s_key)
                                or f"urn:z0id:nexus-edge:{kind}"
                            )
                    weight = float(row["weight"] if row["weight"] is not None else 1.0)
                    _upsert_edge(s_eid, d_eid, kind, weight, ev)
                    if kind == "same_person":
                        conn.execute(
                            "UPDATE graph_edges SET evidence_url=? WHERE src_id=? AND dst_id=? AND kind='same_person'",
                            (ev, s_eid, d_eid),
                        )
                    if kind == "follows" and (
                        d_key.startswith("channel:yt:") or key_to_kind.get(d_key) == "channel"
                    ):
                        counters["yt_follows"] += 1

            # 4. People ledger + targets reciprocity state machine (strictest state preserved)
            # LEFT JOIN targets so curated multi-handle people_ledger rows without a target row still link!
            env_owner_fixed = _resolve_env_owner_eid()
            if "people_ledger" in src_tables:
                has_targets = "targets" in src_tables
                t_cols = _cols(src, "targets") if has_targets else set()
                p_cols = _cols(src, "people_ledger")
                has_cooldown = "cooldown_until" in t_cols
                has_awaiting = "awaiting_recip" in t_cols
                has_tier = "tier" in t_cols
                has_notes = "notes" in p_cols
                has_yt = "yt" in p_cols
                has_x = "x" in p_cols
                has_li = "linkedin" in p_cols
                has_web = "website" in p_cols
                has_gh = "gh" in p_cols

                single_ledger_owner_pid: int | None = None
                if env_owner_fixed is None and has_targets and has_tier:
                    owner_pid_rows = src.execute(
                        "SELECT person_id FROM targets WHERE lower(tier)='owner' LIMIT 2"
                    ).fetchall()
                    if len(owner_pid_rows) == 1:
                        try:
                            single_ledger_owner_pid = int(owner_pid_rows[0][0])
                        except (TypeError, ValueError):
                            single_ledger_owner_pid = None

                select_parts = [
                    "p.id AS pid",
                    "p.gh AS gh" if has_gh else "'' AS gh",
                    "t.state AS state" if has_targets else "NULL AS state",
                    "t.cooldown_until AS cooldown_until" if has_cooldown else "NULL AS cooldown_until",
                    "t.awaiting_recip AS awaiting_recip" if has_awaiting else "0 AS awaiting_recip",
                    "t.tier AS tier" if has_tier else "'' AS tier",
                    "p.notes AS notes" if has_notes else "'' AS notes",
                    "p.yt AS yt" if has_yt else "'' AS yt",
                    "p.x AS x" if has_x else "'' AS x",
                    "p.linkedin AS linkedin" if has_li else "'' AS linkedin",
                    "p.website AS website" if has_web else "'' AS website",
                ]
                join_sql = (
                    "FROM people_ledger p LEFT JOIN targets t ON t.person_id = p.id"
                    if has_targets
                    else "FROM people_ledger p"
                )
                for row in src.execute(f"SELECT {', '.join(select_parts)} {join_sql}").fetchall():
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
                    matched_eids: list[int] = []
                    for plat, norm_h, _, src_key, _ in candidates:
                        found = ident_to_eid.get((plat, norm_h)) or key_to_eid.get(src_key)
                        if found is not None and found not in matched_eids:
                            matched_eids.append(found)
                    if not matched_eids:
                        found = key_to_eid.get(str(row["pid"]))
                        if found is not None:
                            matched_eids.append(found)
                    if not matched_eids:
                        _, primary_h, _, primary_key, primary_url = candidates[0]
                        created = _ensure_entity_for_key(
                            primary_key,
                            primary_h,
                            "person",
                            primary_url,
                        )
                        if created is not None:
                            matched_eids.append(created)
                    if not matched_eids:
                        continue
                    eid = matched_eids[0]
                    for extra_eid in matched_eids[1:]:
                        if extra_eid != eid and extra_eid != owner_eid and eid != owner_eid:
                            eid = _merge_entities_in_sync(eid, extra_eid)
                    try:
                        ledger_id_to_eid[int(row["pid"])] = eid
                    except (TypeError, ValueError):
                        pass

                    for plat, norm_h, raw_val, _, prof_url in candidates:
                        ok = _bind_identity(
                            eid,
                            plat,
                            raw_val,
                            "Z0ID_LEDGER_LINK",
                            0.85 if plat == "github" else 0.75,
                            prof_url,
                        )
                        if ok and plat == "x":
                            verified_source_x_handles.add((eid, norm_h))
                    if row["website"]:
                        safe_w = _safe_url(str(row["website"]))
                        if safe_w:
                            conn.execute(
                                "UPDATE entities SET url=COALESCE(NULLIF(url, ''), ?) WHERE id=?",
                                (safe_w, eid),
                            )

                    if row["state"] is None:
                        continue

                    mapped_state = STATE_MAP.get(str(row["state"] or "").upper(), "UNTOUCHED")
                    if (
                        env_owner_fixed is None
                        and single_ledger_owner_pid is not None
                        and str(row["tier"] or "").strip().lower() == "owner"
                        and str(row["pid"]) == str(single_ledger_owner_pid)
                        and mapped_state != "DO_NOT_CONTACT"
                    ):
                        existing_st = conn.execute(
                            "SELECT state FROM targets WHERE entity_id=?", (eid,)
                        ).fetchone()
                        if existing_st is None or existing_st["state"] != "DO_NOT_CONTACT":
                            owner_eid = eid
                            conn.execute(
                                "DELETE FROM targets WHERE entity_id=? AND state != 'DO_NOT_CONTACT'",
                                (eid,),
                            )
                            continue

                    awaiting = int(row["awaiting_recip"] or 0) == 1
                    base_state = "UNTOUCHED" if mapped_state == "AWAITING_RECIP" else mapped_state
                    ledger_eids.add(eid)
                    if awaiting or mapped_state == "AWAITING_RECIP":
                        source_awaiting_eids.add(eid)
                    if awaiting and mapped_state not in ("DO_NOT_CONTACT", "COOLDOWN_30D"):
                        mapped_state = "AWAITING_RECIP"
                    if mapped_state == "AWAITING_RECIP":
                        targets_awaiting_eids.add(eid)
                    elif mapped_state in ("WARM_BRIDGE", "PUBLIC_RECIP"):
                        targets_warm_eids.add(eid)
                    raw_cd = str(row["cooldown_until"] or "").strip()
                    cooldown = graph.norm_iso_ts(raw_cd) or None
                    if raw_cd and cooldown is None:
                        counters["redacted_fields"] += 1
                    if mapped_state == "AWAITING_RECIP":
                        deferred_holds.append((eid, base_state, str(row["notes"] or ""), cooldown))
                    else:
                        _apply_target_state(eid, mapped_state, str(row["notes"] or ""), cooldown=cooldown)
                    counters["targets_synced"] += 1

            # Authoritative owner resolution: env var wins, else ledger tier=owner, else clear stale cache
            if env_owner_fixed is not None:
                owner_eid = env_owner_fixed
            elif owner_eid is None:
                owner_eid = _resolve_owner_eid()
            if owner_eid is not None:
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('owner_entity_id', ?)",
                    (str(owner_eid),),
                )
            else:
                conn.execute("DELETE FROM schema_meta WHERE key='owner_entity_id'")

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
                private_col = "private" if "private" in ri_cols else "NULL"
                audits = bool(ri_cols & _AUDIT_COLS)
                lang_set = "repo_intel.language" if lang_col == "''" else "excluded.language"
                desc_set = "repo_intel.description" if desc_col == "''" else "excluded.description"
                for row in src.execute(
                    f"SELECT repo, stars, {lang_col} AS lang, {desc_col} AS descr, {tier_col} AS policy_tier, "
                    f"{private_col} AS private FROM repo_intel"
                ).fetchall():
                    repo_clean, r_ch = sanitize_public_text(str(row["repo"] or ""), max_len=120)
                    if r_ch:
                        counters["redacted_fields"] += 1
                    if not repo_clean:
                        continue
                    rk = repo_clean.lower()
                    if row["private"] is not None:
                        source_private[rk] = source_private.get(rk, False) or bool(int(row["private"]))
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
                    eff_tier = _effective_repo_policy_tier(tier_clean, raw_descr)
                    # Only a row that says something replaces the stored audit; empty fields are no verdict.
                    has_tier = eff_tier not in ("", "UNAUDITED")
                    if audits and (has_tier or (desc_col == "policy_note" and raw_descr.strip())):
                        _reset_stale_policy_topics_once(rk)
                    row_desc_set = desc_set if has_tier or raw_descr.strip() else "repo_intel.description"
                    merged_topics, best_tier = _merge_repo_policy_topics(
                        repo_topics_map.get(rk, []), eff_tier
                    )
                    repo_topics_map[rk] = merged_topics
                    if best_tier and best_tier != "UNAUDITED":
                        synced_policy_repos.add(rk)
                    conn.execute(
                        "INSERT INTO repo_intel(repo, stars, language, description, topics_json, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?) "
                        f"ON CONFLICT(repo) DO UPDATE SET stars=excluded.stars, language={lang_set}, "
                        f"description={row_desc_set}, "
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

            # 7. Repo playbooks: one row per repo, cased like repo_intel (consumers join on the exact string)
            if "repo_playbooks" in src_tables:
                pb_cols = _cols(src, "repo_playbooks")
                max_col = (
                    "max_open_prs_unvouched"
                    if "max_open_prs_unvouched" in pb_cols
                    else ("max_open_prs" if "max_open_prs" in pb_cols else "NULL")
                )
                source_books: dict[str, dict[str, Any]] = {}
                for row in src.execute("SELECT * FROM repo_playbooks ORDER BY repo").fetchall():
                    d = dict(row)
                    repo_clean, r_ch = sanitize_public_text(str(d.get("repo") or ""), max_len=120)
                    if r_ch:
                        counters["redacted_fields"] += 1
                    if not repo_clean:
                        continue
                    book = source_books.setdefault(
                        repo_clean.lower(),
                        {"repo": repo_clean, "rules": [], "bans": [], "archetypes": [], "max_open": None},
                    )
                    if d.get("private") is not None:
                        rk = repo_clean.lower()
                        source_private[rk] = source_private.get(rk, False) or bool(int(d["private"]))
                    book["rules"] += _sanitize_list(
                        _parse_json_list(d.get("green_patterns_json"))
                        + _parse_json_list(d.get("preflight_gates_json"))
                        + _parse_json_list(d.get("rules_json")),
                        counters,
                    )
                    book["bans"] += _sanitize_list(
                        _parse_json_list(d.get("red_autobans_json"))
                        + _parse_json_list(d.get("bans_json")),
                        counters,
                    )
                    if d.get("archetype"):
                        arch_clean, _ = sanitize_public_text(str(d["archetype"]), max_len=80)
                        book["archetypes"].append(arch_clean)
                    max_open = d.get(max_col) if max_col != "NULL" else None
                    if max_open is not None:
                        # Variants that disagree keep the stricter cap.
                        cap = int(max_open)
                        book["max_open"] = cap if book["max_open"] is None else min(cap, book["max_open"])

                for rk, book in source_books.items():
                    repo_name = repo_canonical.setdefault(rk, book["repo"])
                    playbooks.store_source_playbook(
                        conn,
                        repo_name,
                        max_open_prs=book["max_open"],
                        rules=book["rules"],
                        bans=list(dict.fromkeys(book["bans"])),
                        archetypes=list(dict.fromkeys(book["archetypes"])),
                        source_url=f"https://github.com/{quote(repo_name, safe='/')}",
                        updated_at=now,
                    )
                    counters["playbooks_synced"] += 1

            for rk, is_private in source_private.items():
                if is_private:
                    conn.execute(
                        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES (?, '1')",
                        (playbooks.SOURCE_PRIVATE_KEY + rk,),
                    )
                else:
                    conn.execute("DELETE FROM schema_meta WHERE key=?", (playbooks.SOURCE_PRIVATE_KEY + rk,))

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
                    created_clean = graph.norm_iso_ts(row["created_at"]) or now
                    disc_clean = graph.norm_iso_ts(row["discovered_at"]) or now
                    if row["created_at"] and not graph.norm_iso_ts(row["created_at"]):
                        counters["redacted_fields"] += 1
                    if row["discovered_at"] and not graph.norm_iso_ts(row["discovered_at"]):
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
                            created_clean,
                            disc_clean,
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
                    label_clean, l_ch = sanitize_public_text(str(row["label"] or "warm"), max_len=40)
                    if l_ch:
                        counters["redacted_fields"] += 1
                    conn.execute(
                        "INSERT INTO dev_pulse"
                        "(handle, label, score, recent_commits, computed_at) "
                        "VALUES (?, ?, ?, ?, ?) "
                        "ON CONFLICT(handle) DO UPDATE SET label=excluded.label, score=excluded.score, "
                        "recent_commits=excluded.recent_commits, computed_at=excluded.computed_at",
                        (
                            graph.norm_handle(h_clean),
                            label_clean or "warm",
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
                    raw_gh = str(row["handle"] or "")
                    h_san, h_ch = sanitize_public_text(raw_gh, max_len=80)
                    if h_ch:
                        counters["redacted_fields"] += 1
                    h_clean = graph.norm_handle(h_san)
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
                        pushed_clean = graph.norm_iso_ts(row["pushed_at"])
                        if row["pushed_at"] and not pushed_clean:
                            counters["redacted_fields"] += 1
                        obs = (pushed_clean or now)[:10]
                        conn.execute(
                            "INSERT OR IGNORE INTO fork_ecosystem"
                            "(repo, fork_repo, stars, ahead_by, pushed_at, observed_at) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (
                                parent_c,
                                fork_c,
                                int(row["stars"] or 0),
                                int(row["ahead_estimate"]) if row["ahead_estimate"] is not None else None,
                                pushed_clean,
                                obs,
                            ),
                        )
                        counters["forks_synced"] += 1

            # 12. LinkedIn connections (all 1st-degree connections + honest DM touch/reciprocity sync)
            if "linkedin_connections" in src_tables:
                li_cols = _cols(src, "linkedin_connections")
                q_cols = [
                    "url" if "url" in li_cols else "'' AS url",
                    "slug" if "slug" in li_cols else "'' AS slug",
                    "full_name" if "full_name" in li_cols else "'' AS full_name",
                    "company" if "company" in li_cols else "'' AS company",
                    "position" if "position" in li_cols else "'' AS position",
                    "dm_sent" if "dm_sent" in li_cols else "0 AS dm_sent",
                    "dm_recv" if "dm_recv" in li_cols else "0 AS dm_recv",
                    "last_dm_at" if "last_dm_at" in li_cols else "'' AS last_dm_at",
                    "warmth_score" if "warmth_score" in li_cols else "1.0 AS warmth_score",
                    "matched_entity_id" if "matched_entity_id" in li_cols else "NULL AS matched_entity_id",
                ]
                for row in src.execute(f"SELECT {', '.join(q_cols)} FROM linkedin_connections").fetchall():
                    raw_slug = str(row["slug"] or "").strip()
                    raw_url = str(row["url"] or "").strip()
                    if (
                        has_sensitive_material(raw_slug)
                        or DANGEROUS_URI_RE.search(raw_slug)
                        or has_sensitive_material(raw_url)
                        or DANGEROUS_URI_RE.search(raw_url)
                    ):
                        counters["skipped_pii_rows"] += 1
                        continue
                    slug = _norm_ident_handle("linkedin", raw_slug or raw_url)
                    if (
                        not slug
                        or "/" in slug
                        or "\\" in slug
                        or has_sensitive_material(slug)
                        or DANGEROUS_URI_RE.search(slug)
                    ):
                        counters["skipped_pii_rows"] += 1
                        continue
                    safe_u = _safe_url(raw_url) or f"https://www.linkedin.com/in/{quote(slug)}"
                    name = str(row["full_name"] or slug).strip() or slug
                    pos = str(row["position"] or "").strip()
                    comp = str(row["company"] or "").strip()
                    bio_parts = [p for p in (pos, comp) if p]
                    bio = " @ ".join(bio_parts) if len(bio_parts) == 2 else (bio_parts[0] if bio_parts else "")
                    src_key = f"person:li:{slug}"

                    eid = ident_to_eid.get(("linkedin", slug)) or key_to_eid.get(src_key)
                    if eid is None:
                        eid = _ensure_entity_for_key(src_key, name, "person", safe_u, bio)
                    else:
                        clean_bio, b_ch = sanitize_public_text(bio, max_len=240)
                        if b_ch:
                            counters["redacted_fields"] += 1
                        if clean_bio:
                            conn.execute(
                                "UPDATE entities SET bio=COALESCE(NULLIF(bio, ''), ?), updated_at=? WHERE id=?",
                                (clean_bio, now, eid),
                            )
                        conn.execute(
                            "INSERT OR REPLACE INTO sync_map(source_key, entity_id) VALUES (?, ?)",
                            (src_key, eid),
                        )
                        key_to_eid[src_key] = eid
                        _bind_identity(eid, "linkedin", slug, "Z0ID_LINKEDIN_CONNECTION", 0.85, safe_u)
                    if eid is None:
                        continue

                    w_score = max(1.0, min(5.0, float(row["warmth_score"] or 1.0) / 15.0))
                    if owner_eid is not None and owner_eid != eid:
                        _upsert_edge(owner_eid, eid, "linkedin_1st", round(w_score, 2), safe_u)

                    dm_sent = int(row["dm_sent"] or 0)
                    dm_recv = int(row["dm_recv"] or 0)
                    _apply_dm_channel_sync(
                        owner_eid,
                        eid,
                        "linkedin",
                        "linkedin_dm_warm",
                        dm_sent,
                        dm_recv,
                        str(row["last_dm_at"] or ""),
                        safe_u,
                        round(max(2.0, w_score), 2),
                    )
                    counters["linkedin_synced"] += 1

            # 13. X contacts (named accounts + bidirectional account-id DM partners + handle evolution)
            if "x_contacts" in src_tables:
                x_cols = _cols(src, "x_contacts")
                q_cols = [
                    "account_id" if "account_id" in x_cols else "'' AS account_id",
                    "handle" if "handle" in x_cols else "'' AS handle",
                    "is_following" if "is_following" in x_cols else "0 AS is_following",
                    "is_follower" if "is_follower" in x_cols else "0 AS is_follower",
                    "is_mutual" if "is_mutual" in x_cols else "0 AS is_mutual",
                    "replies_sent" if "replies_sent" in x_cols else "0 AS replies_sent",
                    "mentions_sent" if "mentions_sent" in x_cols else "0 AS mentions_sent",
                    "dm_total" if "dm_total" in x_cols else "0 AS dm_total",
                    "dm_sent" if "dm_sent" in x_cols else "0 AS dm_sent",
                    "dm_recv" if "dm_recv" in x_cols else "0 AS dm_recv",
                    "dm_bidirectional" if "dm_bidirectional" in x_cols else "0 AS dm_bidirectional",
                    "last_interaction_at" if "last_interaction_at" in x_cols else "'' AS last_interaction_at",
                    "warmth_score" if "warmth_score" in x_cols else "1.0 AS warmth_score",
                ]
                for row in src.execute(f"SELECT {', '.join(q_cols)} FROM x_contacts").fetchall():
                    raw_h = str(row["handle"] or "").strip()
                    acct_id = str(row["account_id"] or "").strip()
                    norm_id = re.sub(r"[^0-9]", "", acct_id) if acct_id else ""
                    if acct_id and norm_id != acct_id:
                        norm_id = ""
                    is_following = int(row["is_following"] or 0) == 1
                    is_mutual = int(row["is_mutual"] or 0) == 1
                    replies_sent = int(row["replies_sent"] or 0)
                    dm_total = int(row["dm_total"] or 0)
                    dm_sent = int(row["dm_sent"] or 0)
                    dm_recv = int(row["dm_recv"] or 0)
                    dm_bi = int(row["dm_bidirectional"] or 0) == 1
                    is_bi_dm = (dm_sent > 0 and dm_recv > 0) or (dm_bi and dm_total > 0 and dm_recv > 0)

                    id_key = f"person:x:id:{norm_id}" if norm_id else ""
                    id_ident = f"id:{norm_id}" if norm_id else ""
                    id_eid = (
                        (ident_to_eid.get(("x", id_ident)) or key_to_eid.get(id_key))
                        if norm_id
                        else None
                    )

                    if raw_h:
                        if has_sensitive_material(raw_h) or DANGEROUS_URI_RE.search(raw_h):
                            counters["skipped_pii_rows"] += 1
                            continue
                        norm_h = _norm_ident_handle("x", raw_h)
                        if (
                            not norm_h
                            or "/" in norm_h
                            or "\\" in norm_h
                            or has_sensitive_material(norm_h)
                            or DANGEROUS_URI_RE.search(norm_h)
                        ):
                            counters["skipped_pii_rows"] += 1
                            continue
                        src_key = f"person:x:{norm_h}"
                        safe_u = f"https://x.com/{quote(norm_h)}"
                        label = f"@{raw_h.lstrip('@')} (X)"
                        ident_handle = norm_h
                        proof = "Z0ID_X_CONTACT"
                        h_eid = ident_to_eid.get(("x", ident_handle)) or key_to_eid.get(src_key)
                        reassigned_handle = False
                        if h_eid is not None and norm_id:
                            h_accts = eid_to_x_acct_ids.get(h_eid, set())
                            if (
                                h_accts
                                and norm_id not in h_accts
                                and (h_eid, ident_handle) not in verified_source_x_handles
                            ):
                                # Different numeric account reused an old handle: NEVER merge accounts!
                                reassigned_handle = True
                                conn.execute(
                                    "DELETE FROM identities WHERE entity_id=? AND platform='x' AND handle=?",
                                    (h_eid, ident_handle),
                                )
                                if ident_to_eid.get(("x", ident_handle)) == h_eid:
                                    del ident_to_eid[("x", ident_handle)]
                                if key_to_eid.get(src_key) == h_eid:
                                    conn.execute("DELETE FROM sync_map WHERE source_key=?", (src_key,))
                                    del key_to_eid[src_key]
                                h_eid = None
                        if not reassigned_handle and h_eid is not None and id_eid is not None and h_eid != id_eid:
                            h_accts = eid_to_x_acct_ids.get(h_eid, set())
                            id_accts = eid_to_x_acct_ids.get(id_eid, set())
                            if (
                                (
                                    not h_accts
                                    or h_accts == id_accts
                                    or (h_eid, ident_handle) in verified_source_x_handles
                                )
                                and h_eid != owner_eid
                                and id_eid != owner_eid
                            ):
                                eid = _merge_entities_in_sync(h_eid, id_eid)
                            else:
                                eid = id_eid
                        else:
                            eid = id_eid if id_eid is not None else h_eid
                    else:
                        if not norm_id:
                            continue
                        if not is_bi_dm and id_eid is None:
                            continue
                        src_key = id_key
                        safe_u = f"https://x.com/i/user/{norm_id}"
                        label = f"X account {norm_id}"
                        ident_handle = id_ident
                        proof = "Z0ID_X_ACCOUNT_ID"
                        eid = id_eid

                    if eid is None:
                        eid = _ensure_entity_for_key(src_key, label, "person", safe_u)
                    else:
                        if raw_h and id_eid == eid:
                            clean_l, _ = sanitize_public_text(label, max_len=120)
                            if clean_l:
                                conn.execute(
                                    "UPDATE entities SET name=CASE WHEN name LIKE 'X account %' THEN ? ELSE name END, "
                                    "url=COALESCE(NULLIF(?, ''), url), updated_at=? WHERE id=?",
                                    (clean_l, safe_u, now, eid),
                                )
                        conn.execute(
                            "INSERT OR REPLACE INTO sync_map(source_key, entity_id) VALUES (?, ?)",
                            (src_key, eid),
                        )
                        key_to_eid[src_key] = eid
                        _bind_identity(eid, "x", ident_handle, proof, 0.85, safe_u)
                    if eid is None:
                        continue
                    if norm_id:
                        eid_to_x_acct_ids.setdefault(eid, set()).add(norm_id)
                        if raw_h:
                            conn.execute(
                                "INSERT OR REPLACE INTO sync_map(source_key, entity_id) VALUES (?, ?)",
                                (id_key, eid),
                            )
                            key_to_eid[id_key] = eid

                    w_score = max(1.0, min(4.0, float(row["warmth_score"] or 1.0) / 10.0))
                    if owner_eid is not None and owner_eid != eid:
                        if is_mutual:
                            _upsert_edge(owner_eid, eid, "x_mutual", round(max(1.5, w_score), 2), safe_u)
                            conn.execute(
                                "DELETE FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='x_following'",
                                (owner_eid, eid),
                            )
                        else:
                            conn.execute(
                                "DELETE FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='x_mutual'",
                                (owner_eid, eid),
                            )
                            if is_following:
                                _upsert_edge(owner_eid, eid, "x_following", 0.5, safe_u)
                            else:
                                conn.execute(
                                    "DELETE FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='x_following'",
                                    (owner_eid, eid),
                                )
                        if replies_sent > 0:
                            _upsert_edge(owner_eid, eid, "x_replied", round(w_score, 2), safe_u)
                        else:
                            conn.execute(
                                "DELETE FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='x_replied'",
                                (owner_eid, eid),
                            )

                    _apply_dm_channel_sync(
                        owner_eid,
                        eid,
                        "x",
                        "x_dm_warm",
                        dm_sent,
                        dm_recv,
                        str(row["last_interaction_at"] or ""),
                        safe_u,
                        round(max(2.0, w_score), 2),
                    )
                    counters["x_contacts_synced"] += 1

            # 14. Facebook contacts (strict proof-or-nothing: row-keyed, identical names never merge)
            if "fb_contacts" in src_tables:
                fb_cols = _cols(src, "fb_contacts")
                has_fb_pk = "id" in fb_cols
                has_fb_rowid = False
                if not has_fb_pk:
                    try:
                        src.execute("SELECT rowid FROM fb_contacts LIMIT 0")
                        has_fb_rowid = True
                    except sqlite3.OperationalError:
                        has_fb_rowid = False
                q_cols = [
                    "id AS _pk_id" if has_fb_pk else "'' AS _pk_id",
                    "rowid AS _rowid" if has_fb_rowid else "NULL AS _rowid",
                    "name" if "name" in fb_cols else "'' AS name",
                    "fb_id" if "fb_id" in fb_cols else "'' AS fb_id",
                    "is_friend" if "is_friend" in fb_cols else "0 AS is_friend",
                    "friends_since" if "friends_since" in fb_cols else "'' AS friends_since",
                    "dm_sent" if "dm_sent" in fb_cols else "0 AS dm_sent",
                    "dm_recv" if "dm_recv" in fb_cols else "0 AS dm_recv",
                    "last_dm_at" if "last_dm_at" in fb_cols else "'' AS last_dm_at",
                    "small_group_chats" if "small_group_chats" in fb_cols else "0 AS small_group_chats",
                    "history_incomplete" if "history_incomplete" in fb_cols else "0 AS history_incomplete",
                    "warmth_score" if "warmth_score" in fb_cols else "1.0 AS warmth_score",
                ]
                fb_rows = src.execute(f"SELECT {', '.join(q_cols)} FROM fb_contacts").fetchall()
                fb_name_counts = Counter(str(r["name"] or "").strip() for r in fb_rows if str(r["name"] or "").strip())
                fb_dup_seen: dict[str, int] = {}
                fb_holds_by_name: dict[str, tuple[str, str | None, str, str]] = {}
                for hrow in conn.execute(
                    "SELECT e.name, t.state, t.cooldown_until, t.note, t.state_changed_at "
                    "FROM entities e "
                    "JOIN sync_map m ON m.entity_id = e.id "
                    "JOIN targets t ON t.entity_id = e.id "
                    "WHERE m.source_key LIKE 'person:fb:%' "
                    "AND t.state IN ('DO_NOT_CONTACT', 'COOLDOWN_30D', 'AWAITING_RECIP')"
                ).fetchall():
                    nm = str(hrow["name"] or "").strip()
                    st = str(hrow["state"])
                    cd = graph.norm_iso_ts(hrow["cooldown_until"]) or None
                    if st == "COOLDOWN_30D" and cd and cd <= now:
                        continue
                    cur = fb_holds_by_name.get(nm)
                    if cur is None or STATE_SEVERITY.get(st, 6) < STATE_SEVERITY.get(cur[0], 6):
                        fb_holds_by_name[nm] = (
                            st,
                            cd,
                            str(hrow["note"] or ""),
                            str(hrow["state_changed_at"] or now),
                        )
                    elif st == cur[0] and cd and (not cur[1] or cd > cur[1]):
                        fb_holds_by_name[nm] = (st, cd, cur[2] or str(hrow["note"] or ""), cur[3])

                for row in fb_rows:
                    raw_name = str(row["name"] or "").strip()
                    if not raw_name or has_sensitive_material(raw_name) or DANGEROUS_URI_RE.search(raw_name):
                        counters["skipped_pii_rows"] += 1
                        continue
                    raw_fb_id = str(row["fb_id"] or "").strip()
                    verified_fb_id = raw_fb_id if _FB_ID_RE.fullmatch(raw_fb_id) else ""
                    pk_id = str(row["_pk_id"] or "").strip()
                    rowid_val = int(row["_rowid"]) if row["_rowid"] is not None else None
                    is_dup_name = fb_name_counts[raw_name] > 1
                    dup_idx = fb_dup_seen.get(raw_name, 0)
                    fb_dup_seen[raw_name] = dup_idx + 1

                    is_friend = int(row["is_friend"] or 0) == 1
                    friends_since = graph.norm_iso_ts(row["friends_since"])[:10]
                    dm_sent = int(row["dm_sent"] or 0)
                    dm_recv = int(row["dm_recv"] or 0)
                    last_dm_at = str(row["last_dm_at"] or "").strip()
                    groups = int(row["small_group_chats"] or 0)
                    incomplete = int(row["history_incomplete"] or 0) == 1

                    bio_bits: list[str] = []
                    if is_friend:
                        label_f = f"Facebook friend since {friends_since}" if friends_since else "Facebook friend"
                        bio_bits.append(label_f)
                    else:
                        bio_bits.append("Facebook contact")
                    if groups > 0:
                        bio_bits.append(f"{groups} group chat(s)")
                    if incomplete:
                        bio_bits.append("history incomplete")
                    bio = " · ".join(bio_bits)

                    src_key = _fb_source_key(
                        raw_name,
                        verified_fb_id,
                        pk_id=pk_id,
                        duplicate_name=is_dup_name,
                        rowid=rowid_val,
                        dup_index=dup_idx,
                    )
                    # Carry over an existing unique-name `h:` entity when a verified fb_id first appears
                    if (
                        verified_fb_id
                        and not is_dup_name
                        and ident_to_eid.get(("facebook", verified_fb_id)) is None
                        and key_to_eid.get(src_key) is None
                    ):
                        prior_h_key = _fb_source_key(raw_name)
                        prior_eid = key_to_eid.get(prior_h_key)
                        if prior_eid is not None and not any(
                            ip == "facebook" and ve == prior_eid for (ip, _), ve in ident_to_eid.items()
                        ):
                            conn.execute(
                                "INSERT OR REPLACE INTO sync_map(source_key, entity_id) VALUES (?, ?)",
                                (src_key, prior_eid),
                            )
                            key_to_eid[src_key] = prior_eid

                    eid = _ensure_entity_for_key(src_key, raw_name, "person", "", bio)
                    if eid is None:
                        continue
                    if verified_fb_id:
                        _bind_identity(eid, "facebook", verified_fb_id, "Z0ID_FACEBOOK_ARCHIVE", 0.85, "")
                    elif is_dup_name and not pk_id and raw_name in fb_holds_by_name:
                        hst, hcd, hnote, hts = fb_holds_by_name[raw_name]
                        _apply_target_state(
                            eid,
                            hst,
                            hnote or f"ambiguous same-name Facebook hold ({hst})",
                            cooldown=hcd,
                            state_changed_at=hts,
                        )
                        if hst == "AWAITING_RECIP":
                            targets_awaiting_eids.add(eid)

                    w_score = max(1.0, min(5.0, float(row["warmth_score"] or 1.0) / 15.0))
                    if owner_eid is not None and owner_eid != eid:
                        if is_friend:
                            _upsert_edge(
                                owner_eid, eid, "facebook_friend",
                                round(max(1.5, w_score), 2), "urn:z0id:facebook:friend",
                            )
                        else:
                            conn.execute(
                                "DELETE FROM graph_edges WHERE src_id=? AND dst_id=? AND kind='facebook_friend'",
                                (owner_eid, eid),
                            )
                        if groups > 0:
                            _upsert_edge(owner_eid, eid, "facebook_group_coparticipant", 1.0, "urn:z0id:facebook:group")
                        else:
                            conn.execute(
                                "DELETE FROM graph_edges WHERE src_id=? AND dst_id=? "
                                "AND kind='facebook_group_coparticipant'",
                                (owner_eid, eid),
                            )

                    flags = ("history_incomplete",) if incomplete else ()
                    _apply_dm_channel_sync(
                        owner_eid,
                        eid,
                        "facebook",
                        "facebook_dm_warm",
                        dm_sent,
                        dm_recv,
                        last_dm_at,
                        "urn:z0id:facebook:dm",
                        round(max(2.0, w_score), 2),
                        flags=flags,
                    )
                    counters["fb_contacts_synced"] += 1

            # 15. GitHub / observed metadata touches (zero message bodies, minimal-schema safe, idempotent)
            if "touches" in src_tables and "people_ledger" in src_tables:
                tc_cols = _cols(src, "touches")
                p_cols_t = _cols(src, "people_ledger")
                if {"person_id", "channel", "kind"}.issubset(tc_cols):
                    t_sel = [
                        "t.person_id AS person_id",
                        "t.channel AS channel",
                        "t.repo AS repo" if "repo" in tc_cols else "'' AS repo",
                        "t.kind AS kind",
                        "t.url AS url" if "url" in tc_cols else "'' AS url",
                        "t.ts AS ts" if "ts" in tc_cols else "'' AS ts",
                        "p.gh AS gh" if "gh" in p_cols_t else "'' AS gh",
                    ]
                    for row in src.execute(
                        f"SELECT {', '.join(t_sel)} FROM touches t LEFT JOIN people_ledger p ON p.id = t.person_id"
                    ).fetchall():
                        eid = None
                        try:
                            eid = ledger_id_to_eid.get(int(row["person_id"]))
                        except (TypeError, ValueError):
                            pass
                        if eid is None and row["gh"]:
                            eid = ident_to_eid.get(("github", graph.norm_handle(str(row["gh"]))))
                        if eid is None:
                            continue
                        ch = str(row["channel"] or "github").strip().lower()
                        kind = str(row["kind"] or "pr").strip().lower()
                        summary = str(row["repo"] or kind).strip()
                        _upsert_sync_event_touch(
                            eid, ch, "out", kind, summary, str(row["url"] or ""), str(row["ts"] or "")
                        )

            if "observed_touches" in src_tables:
                ot_cols = _cols(src, "observed_touches")
                if {"channel", "kind"}.issubset(ot_cols):
                    ot_sel = [
                        "person_gh" if "person_gh" in ot_cols else "'' AS person_gh",
                        "entity_id" if "entity_id" in ot_cols else "'' AS entity_id",
                        "channel",
                        "repo" if "repo" in ot_cols else "'' AS repo",
                        "kind",
                        "url" if "url" in ot_cols else "'' AS url",
                        "observed_at" if "observed_at" in ot_cols else "'' AS observed_at",
                    ]
                    for row in src.execute(f"SELECT {', '.join(ot_sel)} FROM observed_touches").fetchall():
                        eid = None
                        if row["entity_id"]:
                            eid = key_to_eid.get(str(row["entity_id"]))
                        if eid is None and row["person_gh"]:
                            eid = ident_to_eid.get(("github", graph.norm_handle(str(row["person_gh"]))))
                        if eid is None:
                            continue
                        ch = str(row["channel"] or "github").strip().lower()
                        kind = str(row["kind"] or "comment").strip().lower()
                        summary = str(row["repo"] or kind).strip()
                        _upsert_sync_event_touch(
                            eid, ch, "out", kind, summary, str(row["url"] or ""), str(row["observed_at"] or "")
                        )

            # Reconcile DM-derived target states once across all channels (100% order-independent)
            _flush_pending_dm_channels()
            _apply_source_holds()
            _anchor_awaiting_timers()  # before reconcile, so a reply is compared with the outreach date
            _reconcile_dm_targets()
            _anchor_awaiting_timers()  # holds that reconcile created from DM history
            _hydrate_dev_pulse()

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
                                eff_pol = _effective_repo_policy_tier(pol_c, raw_note)
                                has_tier = eff_pol not in ("", "UNAUDITED")
                                if wcols & _AUDIT_COLS and (
                                    has_tier or ("policy_note" in wcols and raw_note.strip())
                                ):
                                    _reset_stale_policy_topics_once(rk)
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
                                if not wcols & {"policy_note", "description"} or not (has_tier or raw_note.strip()):
                                    desc_update_expr = "repo_intel.description"
                                elif rk in nexus_open_tier_repos and best_tier not in _AUDITED_OPEN_TIERS:
                                    desc_update_expr = "excluded.description"
                                elif rk in nexus_desc_repos:
                                    desc_update_expr = (
                                        "COALESCE(NULLIF(repo_intel.description, ''), excluded.description)"
                                    )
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

        # After every repo_intel write, so playbooks this sync did not touch also match its casing.
        with conn:
            playbooks.normalize_repo_case(conn)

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
