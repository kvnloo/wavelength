"""Core graph operations: entities, proof-backed identities, edges, search, reciprocity."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
from itertools import islice
from typing import Any

from . import config
from .db import utcnow

PROOF_REL_ME = "REL_ME_RECIPROCAL"
PROOF_GH_SOCIAL = "GH_SOCIAL_ACCOUNT"
PROOF_YT_BACKLINK = "YT_DESCRIPTION_BACKLINK"
PUBLIC_PROOFS = (PROOF_REL_ME, PROOF_GH_SOCIAL, PROOF_YT_BACKLINK)

STATES = ("UNTOUCHED", "VALUE_SHIPPED", "PUBLIC_RECIP", "WARM_BRIDGE",
          "AWAITING_RECIP", "COOLDOWN_30D", "DO_NOT_CONTACT")
COOLDOWN_DAYS = 30
AWAITING_TIMEOUT_DAYS = 14
STALE_RECIP_DAYS = 365
SUMMARY_MAX = 280

ONE_WAY_INTEREST_EDGES = frozenset({
    "follows", "x_following", "x_replied", "wide_builder", "wide_reviewer", "mentions_repo",
})
WARM_REL_EDGES = frozenset({
    "linkedin_dm_warm", "facebook_dm_warm", "x_dm_warm", "facebook_friend", "x_mutual",
    "contributed_merged", "merged_by", "reviewed_by", "inbound_merged_by", "inbound_merge",
    "inbound_reply", "replied_to", "owner_stated_collaborator", "shared_threads",
    "credited_contribution", "coauthored", "reviewed", "collaborated",
})
_WARMTH_TIER_ORDER = {"warm": 0, "connected": 1, "one_way_interest": 2}
_RESOLVE_PLATFORMS = frozenset({
    "github", "x", "linkedin", "facebook", "youtube", "bluesky", "mastodon", "feed",
    "web", "email", "huggingface", "discord", "codeberg", "website", "channel", "repo",
})
_SYNC_DM_RE = re.compile(
    r"^sync:(?:[a-z_]+\s+)?sent=(\d+)\s+recv=(\d+)(?:\s+last=([0-9TZ:-]+))?(?:\s+flags=([a-z0-9_,]+))?"
)


class IdentityConflict(ValueError):
    """The platform handle is already bound to a different entity."""


def norm_handle(handle: str) -> str:
    return handle.strip().lstrip("@").lower()


def norm_iso_ts(raw: str | None) -> str:
    """Normalize and calendar-validate ISO date/timestamp variants to ``YYYY-MM-DDTHH:MM:SSZ``."""
    s = str(raw or "").strip()
    if not s:
        return ""
    candidate = ""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        candidate = f"{s}T00:00:00Z"
    else:
        m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", s)
        if m:
            candidate = f"{m.group(1)}T{m.group(2)}Z"
    if not candidate:
        return ""
    try:
        datetime.strptime(candidate, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ""
    return candidate


def _iso_plus(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(iso: str | None) -> datetime | None:
    norm = norm_iso_ts(iso)
    if not norm:
        return None
    try:
        return datetime.strptime(norm, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _days_since(iso: str, now_iso: str | None = None) -> float:
    then = _parse_utc(iso)
    if then is None:
        return 0.0
    ref = _parse_utc(now_iso) if now_iso else None
    if ref is None:
        ref = datetime.now(timezone.utc)
    return (ref - then).total_seconds() / 86400


def classify_dm_history(
    sent: int,
    recv: int,
    last_at: str | None = "",
    *,
    now_iso: str | None = None,
    stale_days: int = STALE_RECIP_DAYS,
) -> dict[str, Any]:
    """Classify metadata-only DM counts + timestamp into honest reciprocity semantics."""
    s = max(0, int(sent or 0))
    r = max(0, int(recv or 0))
    norm_last = norm_iso_ts(last_at)
    age_days: float | None = None
    if norm_last and _parse_utc(norm_last) is not None:
        raw_age = _days_since(norm_last, now_iso=now_iso)
        # Reject implausible future dates (>1d ahead) as undated/unverified
        if raw_age >= -1.0:
            age_days = raw_age

    if s == 0 and r == 0:
        return {
            "status": "none", "state": "UNTOUCHED", "can_dm": False,
            "stale": False, "one_sided": False, "lopsided": False,
            "sent": 0, "recv": 0, "last_at": norm_last,
        }
    if s > 0 and r == 0:
        if age_days is not None and age_days <= AWAITING_TIMEOUT_DAYS:
            return {
                "status": "awaiting", "state": "AWAITING_RECIP", "can_dm": False,
                "stale": False, "one_sided": True, "lopsided": False,
                "sent": s, "recv": 0, "last_at": norm_last,
            }
        return {
            "status": "one_sided_out", "state": "VALUE_SHIPPED", "can_dm": False,
            "stale": bool(age_days is None or age_days > stale_days),
            "one_sided": True, "lopsided": False,
            "sent": s, "recv": 0, "last_at": norm_last,
        }
    if s == 0 and r > 0:
        if age_days is not None and age_days <= stale_days:
            return {
                "status": "inbound_recent", "state": "PUBLIC_RECIP", "can_dm": True,
                "stale": False, "one_sided": False, "lopsided": False,
                "sent": 0, "recv": r, "last_at": norm_last,
            }
        return {
            "status": "inbound_stale", "state": "VALUE_SHIPPED", "can_dm": False,
            "stale": True, "one_sided": False, "lopsided": False,
            "sent": 0, "recv": r, "last_at": norm_last,
        }

    lopsided = s >= 5 and s >= 4 * r
    if age_days is None or age_days > stale_days:
        return {
            "status": "stale", "state": "VALUE_SHIPPED", "can_dm": False,
            "stale": True, "one_sided": lopsided, "lopsided": lopsided,
            "sent": s, "recv": r, "last_at": norm_last,
        }
    if lopsided:
        return {
            "status": "lopsided_out", "state": "VALUE_SHIPPED", "can_dm": False,
            "stale": False, "one_sided": True, "lopsided": True,
            "sent": s, "recv": r, "last_at": norm_last,
        }
    return {
        "status": "warm", "state": "WARM_BRIDGE", "can_dm": True,
        "stale": False, "one_sided": False, "lopsided": False,
        "sent": s, "recv": r, "last_at": norm_last,
    }


# --- entities -------------------------------------------------------------------------------

def upsert_entity(conn: sqlite3.Connection, name: str, kind: str = "person", bio: str = "",
                  url: str = "", entity_id: int | None = None) -> int:
    name = name.strip()
    if not name:
        raise ValueError("entity name must not be empty")
    now = utcnow()
    with conn:
        if entity_id is not None:
            cur = conn.execute(
                "UPDATE entities SET name=?, kind=?, bio=COALESCE(NULLIF(?, ''), bio),"
                " url=COALESCE(NULLIF(?, ''), url), updated_at=? WHERE id=?",
                (name, kind, bio, url, now, entity_id))
            if cur.rowcount == 0:
                raise KeyError(f"no entity {entity_id}")
            return entity_id
        cur = conn.execute(
            "INSERT INTO entities(kind, name, bio, url, created_at, updated_at) VALUES (?,?,?,?,?,?)",
            (kind, name, bio, url, now, now))
        return int(cur.lastrowid)


def get_entity(conn: sqlite3.Connection, entity_id: int) -> dict[str, Any] | None:
    row = conn.execute("SELECT id, kind, name, bio, url FROM entities WHERE id=?", (entity_id,)).fetchone()
    return dict(row) if row else None


def _refresh_aliases(conn: sqlite3.Connection, entity_id: int) -> None:
    conn.execute(
        "UPDATE entities SET aliases=COALESCE((SELECT group_concat(handle, ' ') FROM identities"
        " WHERE entity_id=?), '') WHERE id=?", (entity_id, entity_id))


def merge_entities(conn: sqlite3.Connection, keep: int, drop: int, *, commit: bool = True) -> None:
    """Fold ``drop`` into ``keep``. Restrictive reciprocity states win."""
    if keep == drop:
        return

    def _run() -> None:
        drop_ent = conn.execute("SELECT bio, url FROM entities WHERE id=?", (drop,)).fetchone()
        if drop_ent is not None:
            conn.execute(
                "UPDATE entities SET bio=COALESCE(NULLIF(bio, ''), ?), "
                "url=COALESCE(NULLIF(url, ''), ?) WHERE id=?",
                (drop_ent["bio"] or "", drop_ent["url"] or "", keep),
            )
        conn.execute("UPDATE OR IGNORE identities SET entity_id=? WHERE entity_id=?", (keep, drop))
        conn.execute("DELETE FROM identities WHERE entity_id=?", (drop,))
        conn.execute("UPDATE OR IGNORE graph_edges SET src_id=? WHERE src_id=?", (keep, drop))
        conn.execute("UPDATE OR IGNORE graph_edges SET dst_id=? WHERE dst_id=?", (keep, drop))
        conn.execute("DELETE FROM graph_edges WHERE src_id=? OR dst_id=? OR src_id=dst_id", (drop, drop))
        conn.execute("UPDATE touches SET entity_id=? WHERE entity_id=?", (keep, drop))
        conn.execute(
            "DELETE FROM touches WHERE entity_id=? AND id NOT IN ("
            "SELECT MIN(id) FROM touches WHERE entity_id=? "
            "GROUP BY channel, direction, kind, summary, url, occurred_at)",
            (keep, keep),
        )
        conn.execute("UPDATE owed_queue SET entity_id=? WHERE entity_id=?", (keep, drop))
        # Preserve the strictest future cooldown deadline across both entities so merging
        # AWAITING_RECIP + COOLDOWN_30D can never drop an active cooldown.
        max_cd_row = conn.execute(
            "SELECT MAX(cooldown_until) FROM targets "
            "WHERE entity_id IN (?, ?) AND cooldown_until IS NOT NULL AND trim(cooldown_until) != ''",
            (keep, drop),
        ).fetchone()
        max_cd = max_cd_row[0] if max_cd_row and max_cd_row[0] else None
        # A pending reply still has a full cooldown ahead of it. Move the winning
        # row intact using a content-defined total order (never mutable entity_id)
        # so multi-way merges are associative and preserve stop reasons over blanks.
        target = conn.execute(
            "SELECT entity_id FROM targets WHERE entity_id IN (?, ?) ORDER BY CASE state"
            " WHEN 'DO_NOT_CONTACT' THEN 0 WHEN 'AWAITING_RECIP' THEN 1 WHEN 'COOLDOWN_30D' THEN 2"
            " WHEN 'WARM_BRIDGE' THEN 3 WHEN 'PUBLIC_RECIP' THEN 4"
            " WHEN 'VALUE_SHIPPED' THEN 5 WHEN 'UNTOUCHED' THEN 6 ELSE 7 END, state DESC,"
            " cooldown_until DESC, state_changed_at DESC,"
            " CASE WHEN trim(note) = '' THEN 1 ELSE 0 END, note ASC,"
            " CASE WHEN entity_id = ? THEN 0 ELSE 1 END LIMIT 1",
            (keep, drop, keep)).fetchone()
        if target and target["entity_id"] == drop:
            conn.execute("DELETE FROM targets WHERE entity_id=?", (keep,))
            conn.execute("UPDATE targets SET entity_id=? WHERE entity_id=?", (keep, drop))
        elif target:
            conn.execute("DELETE FROM targets WHERE entity_id=?", (drop,))
        if target and max_cd:
            conn.execute("UPDATE targets SET cooldown_until=? WHERE entity_id=?", (max_cd, keep))
        # Associative content-defined merge of scoped project_pauses (order-independent).
        pause_rows = conn.execute(
            "SELECT project_tag, reason, paused_at FROM project_pauses WHERE entity_id IN (?, ?) "
            "ORDER BY project_tag ASC, paused_at DESC, "
            "CASE WHEN trim(reason) = '' THEN 1 ELSE 0 END ASC, reason ASC",
            (keep, drop),
        ).fetchall()
        winners: dict[str, tuple[str, str]] = {}
        for pr in pause_rows:
            tag = pr["project_tag"]
            if tag not in winners:
                winners[tag] = (pr["reason"], pr["paused_at"])
        conn.execute("DELETE FROM project_pauses WHERE entity_id IN (?, ?)", (keep, drop))
        for tag, (reason, paused_at) in winners.items():
            conn.execute(
                "INSERT INTO project_pauses(entity_id, project_tag, reason, paused_at) VALUES (?,?,?,?)",
                (keep, tag, reason, paused_at),
            )
        conn.execute("UPDATE sync_map SET entity_id=? WHERE entity_id=?", (keep, drop))
        conn.execute("DELETE FROM entities WHERE id=?", (drop,))
        _refresh_aliases(conn, keep)

    if conn.in_transaction:
        conn.execute("SAVEPOINT merge_entities")
        try:
            _run()
        except Exception:
            conn.execute("ROLLBACK TO SAVEPOINT merge_entities")
            conn.execute("RELEASE SAVEPOINT merge_entities")
            raise
        conn.execute("RELEASE SAVEPOINT merge_entities")
    elif not commit:
        _run()
    else:
        with conn:
            _run()


# --- identities -----------------------------------------------------------------------------

def add_identity(conn: sqlite3.Connection, entity_id: int, platform: str, handle: str, proof: str,
                 confidence: float = 0.8, url: str = "", merge: bool = False) -> int:
    """Bind ``platform:handle`` to an entity. A non-empty ``proof`` is mandatory."""
    if not proof or not proof.strip():
        raise ValueError("identity proof must not be empty")
    if not 0.0 <= confidence <= 1.0:
        raise ValueError("confidence must be between 0 and 1")
    platform, handle = platform.strip().lower(), norm_handle(handle)
    if not platform or not handle:
        raise ValueError("platform and handle are required")
    now = utcnow()
    with conn:
        row = conn.execute("SELECT id, entity_id, confidence FROM identities WHERE platform=? AND handle=?",
                           (platform, handle)).fetchone()
        if row and row["entity_id"] != entity_id:
            if not merge:
                raise IdentityConflict(f"{platform}:{handle} already belongs to entity {row['entity_id']}")
            merge_entities(conn, entity_id, row["entity_id"])
            row = conn.execute("SELECT id, entity_id, confidence FROM identities"
                               " WHERE platform=? AND handle=?", (platform, handle)).fetchone()
        if row:
            if confidence >= row["confidence"]:
                conn.execute("UPDATE identities SET proof=?, confidence=?, verified_at=?,"
                             " url=COALESCE(NULLIF(?, ''), url) WHERE id=?",
                             (proof, confidence, now, url, row["id"]))
            ident_id = row["id"]
        else:
            ident_id = conn.execute(
                "INSERT INTO identities(entity_id, platform, handle, url, proof, confidence, verified_at)"
                " VALUES (?,?,?,?,?,?,?)", (entity_id, platform, handle, url, proof, confidence, now)).lastrowid
        _refresh_aliases(conn, entity_id)
    return int(ident_id)


def find_entity(conn: sqlite3.Connection, platform: str, handle: str) -> int | None:
    row = conn.execute("SELECT entity_id FROM identities WHERE platform=? AND handle=?",
                       (platform.lower(), norm_handle(handle))).fetchone()
    return int(row[0]) if row else None


def get_or_create(conn: sqlite3.Connection, platform: str, handle: str, proof: str, name: str = "",
                  kind: str = "person", confidence: float = 0.8, url: str = "", bio: str = "") -> int:
    """Return the entity for ``platform:handle``, creating it (with proof) if needed."""
    found = find_entity(conn, platform, handle)
    if found is not None:
        if bio or (name and name != norm_handle(handle)):
            conn.execute("UPDATE entities SET bio=COALESCE(NULLIF(?, ''), bio) WHERE id=?", (bio, found))
            conn.commit()
        return found
    eid = upsert_entity(conn, name or norm_handle(handle), kind=kind, bio=bio, url=url)
    add_identity(conn, eid, platform, handle, proof, confidence, url)
    return eid


def resolve(conn: sqlite3.Connection, ref: str, platform: str = "github") -> int | None:
    """Resolve ``platform:handle``, ``#id`` or a bare handle to an entity id."""
    ref = ref.strip()
    if ref.startswith("#") and ref[1:].isdigit():
        return int(ref[1:]) if get_entity(conn, int(ref[1:])) else None
    if ":" in ref and ref.split(":", 1)[0].lower() in _RESOLVE_PLATFORMS:
        p, h = ref.split(":", 1)
        return find_entity(conn, p, h)
    found = find_entity(conn, platform, ref)
    if found is not None:
        return found
    row = conn.execute(
        "SELECT entity_id FROM identities WHERE handle=? AND platform != 'facebook' "
        "ORDER BY confidence DESC LIMIT 1",
        (norm_handle(ref),),
    ).fetchone()
    return int(row[0]) if row else None


def identities_of(conn: sqlite3.Connection, entity_id: int) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT platform, handle, url, proof, confidence, verified_at FROM identities"
                        " WHERE entity_id=? ORDER BY confidence DESC, platform", (entity_id,)).fetchall()
    return [dict(r) for r in rows]


def owner_entity(conn: sqlite3.Connection) -> int | None:
    owner = config.owner()
    if owner:
        return resolve(conn, owner)
    row = conn.execute("SELECT value FROM schema_meta WHERE key='owner_entity_id'").fetchone()
    if row and str(row[0]).isdigit():
        eid = int(row[0])
        return eid if get_entity(conn, eid) is not None else None
    return None


# --- edges ----------------------------------------------------------------------------------

def add_edge(conn: sqlite3.Connection, src_id: int, dst_id: int, kind: str, evidence_url: str,
             weight: float = 1.0) -> None:
    if src_id == dst_id:
        raise ValueError("self edges are not allowed")
    if not evidence_url or not evidence_url.strip():
        raise ValueError("edge evidence_url must not be empty")
    with conn:
        conn.execute(
            "INSERT INTO graph_edges(src_id, dst_id, kind, weight, evidence_url, created_at)"
            " VALUES (?,?,?,?,?,?) ON CONFLICT(src_id, dst_id, kind) DO UPDATE SET"
            " weight=excluded.weight, evidence_url=excluded.evidence_url",
            (src_id, dst_id, kind.strip().lower(), weight, evidence_url.strip(), utcnow()))


# --- search ---------------------------------------------------------------------------------

def _fts_query(text: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9À-￿]+", text)
    return " ".join(f'"{t}"*' for t in tokens)


def search(conn: sqlite3.Connection, query: str, kind: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
    match = _fts_query(query)
    if not match:
        return []
    sql = ("SELECT e.id, e.kind, e.name, e.bio, e.url, e.aliases, bm25(entities_fts) AS rank"
           " FROM entities_fts JOIN entities e ON e.id = entities_fts.rowid"
           " WHERE entities_fts MATCH ?")
    args: list[Any] = [match]
    if kind:
        sql += " AND e.kind = ?"
        args.append(kind)
    sql += " ORDER BY rank LIMIT ?"
    args.append(limit)
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


# --- warm paths -----------------------------------------------------------------------------

def find_warm_paths(conn: sqlite3.Connection, src_id: int, dst_id: int, max_hops: int = 4,
                    limit: int = 3, *, warm_only: bool = False) -> list[dict[str, Any]]:
    """Shortest paths between two entities, with the evidence URL and warmth tier of every hop."""
    def _edge_rank(kind: str, ev: str) -> int:
        kl = str(kind or "").lower()
        if kl in ONE_WAY_INTEREST_EDGES:
            return 2
        if kl == "same_person" and not re.match(r"^https?://[^/\s]+", str(ev or "").strip(), re.I):
            return 2
        if kl in WARM_REL_EDGES:
            return 0
        return 1

    if src_id == dst_id:
        return []
    dist = {src_id: 0}
    parents: dict[int, list[tuple[int, str, str, bool]]] = {src_id: []}
    frontier = [src_id]
    for depth in range(1, max_hops + 1):
        nxt: list[int] = []
        for node in frontier:
            rows = conn.execute("SELECT src_id, dst_id, kind, evidence_url FROM graph_edges"
                                " WHERE src_id=? OR dst_id=?", (node, node)).fetchall()
            for r in rows:
                kind_l = str(r["kind"] or "").lower()
                ev_s = str(r["evidence_url"] or "").strip()
                if warm_only and (
                    kind_l in ONE_WAY_INTEREST_EDGES
                    or (kind_l == "same_person" and not re.match(r"^https?://[^/\s]+", ev_s, re.I))
                ):
                    continue
                forward = r["src_id"] == node
                other = r["dst_id"] if forward else r["src_id"]
                if other in dist and dist[other] < depth:
                    continue
                if other not in dist:
                    dist[other] = depth
                    parents[other] = []
                    nxt.append(other)
                parents[other].append((node, r["kind"], r["evidence_url"], forward))
        if dst_id in dist:
            break
        frontier = nxt
    if dst_id not in dist:
        return []

    for p_list in parents.values():
        p_list.sort(key=lambda item: _edge_rank(item[1], item[2]))

    def walk(node: int, *, only_warm_edges: bool = False):
        if node == src_id:
            yield []
            return
        for parent, kind, ev, forward in parents[node]:
            if only_warm_edges and _edge_rank(kind, ev) != 0:
                continue
            for head in walk(parent, only_warm_edges=only_warm_edges):
                yield [*head, (parent, node, kind, ev, forward)]

    paths = []
    seen_steps: set[tuple[tuple[int, int, str, bool], ...]] = set()
    names: dict[int, str] = {}

    def name(eid: int) -> str:
        if eid not in names:
            ent = get_entity(conn, eid)
            names[eid] = ent["name"] if ent else str(eid)
        return names[eid]

    def _append_path(steps: list[tuple[int, int, str, str, bool]]) -> None:
        sig = tuple((s[0], s[1], str(s[2]), s[4]) for s in steps)
        if sig in seen_steps:
            return
        seen_steps.add(sig)
        chain = [steps[0][0]] + [s[1] for s in steps]
        summary = name(chain[0])
        for _, b, kind, _ev, forward in steps:
            arrow = f"-[{kind}]->" if forward else f"<-[{kind}]-"
            summary += f" {arrow} {name(b)}"
        edge_kinds = [str(s[2]) for s in steps]
        has_one_way = any(_edge_rank(s[2], s[3]) == 2 for s in steps)
        if has_one_way:
            tier = "one_way_interest"
        elif all(_edge_rank(s[2], s[3]) == 0 for s in steps):
            tier = "warm"
        else:
            tier = "connected"
        paths.append({
            "hops": len(steps),
            "via": [name(e) for e in chain[1:-1]],
            "summary": summary,
            "evidence_urls": list(dict.fromkeys(s[3] for s in steps)),
            "edge_kinds": edge_kinds,
            "warmth_tier": tier,
            "has_one_way_interest": has_one_way,
        })

    # Collect all-warm shortest paths first so thousands of connected paths cannot crowd them out.
    for steps in islice(walk(dst_id, only_warm_edges=True), limit):
        _append_path(steps)

    scan_limit = max(limit * 20, 200)
    if len(paths) < limit:
        for steps in islice(walk(dst_id, only_warm_edges=False), scan_limit):
            _append_path(steps)
    paths.sort(key=lambda p: (_WARMTH_TIER_ORDER.get(p["warmth_tier"], 9), p["hops"]))
    return paths[:limit]


# --- reciprocity ----------------------------------------------------------------------------

def summarize_touches(
    conn: sqlite3.Connection,
    entity_id: int,
    *,
    now_iso: str | None = None,
    stale_days: int = STALE_RECIP_DAYS,
) -> dict[str, Any]:
    """Summarize metadata-only interaction touches per channel (never message bodies)."""
    rows = conn.execute(
        "SELECT channel, direction, kind, summary, occurred_at FROM touches "
        "WHERE entity_id=? ORDER BY occurred_at DESC, id DESC",
        (entity_id,),
    ).fetchall()
    if not rows:
        return {
            "touch_count": 0,
            "last_touch_at": None,
            "channels": {},
            "warm_channels": [],
            "stale_channels": [],
            "one_sided_channels": [],
        }

    dm_agg: dict[str, dict[str, Any]] = {}
    other_agg: dict[str, dict[str, Any]] = {}
    deferred_replies: list[tuple[str, str, str]] = []
    last_touch: str | None = None

    for r in rows:
        ch = str(r["channel"] or "unknown").strip().lower()
        kind = str(r["kind"] or "").strip().lower()
        direction = str(r["direction"] or "").strip().lower()
        occ = norm_iso_ts(r["occurred_at"])
        if occ and (last_touch is None or occ > last_touch):
            last_touch = occ
        summ = str(r["summary"] or "").strip()
        m = _SYNC_DM_RE.match(summ)
        if m:
            s_cnt, r_cnt = int(m.group(1)), int(m.group(2))
            last_s = norm_iso_ts(m.group(3))
            flags = [f for f in (m.group(4) or "").split(",") if f]
            cur = dm_agg.setdefault(ch, {"sent": 0, "recv": 0, "last_at": "", "flags": set(), "synced": True})
            cur["sent"] = max(cur["sent"], s_cnt)
            cur["recv"] = max(cur["recv"], r_cnt)
            if last_s and last_s > cur["last_at"]:
                cur["last_at"] = last_s
            cur["flags"].update(flags)
        elif kind in ("dm", "email"):
            cur = dm_agg.setdefault(ch, {"sent": 0, "recv": 0, "last_at": "", "flags": set(), "synced": False})
            if direction == "out":
                cur["sent"] += 1
            elif direction == "in":
                cur["recv"] += 1
            if occ and occ > cur["last_at"]:
                cur["last_at"] = occ
        elif kind == "reply" and direction == "in":
            deferred_replies.append((ch, direction, occ))
        else:
            cur = other_agg.setdefault(ch, {"out": 0, "in": 0, "last_at": ""})
            if direction == "out":
                cur["out"] += 1
            elif direction == "in":
                cur["in"] += 1
            if occ and occ > cur["last_at"]:
                cur["last_at"] = occ

    for ch, _direction, occ in deferred_replies:
        if ch in dm_agg:
            cur = dm_agg[ch]
            cur["recv"] += 1
            if occ and occ > cur["last_at"]:
                cur["last_at"] = occ
        else:
            cur = other_agg.setdefault(ch, {"out": 0, "in": 0, "last_at": ""})
            cur["in"] += 1
            if occ and occ > cur["last_at"]:
                cur["last_at"] = occ

    channels: dict[str, dict[str, Any]] = {}
    warm_channels: list[str] = []
    stale_channels: list[str] = []
    one_sided_channels: list[str] = []

    for ch in sorted(dm_agg):
        d = dm_agg[ch]
        cls = classify_dm_history(d["sent"], d["recv"], d["last_at"], now_iso=now_iso, stale_days=stale_days)
        if d["flags"]:
            cls["flags"] = sorted(d["flags"])
        channels[ch] = cls
        if cls["can_dm"]:
            warm_channels.append(ch)
        elif cls["one_sided"]:
            one_sided_channels.append(ch)
        elif cls["stale"]:
            stale_channels.append(ch)

    for ch in sorted(other_agg):
        if ch in channels:
            continue
        o = other_agg[ch]
        channels[ch] = {
            "status": "public_in" if o["in"] > 0 else "public_out",
            "sent": o["out"],
            "recv": o["in"],
            "last_at": o["last_at"],
        }

    return {
        "touch_count": len(rows),
        "last_touch_at": last_touch,
        "channels": channels,
        "warm_channels": warm_channels,
        "stale_channels": stale_channels,
        "one_sided_channels": one_sided_channels,
    }


def _target(conn: sqlite3.Connection, entity_id: int) -> sqlite3.Row:
    conn.execute("INSERT OR IGNORE INTO targets(entity_id, state, state_changed_at) VALUES (?, 'UNTOUCHED', ?)",
                 (entity_id, utcnow()))
    return conn.execute("SELECT * FROM targets WHERE entity_id=?", (entity_id,)).fetchone()


def set_state(conn: sqlite3.Connection, entity_id: int, state: str, note: str = "") -> None:
    if state not in STATES:
        raise ValueError(f"unknown state {state!r}")
    cooldown = _iso_plus(COOLDOWN_DAYS) if state == "COOLDOWN_30D" else None
    with conn:
        _target(conn, entity_id)
        conn.execute("UPDATE targets SET state=?, state_changed_at=?, cooldown_until=?,"
                     " note=COALESCE(NULLIF(?, ''), note) WHERE entity_id=?",
                     (state, utcnow(), cooldown, note, entity_id))


def check_reciprocity(conn: sqlite3.Connection, entity_id: int) -> dict[str, Any]:
    """Can you DM this person yet? Enforces cooldowns, opt-outs, recency, and value-first."""
    t = conn.execute("SELECT * FROM targets WHERE entity_id=?", (entity_id,)).fetchone()
    tsum = summarize_touches(conn, entity_id)

    def _finish(state: str, can_dm: bool, reason: str, cooldown: str | None = None,
                *, stale: bool = False) -> dict[str, Any]:
        out = _recip(state, can_dm, reason, cooldown)
        out["last_touch_at"] = tsum["last_touch_at"]
        out["stale"] = stale
        out["one_sided_channels"] = tsum["one_sided_channels"]
        out["recommended_channels"] = tsum["warm_channels"]
        out["channels"] = tsum["channels"]
        return out

    if t is None:
        if tsum["warm_channels"]:
            ch = tsum["warm_channels"][0]
            info = tsum["channels"][ch]
            last_d = info["last_at"][:10] if info.get("last_at") else "recent"
            return _finish(
                "WARM_BRIDGE",
                True,
                f"recent two-way engagement on {ch} ({info['sent']} out / {info['recv']} in, last {last_d}); "
                "a short, specific DM is fine",
            )
        if tsum["one_sided_channels"]:
            ch = tsum["one_sided_channels"][0]
            info = tsum["channels"][ch]
            return _finish(
                "UNTOUCHED",
                False,
                f"one-sided outbound history on {ch} ({info['sent']} sent / {info['recv']} recv); "
                "do not stack DMs — wait for a reply or share value publicly",
                stale=bool(info.get("stale")),
            )
        if tsum["stale_channels"]:
            ch = tsum["stale_channels"][0]
            info = tsum["channels"][ch]
            last_d = info["last_at"][:10] if info.get("last_at") else "unknown date"
            return _finish(
                "UNTOUCHED",
                False,
                f"stale history on {ch} (last reciprocal touch {last_d}, >{STALE_RECIP_DAYS}d ago); "
                "reconnect naturally or share value first",
                stale=True,
            )
        return _finish("UNTOUCHED", False, "value-first: ship a PR, review or public reply before a DM")

    state = t["state"]
    if state == "AWAITING_RECIP" and _days_since(t["state_changed_at"]) > AWAITING_TIMEOUT_DAYS:
        try:
            prev_cd = norm_iso_ts(t["cooldown_until"])
            set_state(conn, entity_id, "COOLDOWN_30D", "no reply; auto cooldown")
            t = conn.execute("SELECT * FROM targets WHERE entity_id=?", (entity_id,)).fetchone()
            new_cd = norm_iso_ts(t["cooldown_until"])
            if prev_cd and (not new_cd or prev_cd > new_cd):
                with conn:
                    conn.execute("UPDATE targets SET cooldown_until=? WHERE entity_id=?", (prev_cd, entity_id))
                t = conn.execute("SELECT * FROM targets WHERE entity_id=?", (entity_id,)).fetchone()
            state = t["state"]
        except sqlite3.OperationalError:
            pass
    if state == "COOLDOWN_30D" and t["cooldown_until"] and utcnow() >= t["cooldown_until"]:
        try:
            set_state(conn, entity_id, "UNTOUCHED", "cooldown elapsed")
        except sqlite3.OperationalError:
            pass
        return _finish("UNTOUCHED", False, "cooldown elapsed; ship value first before reaching out again")
    cooldown = norm_iso_ts(t["cooldown_until"]) or (t["cooldown_until"] or None)
    if state == "DO_NOT_CONTACT":
        return _finish(state, False, "marked do-not-contact; do not reach out")
    if cooldown and utcnow() < cooldown:
        return _finish("COOLDOWN_30D", False, f"in cooldown until {cooldown}", cooldown)
    if state == "COOLDOWN_30D":
        return _finish(state, False, f"in cooldown until {cooldown}", cooldown)
    if state == "AWAITING_RECIP":
        return _finish(state, False, f"already reached out on {t['state_changed_at']}; wait for a reply")
    if state == "UNTOUCHED":
        if tsum["one_sided_channels"]:
            ch = tsum["one_sided_channels"][0]
            info = tsum["channels"][ch]
            return _finish(
                state,
                False,
                f"one-sided outbound history on {ch} ({info['sent']} sent / {info['recv']} recv); "
                "do not stack DMs — wait for a reply or share value publicly",
                stale=bool(info.get("stale")),
            )
        if tsum["stale_channels"]:
            ch = tsum["stale_channels"][0]
            info = tsum["channels"][ch]
            last_d = info["last_at"][:10] if info.get("last_at") else "unknown date"
            return _finish(
                state,
                False,
                f"stale history on {ch} (last reciprocal touch {last_d}, >{STALE_RECIP_DAYS}d ago); "
                "reconnect naturally or share value first",
                stale=True,
            )
        return _finish(state, False, "value-first: ship a PR, review or public reply before a DM")
    if state == "VALUE_SHIPPED":
        if tsum["one_sided_channels"]:
            ch = tsum["one_sided_channels"][0]
            info = tsum["channels"][ch]
            return _finish(
                state,
                False,
                f"one-sided outbound history on {ch} ({info['sent']} sent / {info['recv']} recv); "
                "do not stack DMs — wait for a reply or share value publicly",
                stale=bool(info.get("stale")),
            )
        if tsum["stale_channels"]:
            ch = tsum["stale_channels"][0]
            info = tsum["channels"][ch]
            last_d = info["last_at"][:10] if info.get("last_at") else "unknown date"
            return _finish(
                state,
                False,
                f"stale history on {ch} (last reciprocal touch {last_d}, >{STALE_RECIP_DAYS}d ago); "
                "reconnect naturally or share value first",
                stale=True,
            )
        return _finish(state, False, "value shipped; wait for a public response before a DM")

    # WARM_BRIDGE or PUBLIC_RECIP
    if tsum["one_sided_channels"] and not tsum["warm_channels"]:
        ch = tsum["one_sided_channels"][0]
        info = tsum["channels"][ch]
        return _finish(
            state,
            False,
            f"one-sided outbound history on {ch} ({info['sent']} sent / {info['recv']} recv); "
            "do not stack DMs — wait for a reply or share value publicly",
            stale=bool(info.get("stale")),
        )
    has_recent_public_in = any(
        info.get("status") == "public_in"
        and info.get("last_at")
        and _days_since(info["last_at"]) <= STALE_RECIP_DAYS
        for info in tsum["channels"].values()
    )
    if tsum["touch_count"] > 0 and not tsum["warm_channels"] and not has_recent_public_in and tsum["stale_channels"]:
        ch = tsum["stale_channels"][0]
        info = tsum["channels"][ch]
        last_d = info["last_at"][:10] if info.get("last_at") else "unknown date"
        return _finish(
            state,
            False,
            f"stale relationship on {ch} (last reciprocal touch {last_d}, >{STALE_RECIP_DAYS}d ago); "
            "reconnect naturally or share value first",
            stale=True,
        )
    if not tsum["warm_channels"] and not has_recent_public_in and (
        _parse_utc(t["state_changed_at"]) is None or _days_since(t["state_changed_at"]) > STALE_RECIP_DAYS
    ):
        return _finish(
            state,
            False,
            "stale or undated warm state; reconnect naturally or share value first",
            stale=True,
        )
    if tsum["warm_channels"]:
        ch = tsum["warm_channels"][0]
        info = tsum["channels"][ch]
        last_d = info["last_at"][:10] if info.get("last_at") else "recent"
        warn = (
            f" (avoid one-sided channel: {', '.join(tsum['one_sided_channels'])})"
            if tsum["one_sided_channels"]
            else ""
        )
        return _finish(
            state,
            True,
            f"recent two-way engagement on {ch} ({info['sent']} out / {info['recv']} in, last {last_d}); "
            f"a short, specific DM is fine{warn}",
        )
    return _finish(state, True, "they have engaged back; a short, specific DM is fine")


def _recip(state: str, can_dm: bool, reason: str, cooldown: str | None = None) -> dict[str, Any]:
    return {"state": state, "can_dm": can_dm, "reason": reason, "cooldown_until": cooldown}


def record_touch(conn: sqlite3.Connection, entity_id: int, channel: str, direction: str, kind: str,
                 summary: str = "", url: str = "") -> int:
    """Log interaction metadata (never message bodies) and advance the state machine."""
    if direction not in ("out", "in"):
        raise ValueError("direction must be 'out' or 'in'")
    summary = summary.strip()[:SUMMARY_MAX]
    with conn:
        cur = conn.execute(
            "INSERT INTO touches(entity_id, channel, direction, kind, summary, url, occurred_at)"
            " VALUES (?,?,?,?,?,?,?)", (entity_id, channel, direction, kind, summary, url, utcnow()))
        state = _target(conn, entity_id)["state"]
    if state != "DO_NOT_CONTACT":
        new = _next_state(state, direction, kind)
        if new and new != state:
            set_state(conn, entity_id, new)
    return int(cur.lastrowid)


def _next_state(state: str, direction: str, kind: str) -> str | None:
    if direction == "in":
        if kind in ("dm", "reply", "email"):
            return "WARM_BRIDGE"
        return "PUBLIC_RECIP" if state in ("UNTOUCHED", "VALUE_SHIPPED", "AWAITING_RECIP",
                                           "COOLDOWN_30D") else None
    if kind in ("dm", "email"):
        return "AWAITING_RECIP"
    if state == "UNTOUCHED":
        return "VALUE_SHIPPED"
    return None


# --- owed queue -----------------------------------------------------------------------------

def add_owed(conn: sqlite3.Connection, who: str, thread_url: str, repo: str = "",
             entity_id: int | None = None, note: str = "") -> None:
    now = utcnow()
    with conn:
        conn.execute(
            "INSERT INTO owed_queue(entity_id, who, repo, thread_url, note, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?) ON CONFLICT(thread_url) DO UPDATE SET updated_at=excluded.updated_at",
            (entity_id, who, repo, thread_url, note[:SUMMARY_MAX], now, now))


def set_owed_status(conn: sqlite3.Connection, thread_url: str, status: str) -> bool:
    with conn:
        cur = conn.execute("UPDATE owed_queue SET status=?, updated_at=? WHERE thread_url=?",
                           (status, utcnow(), thread_url))
    return cur.rowcount > 0


def owed_items(conn: sqlite3.Connection, limit: int = 50, status: str = "open") -> list[dict[str, Any]]:
    rows = conn.execute("SELECT who, repo, thread_url, status FROM owed_queue WHERE status=?"
                        " ORDER BY created_at DESC, id DESC LIMIT ?", (status, limit)).fetchall()
    return [dict(r) for r in rows]


# --- collaborator card ----------------------------------------------------------------------

def who(conn: sqlite3.Connection, handle: str, platform: str = "github") -> dict[str, Any]:
    eid = find_entity(conn, platform, handle)
    if eid is None:
        eid = resolve(conn, handle, platform=platform)
    if eid is None:
        return {"found": False, "entity": None, "identities": [], "reciprocity": None,
                "warm_paths": [], "active_repos": [], "owed_threads": [], "touches_summary": None}
    idents = [{k: i[k] for k in ("platform", "handle", "url", "proof", "confidence")}
              for i in identities_of(conn, eid)]
    me = owner_entity(conn)
    paths = find_warm_paths(conn, me, eid) if me and me != eid else []
    gh = [i["handle"] for i in idents if i["platform"] == "github"]
    repos: list[str] = []
    if gh:
        marks = ",".join("?" * len(gh))
        repos = [r[0] for r in conn.execute(
            f"SELECT repo FROM activity WHERE handle IN ({marks}) AND repo != ''"
            " GROUP BY repo ORDER BY MAX(occurred_at) DESC LIMIT 10", gh)]
    owed = [dict(r) for r in conn.execute(
        "SELECT repo, thread_url, who, status FROM owed_queue WHERE entity_id=? AND status='open'"
        " ORDER BY created_at DESC", (eid,))]
    return {"found": True, "entity": get_entity(conn, eid), "identities": idents,
            "reciprocity": check_reciprocity(conn, eid),
            "project_pauses": list_project_pauses(conn, entity_id=eid),
            "touches_summary": summarize_touches(conn, eid),
            "warm_paths": paths, "active_repos": repos, "owed_threads": owed}


# --- scoped project pauses & policy checks --------------------------------------------------

def norm_project_tag(project_tag: str) -> str:
    tag = re.sub(r"[^a-z0-9_-]+", "-", str(project_tag or "").strip().lower()).strip("-")
    if not tag:
        raise ValueError("project_tag must not be empty")
    return tag


def pause_project(
    conn: sqlite3.Connection,
    entity_id: int,
    project_tag: str,
    reason: str = "",
) -> dict[str, Any]:
    """Pause a single project/idea with ``entity_id`` without globally blocking other work."""
    tag = norm_project_tag(project_tag)
    now = utcnow()
    clean_reason = str(reason or "").strip()[:SUMMARY_MAX]
    with conn:
        conn.execute(
            "INSERT INTO project_pauses(entity_id, project_tag, reason, paused_at) VALUES (?,?,?,?) "
            "ON CONFLICT(entity_id, project_tag) DO UPDATE SET "
            "reason=excluded.reason, paused_at=excluded.paused_at",
            (entity_id, tag, clean_reason, now),
        )
    return {
        "entity_id": entity_id,
        "project_tag": tag,
        "paused": True,
        "reason": clean_reason,
        "paused_at": now,
    }


def resume_project(conn: sqlite3.Connection, entity_id: int, project_tag: str) -> bool:
    """Clear a scoped project pause. Returns True if a pause existed."""
    tag = norm_project_tag(project_tag)
    with conn:
        cur = conn.execute(
            "DELETE FROM project_pauses WHERE entity_id=? AND project_tag=?",
            (entity_id, tag),
        )
    return cur.rowcount > 0


def list_project_pauses(conn: sqlite3.Connection, entity_id: int | None = None) -> list[dict[str, Any]]:
    if entity_id is not None:
        rows = conn.execute(
            "SELECT entity_id, project_tag, reason, paused_at FROM project_pauses "
            "WHERE entity_id=? ORDER BY project_tag",
            (entity_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT entity_id, project_tag, reason, paused_at FROM project_pauses "
            "ORDER BY paused_at DESC, entity_id, project_tag"
        ).fetchall()
    return [dict(r) for r in rows]


def check_contact_policy(
    conn: sqlite3.Connection,
    entity_id: int,
    *,
    project_tag: str = "",
) -> dict[str, Any]:
    """Evaluate global reciprocity AND scoped project pauses for ``entity_id``."""
    recip = check_reciprocity(conn, entity_id)
    pauses = list_project_pauses(conn, entity_id=entity_id)
    norm_tag = norm_project_tag(project_tag) if str(project_tag or "").strip() else ""
    matched = next((p for p in pauses if p["project_tag"] == norm_tag), None) if norm_tag else None

    if recip["state"] == "DO_NOT_CONTACT":
        return {
            "entity_id": entity_id,
            "project_tag": norm_tag,
            "allowed": False,
            "can_dm": False,
            "blocked_by": "DO_NOT_CONTACT",
            "reason": recip["reason"],
            "reciprocity": recip,
            "paused_project": matched,
            "project_pauses": pauses,
        }

    if matched is not None:
        return {
            "entity_id": entity_id,
            "project_tag": norm_tag,
            "allowed": False,
            "can_dm": False,
            "blocked_by": "PROJECT_PAUSED",
            "reason": matched["reason"] or f"project {norm_tag!r} is paused for this collaborator",
            "reciprocity": recip,
            "paused_project": matched,
            "project_pauses": pauses,
        }

    if recip["state"] in ("COOLDOWN_30D", "AWAITING_RECIP"):
        return {
            "entity_id": entity_id,
            "project_tag": norm_tag,
            "allowed": False,
            "can_dm": False,
            "blocked_by": recip["state"],
            "reason": recip["reason"],
            "reciprocity": recip,
            "paused_project": None,
            "project_pauses": pauses,
        }

    return {
        "entity_id": entity_id,
        "project_tag": norm_tag,
        "allowed": True,
        "can_dm": bool(recip["can_dm"]),
        "blocked_by": None,
        "reason": recip["reason"],
        "reciprocity": recip,
        "paused_project": None,
        "project_pauses": pauses,
    }


def add_by_handle(
    conn: sqlite3.Connection,
    platform: str,
    handle: str,
    *,
    name: str = "",
    kind: str = "person",
    bio: str = "",
    url: str = "",
    proof: str = "MANUAL_HANDLE_ENTRY",
    confidence: float = 0.75,
) -> dict[str, Any]:
    """Idempotently add or resolve an entity by ``platform:handle`` and return its card."""
    p = platform.strip().lower()
    h = norm_handle(handle)
    if not p or not h:
        raise ValueError("platform and handle are required")
    eid = get_or_create(
        conn,
        p,
        h,
        proof=proof or "MANUAL_HANDLE_ENTRY",
        name=name or h,
        kind=kind or "person",
        confidence=confidence,
        url=url,
        bio=bio,
    )
    if name or kind or bio or url:
        ent = get_entity(conn, eid)
        if ent is not None:
            upsert_entity(
                conn,
                name or ent["name"],
                kind=kind or ent["kind"],
                bio=bio,
                url=url,
                entity_id=eid,
            )
    return who(conn, h, p)
