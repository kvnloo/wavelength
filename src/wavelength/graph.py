"""Core graph operations: entities, proof-backed identities, edges, search, reciprocity."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from itertools import islice
from typing import Any

from . import config, playbooks, policy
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


# GitHub edges that record a real interaction between the owner and a person. ``shared_threads`` is
# deliberately absent: its evidence is a bare repo URL, not a thread.
GH_SIGNAL_EDGES = ("inbound_notif_mention", "inbound_notif_comment", "merged_by", "reviewed_by", "commented_on")
# The subset that shows the other person acted too. Your own comment on their thread does not.
_MUTUAL_EDGES = frozenset(GH_SIGNAL_EDGES) - {"commented_on"}
_GH_REPO_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_-]+)/([A-Za-z0-9_.-]+)(?=[/?#]|$)", re.I)
_REPO_SLUG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,38}/[A-Za-z0-9_.-]{1,100}")
# First path segments on github.com that are site pages, not account names.
_GH_RESERVED = frozenset({
    "about", "account", "apps", "codespaces", "collections", "enterprises", "explore", "features", "issues",
    "join", "login", "logout", "marketplace", "new", "notifications", "oauth", "orgs", "pricing", "pulls",
    "search", "sessions", "settings", "signup", "sponsors", "stars", "topics", "trending", "users",
})
# Which edges say most about where someone works, when there is no timestamp to order by.
_STRONG_REPO_EDGES = frozenset(GH_SIGNAL_EDGES) | {"contributed_to", "contributed_merged", "coauthored"}
_WEAK_REPO_EDGES = ONE_WAY_INTEREST_EDGES | {"shared_threads"}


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
        # Each hold's effective start, read from its own history before the other's arrives.
        starts = [awaiting_since(conn, r[0], r[1]) for r in conn.execute(
            "SELECT entity_id, state_changed_at FROM targets"
            " WHERE entity_id IN (?, ?) AND state='AWAITING_RECIP'", (keep, drop)).fetchall()]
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
            " CASE WHEN cooldown_until > ? THEN cooldown_until END DESC, state_changed_at DESC,"
            " CASE WHEN trim(note) = '' THEN 1 ELSE 0 END, note ASC,"
            " CASE WHEN entity_id = ? THEN 0 ELSE 1 END LIMIT 1",
            (keep, drop, utcnow(), keep)).fetchone()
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
        # The later boundary, the later spent hold and a declared source flag are the stricter ones.
        for prefix in (_HOLD_FLOOR, _HOLD_SPENT, _SOURCE_HOLD):
            _raise_meta(conn, f"{prefix}{keep}", _meta(conn, f"{prefix}{drop}"))
            conn.execute("DELETE FROM schema_meta WHERE key=?", (f"{prefix}{drop}",))
        # A surviving hold runs from the latest start, whichever row won and whatever the cooldown.
        if starts and conn.execute(
                "UPDATE targets SET state_changed_at=? WHERE entity_id=? AND state='AWAITING_RECIP'",
                (max(starts), keep)).rowcount:
            set_hold_floor(conn, keep, max(starts))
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


# Per-entity hold bookkeeping in ``schema_meta``:
#   hold_floor   start of the declared hold; outreach older than this can never date it
#   hold_spent   outreach up to here belongs to an ended hold and cannot revive a source flag
#   source_hold  the awaiting flag the last sync saw ("1" or "0"), whatever readers stored meanwhile
_HOLD_FLOOR = "hold_floor:"
_HOLD_SPENT = "hold_spent:"
_SOURCE_HOLD = "source_hold:"


def _meta(conn: sqlite3.Connection, key: str) -> str:
    row = conn.execute("SELECT value FROM schema_meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else ""


def _set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute("INSERT OR REPLACE INTO schema_meta(key, value) VALUES (?, ?)", (key, value))


def _raise_meta(conn: sqlite3.Connection, key: str, ts: str) -> None:
    if ts > _meta(conn, key):
        _set_meta(conn, key, ts)


def set_hold_floor(conn: sqlite3.Connection, entity_id: int, since: str) -> None:
    """Record where a hold starts. The caller owns the transaction."""
    _set_meta(conn, f"{_HOLD_FLOOR}{entity_id}", norm_iso_ts(since))


def spend_hold(conn: sqlite3.Connection, entity_id: int, through: str) -> None:
    """Record that a hold ended, covering outreach up to ``through``. The caller owns the transaction."""
    _raise_meta(conn, f"{_HOLD_SPENT}{entity_id}", norm_iso_ts(through))


def spent_hold(conn: sqlite3.Connection, entity_id: int) -> str:
    return _meta(conn, f"{_HOLD_SPENT}{entity_id}")


def source_hold(conn: sqlite3.Connection, entity_id: int) -> str:
    return _meta(conn, f"{_SOURCE_HOLD}{entity_id}")


def set_source_hold(conn: sqlite3.Connection, entity_id: int, awaiting: bool) -> None:
    _set_meta(conn, f"{_SOURCE_HOLD}{entity_id}", "1" if awaiting else "0")


def hold_expiry(since: str) -> str:
    """When a hold that started at ``since`` runs out without a reply."""
    started = _parse_utc(since)
    if started is None:
        return since
    return (started + timedelta(days=AWAITING_TIMEOUT_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")


def renewing_outreach(conn: sqlite3.Connection, entity_id: int, after: str, *, now_iso: str | None = None) -> str:
    """Outreach newer than ``after`` that can still be answered, else ``""``. History alone renews nothing."""
    latest = latest_outbound_ts(conn, entity_id)
    return latest if latest > after and reply_window_open(latest, now_iso=now_iso) else ""


def reply_window_open(ts: str, *, now_iso: str | None = None) -> bool:
    """Whether outreach sent at ``ts`` can still be waiting for its reply."""
    return bool(ts) and _days_since(ts, now_iso=now_iso) <= AWAITING_TIMEOUT_DAYS


def latest_outbound_ts(conn: sqlite3.Connection, entity_id: int, *, floored: bool = True) -> str:
    """When you last reached out, from touch metadata. ``""`` without a dated outbound touch.

    A synced DM row that has later traffic (``sent`` > 0, direction ``in``) can only push the answer
    later, so a reply hold is never shortened by an older public touch. Imports without a source date
    are stored with an empty ``occurred_at`` and never count. ``floored`` drops outreach from before
    the declared hold (see ``set_hold_floor``).
    """
    outbound = dm = ""
    floor = _meta(conn, f"{_HOLD_FLOOR}{entity_id}") if floored else ""
    for r in conn.execute("SELECT direction, summary, occurred_at FROM touches WHERE entity_id=?", (entity_id,)):
        m = _SYNC_DM_RE.match(str(r["summary"] or "").strip())
        if m and int(m.group(1)) <= 0:
            continue
        ts = norm_iso_ts(m.group(3) if m else r["occurred_at"])
        if not ts or ts < floor:
            continue
        if m:
            dm = max(dm, ts)
        if r["direction"] == "out":
            outbound = max(outbound, ts)
    return max(outbound, dm) if outbound else ""


def awaiting_since(conn: sqlite3.Connection, entity_id: int, stored: str) -> str:
    """Start of an AWAITING_RECIP hold: the real outbound touch when it predates the stored stamp."""
    real = latest_outbound_ts(conn, entity_id)
    current = norm_iso_ts(stored)
    return real if real and (not current or real < current) else stored


def _target(conn: sqlite3.Connection, entity_id: int) -> sqlite3.Row:
    conn.execute("INSERT OR IGNORE INTO targets(entity_id, state, state_changed_at) VALUES (?, 'UNTOUCHED', ?)",
                 (entity_id, utcnow()))
    return conn.execute("SELECT * FROM targets WHERE entity_id=?", (entity_id,)).fetchone()


def set_state(conn: sqlite3.Connection, entity_id: int, state: str, note: str = "") -> None:
    if state not in STATES:
        raise ValueError(f"unknown state {state!r}")
    cooldown = _iso_plus(COOLDOWN_DAYS) if state == "COOLDOWN_30D" else None
    with conn:
        row = _target(conn, entity_id)
        # Their reply releases a hold. Nothing you do may shorten or clear one that is still running.
        held = norm_iso_ts(row["cooldown_until"])
        if state not in ("WARM_BRIDGE", "PUBLIC_RECIP") and held > utcnow():
            cooldown = max(held, cooldown or held)
        if state == "AWAITING_RECIP":
            # A declaration (or re-declaration) starts at outreach that can still be answered, else now.
            last = latest_outbound_ts(conn, entity_id, floored=False)
            set_hold_floor(conn, entity_id, min(last, utcnow()) if reply_window_open(last) else utcnow())
        elif row["state"] == "AWAITING_RECIP":
            spend_hold(conn, entity_id, awaiting_since(conn, entity_id, row["state_changed_at"]))
        conn.execute("UPDATE targets SET state=?, state_changed_at=?, cooldown_until=?,"
                     " note=COALESCE(NULLIF(?, ''), note) WHERE entity_id=?",
                     (state, utcnow(), cooldown, note, entity_id))


def check_reciprocity(conn: sqlite3.Connection, entity_id: int, persist: bool = False) -> dict[str, Any]:
    """Can you DM this person yet? Enforces cooldowns, opt-outs, recency, and value-first.

    Read-only by default: the 14-day no-reply timeout and cooldown expiry are computed in memory.
    Explicit write paths pass ``persist=True`` to store the transition.
    """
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
    since = t["state_changed_at"]
    cooldown = norm_iso_ts(t["cooldown_until"]) or (t["cooldown_until"] or None)
    if state == "AWAITING_RECIP":
        since = awaiting_since(conn, entity_id, since)
        started = _parse_utc(since)
        if started is not None and _days_since(since) > AWAITING_TIMEOUT_DAYS:
            # Dated from the outreach, not from this read, so the cooldown can actually elapse.
            auto = (started + timedelta(days=AWAITING_TIMEOUT_DAYS + COOLDOWN_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
            state = "COOLDOWN_30D"
            cooldown = max(auto, cooldown or auto)  # never drop a longer merged cooldown
            if persist:
                with conn:
                    spend_hold(conn, entity_id, hold_expiry(since))
                    conn.execute(
                        "UPDATE targets SET state=?, state_changed_at=?, cooldown_until=?, note=? WHERE entity_id=?",
                        (state, utcnow(), cooldown, "no reply; auto cooldown", entity_id))
    if state == "COOLDOWN_30D" and cooldown and utcnow() >= cooldown:
        if persist:
            set_state(conn, entity_id, "UNTOUCHED", "cooldown elapsed")
        return _finish("UNTOUCHED", False, "cooldown elapsed; ship value first before reaching out again")
    if state == "DO_NOT_CONTACT":
        return _finish(state, False, "marked do-not-contact; do not reach out")
    if cooldown and utcnow() < cooldown:
        return _finish("COOLDOWN_30D", False, f"in cooldown until {cooldown}", cooldown)
    if state == "COOLDOWN_30D":
        return _finish(state, False, f"in cooldown until {cooldown}", cooldown)
    if state == "AWAITING_RECIP":
        return _finish(state, False, f"already reached out on {since}; wait for a reply")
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
    if direction == "out":
        # Store any elapsed hold first, so a new outreach starts a new timer.
        check_reciprocity(conn, entity_id, persist=True)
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


# --- GitHub repo signals (all read-only) ----------------------------------------------------

def repo_slug(text: str | None) -> str:
    """``owner/repo`` when the whole string is a plausible GitHub repository, else ``""``."""
    slug = str(text or "").strip()
    if not _REPO_SLUG_RE.fullmatch(slug) or ".." in slug or slug.endswith("/."):
        return ""
    return "" if slug.split("/")[0].lower() in _GH_RESERVED else slug


def valid_repos(items: Any) -> list[str]:
    """The entries of a stored repo list that pass ``repo_slug``."""
    return [x for x in items if isinstance(x, str) and repo_slug(x)] if isinstance(items, list) else []


def repo_from_url(url: str | None) -> str:
    """``owner/repo`` from a github.com URL, else ``""``."""
    text = str(url or "").strip()
    m = _GH_REPO_URL_RE.match(text)
    if not m or ".." in re.split(r"[?#]", text, maxsplit=1)[0].split("/"):
        return ""
    return repo_slug(f"{m.group(1)}/{m.group(2).removesuffix('.git')}")


def _touch_repo(url: str | None, summary: str | None) -> str:
    """The GitHub repo of a touch. A URL on another site means the summary is not a GitHub slug either."""
    text = str(url or "").strip()
    if re.match(r"https?://(?!(?:www\.)?github\.com/)", text, re.I):
        return ""
    return repo_from_url(text) or repo_slug(summary)


def _github_handles(conn: sqlite3.Connection, entity_id: int) -> list[str]:
    return [r[0] for r in conn.execute(
        "SELECT handle FROM identities WHERE entity_id=? AND platform='github' ORDER BY confidence DESC, handle",
        (entity_id,))]


def _activity_repos(conn: sqlite3.Connection, handle: str) -> list[tuple[str, str]]:
    return [(r[0], r[1]) for r in conn.execute(
        "SELECT occurred_at, repo FROM activity WHERE handle=? AND platform='github'", (handle,))
        if repo_slug(r[1])]


def pulse_repos(conn: sqlite3.Connection, handle: str) -> list[str]:
    """Every GitHub repo with evidence for a pulse handle, whether or not an entity carries it."""
    eid = find_entity(conn, "github", handle)
    if eid is not None:
        return entity_repos(conn, eid, limit=0)
    unique: dict[str, str] = {}
    for _, repo in sorted(_activity_repos(conn, handle), reverse=True):
        unique.setdefault(repo.lower(), repo)
    return list(unique.values())


def entity_repos(conn: sqlite3.Connection, entity_id: int, *, limit: int = 10) -> list[str]:
    """Repos someone is tied to: dated GitHub activity and touches first, then edge evidence.

    ``limit=0`` returns all of them. Cached pulse lists are never read back: they may predate the
    platform checks.
    """
    dated: list[tuple[str, str]] = []
    for handle in _github_handles(conn, entity_id):
        dated += _activity_repos(conn, handle)
    for r in conn.execute(
            "SELECT occurred_at, summary, url FROM touches WHERE entity_id=? AND channel='github'", (entity_id,)):
        repo = _touch_repo(r["url"], r["summary"])
        if repo:
            dated.append((r["occurred_at"], repo))
    # Edge timestamps are import stamps, so order edges by strength instead of recency.
    edges: list[tuple[int, float, str]] = []
    for r in conn.execute(
            "SELECT kind, weight, evidence_url FROM graph_edges WHERE src_id=? OR dst_id=?", (entity_id, entity_id)):
        repo = repo_from_url(r["evidence_url"])
        if repo:
            rank = 0 if r["kind"] in _STRONG_REPO_EDGES else 2 if r["kind"] in _WEAK_REPO_EDGES else 1
            edges.append((rank, -float(r["weight"] or 0), repo))
    ordered = [repo for _, repo in sorted(dated, reverse=True)] + [repo for _, _, repo in sorted(edges)]
    unique: dict[str, str] = {}
    for repo in ordered:
        unique.setdefault(repo.lower(), repo)
    return list(unique.values())[:limit or None]


def github_signals(conn: sqlite3.Connection, entity_id: int, owner_id: int | None) -> dict[str, Any]:
    """GitHub edges between you and this person, by kind. Informational: never grants ``can_dm``.

    ``commented_on`` is your comment on their thread; the other kinds are their actions toward you.
    Edges are unique per (pair, kind), so a count is not a number of pull requests or comments.
    """
    counts: dict[str, int] = {}
    repos: dict[str, str] = {}
    if owner_id is not None and owner_id != entity_id:
        marks = ",".join("?" * len(GH_SIGNAL_EDGES))
        for r in conn.execute(
                f"SELECT kind, evidence_url FROM graph_edges WHERE kind IN ({marks})"
                " AND ((src_id=? AND dst_id=?) OR (src_id=? AND dst_id=?)) ORDER BY kind, evidence_url",
                (*GH_SIGNAL_EDGES, owner_id, entity_id, entity_id, owner_id)):
            repo = repo_from_url(r["evidence_url"])
            if not repo:
                continue
            counts[r["kind"]] = counts.get(r["kind"], 0) + 1
            repos.setdefault(repo.lower(), repo)
    return {"counts": counts, "sample_repos": list(repos.values())[:5]}


def github_activity_summary(conn: sqlite3.Connection, entity_id: int, repos: list[str]) -> str:
    """One line of counts, dates, edge kinds and repo names. No names, titles or message text."""
    count, last = conn.execute(
        "SELECT COUNT(*), MAX(NULLIF(occurred_at, '')) FROM touches WHERE entity_id=? AND channel='github'",
        (entity_id,)).fetchone()
    kinds = github_signals(conn, entity_id, owner_entity(conn))["counts"]
    parts = []
    if count:
        parts.append(f"{count} touch{'es' if count != 1 else ''}" + (f", last {last[:10]}" if last else ""))
    if kinds:
        parts.append(", ".join(sorted(kinds)))
    if repos:
        more = f" +{len(repos) - 3} more" if len(repos) > 3 else ""
        parts.append(f"repos: {', '.join(repos[:3])}{more}")
    return f"GitHub: {'; '.join(parts)}"[:SUMMARY_MAX] if parts else ""


# --- collaborator card ----------------------------------------------------------------------

def who(conn: sqlite3.Connection, handle: str, platform: str = "github") -> dict[str, Any]:
    eid = find_entity(conn, platform, handle)
    if eid is None:
        eid = resolve(conn, handle, platform=platform)
    if eid is None:
        return {"found": False, "entity": None, "identities": [], "reciprocity": None,
                "warm_paths": [], "active_repos": [], "owed_threads": [], "touches_summary": None,
                "github_signals": {"counts": {}, "sample_repos": []}}
    idents = [{k: i[k] for k in ("platform", "handle", "url", "proof", "confidence")}
              for i in identities_of(conn, eid)]
    me = owner_entity(conn)
    paths = find_warm_paths(conn, me, eid) if me and me != eid else []
    owed = [dict(r) for r in conn.execute(
        "SELECT repo, thread_url, who, status FROM owed_queue WHERE entity_id=? AND status='open'"
        " ORDER BY created_at DESC", (eid,))]
    return {"found": True, "entity": get_entity(conn, eid), "identities": idents,
            "reciprocity": check_reciprocity(conn, eid),
            "project_pauses": list_project_pauses(conn, entity_id=eid),
            "touches_summary": summarize_touches(conn, eid),
            "warm_paths": paths, "active_repos": entity_repos(conn, eid), "owed_threads": owed,
            "github_signals": github_signals(conn, eid, me)}


# --- repo collaborators ---------------------------------------------------------------------

_RELATIONSHIPS = ("warm_friend", "awaiting", "new_builder", "blocked")


def _norm_scope(scope: str) -> str:
    s = re.sub(r"^(?:https?://)?(?:www\.)?github\.com/", "", str(scope or "").strip().lower())
    s = s.strip("/").removesuffix(".git")
    if not s:
        raise ValueError("scope must not be empty")
    return s


def _repo_in_scope(repo: str, scope: str) -> bool:
    """``owner/repo`` matches exactly; anything else is a substring of ``owner/repo``."""
    return bool(repo) and (repo.lower() == scope if "/" in scope else scope in repo.lower())


def _scope_matches(conn: sqlite3.Connection, scope: str, like: str) -> tuple[
        dict[int, dict[str, str]], dict[int, set[str]], dict[int, list[str]]]:
    """Entity id -> matched repos, edge kinds and open owed threads, from every repo-bearing table."""
    repos: dict[int, dict[str, str]] = {}
    kinds: dict[int, set[str]] = {}
    owed: dict[int, list[str]] = {}

    def hit(eid: int, repo: str, kind: str = "") -> None:
        repos.setdefault(eid, {}).setdefault(repo.lower(), repo)
        if kind:
            kinds.setdefault(eid, set()).add(kind)

    for r in conn.execute("SELECT src_id, dst_id, kind, evidence_url FROM graph_edges"
                          " WHERE evidence_url LIKE ? ESCAPE '\\'", (like,)):
        repo = repo_from_url(r["evidence_url"])
        if _repo_in_scope(repo, scope):
            hit(r["src_id"], repo, r["kind"])
            hit(r["dst_id"], repo, r["kind"])
    entities = conn.execute("SELECT id, name, url FROM entities WHERE kind='repo'"
                            " AND (name LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\')", (like, like)).fetchall()
    for e in entities:
        repo = repo_from_url(e["url"]) or repo_slug(e["name"])
        if not _repo_in_scope(repo, scope):
            continue
        for r in conn.execute("SELECT src_id, dst_id, kind FROM graph_edges WHERE src_id=? OR dst_id=?",
                              (e["id"], e["id"])):
            hit(r["dst_id"] if r["src_id"] == e["id"] else r["src_id"], repo, r["kind"])
    for r in conn.execute("SELECT entity_id, summary, url FROM touches WHERE channel='github'"
                          " AND (summary LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\')", (like, like)):
        repo = _touch_repo(r["url"], r["summary"])
        if _repo_in_scope(repo, scope):
            hit(r["entity_id"], repo)
    for r in conn.execute("SELECT entity_id, who, repo, thread_url, status FROM owed_queue"
                          " WHERE repo LIKE ? ESCAPE '\\' ORDER BY created_at DESC, id DESC", (like,)):
        if not _repo_in_scope(r["repo"], scope):
            continue
        eid = r["entity_id"] or find_entity(conn, "github", r["who"])
        if eid is not None:
            hit(eid, r["repo"])
            if r["status"] == "open":
                owed.setdefault(eid, []).append(r["thread_url"])
    return repos, kinds, owed


def _collaborator(conn: sqlite3.Connection, entity_id: int, name: str, owner_id: int | None) -> dict[str, Any]:
    recip = check_reciprocity(conn, entity_id)
    signals = github_signals(conn, entity_id, owner_id)
    handles = _github_handles(conn, entity_id)
    pulse_row = None
    for handle in handles:
        pulse_row = conn.execute("SELECT label, score FROM dev_pulse WHERE handle=?", (handle,)).fetchone()
        if pulse_row:
            break
    touched = {r[0]: (r[1], r[2]) for r in conn.execute(
        "SELECT direction, COUNT(*), MAX(occurred_at) FROM touches WHERE entity_id=? GROUP BY direction",
        (entity_id,))}
    state = recip["state"]
    if state in ("DO_NOT_CONTACT", "COOLDOWN_30D"):
        relationship = "blocked"
    elif state == "AWAITING_RECIP":
        relationship = "awaiting"
    elif _MUTUAL_EDGES & signals["counts"].keys() or state in ("PUBLIC_RECIP", "WARM_BRIDGE"):
        relationship = "warm_friend"
    else:
        relationship = "new_builder"
    return {
        "handle": handles[0] if handles else name, "name": name, "entity_id": entity_id,
        "relationship": relationship, "state": state, "can_dm": recip["can_dm"],
        "cooldown_until": recip["cooldown_until"], "reason": recip["reason"],
        "github_signals": signals,
        "touches": {"out": touched.get("out", (0, None))[0], "in": touched.get("in", (0, None))[0],
                    "last_out_at": touched.get("out", (0, None))[1]},
        "pulse": {"label": pulse_row["label"], "score": pulse_row["score"]} if pulse_row else None,
        "flags": ["DO_NOT_CONTACT"] if state == "DO_NOT_CONTACT" else [],
    }


def _collaborator_rank(c: dict[str, Any]) -> tuple[float, float, int, str]:
    kinds = c["github_signals"]["counts"]
    pulse_label = (c["pulse"] or {}).get("label")
    points = (3 * len(kinds) + 2 * bool({"merged_by", "reviewed_by"} & kinds.keys())
              + {"hot": 2, "active": 1}.get(pulse_label, 0)
              + bool(c["touches"]["out"] or c["touches"]["in"]) + bool(c["owed_threads"]))
    return (-points, -float((c["pulse"] or {}).get("score") or 0), -len(c["repos"]), c["handle"].lower())


def repo_collaborators(conn: sqlite3.Connection, scope: str, limit: int = 20) -> dict[str, Any]:
    """Who to work with around a repo, owner or name fragment such as ``hermes``. Read-only.

    Order is warm friends, people awaiting a reply, new builders, then blocked. A third of ``limit``
    is kept for new builders so warm friends cannot crowd them out. DO_NOT_CONTACT people are flagged
    and always listed, even past ``limit``.
    """
    scope = _norm_scope(scope)
    limit = max(1, int(limit))
    like = "%" + scope.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    repos, kinds, owed = _scope_matches(conn, scope, like)
    owner_id = owner_entity(conn)
    people = []
    for eid in sorted(repos):
        row = conn.execute("SELECT name FROM entities WHERE id=? AND kind IN ('person', 'creator')", (eid,)).fetchone()
        if row is None or eid == owner_id:
            continue
        person = _collaborator(conn, eid, row["name"], owner_id)
        person["repos"] = sorted(repos[eid].values(), key=str.lower)[:5]
        person["edge_kinds"] = sorted(kinds.get(eid, ()))
        person["owed_threads"] = owed.get(eid, [])[:5]
        people.append(person)

    groups: dict[str, list[dict[str, Any]]] = {name: [] for name in _RELATIONSHIPS}
    for person in sorted(people, key=_collaborator_rank):
        groups[person["relationship"]].append(person)
    ordered = [p for name in _RELATIONSHIPS for p in groups[name]]
    reserved = groups["new_builder"][:limit // 3]
    picked = {p["entity_id"] for p in reserved}
    for person in ordered:
        if len(picked) >= limit:
            break
        picked.add(person["entity_id"])
    shown = [p for p in ordered if p["entity_id"] in picked or p["flags"]]
    return {
        "scope": scope,
        "repo_context": _repo_context(conn, scope, like),
        "total_matched": len(people),
        "relationship_counts": {name: len(group) for name, group in groups.items()},
        "collaborators": shown,
    }


def _repo_context(conn: sqlite3.Connection, scope: str, like: str) -> dict[str, Any]:
    books: dict[str, str] = {}
    for r in conn.execute("SELECT repo FROM repo_playbooks WHERE repo LIKE ? ESCAPE '\\' ORDER BY repo", (like,)):
        if _repo_in_scope(r["repo"], scope):
            books.setdefault(r["repo"].lower(), r["repo"])
    intel: list[dict[str, Any]] = []
    for r in conn.execute("SELECT repo, stars, language, topics_json FROM repo_intel"
                          " WHERE repo LIKE ? ESCAPE '\\' ORDER BY stars DESC, repo", (like,)):
        if len(intel) >= 10:
            break
        if not _repo_in_scope(r["repo"], scope):
            continue
        try:
            topics = json.loads(r["topics_json"] or "[]")
        except ValueError:
            topics = []
        intel.append({"repo": r["repo"], "stars": r["stars"], "language": r["language"], "topics": topics,
                      "policy_block": policy.check_repo_policy(conn, r["repo"])["kind"]})
    return {"playbooks": [playbooks.get_playbook(conn, repo) for repo in list(books.values())[:10]],
            "repo_intel": intel}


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
