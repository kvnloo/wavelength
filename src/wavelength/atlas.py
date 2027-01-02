"""Export a Wavelength SQLite database into the Radial Atlas JSON contract.

Conforms to kvnloo/radial-atlas narrow-waist item schema:
  { version, built, sources, counts, items: [{ id, name, sub, path, m, t, ... }] }
Metadata only: never emits emails, phone numbers, or message bodies.
"""

from __future__ import annotations

import json
import re
import shlex
import sqlite3
from typing import Any
from urllib.parse import quote

from . import graph
from .db import utcnow
from .policy import _EMAIL_RE as EMAIL_RE
from .policy import _PHONE_RE as PHONE_RE

SAFE_URL_RE = re.compile(r"^(?:https?://|/(?!/)|\.{1,2}/|#)", re.I)

CREATOR_PLATFORMS = {"youtube", "bluesky", "mastodon"}
DRAFT_PLATFORMS = {"github", "x", "linkedin", "facebook", "bluesky", "mastodon"}
DANGEROUS_URI_RE = re.compile(r"(?:^|\s)(?:javascript|vbscript|data|file)\s*:", re.I)


def _is_public_ident(ident: Any) -> bool:
    plat = str(ident["platform"] or "").strip().lower()
    handle = str(ident["handle"] or "")
    return (
        bool(plat)
        and plat not in PRIVATE_PLATFORMS
        and not _has_pii(plat)
        and not _has_pii(handle)
        and not DANGEROUS_URI_RE.search(plat)
        and not DANGEROUS_URI_RE.search(handle)
    )
PRIVATE_PLATFORMS = {"email", "phone", "sms", "imessage", "whatsapp", "signal", "telegram_phone"}
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")

RECIP_WARMTH: dict[str, float] = {
    "PUBLIC_RECIP": 92.0,
    "WARM_BRIDGE": 82.0,
    "VALUE_SHIPPED": 68.0,
    "AWAITING_RECIP": 55.0,
    "UNTOUCHED": 25.0,
    "COOLDOWN_30D": 15.0,
    "DO_NOT_CONTACT": 5.0,
}

RECIP_BUCKET: dict[str, tuple[str, str]] = {
    "PUBLIC_RECIP": ("warm-ready", "Warm & Ready"),
    "WARM_BRIDGE": ("warm-ready", "Warm & Ready"),
    "VALUE_SHIPPED": ("active-thread", "Active Thread"),
    "AWAITING_RECIP": ("active-thread", "Active Thread"),
    "UNTOUCHED": ("untouched", "Untouched"),
    "COOLDOWN_30D": ("paused", "Paused"),
    "DO_NOT_CONTACT": ("paused", "Paused"),
}

PLATFORM_LABELS: dict[str, str] = {
    "github": "GitHub",
    "x": "X",
    "linkedin": "LinkedIn",
    "facebook": "Facebook",
    "youtube": "YouTube",
    "bluesky": "Bluesky",
    "mastodon": "Mastodon",
}


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return cleaned or "general"


def _scrub(text: str, limit: int = 200) -> str:
    clean = EMAIL_RE.sub("[redacted]", str(text or ""))
    clean = PHONE_RE.sub("[redacted]", clean)
    clean = " ".join(clean.split())
    return clean[:limit]


def _has_pii(text: str) -> bool:
    s = str(text or "")
    return bool(EMAIL_RE.search(s) or PHONE_RE.search(s))


def _clean_repo(repo: str) -> str:
    return _scrub(str(repo or "").strip(), 120)


def _safe_url(url: str) -> str:
    u = str(url or "").strip()
    if not SAFE_URL_RE.match(u) or _has_pii(u):
        return ""
    return u


def _repo_url(repo: str, stored_url: str = "") -> str:
    safe_stored = _safe_url(stored_url)
    if safe_stored:
        return safe_stored
    raw = str(repo or "").strip()
    if not REPO_SLUG_RE.match(raw) or _has_pii(raw):
        return ""
    return f"https://github.com/{quote(raw, safe='/')}"


def _iso_date(ts: str | None) -> str:
    s = str(ts or "").strip()
    if len(s) >= 10 and s[4:5] == "-" and s[7:8] == "-":
        return s[:10]
    return utcnow()[:10]


def _platform_url(platform: str, handle: str, stored_url: str = "") -> str:
    if _safe_url(stored_url):
        return stored_url.strip()
    if _has_pii(handle):
        return ""
    h = quote(handle.lstrip("@"), safe="/_-.")
    if platform == "github":
        return f"https://github.com/{h}"
    if platform == "x":
        return f"https://x.com/{h}"
    if platform == "linkedin":
        return f"https://www.linkedin.com/in/{h}"
    if platform == "youtube":
        if handle.startswith("UC"):
            return f"https://www.youtube.com/channel/{h}"
        return f"https://www.youtube.com/@{h}"
    if platform == "bluesky":
        return f"https://bsky.app/profile/{h}"
    return ""


def _handoff_links(topic: str) -> list[dict[str, str]]:
    """Single-player handoff links to multiplayer companion apps (Ripple & Hermes Meetings)."""
    q = quote(_scrub(topic, 120), safe="")
    return [
        {
            "kind": "handoff",
            "label": "Open in Ripple",
            "href": f"https://github.com/kvnloo/ripple#wavelength={q}",
            "note": "Multiplayer rooms live in Ripple",
        },
        {
            "kind": "handoff",
            "label": "Schedule in Hermes Meetings",
            "href": f"https://github.com/kvnloo/hermes-meetings#topic={q}",
            "note": "Live sync lives in Hermes Meetings",
        },
    ]


def _parse_json_list(raw: str | None) -> list[Any]:
    try:
        val = json.loads(raw or "[]")
        return val if isinstance(val, list) else []
    except (ValueError, TypeError):
        return []


def export_atlas(
    conn: sqlite3.Connection,
    limit: int | None = 500,
    *,
    include_all_creators: bool = False,
) -> dict[str, Any]:
    """Build a Radial Atlas document across repos, people, creators and opportunities.

    Passing ``limit=0`` or ``limit=None`` exports uncapped (up to 50,000 items).
    Setting ``include_all_creators=True`` guarantees all creators/channels are retained.
    """
    max_cap = 50000
    if limit is None or int(limit) <= 0:
        effective_limit = max_cap
    else:
        effective_limit = max(1, min(int(limit), max_cap))
    now_iso = utcnow()
    today = now_iso[:10]

    entities = conn.execute(
        "SELECT id, kind, name, bio, url, created_at, updated_at FROM entities ORDER BY id"
    ).fetchall()

    identities_by_eid: dict[int, list[dict[str, Any]]] = {}
    eid_by_gh: dict[str, int] = {}
    for row in conn.execute(
        "SELECT entity_id, platform, handle, url, proof, confidence, verified_at "
        "FROM identities ORDER BY confidence DESC, id"
    ).fetchall():
        d = dict(row)
        identities_by_eid.setdefault(d["entity_id"], []).append(d)
        if d["platform"] == "github":
            eid_by_gh[d["handle"].lower()] = d["entity_id"]

    targets_by_eid: dict[int, dict[str, Any]] = {}
    for row in conn.execute(
        "SELECT entity_id, state, state_changed_at, cooldown_until, note FROM targets"
    ).fetchall():
        targets_by_eid[row["entity_id"]] = dict(row)

    neighbors: dict[int, set[int]] = {}
    fb_eids: set[int] = {
        int(r[0])
        for r in conn.execute("SELECT entity_id FROM sync_map WHERE source_key LIKE 'person:fb:%'").fetchall()
    }
    for row in conn.execute("SELECT src_id, dst_id, kind FROM graph_edges").fetchall():
        s_id, d_id = row["src_id"], row["dst_id"]
        neighbors.setdefault(s_id, set()).add(d_id)
        neighbors.setdefault(d_id, set()).add(s_id)
        if str(row["kind"] or "").startswith("facebook_"):
            fb_eids.add(d_id)

    touches_by_eid: dict[int, list[dict[str, Any]]] = {}
    for row in conn.execute(
        "SELECT entity_id, channel, direction, kind, summary, url, occurred_at "
        "FROM touches ORDER BY occurred_at DESC"
    ).fetchall():
        touches_by_eid.setdefault(row["entity_id"], []).append(dict(row))

    pulse_by_handle: dict[str, dict[str, Any]] = {}
    for row in conn.execute(
        "SELECT handle, label, score, active_repos_json, recent_commits, summary, computed_at FROM dev_pulse"
    ).fetchall():
        pulse_by_handle[row["handle"].lower()] = dict(row)

    repos_by_handle: dict[str, set[str]] = {}
    handles_by_repo: dict[str, set[str]] = {}
    repo_activity_count: dict[str, int] = {}
    repo_last_seen: dict[str, str] = {}
    for row in conn.execute("SELECT handle, repo, occurred_at FROM activity WHERE repo != ''").fetchall():
        h = row["handle"].lower()
        r = row["repo"].strip()
        if not r:
            continue
        repos_by_handle.setdefault(h, set()).add(r)
        handles_by_repo.setdefault(r, set()).add(h)
        repo_activity_count[r] = repo_activity_count.get(r, 0) + 1
        d = _iso_date(row["occurred_at"])
        if d > repo_last_seen.get(r, ""):
            repo_last_seen[r] = d

    entity_item_id: dict[int, str] = {}
    entity_group: dict[int, str] = {}
    for e in entities:
        eid = e["id"]
        if e["kind"] == "repo":
            continue
        idents = identities_by_eid.get(eid, [])
        plats = {i["platform"].lower() for i in idents}
        bio_l = (e["bio"] or "").lower()
        is_creator = (
            e["kind"] in {"creator", "channel"}
            or bool(plats & CREATOR_PLATFORMS)
            or "creator" in bio_l
            or "youtuber" in bio_l
        )
        grp = "creators" if is_creator else "people"
        prefix = "creator" if is_creator else "person"
        entity_group[eid] = grp
        entity_item_id[eid] = f"{prefix}:{eid}"

    items: list[dict[str, Any]] = []
    recip_by_eid: dict[int, dict[str, Any]] = {}

    owner_eid = graph.owner_entity(conn)

    # 1. People and Creators
    for e in entities:
        eid = e["id"]
        if eid not in entity_item_id:
            continue
        grp = entity_group[eid]
        item_id = entity_item_id[eid]
        idents = identities_by_eid.get(eid, [])
        plat_set = {i["platform"].lower() for i in idents if _is_public_ident(i)}
        if eid in fb_eids or any(t["channel"] == "facebook" for t in touches_by_eid.get(eid, [])):
            plat_set.add("facebook")
        plats = sorted(plat_set)
        recip = graph.check_reciprocity(conn, eid)
        recip_by_eid[eid] = recip
        state = recip["state"]
        target_row = targets_by_eid.get(eid, {})
        gh_handles = [i["handle"].lower() for i in idents if i["platform"].lower() == "github"]
        pulse_row = next((pulse_by_handle[h] for h in gh_handles if h in pulse_by_handle), None)
        pulse_score = float(pulse_row["score"]) if pulse_row else 0.0
        velocity = round(min(100.0, pulse_score * 10.0), 1)
        deg = len(neighbors.get(eid, set()))
        base_warmth = RECIP_WARMTH.get(state, 25.0)
        warmth = round(min(100.0, base_warmth + min(15.0, len(plats) * 4.0) + min(10.0, deg * 2.0)), 1)
        priority = round(min(100.0, warmth * 0.65 + velocity * 0.35), 1)

        if grp == "creators":
            sub_id = "multi-channel" if len(plats) >= 2 else (plats[0] if plats else "creator")
            sub_name = "Multi-Channel" if len(plats) >= 2 else PLATFORM_LABELS.get(sub_id, sub_id.title())
            wedge_id, wedge_name = RECIP_BUCKET.get(state, ("untouched", "Untouched"))
        else:
            sub_id, sub_name = RECIP_BUCKET.get(state, ("untouched", "Untouched"))
            if len(plats) >= 2:
                wedge_id, wedge_name = "multi-platform", "Multi-Platform"
            elif plats:
                wedge_id = _slug(plats[0])
                wedge_name = PLATFORM_LABELS.get(plats[0], plats[0].title())
            else:
                wedge_id, wedge_name = "local", "Local"

        related: list[str] = []
        for n_eid in sorted(neighbors.get(eid, set())):
            if n_eid in entity_item_id:
                related.append(entity_item_id[n_eid])
        active_repos: set[str] = set()
        for h in gh_handles:
            active_repos.update(repos_by_handle.get(h, set()))
        if pulse_row:
            for r in _parse_json_list(pulse_row.get("active_repos_json")):
                if isinstance(r, str) and r.strip():
                    active_repos.add(r.strip())
        for r in sorted(active_repos):
            r_clean = _clean_repo(r)
            if r_clean:
                related.append(f"repo:{r_clean}")

        links: list[dict[str, str]] = []
        for i in idents:
            if not _is_public_ident(i):
                continue
            p = i["platform"].lower()
            handle_clean = _scrub(i["handle"], 80)
            proof_clean = _scrub(i["proof"], 120)
            href = _platform_url(p, i["handle"], i.get("url", ""))
            if href:
                links.append({
                    "kind": "profile" if len(links) == 0 else "platform",
                    "label": f"{PLATFORM_LABELS.get(p, p.title())} @{handle_clean}",
                    "href": href,
                    "note": f"proof: {proof_clean} ({round(float(i['confidence']) * 100)}%)",
                })
        if not links and _safe_url(e["url"]):
            links.append({"kind": "profile", "label": "Profile", "href": _safe_url(e["url"])})
        links.extend(_handoff_links(e["name"]))

        evidence: list[dict[str, Any]] = []
        for i in idents:
            if not _is_public_ident(i):
                continue
            p = i["platform"].lower()
            handle_clean = _scrub(i["handle"], 80)
            proof_clean = _scrub(i["proof"], 120)
            evidence.append({
                "tag": "Proof",
                "tone": "#63c78a",
                "title": f"{PLATFORM_LABELS.get(p, p)} @{handle_clean}",
                "meta": f"{proof_clean} · {round(float(i['confidence']) * 100)}% confidence",
                "href": _platform_url(p, i["handle"], i.get("url", "")),
                "src": _iso_date(i.get("verified_at")),
            })
        for t_row in touches_by_eid.get(eid, [])[:5]:
            evidence.append({
                "tag": "Inbound" if t_row["direction"] == "in" else "Outbound",
                "tone": "#d7b986" if t_row["direction"] == "in" else "#5fd3dc",
                "title": _scrub(t_row["summary"] or f"{t_row['kind']} on {t_row['channel']}", 160),
                "meta": _scrub(f"{t_row['channel']} · {t_row['kind']}", 120),
                "href": _safe_url(t_row.get("url", "")),
                "src": _iso_date(t_row.get("occurred_at")),
            })

        last_ts = e["updated_at"] or e["created_at"]
        if touches_by_eid.get(eid):
            last_ts = max(last_ts, touches_by_eid[eid][0]["occurred_at"])
        if target_row.get("state_changed_at"):
            last_ts = max(last_ts, target_row["state_changed_at"])

        bio = _scrub(e["bio"], 180)
        plat_summary = ", ".join(PLATFORM_LABELS.get(p, p) for p in plats) or "Local"
        state_pretty = state.replace("_", " ").title()
        sub_line = bio or f"{plat_summary} · {state_pretty}"
        reason_clean = _scrub(recip["reason"], 220)
        if recip["can_dm"]:
            next_action = f"Ready for a draft-only note ({reason_clean})."
        elif state in {"DO_NOT_CONTACT", "COOLDOWN_30D", "AWAITING_RECIP"}:
            next_action = f"Hold: {reason_clean}."
        else:
            next_action = f"Hold DM: {reason_clean}."

        items.append({
            "id": item_id,
            "name": _scrub(e["name"], 80),
            "sub": sub_line,
            "path": [
                [grp, "Creators" if grp == "creators" else "People"],
                [sub_id, sub_name],
                [wedge_id, wedge_name],
            ],
            "m": {"warmth": warmth, "velocity": velocity, "degree": deg, "priority": priority},
            "t": _iso_date(last_ts),
            "kind": "creator" if grp == "creators" else "person",
            "state": state,
            "can_dm": bool(recip["can_dm"]),
            "platforms": plats,
            "proof_count": len(idents),
            "next_action": next_action,
            "related": related[:24],
            "links": links,
            "evidence": evidence[:10],
            "text": bio or f"{_scrub(e['name'], 80)} linked across {plat_summary}.",
            "src": "wavelength",
            "is_owner": eid == owner_eid,
        })

    # 2. Repos
    repo_intel = {
        r["repo"]: dict(r)
        for r in conn.execute(
            "SELECT repo, stars, language, description, topics_json, updated_at FROM repo_intel"
        ).fetchall()
    }
    repo_playbooks = {
        r["repo"]: dict(r)
        for r in conn.execute(
            "SELECT repo, max_open_prs, default_branch, rules_json, bans_json, reviewers_json, source_url, updated_at "
            "FROM repo_playbooks"
        ).fetchall()
    }
    repo_radar = {
        r["repo"]: dict(r)
        for r in conn.execute(
            "SELECT repo, org, stars, score, url, description, created_at, discovered_at FROM early_repo_radar"
        ).fetchall()
    }
    owed_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, entity_id, who, repo, thread_url, status, note, created_at, updated_at "
            "FROM owed_queue WHERE status = 'open' ORDER BY updated_at DESC"
        ).fetchall()
    ]
    goal_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, title, repo, handle, status, created_at "
            "FROM dev_goals WHERE status = 'open' ORDER BY id DESC"
        ).fetchall()
    ]

    all_repos: set[str] = set(repo_intel) | set(repo_playbooks) | set(repo_radar) | set(handles_by_repo)
    for row in owed_rows:
        if row.get("repo"):
            all_repos.add(row["repo"].strip())
    for row in goal_rows:
        if row.get("repo"):
            all_repos.add(row["repo"].strip())

    seen_repo_ids: set[str] = set()
    for repo_name in sorted(all_repos):
        if not repo_name:
            continue
        repo_clean = _clean_repo(repo_name)
        repo_item_id = f"repo:{repo_clean}"
        if not repo_clean or repo_item_id in seen_repo_ids:
            continue
        seen_repo_ids.add(repo_item_id)
        intel = repo_intel.get(repo_name, {})
        pb = repo_playbooks.get(repo_name, {})
        rad = repo_radar.get(repo_name, {})
        raw_org = rad.get("org") or (repo_name.split("/", 1)[0] if "/" in repo_name else "local")
        org = _scrub(raw_org, 80) or "local"
        act_count = repo_activity_count.get(repo_name, 0)
        reviewers = [str(x).lower() for x in _parse_json_list(pb.get("reviewers_json")) if isinstance(x, str)]
        linked_handles = set(handles_by_repo.get(repo_name, set())) | set(reviewers)
        linked_eids = {eid_by_gh[h] for h in linked_handles if h in eid_by_gh}

        if pb or act_count > 0:
            sub_id, sub_name, state = "active", "Active", "ACTIVE"
        elif rad:
            sub_id, sub_name, state = "radar", "Early Radar", "RADAR"
        else:
            sub_id, sub_name, state = "catalog", "Catalog", "CATALOG"

        warm_neighbors = 0
        for eid in linked_eids:
            st = targets_by_eid.get(eid, {}).get("state", "UNTOUCHED")
            if st in {"PUBLIC_RECIP", "WARM_BRIDGE", "VALUE_SHIPPED"}:
                warm_neighbors += 1

        radar_score = float(rad.get("score") or 0.0)
        stars = int(intel.get("stars") or rad.get("stars") or 0)
        warmth = round(min(100.0, 20.0 + warm_neighbors * 32.0 + len(linked_eids) * 14.0), 1)
        velocity = round(min(100.0, act_count * 16.0 + radar_score * 0.8 + (15.0 if pb else 0.0)), 1)
        priority = round(min(100.0, warmth * 0.5 + velocity * 0.5), 1)

        related = [entity_item_id[eid] for eid in sorted(linked_eids) if eid in entity_item_id]
        repo_url = _repo_url(repo_name, rad.get("url", ""))
        links = []
        if repo_url:
            links.append({"kind": "repo", "label": "Open repository", "href": repo_url})
        if _safe_url(pb.get("source_url", "")):
            links.append({"kind": "doc", "label": "CONTRIBUTING playbook", "href": _safe_url(pb["source_url"])})
        links.extend(_handoff_links(repo_clean))

        evidence = []
        if pb:
            rules = _parse_json_list(pb.get("rules_json"))
            max_prs = pb.get("max_open_prs")
            max_label = str(max_prs) if max_prs is not None else "unspecified"
            branch_clean = _scrub(pb.get("default_branch", "main"), 60)
            evidence.append({
                "tag": "Playbook",
                "tone": "#5fd3dc",
                "title": f"Default branch {branch_clean} · max open PRs: {max_label}",
                "meta": f"{len(rules)} rules · {len(reviewers)} reviewers",
                "href": _safe_url(pb.get("source_url", "")),
                "src": _iso_date(pb.get("updated_at")),
            })
        if rad:
            evidence.append({
                "tag": "Radar",
                "tone": "#f0b354",
                "title": f"Early repo score {radar_score:.1f} ({stars} stars)",
                "meta": _scrub(rad.get("description", ""), 140),
                "href": repo_url,
                "src": _iso_date(rad.get("discovered_at")),
            })
        if act_count:
            evidence.append({
                "tag": "Activity",
                "tone": "#63c78a",
                "title": f"{act_count} recorded events across {len(linked_handles)} contributor(s)",
                "meta": _scrub(", ".join(sorted(linked_handles)[:6]), 160),
                "src": repo_last_seen.get(repo_name, today),
            })

        desc = _scrub(intel.get("description") or rad.get("description") or f"Repository in {org}", 180)
        next_action = (
            f"Run `wavelength playbook {repo_clean} --preflight-title ...` before opening a PR."
            if pb
            else f"Learn playbook via `wavelength playbook {repo_clean} --learn`."
        )
        candidates = [
            _iso_date(intel.get("updated_at")) if intel.get("updated_at") else "",
            _iso_date(pb.get("updated_at")) if pb.get("updated_at") else "",
            _iso_date(rad.get("discovered_at")) if rad.get("discovered_at") else "",
            repo_last_seen.get(repo_name, ""),
        ]
        last_ts = max((c for c in candidates if c), default=today)

        items.append({
            "id": repo_item_id,
            "name": repo_clean,
            "sub": desc,
            "path": [["repos", "Repos"], [sub_id, sub_name], [_slug(org), org]],
            "m": {"warmth": warmth, "velocity": velocity, "degree": len(linked_eids), "priority": priority},
            "t": last_ts,
            "kind": "repo",
            "state": state,
            "can_dm": False,
            "platforms": ["github"],
            "proof_count": len(evidence),
            "next_action": next_action,
            "related": related[:24],
            "links": links,
            "evidence": evidence,
            "text": desc,
            "src": "wavelength",
        })

    # 3. Opportunities (owed threads, open goals, warm outreach)
    for row in owed_rows:
        raw_repo = (row.get("repo") or "").strip()
        repo = _clean_repo(raw_repo) if raw_repo else "Direct"
        eid = row.get("entity_id")
        related = []
        if eid in entity_item_id:
            related.append(entity_item_id[eid])
        if raw_repo and repo:
            related.append(f"repo:{repo}")
        t_url = _safe_url(row.get("thread_url", ""))
        links = []
        if t_url:
            links.append({"kind": "thread", "label": "Open owed thread", "href": t_url})
        who_clean = _scrub(row["who"], 60)
        links.extend(_handoff_links(f"{who_clean} {repo}"))
        note = _scrub(row.get("note") or "Reply owed on thread", 180)
        items.append({
            "id": f"opp:owed:{row['id']}",
            "name": f"Reply to {who_clean}",
            "sub": f"{repo} · {note}",
            "path": [["opportunities", "Opportunities"], ["owed-replies", "Owed Replies"], [_slug(repo), repo]],
            "m": {"warmth": 95.0, "velocity": 85.0, "degree": len(related), "priority": 94.0},
            "t": _iso_date(row.get("updated_at") or row.get("created_at")),
            "kind": "opportunity",
            "state": "OWED",
            "can_dm": True,
            "platforms": ["github"],
            "proof_count": 1 if t_url else 0,
            "next_action": f"Respond on {repo} thread before starting new cold outreach.",
            "related": related,
            "links": links,
            "evidence": [{
                "tag": "Owed",
                "tone": "#f0b354",
                "title": note,
                "meta": f"{who_clean} · {repo}",
                "href": t_url,
                "src": _iso_date(row.get("updated_at")),
            }],
            "text": f"Open owed thread with {who_clean} in {repo}: {note}",
            "src": "wavelength",
        })

    for row in goal_rows:
        raw_repo = (row.get("repo") or "").strip()
        repo = _clean_repo(raw_repo) if raw_repo else "Roadmap"
        related = []
        if raw_repo and repo:
            related.append(f"repo:{repo}")
        h = (row.get("handle") or "").lower()
        if h in eid_by_gh and eid_by_gh[h] in entity_item_id:
            related.append(entity_item_id[eid_by_gh[h]])
        links = []
        if raw_repo:
            g_repo_url = _repo_url(raw_repo)
            if g_repo_url:
                links.append({"kind": "repo", "label": f"Open {repo}", "href": g_repo_url})
        links.extend(_handoff_links(row["title"]))
        title_clean = _scrub(row["title"], 80)
        items.append({
            "id": f"opp:goal:{row['id']}",
            "name": title_clean,
            "sub": f"Open goal · {repo}",
            "path": [["opportunities", "Opportunities"], ["open-goals", "Open Goals"], [_slug(repo), repo]],
            "m": {"warmth": 70.0, "velocity": 75.0, "degree": len(related), "priority": 74.0},
            "t": _iso_date(row.get("created_at")),
            "kind": "opportunity",
            "state": "GOAL",
            "can_dm": False,
            "platforms": ["github"],
            "proof_count": len(related),
            "next_action": f"Ship next commit toward goal in {repo}.",
            "related": related,
            "links": links,
            "evidence": [{
                "tag": "Goal",
                "tone": "#5fd3dc",
                "title": _scrub(row["title"], 160),
                "meta": repo,
                "src": _iso_date(row.get("created_at")),
            }],
            "text": _scrub(row["title"], 200),
            "src": "wavelength",
        })

    for e in entities:
        eid = e["id"]
        if eid not in entity_item_id or (owner_eid is not None and eid == owner_eid):
            continue
        recip = recip_by_eid[eid]
        if not recip["can_dm"]:
            continue
        idents = identities_by_eid.get(eid, [])
        gh = next((i["handle"] for i in idents if i["platform"] == "github" and _is_public_ident(i)), "")
        gh_clean = _scrub(gh, 80)
        primary_ident = next(
            (i for i in idents if _is_public_ident(i) and i["platform"].lower() in DRAFT_PLATFORMS),
            None,
        )
        opp_plats = {i["platform"].lower() for i in idents if _is_public_ident(i)}
        if eid in fb_eids or any(t["channel"] == "facebook" for t in touches_by_eid.get(eid, [])):
            opp_plats.add("facebook")
        if gh_clean:
            draft_cmd = f"wavelength draft {shlex.quote(gh_clean)}"
        elif primary_ident is not None:
            p_clean = primary_ident["platform"].lower()
            h_clean = _scrub(primary_ident["handle"], 80)
            draft_cmd = f"wavelength draft --platform {shlex.quote(p_clean)} {shlex.quote(h_clean)}"
        elif "facebook" in opp_plats:
            draft_cmd = f"wavelength draft --platform facebook {shlex.quote(f'#{eid}')}"
        else:
            draft_cmd = f"wavelength draft {shlex.quote(f'#{eid}')}"
        raw_target_repo = next(iter(sorted(repos_by_handle.get(gh.lower(), set()))), "") if gh else ""
        target_repo = _clean_repo(raw_target_repo) if raw_target_repo else "Direct"
        related = [entity_item_id[eid]]
        if raw_target_repo and target_repo:
            related.append(f"repo:{target_repo}")
        name_clean = _scrub(e["name"], 60)
        state_pretty = recip["state"].replace("_", " ").title()
        reason_clean = _scrub(recip["reason"], 220)
        items.append({
            "id": f"opp:warm:{eid}",
            "name": f"Warm check-in · {name_clean}",
            "sub": f"{state_pretty} · {reason_clean}",
            "path": [
                ["opportunities", "Opportunities"],
                ["warm-outreach", "Warm Outreach"],
                [_slug(target_repo), target_repo],
            ],
            "m": {"warmth": 90.0, "velocity": 72.0, "degree": len(related), "priority": 86.0},
            "t": _iso_date(e["updated_at"]),
            "kind": "opportunity",
            "state": recip["state"],
            "can_dm": True,
            "platforms": sorted(opp_plats),
            "proof_count": len(idents),
            "next_action": f"Draft a concise note via `{draft_cmd}` (draft-only).",
            "related": related,
            "links": _handoff_links(name_clean),
            "evidence": [{
                "tag": "Reciprocity",
                "tone": "#63c78a",
                "title": reason_clean,
                "meta": recip["state"],
                "src": _iso_date(e["updated_at"]),
            }],
            "text": f"{name_clean} is eligible for a warm draft-only note ({reason_clean}).",
            "src": "wavelength",
        })

    items.sort(key=lambda x: (-float(x["m"]["priority"]), x["id"]))
    if include_all_creators:
        creator_items = [x for x in items if x["path"][0][0] == "creators"]
        other_items = [x for x in items if x["path"][0][0] != "creators"]
        remaining = max(0, effective_limit - len(creator_items))
        items = creator_items[:max_cap] + other_items[:remaining]
        items.sort(key=lambda x: (-float(x["m"]["priority"]), x["id"]))
    else:
        items = items[:effective_limit]

    present = {it["id"] for it in items}
    for it in items:
        it["related"] = [rid for rid in dict.fromkeys(it.get("related", [])) if rid in present and rid != it["id"]]

    return {
        "version": 1,
        "built": now_iso,
        "sources": {"wavelength": "Local Wavelength SQLite"},
        "counts": {
            "total": len(items),
            "repos": sum(1 for x in items if x["path"][0][0] == "repos"),
            "people": sum(1 for x in items if x["path"][0][0] == "people"),
            "creators": sum(1 for x in items if x["path"][0][0] == "creators"),
            "opportunities": sum(1 for x in items if x["path"][0][0] == "opportunities"),
        },
        "items": items,
    }
