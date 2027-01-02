// Wavelength adapter for Radial Atlas (narrow-waist contract).
// Single-player, proof-backed local graph across Repos, People, Creators, and Opportunities.
// Draft-only: never sends messages; multiplayer rooms hand off to Ripple and Hermes Meetings.

import { live } from "./live.js";

const GROUPS = [
  { id: "repos", name: "Repos", color: "#2b8a93", night: "#5fd3dc", ask: "active repos, playbooks, early radar" },
  { id: "people", name: "People", color: "#b69254", night: "#d7b986", ask: "cross-platform friends & warm bridges" },
  { id: "creators", name: "Creators", color: "#c27c0e", night: "#f0b354", ask: "OSS creators, channels & educators" },
  { id: "opportunities", name: "Opportunities", color: "#3b8a5a", night: "#63c78a", ask: "owed threads, warm outreach & goals" },
];

const WARMTH_STOPS = [
  [74, 96, 108],
  [95, 211, 220],
  [215, 185, 134],
  [240, 179, 84],
  [99, 199, 138],
];

const VELOCITY_STOPS = [
  [74, 96, 108],
  [95, 211, 220],
  [215, 185, 134],
  [240, 179, 84],
  [226, 125, 82],
];

const RECIP_STEPS = [
  { id: "UNTOUCHED", name: "Untouched" },
  { id: "VALUE_SHIPPED", name: "Value shipped" },
  { id: "PUBLIC_RECIP", name: "Public recip" },
  { id: "WARM_BRIDGE", name: "Warm bridge" },
  { id: "AWAITING_RECIP", name: "Awaiting" },
];

const REPO_STEPS = [
  { id: "CATALOG", name: "Catalog" },
  { id: "RADAR", name: "Early radar" },
  { id: "ACTIVE", name: "Active" },
];

const fmtState = (s) => (s ? String(s).replace(/_/g, " ").toLowerCase().replace(/^./, (c) => c.toUpperCase()) : "—");
const fmtNum = (v) => (v == null ? "–" : String(Math.round(Number(v))));

// Rank once at load. A check-in and its linked person represent the same move.
function waveHTML(items, { esc }) {
  const top = [];
  for (const t of items) {
    const bridge = t.state === "WARM_BRIDGE", shipped = t.state === "VALUE_SHIPPED";
    const creator = t.kind === "creator" && t.state === "UNTOUCHED";
    if (!t.next_action || !(bridge || shipped || creator || t.state === "PUBLIC_RECIP")) continue;
    if (t.is_owner) continue; // Never suggest the owner to themselves.
    const target = t.kind === "opportunity" ? t.related?.[0] ?? t.id : t.id;
    // Both metrics run from 0 to 100. Rank the preferred states ahead of public reciprocity.
    const score = (t.m?.warmth ?? 0) + (t.m?.priority ?? 0) + (bridge || shipped || creator ? 201 : 0);
    if (top.length === 8 && score <= top[7].score) continue;
    const duplicate = top.findIndex((x) => x.target === target);
    if (duplicate >= 0) {
      if (top[duplicate].score >= score) continue;
      top.splice(duplicate, 1);
    }
    const action = shipped ? "Watch for a public reply" : creator ? "Contribute in public" : t.can_dm ? "Draft a short note" : "Review public activity";
    top.push({ t, score, target, action });
    top.sort((a, b) => b.score - a.score);
    if (top.length > 8) top.pop();
  }
  if (!top.length) return "";
  return `<section class="moves" aria-label="Next moves">
    <h3>Next moves <small>${top.length} in this wave</small></h3>
    <div class="move-strip" data-horizontal>${top.map(({ t, action }) => `
      <button class="move-card" data-go="${esc(t.id)}" title="${esc(t.next_action)}">
        <small>${t.kind === "creator" ? "Creator · " : ""}${esc(fmtState(t.state))}</small>
        <b>${esc(t.name.replace(/^Warm check-in · /, ""))}</b>
        <span>${action} <i aria-hidden="true">→</i></span>
      </button>`).join("")}</div>
  </section>`;
}

// --- Focus view: what the canvas and lists draw until you search or ask for everything ----------
const FOCUS_CAP = 440;
const HELD = new Set(["AWAITING_RECIP", "COOLDOWN_30D", "HARD_STOP", "DO_NOT_CONTACT"]);
const WARM = new Set(["WARM_BRIDGE", "VALUE_SHIPPED", "PUBLIC_RECIP"]);
const signal = (t) => (t.m?.warmth ?? 0) + (t.m?.priority ?? 0) + 2 * (t.m?.degree ?? 0) + (t.proof_count ?? 0) + (t.state === "ACTIVE" || t.state === "RADAR" ? 100 : 0);

// At most FOCUS_CAP items: every warm bridge and public reply first, then a quota of each other kind so the map keeps
// repos, creators and goals, then the next strongest. A warm check-in and its linked person are one move.
function focus(items) {
  if (items.length <= FOCUS_CAP) return items;
  const ranked = items.map((t) => [signal(t), t]).sort((a, b) => b[0] - a[0] || a[1].id.localeCompare(b[1].id)).map((x) => x[1]);
  const ids = new Set(items.map((t) => t.id)), kept = new Set();
  const duplicate = (t) => t.kind === "opportunity" && t.state !== "GOAL" && ids.has(t.related?.[0]);
  const take = (quota, test) => {
    for (const t of ranked) {
      if (quota <= 0 || kept.size >= FOCUS_CAP) return;
      if (!kept.has(t) && !duplicate(t) && test(t)) { kept.add(t); quota--; }
    }
  };
  take(270, (t) => t.state === "WARM_BRIDGE" || t.state === "PUBLIC_RECIP");
  take(2, (t) => t.state === "COOLDOWN_30D");
  take(20, (t) => t.state === "AWAITING_RECIP");
  take(34, (t) => t.state === "VALUE_SHIPPED");
  take(40, (t) => t.kind === "creator");
  take(40, (t) => t.kind === "repo");
  take(30, (t) => t.kind === "opportunity");
  take(10, (t) => t.kind === "person");
  take(FOCUS_CAP, () => true);
  return items.filter((t) => kept.has(t));
}

// --- Organisations. First match wins, so the order of the tests is the precedence. -------------
const G = (id, name, night, color, ask) => ({ id, name, night, color, ask });
const STAGES = [
  G("warm", "Warm & Active", "#63c78a", "#3b8a5a", "two-way or value already shipped"),
  G("ready", "Ready to Ship", "#5fd3dc", "#2b8a93", "high priority, open to a note, or active"),
  G("creator", "Creators", "#f0b354", "#c27c0e", "creators not yet warm"),
  G("radar", "Early Radar", "#7fb2e5", "#3f73a8", "young repos worth watching"),
  G("cold", "Cold Catalog", "#93a3a8", "#5d6d72", "no signal yet"),
  G("held", "Held / Cooldown", "#e27d52", "#b4552c", "wait: no message"),
];
const stageOf = (t) =>
  HELD.has(t.state) ? "held" : WARM.has(t.state) ? "warm" : t.kind === "creator" ? "creator" : t.state === "RADAR" ? "radar"
    : t.can_dm || t.state === "ACTIVE" || (t.m?.priority ?? 0) >= 70 ? "ready" : "cold";

const DOMAINS = [
  G("ai", "AI Agents & Harnesses", "#5fd3dc", "#2b8a93", "agents, harnesses, MCP, LLMs"),
  G("systems", "Systems & Compilers", "#e27d52", "#b4552c", "Rust, Zig, GPU, kernels, compilers"),
  G("spatial", "3D, Spatial & Video", "#7fb2e5", "#3f73a8", "3D, WebGL, video, shaders"),
  G("media", "Creators & Media", "#f0b354", "#c27c0e", "channels, studios, design"),
  G("health", "Humanitarian & Health", "#63c78a", "#3b8a5a", "crisis response, health, neuro"),
  G("oss", "General OSS", "#93a3a8", "#5d6d72", "everything else"),
];
const DOMAIN_TESTS = [
  ["ai", /agent|\bmcp|\bllm|harness/],
  ["systems", /\brust|\bzig\b|\bcuda|\bgpu|kernel|compiler/],
  ["spatial", /\b3d|\bthree(js|\.js|\b)|webgl|video|shader|\bcad\b/],
  ["media", /youtube|podcast|studio|design|creator/],
  ["health", /health|crisis|humanitarian|\bbio(\b|log|med|informatic)|neuro/],
];
const domainCache = new WeakMap();
function domainOf(t) {
  if (t.kind === "creator") return "media";
  let d = domainCache.get(t);
  if (!d) {
    // Names, descriptions, paths and proof titles. Not links: every item links to Hermes Meetings.
    const text = [t.name, t.sub, ...t.path.map((p) => p[1]), ...(t.evidence ?? []).map((e) => e.title)].join(" ").toLowerCase();
    domainCache.set(t, (d = DOMAIN_TESTS.find(([, re]) => re.test(text))?.[0] ?? "oss"));
  }
  return d;
}

const DEPTHS = [
  G("bridge", "Warm Bridge", "#63c78a", "#3b8a5a", "two-way relationship"),
  G("shipped", "Value Shipped", "#f0b354", "#c27c0e", "you gave first"),
  G("multi", "Multi-Platform (2+)", "#5fd3dc", "#2b8a93", "known on 2+ platforms"),
  G("proof", "Verified Proof", "#d7b986", "#b69254", "one platform, with proof"),
  G("unseen", "Cold / Unseen", "#93a3a8", "#5d6d72", "no proof yet"),
  G("held", "Held / Cooldown", "#e27d52", "#b4552c", "wait: no message"),
];
const depthOf = (t) =>
  HELD.has(t.state) ? "held" : t.state === "WARM_BRIDGE" ? "bridge" : t.state === "VALUE_SHIPPED" ? "shipped"
    : (t.platforms?.length ?? 0) >= 2 ? "multi" : t.proof_count > 0 ? "proof" : "unseen";

// The same seed is compared with the entire catalogue for each selection.
const relatedSets = new WeakMap();

function buildStatus(t) {
  if (t.kind === "repo") {
    return {
      type: "status",
      title: "Repository stage",
      steps: REPO_STEPS,
      at: REPO_STEPS.some((s) => s.id === t.state) ? t.state : "ACTIVE",
      note: `${t.m?.degree ?? 0} linked collaborators · updated ${t.t ?? "recently"}`,
    };
  }
  if (t.kind === "person" || t.kind === "creator" || t.state === "PUBLIC_RECIP" || t.state === "WARM_BRIDGE") {
    const active = RECIP_STEPS.some((s) => s.id === t.state) ? t.state : "UNTOUCHED";
    return {
      type: "status",
      title: "Reciprocity state",
      steps: RECIP_STEPS,
      at: active,
      note: t.can_dm ? "Eligible for a draft-only note" : "Ship value publicly before messaging",
    };
  }
  return null;
}

export default {
  id: "wavelength-atlas",
  title: "Wavelength",
  noun: ["node", "nodes"],
  caps: false,
  pretty: "node",
  data: "data/atlas.json",
  embedMissing: false,
  media: false,
  panel: "wide",
  home: "portfolio",
  tabs: ["track", "portfolio", "library"],
  views: { track: "Briefing", portfolio: "Portfolio", library: "List" },
  levels: ["Surface", "Bucket", "Cluster", "Node"],
  groups: GROUPS,
  focus,
  radius: (t) => t.m?.priority ?? t.m?.warmth ?? 0,
  lenses: [
    { id: "path", name: "Surface", legend: "surface · bucket · cluster" },
    {
      id: "warmth",
      name: "Warmth",
      legend: "cold ↔ warm bridge",
      key: "warmth",
      bands: ["Cold", "Aware", "Active", "Warm", "Ready"],
      stops: WARMTH_STOPS,
      color: true,
    },
    {
      id: "velocity",
      name: "Velocity",
      legend: "quiet ↔ shipping",
      key: "velocity",
      bands: ["Quiet", "Steady", "Active", "Fast", "Surge"],
      stops: VELOCITY_STOPS,
      color: true,
    },
    { id: "stage", name: "Action Stage", legend: "warm · ready · radar · held", groups: STAGES, of: stageOf },
    { id: "domain", name: "Craft & Domain", legend: "agents · systems · spatial · health", groups: DOMAINS, of: domainOf },
    { id: "depth", name: "Relationship", legend: "bridge · shipped · proof · unseen", groups: DEPTHS, of: depthOf },
  ],
  scorers: [
    {
      id: "cluster",
      w: 0.5,
      score: (a, b) => (a.path[2][0] === b.path[2][0] ? 1 : a.path[1][0] === b.path[1][0] ? 0.5 : 0),
      why: (a, b, s) => (s === 1 ? `same cluster (${a.path[2][1]})` : `same bucket (${a.path[1][1]})`),
    },
    {
      id: "bridge",
      w: 0.5,
      score: (a, b) => {
        let ra = relatedSets.get(a);
        if (!ra) relatedSets.set(a, (ra = new Set(a.related ?? [])));
        if (ra.has(b.id)) return 1;
        let shared = 0;
        for (const id of b.related ?? []) if (ra.has(id)) shared++;
        return Math.min(1, shared / 3);
      },
      why: () => "shared graph bridge",
    },
  ],
  activity: (t) => Math.max(0, Math.min(1, (Number(t.m?.velocity ?? 0)) / 100)),
  itemLinks: (t, g) => {
    if (!t?.related?.length || !g?.byId) return null;
    const out = [];
    for (const target of t.related) {
      if (g.byId.has(target)) {
        out.push({ from: t.id, to: target, color: "#d7b986", alpha: 0.78, w: 1.8 });
      }
    }
    return out.length ? out : null;
  },
  motionLabel: "Map motion: active velocity pulses",
  searchPlaceholder: "Search repos, people, creators, opportunities…",
  tapHint: "Tap any node to inspect proof links and bridges",
  idleHint: "Single-player local graph · switch lenses for Warmth or Velocity",
  briefingSub: (t) => t.sub || t.text || "",
  briefing: (t) => {
    const sections = [];
    if (t.next_action) {
      sections.push({
        type: "callout",
        title: "Next action (draft-only)",
        text: t.next_action,
        src: t.t ? `updated ${t.t}` : undefined,
      });
    }
    if (live.on) {
      const html = live.section(t);
      if (html) sections.push({ type: "html", html });
    }
    // With a live API, "Pause project" is the button above and writes SQLite, not just a feedback log.
    const tags = ["Feels like me", "Wrong reason", "Too much work", "Not now", "Dismiss theme", "Pause project"];
    sections.push({ type: "feedback", tags: live.on ? tags.slice(0, -1) : tags });
    if (Array.isArray(t.links) && t.links.length) {
      sections.push({
        type: "links",
        id: "links",
        title: "Links & handoffs",
        primary: ["repo", "profile", "thread"],
        kinds: [
          ["repo", "Repository"],
          ["profile", "Primary profile"],
          ["thread", "Thread"],
          ["platform", "Verified identities"],
          ["doc", "Playbook & docs"],
          ["handoff", "Multiplayer handoff (Ripple / Hermes Meetings)"],
        ],
        limit: 6,
        links: t.links,
      });
    }
    sections.push({
      type: "strip",
      items: [
        { k: "Surface", v: t.path[0][1] },
        { k: "Bucket", v: t.path[1][1] },
        { k: "Cluster", v: t.path[2][1] },
        { k: "State", v: fmtState(t.state), tone: t.can_dm ? "#63c78a" : "#d7b986" },
        { k: "Warmth", v: fmtNum(t.m?.warmth) },
        { k: "Velocity", v: fmtNum(t.m?.velocity) },
        { k: "Bridges", v: fmtNum(t.m?.degree) },
      ],
    });
    const st = buildStatus(t);
    if (st) sections.push(st);
    sections.push({
      type: "rows",
      title: "Record",
      rows: [
        { k: "Node ID", v: t.id },
        { k: "Platforms", v: (t.platforms ?? []).join(", ") || "local" },
        { k: "Verified proofs", v: String(t.proof_count ?? 0) },
        { k: "Direct message", v: t.can_dm ? "Eligible (draft-only)" : "Hold — build public proof first" },
        { k: "Connected nodes", v: String((t.related ?? []).length) },
        { k: "Updated", v: t.t ?? "—" },
      ],
    });
    if (Array.isArray(t.evidence) && t.evidence.length) {
      sections.push({
        type: "list",
        title: "Proofs & evidence",
        note: "Metadata only — no private message bodies",
        items: t.evidence,
        limit: 8,
      });
    }
    sections.push({
      type: "meters",
      title: "Signal breakdown",
      items: [
        {
          title: t.name,
          value: `${fmtNum(t.m?.priority)} / 100`,
          meters: [
            { k: "Warmth", v: Math.round(Number(t.m?.warmth ?? 0)), max: 100 },
            { k: "Velocity", v: Math.round(Number(t.m?.velocity ?? 0)), max: 100 },
            { k: "Priority", v: Math.round(Number(t.m?.priority ?? 0)), max: 100 },
          ],
        },
      ],
    });
    return sections;
  },
  portfolio: {
    listHeaderHTML: waveHTML,
    columns: [
      { id: "name", name: "Node", value: (t) => t.name },
      { id: "surface", name: "Surface", value: (t) => t.path[0][1] },
      { id: "cluster", name: "Cluster", value: (t) => t.path[2][1] },
      { id: "state", name: "State", value: (t) => fmtState(t.state) },
      { id: "warmth", name: "Warmth", value: (t) => t.m?.warmth, num: true, fmt: fmtNum },
      { id: "velocity", name: "Velocity", value: (t) => t.m?.velocity, num: true, fmt: fmtNum },
      { id: "bridges", name: "Bridges", value: (t) => t.m?.degree, num: true, fmt: fmtNum },
      { id: "seen", name: "Updated", value: (t) => t.t, mono: true },
    ],
    sort: { col: "warmth", dir: "desc" },
  },
  rowSub: (t) => t.sub || t.path[2][1],
  playerSub: (t) => t.sub || t.path[2][1],
  playerMeta: (t) => [t.path[0][1], t.path[1][1]],
  sources: {
    wavelength: "Local Wavelength SQLite",
    nexus: "Local Private Nexus (loopback only)",
  },
  sourcesNote: "Single-player local graph. Draft-only; multiplayer rooms live in Ripple and Hermes Meetings.",
};
