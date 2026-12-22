// Wavelength adapter for kvnloo/radial-atlas (narrow-waist contract).
// Single-player, proof-backed local graph across Repos, People, Creators, and Opportunities.
// Draft-only: never sends messages; multiplayer rooms hand off to Ripple and Hermes Meetings.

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
        const ra = new Set(a.related ?? []);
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
    if (t.next_action) {
      sections.push({
        type: "callout",
        title: "Next action (draft-only)",
        text: t.next_action,
        src: t.t ? `updated ${t.t}` : undefined,
      });
    }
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
