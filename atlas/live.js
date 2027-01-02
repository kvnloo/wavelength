// Live actions against `wavelength serve`: the Queue pill and the briefing drawer's pause, draft and playbook
// block. Every button writes or reads the real database. Opened statically, probe() fails and none of this shows.

const $ = (sel, root = document) => root.querySelector(sel);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const safeHref = (u) => (/^(https:\/\/|http:\/\/|mailto:|beeper:\/\/)/i.test(u ?? "") ? u : "");
const NODE = /^(person|creator|repo|opp:warm):/;
const DRAFT_PLATFORMS = ["github", "x", "linkedin", "bluesky", "mastodon", "facebook"];

async function api(path, body) {
  const res = await fetch(path, body === undefined ? { cache: "no-store" } : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `${path} returned ${res.status}`);
  return data;
}

const drafts = new Map(); // node id -> draft response; the engine repaints the drawer and would drop it
const tags = new Map(); // node id -> project tag typed by the user
let atlas = null;

// --- Queue ---------------------------------------------------------------------------------------

function card(a, errors) {
  const err = errors.get(a.id);
  const needsCount = err && /open pull request count/i.test(err);
  const url = safeHref(a.target_url);
  return `<article class="wl-card" data-action-id="${a.id}" data-sha="${esc(a.head_sha)}">
    <small>${esc(a.repo_key)} · ${esc(a.action_kind.replace(/_/g, " "))}${a.head_sha ? ` · ${esc(a.head_sha.slice(0, 7))}` : ""}${a.status === "deferred" ? " · parked" : ""}</small>
    <b>${esc(a.primary_action)}</b>
    <p>${esc(a.why_beats_alternative || "")}</p>
    <p class="wl-mute">Instead of: ${esc(a.alternative_action)}</p>
    ${a.wait_reason ? `<p class="wl-warn">Wait: ${esc(a.wait_reason)}</p>` : ""}
    ${url ? `<a href="${esc(url)}" target="_blank" rel="noopener">Open target</a>` : ""}
    ${needsCount ? `<label>Open PRs there now <input type="number" min="0" inputmode="numeric" data-open-prs></label>` : ""}
    ${err ? `<p class="wl-warn" role="alert">${esc(err)}</p>` : ""}
    <div class="wl-row">
      <button class="wl-ok" data-decide="approved" ${a.wait_reason ? "disabled" : ""}>Approve</button>
      <button class="wl-no" data-decide="rejected">Reject</button>
      <button data-decide="deferred">Park</button>
    </div>
  </article>`;
}

async function loadQueue(errors = new Map()) {
  const box = $("#wlq .wl-body");
  try {
    const [proposed, parked, debt, digest] = await Promise.all([
      api("/api/queue?status=proposed&limit=200"), api("/api/queue?status=deferred&limit=200"),
      api("/api/reply-debt?limit=20"), api("/api/digest").catch((e) => ({ items: [], error: e.message })),
    ]);
    const top = new Set(digest.items.map((a) => a.id));
    const rest = proposed.items.filter((a) => !top.has(a.id));
    const block = (title, items) => (items.length ? `<h3>${title}</h3>${items.map((a) => card(a, errors)).join("")}` : "");
    const owed = debt.items.map((o) => {
      const url = safeHref(o.thread_url);
      return `<li>${url ? `<a href="${esc(url)}" target="_blank" rel="noopener">` : "<span>"}${esc(o.who)} · ${esc(o.repo)}${url ? "</a>" : "</span>"}</li>`;
    }).join("");
    box.innerHTML = `${digest.error ? `<p class="wl-warn">Digest unavailable: ${esc(digest.error)}</p>` : ""}
      ${block("Today", digest.items)}${block("Also waiting", rest)}${block("Parked", parked.items)}
      ${proposed.items.length + parked.items.length ? "" : `<p class="wl-mute">Nothing to review.</p>`}
      <h3>Replies you owe · ${debt.open_total}</h3>${owed ? `<ul>${owed}</ul>` : `<p class="wl-mute">None.</p>`}`;
    const n = $("#wl-qn");
    if (n) n.textContent = String(proposed.items.length);
  } catch (e) {
    box.innerHTML = `<p class="wl-warn" role="alert">Could not load the queue: ${esc(e.message)}</p>`;
  }
}

async function decide(button) {
  const el = button.closest("[data-action-id]");
  const id = Number(el.dataset.actionId), status = button.dataset.decide;
  const body = { action_id: id, status };
  if (status === "approved") {
    body.head_sha = el.dataset.sha; // approval binds to the commit shown on the card
    const count = $("[data-open-prs]", el)?.value;
    if (count) body.open_prs = Number(count);
  }
  for (const b of el.querySelectorAll("button")) b.disabled = true;
  const errors = new Map();
  try { await api("/api/queue/decide", body); } catch (e) { errors.set(id, e.message); }
  await loadQueue(errors);
}

// --- Briefing drawer -------------------------------------------------------------------------------

const repoIds = (t) => (t.related ?? []).filter((id) => id.startsWith("repo:")).map((id) => id.slice(5));

function section(t) {
  if (!NODE.test(t.id)) return "";
  const repo = t.kind === "repo", repos = repoIds(t);
  const tag = tags.get(t.id) ?? repos[0] ?? "";
  return `<section class="wl-live" data-node="${esc(t.id)}" aria-label="Actions">
    ${repo ? "" : `<label>Project<input data-tag list="wl-repos" value="${esc(tag)}" placeholder="owner/repo or idea" autocapitalize="off"></label>
      <datalist id="wl-repos">${repos.map((r) => `<option value="${esc(r)}">`).join("")}</datalist>`}
    <div class="wl-row"><button data-pause>Pause project</button><button data-draft>Draft note</button></div>
    <div data-pauses></div>
    <div data-draftbox></div>
    ${repo ? `<div data-playbook></div>` : ""}
  </section>`;
}

const note = (el, msg) => { $("[data-pauses]", el).innerHTML = `<p class="wl-warn" role="alert">${esc(msg)}</p>`; };

function paintPauses(el, data) {
  const rows = data.repo_paused
    ? [{ tag: el.dataset.node.slice(5), label: "Repository paused for new queue actions" }]
    : data.project_pauses.map((p) => ({ tag: p.project_tag, label: `Paused: ${p.project_tag}` }));
  $("[data-pauses]", el).innerHTML = rows.map((r) =>
    `<p class="wl-paused"><span>${esc(r.label)}</span><button data-resume="${esc(r.tag)}">Resume</button></p>`).join("");
}

function paintDraft(el) {
  const d = drafts.get(el.dataset.node);
  if (!d) return;
  const link = safeHref(d.deep_link);
  $("[data-draftbox]", el).innerHTML = `
    ${d.reciprocity_warning ? `<p class="wl-warn" role="alert">${esc(d.reciprocity_warning)}</p>` : ""}
    <label>Draft to ${esc(d.recipient)} on ${esc(d.platform)} (never sent for you)<textarea rows="5" data-text>${esc(d.text ?? d.draft)}</textarea></label>
    <div class="wl-row"><button data-copy>Copy</button>${link ? `<a data-open href="${esc(link)}" target="_blank" rel="noopener">Copy and open</a>` : ""}</div>`;
}

async function paintPlaybook(el) {
  const box = $("[data-playbook]", el);
  if (!box) return;
  const path = el.dataset.node.slice(5).split("/").map(encodeURIComponent).join("/");
  try {
    const p = await api(`/api/v1/repo/${path}/playbook`);
    const list = (title, items) => (items.length ? `<h4>${title}</h4><ul>${items.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : "");
    box.innerHTML = `${p.repo_policy?.blocked ? `<p class="wl-warn" role="alert">Blocked: ${esc(p.repo_policy.kind)} (${esc(p.repo_policy.reason)})</p>` : ""}
      ${p.found ? `${p.max_open_prs != null ? `<p>Open PR limit: ${p.max_open_prs}</p>` : ""}${list("Do not", p.bans)}${list("Rules", p.rules.slice(0, 12))}`
        : `<p class="wl-mute">No playbook stored. Read CONTRIBUTING first.</p>`}`;
  } catch (e) {
    box.innerHTML = `<p class="wl-warn" role="alert">Playbook unavailable: ${esc(e.message)}</p>`;
  }
}

async function hydrate(el) {
  el.dataset.ready = "1";
  paintDraft(el);
  paintPlaybook(el);
  try { paintPauses(el, await api(`/api/v1/pauses?node_id=${encodeURIComponent(el.dataset.node)}`)); }
  catch (e) { note(el, e.message); }
}

async function pause(el, tag, resume) {
  const node = el.dataset.node;
  if (!node.startsWith("repo:") && !tag) { note(el, "Name the project to pause."); return $("[data-tag]", el).focus(); }
  try {
    const body = { node_id: node, resume };
    if (!node.startsWith("repo:")) body.project_tag = tag;
    paintPauses(el, await api("/api/v1/pause-project", body));
  } catch (e) { note(el, e.message); }
}

async function draft(el) {
  const t = atlas.all.find((x) => x.id === el.dataset.node);
  if (!t) return;
  let body;
  if (t.kind === "repo") {
    const repo = t.id.slice(5);
    body = { handle: repo.split("/")[0], platform: "github", repo };
  } else {
    body = { handle: `#${t.id.split(":").pop()}`, platform: DRAFT_PLATFORMS.find((p) => t.platforms?.includes(p)) ?? "github" };
    const tag = $("[data-tag]", el).value.trim();
    if (tag.includes("/")) body.repo = tag;
  }
  try {
    drafts.set(t.id, await api("/api/v1/draft-dm", body));
    paintDraft(el);
  } catch (e) {
    $("[data-draftbox]", el).innerHTML = `<p class="wl-warn" role="alert">${esc(e.message)}</p>`;
  }
}

function onClick(e) {
  const b = e.target.closest("button, a");
  if (!b) return;
  if (b.dataset.decide) return decide(b);
  const el = b.closest(".wl-live");
  if (!el) return;
  if (b.hasAttribute("data-pause")) return pause(el, $("[data-tag]", el)?.value.trim(), false);
  if (b.dataset.resume) return pause(el, b.dataset.resume, true);
  if (b.hasAttribute("data-draft")) return draft(el);
  const text = $("[data-text]", el)?.value;
  if (text === undefined) return;
  if (b.hasAttribute("data-open")) { // carry the edited text into links that prefill it
    b.href = b.getAttribute("href").replace(/([?&](?:text|body|draft)=)[^&]*/, `$1${encodeURIComponent(text)}`);
  }
  navigator.clipboard?.writeText(text).then(() => { if (b.hasAttribute("data-copy")) b.textContent = "Copied"; })
    .catch(() => $("[data-text]", el).select());
}

function onInput(e) {
  const el = e.target.closest(".wl-live");
  if (!el) return;
  if (e.target.matches("[data-tag]")) tags.set(el.dataset.node, e.target.value);
  if (e.target.matches("[data-text]")) drafts.get(el.dataset.node).text = e.target.value;
}

export const live = {
  on: false,
  section,
  async probe() {
    try { this.on = Array.isArray((await api("/api/queue?limit=1")).items); } catch { this.on = false; }
    return this.on;
  },
  mount(app) {
    atlas = app;
    if (!this.on) return;
    // A header pill, not a sheet tab: on a phone the tabs are off screen until the sheet is raised.
    const pill = document.createElement("button");
    pill.type = "button";
    pill.id = "wl-queue";
    pill.setAttribute("aria-haspopup", "dialog");
    pill.innerHTML = `Queue <small id="wl-qn"></small>`;
    ($("#scope") ?? $(".brand")).after(pill);
    const dialog = document.createElement("dialog");
    dialog.id = "wlq";
    dialog.setAttribute("aria-label", "Review queue");
    dialog.innerHTML = `<header><h2>Queue</h2><button type="button" data-close>Close</button></header><div class="wl-body"></div>`;
    document.body.append(dialog);
    pill.addEventListener("click", () => { dialog.showModal(); loadQueue(); });
    $("[data-close]", dialog).addEventListener("click", () => dialog.close());
    dialog.addEventListener("keydown", (e) => e.stopPropagation());
    document.addEventListener("click", onClick);
    document.addEventListener("input", onInput);
    const body = $("#body");
    const scan = () => { for (const el of body.querySelectorAll(".wl-live:not([data-ready])")) hydrate(el); };
    new MutationObserver(scan).observe(body, { childList: true, subtree: true });
    scan();
    api("/api/queue?status=proposed&limit=200").then((q) => { $("#wl-qn").textContent = String(q.items.length); }).catch(() => {});
  },
};
