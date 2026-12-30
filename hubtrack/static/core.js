"use strict";
/* Shared state, helpers and the remediation model. External text only enters as textContent, never as HTML. */
const LEVELS = ["critical", "high", "medium", "low", "unknown"];
const LEVEL_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unrated" };
const RISK = { critical: 10, high: 5, medium: 3, low: 1, unknown: 5 };
const STRATEGIES = {
  hub: ["Super-hub (k_in × k_out)", "The paper's optimal immunization: libraries that use many others and are used by many. If one cannot be fixed, switch to Bridge. Ties go to most dependents."],
  between: ["Bridge (betweenness)", "The paper's alternative when a super-hub cannot be fixed. Connects regions of the network."],
  dependents: ["Most dependents", "Not from the paper. How many libraries in the project use this one, directly or not."],
  score: ["Severity (CVSS)", "Only the worst vulnerability score, ignoring the network."],
  threat: ["Likely exploited (EPSS × reach)", "Not from the paper. The chance of being exploited in the next 30 days, times how many libraries the risk reaches."],
};
const AI = { llm: "LLMs and agents", model: "Models and training", serve: "Serving and operations", rag: "Vector search and RAG", other: "Other AI" };
const CWE = {
  20: "input validation", 22: "path traversal", 77: "command injection", 78: "OS command injection", 79: "XSS", 89: "SQL injection", 94: "code injection",
  113: "HTTP response splitting", 119: "memory bounds", 120: "buffer overflow", 125: "out-of-bounds read", 190: "integer overflow", 200: "data exposure", 201: "data in transit",
  208: "timing channel", 276: "default permissions", 284: "access control", 285: "authorization", 287: "authentication", 295: "certificate validation", 306: "missing authentication",
  327: "weak crypto", 347: "signature check", 352: "CSRF", 362: "race condition", 400: "resource exhaustion", 407: "algorithmic complexity", 409: "decompression bomb",
  416: "use after free", 434: "file upload", 444: "HTTP smuggling", 502: "deserialization", 506: "malicious code", 601: "open redirect", 611: "XXE", 639: "IDOR", 674: "recursion",
  703: "exception handling", 732: "permissions", 770: "no resource limits", 787: "out-of-bounds write", 798: "hard-coded secret", 829: "untrusted source", 835: "infinite loop",
  862: "missing authorization", 863: "wrong authorization", 915: "dynamic attributes", 918: "SSRF", 1321: "prototype pollution", 1333: "ReDoS", 1336: "template injection",
};
const cweName = (id) => CWE[id.replace(/\D/g, "")] || "";

function h(tag, attrs, ...kids) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (["value", "checked", "hidden", "disabled"].includes(key)) node[key] = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
  return node;
}
const $ = (selector) => document.querySelector(selector);
const count = (n, one, many = `${one}s`) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
const libs = (n) => count(n, "library", "libraries");
const percent = (v) => `${Math.floor(v * 100 + 1e-9)}%`;
const day = (iso) => new Date(iso).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" });
const button = (label, onclick, cls = "", extra = {}) => h("button", { class: `btn ${cls}`, type: "button", onclick, ...extra }, label);
const sev = (level) => h("i", { class: `sev ${level}`, title: LEVEL_LABEL[level] });
const select = (label, value, options, onchange, attrs = {}) => {
  const box = h("select", { class: "field", "aria-label": label, onchange: (e) => onchange(e.target.value), ...attrs }, options.map(([v, t]) => h("option", { value: v }, t)));
  box.value = value;
  return box;
};
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
function remember(key, value) { try { localStorage.setItem(`hubtrack-${key}`, value); } catch { /* storage unavailable */ } }
function recall(key) { try { return localStorage.getItem(`hubtrack-${key}`); } catch { return null; } }

const API = "/api/v1";
let apiToken = "";
try { apiToken = sessionStorage.getItem("hubtrack-token") || ""; } catch { /* storage unavailable */ }
async function api(path, options = {}, asked = false) {
  let response;
  try {
    response = await fetch(API + path, { ...options, headers: { ...(options.headers || {}), ...(apiToken ? { Authorization: `Bearer ${apiToken}` } : {}) } });
  } catch {
    throw new Error("The HubTrack server did not respond. Check that it is still running.");
  }
  if (response.status === 401) { await askToken(asked || !!apiToken); return api(path, options, true); }
  if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error || `Error ${response.status}.`);
  return response;
}
/** Only on servers that require a token. It stays in this tab and is forgotten when the tab closes. */
let asking = null;
function askToken(wrong) {
  asking ||= new Promise((resolve) => {
    const field = h("input", { class: "field", type: "password", autocomplete: "off", "aria-label": "API token" });
    const save = () => { if (!field.value.trim()) return; apiToken = field.value.trim(); try { sessionStorage.setItem("hubtrack-token", apiToken); } catch { /* storage unavailable */ } asking = null; box.close(); resolve(); };
    field.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); });
    const box = modal(h("h2", {}, "This server needs a token"), h("p", {}, wrong ? "That token was not accepted. Check it and try again." : "Ask whoever runs this HubTrack server for the API token."), field, h("div", {}, button("Continue", save, "main")));
    box.addEventListener("cancel", (e) => e.preventDefault());
  });
  return asking;
}
const getJSON = async (path, options) => (await api(path, options)).json();
let toastTimer;
function toast(text) {
  $("#toast").textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("#toast").textContent = ""), 6000);
}
const attempt = (task) => async (...args) => { try { return await task(...args); } catch (error) { toast(error.message); } };
function modal(...content) {
  const dialog = h("dialog", {}, h("div", { class: "stack" }, ...content));
  dialog.addEventListener("close", () => dialog.remove());
  $("#layer").append(dialog);
  dialog.showModal();
  return dialog;
}

/* ------------------------------------------------------------ state */
const S = { project: null, page: "network", nodes: new Map(), up: new Map(), down: new Map(), plan: [], selected: null };
const noFilters = () => ({ text: "", ai: false, aiCategory: "", year: "", levels: new Set(), kind: "", min: 0, cwe: "", community: "", fix: false });
let F = noFilters(), strategy = "hub", share = 2, moreFilters = false;

const vulnFiltered = () => F.levels.size || F.year || F.cwe;
const filtered = () => vulnFiltered() || F.text || F.ai || F.kind || F.min || F.community || F.fix;
const vulnMatch = (v) => (!F.levels.size || F.levels.has(v.level)) && (!F.year || v.published.startsWith(F.year)) && (!F.cwe || v.cwes.includes(F.cwe));
function libMatch(n) {
  const text = F.text.toLowerCase();
  return (!text || n.name.toLowerCase().includes(text) || n.vulns.some((v) => v.aliases.some((a) => a.toLowerCase().includes(text))))
    && (!F.ai || (n.ai && (!F.aiCategory || n.ai === F.aiCategory))) && (!F.kind || (F.kind === "direct") === n.direct)
    && n.dependents >= F.min && (!F.community || String(n.community) === F.community) && (!F.fix || !!n.fix);
}
const inQueue = (n) => n.vulns.length && libMatch(n) && n.vulns.some(vulnMatch);
const matches = (n) => (vulnFiltered() ? inQueue(n) : libMatch(n));
/** Same order as rank() in network.py. */
const byStrategy = (a, b) => b.malicious - a.malicious || b.exploited - a.exploited || b[strategy] - a[strategy] || b.dependents - a.dependents || b.score - a.score || a.name.localeCompare(b.name);
const queue = () => S.project.scan.nodes.filter(inQueue).sort(byStrategy);
const risk = (n) => n.vulns.reduce((sum, v) => sum + RISK[v.level], 0);

/* ------------------------------------------------------------ immunization */
/** Parents that still block the upgrade, minus those the plan already upgrades. */
const blockers = (n, plan = S.plan) => (n.fix ? n.fix.blocked.filter((b) => !(b.own_fix && plan.includes(b.id))) : []);
/** Immunized = planned, nothing blocking the upgrade, and no known vulnerability left after it. */
const immune = (n, plan = S.plan) => plan.includes(n.id) && !blockers(n, plan).length && !(n.fix && n.fix.remaining.length);
function reach(starts, links) {
  const seen = new Set(starts), stack = [...starts];
  while (stack.length) for (const next of links.get(stack.pop()) || []) if (!seen.has(next)) { seen.add(next); stack.push(next); }
  return seen;
}
function health(plan = S.plan) {
  const nodes = S.project.scan.nodes;
  const exposed = reach(nodes.filter((n) => (n.vulns.length || n.removed) && !immune(n, plan)).map((n) => n.id), S.up);
  exposed.delete("root");
  let vulns = 0;
  for (const n of nodes) {
    if (!plan.includes(n.id) || blockers(n, plan).length) vulns += n.vulns.length;
    else if (n.fix) vulns += n.fix.remaining.length;
  }
  return { exposed, vulns, safe: nodes.length ? 1 - exposed.size / nodes.length : 1 };
}
let saveTimer;
const savePlan = (id, ids) => api(`/projects/${id}/plan`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ids }) });
function changePlan(ids) {
  S.plan = ids;
  const id = S.project.id;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(attempt(() => savePlan(id, ids)), 250);
  refresh(false);
}
const toggle = (id) => changePlan(S.plan.includes(id) ? S.plan.filter((i) => i !== id) : [...S.plan, id]);
const planButton = (n, cls = "small") => button(S.plan.includes(n.id) ? "Remove" : "Add to plan", (e) => { e.stopPropagation(); toggle(n.id); }, cls, { "aria-label": `${S.plan.includes(n.id) ? "Remove from plan" : "Add to plan"}: ${n.name} ${n.version}` });

const tags = (n) => [n.malicious && h("span", { class: "tag mal" }, "Malware"), n.exploited && h("span", { class: "tag mal", title: "In CISA's list of known exploited vulnerabilities (KEV)" }, "Exploited"), n.removed && !n.malicious && h("span", { class: "tag mal" }, "Removed from PyPI"), n.ai && h("span", { class: "tag ai", title: AI[n.ai] }, "AI"), n.internal && h("span", { class: "tag", title: "Never looked up on PyPI or OSV" }, "Internal, not checked"), n.dev && h("span", { class: "tag" }, "dev")];
/** The published EPSS score (five decimals) as a percentage, or a dash when there is none. Same as percent() in threat.py. */
const odds = (epss) => (epss === null || epss === undefined ? "-" : `${+(epss * 100).toFixed(3)}%`);
const nextStep = (n) => n.malicious ? "Compromised, remove now" : !n.fix ? "No fix published" : blockers(n).length ? `Blocked by ${blockers(n)[0].name}${blockers(n).length > 1 ? ` and ${blockers(n).length - 1} more` : ""}` : `Upgrade to ${n.fix.version}${n.fix.prerelease ? " (pre-release)" : ""}`;
/** Generated file -> the one people edit. Keep in step with EDIT in plan.py. */
const EDIT = { "package-lock.json": "package.json", "npm-shrinkwrap.json": "package.json", "pubspec.lock": "pubspec.yaml", "Pipfile.lock": "Pipfile", "uv.lock": "pyproject.toml", "poetry.lock": "pyproject.toml", "pdm.lock": "pyproject.toml" };
const where = (n) => [...new Set(n.files.map((path) => {
  const cut = path.lastIndexOf("/") + 1, base = path.slice(cut);
  return EDIT[base] ? path.slice(0, cut) + EDIT[base] : /\.json$/i.test(base) ? `the project that generated ${path}` : path;
}))].join(", ") || "your manifest";
function advice(n) {
  const stuck = blockers(n);
  if (n.malicious) return h("div", { class: "advice bad" }, h("b", {}, "Compromised release. "), "Remove it now and rotate every secret in the environments where it ran: tokens, API keys, SSH and cloud.", n.fix ? ` Then upgrade to ${n.fix.version}, which has no known malware.` : " No clean version to suggest.");
  if (!n.fix) return h("div", { class: "advice bad" }, h("b", {}, "No fixed version published. "), "Replace the library, or mitigate the listed CWE in your code.");
  const extra = [n.fix.remaining.length ? ` Still open: ${n.fix.remaining.join(", ")}.` : "", n.fix.python ? ` This version requires Python ${n.fix.python} and the scan assumed ${S.project.scan.python}.` : "", n.fix.prerelease ? ` ${n.fix.version} is a pre-release: test it before using it in production.` : ""].join("");
  if (stuck.length) return h("div", { class: "advice warn" }, h("b", {}, `To reach ${n.fix.version}, first upgrade what blocks it:`),
    stuck.map((b) => h("div", {}, `${b.name} ${b.version} requires ${b.spec}. `, b.own_fix ? h("button", { class: "link", type: "button", onclick: () => changePlan([...S.plan, b.id]) }, `Adding ${b.name} to the plan resolves it`) : b.unlock ? `Version ${b.unlock} resolves it.` : b.checked || n.ecosystem === "PyPI" ? "No stable version of it accepts the fix yet." : "Check whether it has a newer version.")), extra);
  return h("div", { class: "advice" }, h("b", {}, `Upgrade to ${n.fix.version} (${n.fix.jump}). `), n.direct ? `Change it in ${where(n)}.` : n.fix.blocked.length ? `Transitive, unblocked by ${n.fix.blocked.map((b) => b.name).join(", ")}, already in the plan.` : n.ecosystem === "Pub" ? `Transitive: run dart pub upgrade ${n.name} and check that it reaches this version.` : "Transitive, and every parent accepts this version.", extra);
}

/* ------------------------------------------------------------ icons */
const svgURL = (text) => `data:image/svg+xml;utf8,${encodeURIComponent(text)}`;
/** The project itself: an app core inside a ring that shows how much of the network is protected. */
function coreIcon(safe, size = 128) {
  const r = 43, c = 2 * Math.PI * r, side = "48,18 74,33 74,63 48,78 22,63 22,33";
  return svgURL(`<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 96 96"><defs><linearGradient id="h" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#bd93f9"/><stop offset="1" stop-color="#ff79c6"/></linearGradient></defs><circle cx="48" cy="48" r="46" fill="#21222c"/><circle cx="48" cy="48" r="${r}" fill="none" stroke="#ff5555" stroke-width="5"/><circle cx="48" cy="48" r="${r}" fill="none" stroke="#50fa7b" stroke-width="5" stroke-dasharray="${c * safe} ${c}" transform="rotate(-90 48 48)"/><polygon points="${side}" fill="url(#h)" stroke="url(#h)" stroke-width="6" stroke-linejoin="round"/><rect x="31" y="35" width="34" height="26" rx="4" fill="#282a36"/><path d="M31 42H65" stroke="#6272a4" stroke-width="1.6"/><circle cx="35.6" cy="38.6" r="1.3" fill="#ff5555"/><circle cx="39.8" cy="38.6" r="1.3" fill="#f1fa8c"/><circle cx="44" cy="38.6" r="1.3" fill="#50fa7b"/><path d="M42 47L37.5 51.5L42 56M54 47L58.5 51.5L54 56M50 46L46 57" fill="none" stroke="#f8f8f2" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`);
}

/* ------------------------------------------------------------ left rail: network health plus filters in one place */
function vitals() {
  const now = health(), { summary } = S.project.scan;
  return h("div", { id: "vitals", class: "vitals" }, h("img", { src: coreIcon(now.safe), alt: "" }), h("div", {}, h("b", { class: "big" }, percent(now.safe)), h("div", {}, "of the network protected"), h("div", { class: "muted" }, `${now.exposed.size} of ${libs(summary.libs)} at risk${summary.internal ? `, ${summary.internal} not checked` : ""}`)));
}
function rail() {
  const { scan } = S.project, all = scan.nodes.flatMap((n) => n.vulns), top = Math.max(1, ...Object.values(scan.summary.levels));
  const redo = () => { $("#rail").replaceChildren(...rail()); refresh(true); };
  const set = (key) => (value) => { F[key] = value; redo(); };
  const years = [...new Set(all.map((v) => v.published.slice(0, 4)).filter(Boolean))].sort().reverse();
  const cwes = new Map(); all.forEach((v) => v.cwes.forEach((c) => cwes.set(c, (cwes.get(c) || 0) + 1)));
  const cats = Object.keys(AI).filter((k) => scan.nodes.some((n) => n.ai === k)), extra = moreFilters || F.kind || F.cwe || F.community || F.min || F.fix;
  let wait;
  return [vitals(),
    h("input", { class: "field", type: "search", placeholder: "Find a library or CVE", "aria-label": "Search by library or CVE", value: F.text, oninput: (e) => { clearTimeout(wait); wait = setTimeout(() => { F.text = e.target.value.trim(); refresh(true); }, 220); } }),
    h("div", { class: "facets", role: "group", "aria-label": "Severity" }, LEVELS.filter((l) => scan.summary.levels[l]).map((l) => h("button", { type: "button", class: "facet", "aria-pressed": String(F.levels.has(l)), onclick: () => { F.levels.has(l) ? F.levels.delete(l) : F.levels.add(l); redo(); } }, sev(l), h("span", {}, LEVEL_LABEL[l]), h("span", { class: "meter" }, h("i", { class: l, style: `width:${(scan.summary.levels[l] / top) * 100}%` })), h("b", {}, scan.summary.levels[l])))),
    scan.summary.ai > 0 && h("button", { type: "button", class: "facet ai", "aria-pressed": String(F.ai), onclick: () => { F.ai = !F.ai; F.aiCategory = ""; redo(); } }, h("i", { class: "spark" }), h("span", {}, "AI libraries only"), h("span"), h("b", {}, scan.summary.ai)),
    F.ai && cats.length > 1 && select("AI stack", F.aiCategory, [["", "Entire AI stack"], ...cats.map((k) => [k, AI[k]])], set("aiCategory")),
    years.length > 0 && select("Published", F.year, [["", "Published any year"], ...years.map((y) => [y, `Published in ${y}`])], set("year")),
    extra ? [select("Type", F.kind, [["", "Direct and transitive"], ["direct", "Direct only"], ["transitive", "Transitive only"]], set("kind")),
      select("CWE", F.cwe, [["", "Any weakness"], ...[...cwes].sort((a, b) => b[1] - a[1]).map(([c, n]) => [c, `${c} ${cweName(c)} (${n})`])], set("cwe")),
      select("Community", F.community, [["", "All communities"], ...scan.communities.map((c) => [String(c.id), `${c.id}. ${c.label} (${c.size})`])], set("community")),
      h("label", { class: "inline muted" }, "Minimum dependents", h("input", { class: "field", type: "number", min: 0, max: 9999, value: F.min, onchange: (e) => set("min")(Math.max(0, +e.target.value || 0)) })),
      h("label", { class: "inline muted" }, "Fix available", h("input", { type: "checkbox", checked: F.fix, onchange: (e) => set("fix")(e.target.checked) }))] : h("button", { class: "link", type: "button", onclick: () => { moreFilters = true; redo(); } }, "More filters"),
    (filtered() || moreFilters) && h("button", { class: "link", type: "button", onclick: () => { F = noFilters(); moreFilters = false; redo(); } }, "Clear filters")].flat(Infinity).filter(Boolean);
}
