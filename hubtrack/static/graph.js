"use strict";
/* Dependency network: force-directed by default, nodes sized and colored by network metrics. */
cytoscape.use(cytoscapeDagre);
let cy = null;
const G = { layout: "force", color: "level", size: "hub", scope: "all", root: true };
const COMMUNITY = { dark: ["#bd93f9", "#50fa7b", "#ffb86c", "#8be9fd", "#ff79c6", "#f1fa8c", "#ff5555", "#7f9cff"], light: ["#644ac9", "#14710a", "#a34d14", "#036a96", "#a3144d", "#846e15", "#cb3a2a", "#3d5bd6"] };
const STACK = { llm: "--s1", model: "--s2", serve: "--s3", rag: "--s4" };
const SIZES = { hub: "k_in × k_out", between: "Betweenness", dependents: "Dependents", k_out: "k_out (used by)", k_in: "k_in (uses)" };

function networkPage() {
  const control = (label, key, options, relayout) => h("label", {}, label, select(label, G[key], options, (v) => { G[key] = v; relayout ? drawGraph() : paintGraph(); }));
  return h("div", { class: "network" }, h("section", { class: "canvas", "aria-label": "Dependency network" }, h("div", { id: "net" }), h("div", { class: "legend", id: "legend" }), h("div", { id: "gnote" }), h("div", { class: "hint", id: "ghint", hidden: true }),
    h("div", { class: "tools" }, control("Color", "color", [["level", "Severity"], ["community", "Community"], ["ai", "AI stack"]]), control("Size", "size", Object.entries(SIZES)),
      control("Layout", "layout", [["force", "Force"], ["radial", "Radial"], ["layers", "Hierarchy"]], true), control("Show", "scope", [["all", "Everything"], ["risk", "Risk paths"]], true),
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: G.root, onchange: (e) => { G.root = e.target.checked; drawGraph(); } }), "Project")),
    h("div", { class: "zoom" }, h("button", { type: "button", onclick: () => zoomBy(1.3), "aria-label": "Zoom in" }, "+"), h("button", { type: "button", onclick: () => zoomBy(1 / 1.3), "aria-label": "Zoom out" }, "−"), h("button", { type: "button", onclick: fit }, "Fit"))),
    h("aside", { class: "dock", id: "dock", "aria-label": "Fix first" }));
}
const fit = () => { if (!cy) return; cy.fit(undefined, 64); if (cy.zoom() > 1.4) { cy.zoom(1.4); cy.center(); } };
const zoomBy = (k) => cy && cy.zoom({ level: cy.zoom() * k, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });

function shownNodes() {
  if (G.scope === "all") return new Set(S.project.scan.nodes.map((n) => n.id));
  const shown = reach(S.project.scan.nodes.filter((n) => (vulnFiltered() || filtered() ? inQueue(n) : n.vulns.length || n.removed)).map((n) => n.id), S.up);
  shown.delete("root");
  return shown;
}
function drawGraph() {
  const { scan, name } = S.project, shown = shownNodes(), links = scan.edges.filter(([a, b]) => shown.has(a) && (shown.has(b) || (b === "root" && G.root)));
  const elements = [...shown].map((id) => { const n = S.nodes.get(id); return { data: { id, label: n.name, com: n.community || 0, size: 20, font: 13, color: "#888" } }; });
  if (G.root && shown.size) elements.push({ data: { id: "root", label: name, com: -1, size: 116, font: 22, color: "#888", icon: coreIcon(1) }, classes: "root" });
  links.forEach(([a, b]) => elements.push({ data: { id: `${a}>${b}`, source: a, target: b, com: S.nodes.get(a).community }, classes: b === "root" ? "toroot" : "" }));
  $("#gnote").className = shown.size ? "" : "gempty";
  $("#gnote").replaceChildren(...(shown.size ? [] : [h("h2", {}, scan.summary.vulnerable ? "Nothing matches these filters" : "No known risk paths"), h("p", { class: "muted" }, scan.summary.vulnerable ? "Clear or change the filters above." : "None of the imported libraries has a known vulnerability.")]));
  if (cy) cy.destroy();
  const big = elements.length > 1200, font = '"Lexend", sans-serif';
  cy = cytoscape({
    container: $("#net"), elements, minZoom: 0.03, maxZoom: 4, boxSelectionEnabled: false, hideEdgesOnViewport: big, textureOnViewport: big,
    style: [
      { selector: "node", style: { width: "data(size)", height: "data(size)", "background-color": "data(color)", label: "data(label)", "font-family": font, "font-size": "data(font)", "min-zoomed-font-size": 9, color: css("--ink"), "text-outline-color": css("--deep"), "text-outline-width": 2.5, "text-valign": "bottom", "text-margin-y": 3, "border-width": 0 } },
      { selector: "node.vuln", style: { "min-zoomed-font-size": 6, ...(big ? {} : { "underlay-color": "data(color)", "underlay-opacity": 0.2, "underlay-padding": 7, "underlay-shape": "ellipse" }) } },
      { selector: "node.exposed", style: { "border-width": 2.5, "border-color": css("--high"), "border-opacity": 0.75 } },
      { selector: "node.unchecked", style: { "background-opacity": 0.25, "border-width": 2.5, "border-style": "dashed", "border-color": css("--soft"), "border-opacity": 1 } },
      { selector: "node.immune", style: { "border-width": 4, "border-color": css("--ok"), "border-opacity": 1 } },
      { selector: "node.root", style: { width: 116, height: 116, "background-opacity": 0, "background-image": "data(icon)", "background-fit": "cover", "z-index": 12, "font-size": 24, "font-weight": 600, "min-zoomed-font-size": 6 } },
      { selector: "edge", style: { width: 1.2, "line-color": css("--edge"), "curve-style": G.layout === "layers" ? "bezier" : "haystack", "haystack-radius": 0, opacity: 0.8 } },
      { selector: "edge.risk", style: { "line-color": css("--critical"), opacity: 0.38 } },
      { selector: "edge.toroot", style: { opacity: 0.4 } },
      { selector: ".dim", style: { opacity: 0.1, "text-opacity": 0 } },
      { selector: "edge.dim", style: { opacity: 0.04 } },
      { selector: "edge.lit", style: { width: 2.6, "line-color": css("--accent"), opacity: 1, "curve-style": "straight", "target-arrow-shape": "triangle", "target-arrow-color": css("--accent"), "z-index": 9 } },
      { selector: "node.hit", style: { "font-size": 20, "min-zoomed-font-size": 0, "z-index": 10 } },
      { selector: "node.lit", style: { "min-zoomed-font-size": 4, "z-index": 10 } },
      { selector: "node.pick", style: { "border-width": 4, "border-color": css("--accent"), "border-opacity": 1, "min-zoomed-font-size": 0, "z-index": 11 } },
    ],
    layout: { name: "preset" },
  });
  paintGraph();
  if (G.layout === "force") forceLayout();
  else cy.layout(G.layout === "radial"
    ? { name: "concentric", animate: false, minNodeSpacing: 16, spacingFactor: 1.05, concentric: (n) => (n.id() === "root" ? 1000 : 100 - (S.nodes.get(n.id()).depth ?? 60)), levelWidth: () => 1 }
    : { name: "dagre", rankDir: "LR", nodeSep: 14, rankSep: 130, animate: false }).run();
  fit();
  const hint = $("#ghint");
  cy.on("tap", "node", (e) => { if (e.target.id() !== "root") pick(e.target.id()); });
  cy.on("tap", (e) => { if (e.target === cy) pick(null); });
  cy.on("mouseover", "node", (e) => {
    const n = S.nodes.get(e.target.id()), at = e.target.renderedPosition();
    $("#net").style.cursor = "pointer";
    hint.replaceChildren(...(n ? [h("b", {}, `${n.name} ${n.version}`), h("div", {}, `${count(n.dependents, "dependent")}, k_in ${n.k_in}, k_out ${n.k_out}`), h("div", {}, n.malicious ? "Compromised release" : n.vulns.length ? `${count(n.vulns.length, "vulnerability", "vulnerabilities")}, worst ${n.score || "unrated"}` : "No known vulnerabilities")] : [h("b", {}, name)]));
    hint.hidden = false;
    hint.style.left = `${Math.min(at.x + 16, cy.width() - 240)}px`; hint.style.top = `${Math.min(at.y + 14, cy.height() - 80)}px`;
    if (!S.selected && !big) { const near = e.target.closedNeighborhood(); cy.elements().difference(near).addClass("dim"); near.addClass("lit"); }
  });
  cy.on("mouseout", "node", () => { $("#net").style.cursor = ""; hint.hidden = true; if (!S.selected && !big) { cy.elements().removeClass("dim lit"); paintGraph(); } });
  cy.on("viewport", () => { hint.hidden = true; });
}
/** Force-directed layout (d3-force): links pull, nodes repel, communities stay together, nothing overlaps. */
function forceLayout() {
  const nodes = cy.nodes().map((n) => ({ id: n.id(), r: n.width() / 2, com: n.data("com") })), aspect = Math.min(1.8, Math.max(0.6, cy.width() / cy.height()));
  const links = cy.edges().map((e) => ({ source: e.data("source"), target: e.data("target") }));
  const degree = new Map(); links.forEach((l) => [l.source, l.target].forEach((i) => degree.set(i, (degree.get(i) || 0) + 1)));
  const root = (l) => l.target.id === "root", same = (l) => l.source.com > 0 && l.source.com === l.target.com;
  const many = nodes.length > 500, steps = many ? 170 : 420;
  d3.forceSimulation(nodes).stop()
    .force("link", d3.forceLink(links).id((n) => n.id).distance((l) => l.source.r + l.target.r + (root(l) ? 110 : same(l) ? 24 : 66)).strength((l) => (root(l) ? 0.03 : (same(l) ? 0.9 : 0.25) / Math.min(degree.get(l.source.id), degree.get(l.target.id)))))
    .force("charge", d3.forceManyBody().strength((n) => -(many ? 170 : 200) - n.r * 7).distanceMax(many ? 900 : 1400).theta(0.9))
    .force("collide", d3.forceCollide((n) => n.r + (many ? 7 : 13)).strength(0.9))
    .force("x", d3.forceX(0).strength(0.045 / aspect)).force("y", d3.forceY(0).strength(0.045 * aspect))
    .alphaDecay(1 - Math.pow(0.001, 1 / steps)).tick(steps);
  const at = new Map(nodes.map((n) => [n.id, { x: n.x, y: n.y }]));
  cy.nodes().positions((n) => at.get(n.id()));
}
/** Color, size and state only: planning a fix updates the network without moving it. */
function paintGraph() {
  if (!cy) return;
  const nodes = S.project.scan.nodes, theme = document.documentElement.dataset.theme, max = Math.max(1e-9, ...nodes.map((n) => n[G.size]));
  const { exposed, safe } = health(), path = S.selected && cy.getElementById(S.selected).length ? reach([S.selected], S.up) : null;
  const color = (n) => {
    if (G.color === "community") return n.community && n.community <= 8 ? COMMUNITY[theme][n.community - 1] : css("--clean");
    if (G.color === "ai") return n.ai ? css(STACK[n.ai] || "--unknown") : css("--clean");
    return immune(n) ? css("--ok") : n.removed && !n.vulns.length ? css("--critical") : n.level ? css(`--${n.level}`) : css("--clean");
  };
  cy.batch(() => {
    cy.nodes().forEach((node) => {
      const n = S.nodes.get(node.id());
      if (!n) { node.data("icon", coreIcon(safe)); node.toggleClass("dim", false); node.toggleClass("lit", !!path); return; }
      const size = 16 + 46 * Math.sqrt(n[G.size] / max);
      node.data({ size, color: color(n), font: 13 + Math.round(size / 6) });
      node.toggleClass("vuln", !!n.vulns.length); node.toggleClass("unchecked", !!n.internal); node.toggleClass("hit", !path && !!filtered() && matches(n));
      node.toggleClass("exposed", !n.vulns.length && exposed.has(n.id)); node.toggleClass("immune", immune(n)); node.toggleClass("pick", n.id === S.selected);
      node.toggleClass("lit", !!path && path.has(n.id)); node.toggleClass("dim", path ? !path.has(n.id) : !!filtered() && !matches(n));
    });
    cy.edges().forEach((edge) => {
      const a = edge.source(), b = edge.target(), on = !!path && path.has(a.id()) && path.has(b.id());
      edge.toggleClass("risk", exposed.has(a.id())); edge.toggleClass("lit", on);
      edge.toggleClass("dim", path ? !on : a.hasClass("dim") || b.hasClass("dim"));
    });
  });
  drawLegend(theme);
}
function drawLegend(theme) {
  const { scan } = S.project, dot = (color, text, style = "") => h("span", {}, h("i", { class: "dot", style: `background:${color};${style}` }), text);
  const only = (id) => () => { F.community = F.community === String(id) ? "" : String(id); $("#rail").replaceChildren(...rail()); refresh(true); };
  const rows = G.color === "community" ? [...scan.communities.slice(0, 8).map((c) => h("button", { type: "button", title: "Show only this community", onclick: only(c.id) }, h("i", { class: "dot", style: `background:${COMMUNITY[theme][c.id - 1]}` }), c.label)), dot("var(--clean)", "Other")]
    : G.color === "ai" ? [...Object.keys(STACK).filter((k) => scan.nodes.some((n) => n.ai === k)).map((k) => dot(`var(${STACK[k]})`, AI[k])), dot("var(--clean)", "Not AI")]
      : [...LEVELS.filter((l) => scan.summary.levels[l]).map((l) => dot(`var(--${l})`, LEVEL_LABEL[l])), dot("var(--clean)", "No vulnerabilities")];
  $("#legend").replaceChildren(h("div", {}, rows, dot("transparent", "Exposed", "box-shadow:inset 0 0 0 2px var(--high)"), dot(G.color === "level" ? "var(--ok)" : "transparent", "Immunized", "box-shadow:inset 0 0 0 3px var(--ok)"), scan.summary.internal > 0 && dot("transparent", "Not checked", "border:2px dashed var(--soft)")),
    h("div", { class: "muted num" }, `${count(cy.nodes("[id != 'root']").length, "node")}, ${count(cy.edges().length, "edge")}. Size: ${SIZES[G.size]}.${scan.threshold ? ` Epidemic threshold λc = ${scan.threshold.toFixed(3)}.` : ""}`));
}
function pick(id) {
  S.selected = id && S.nodes.has(id) ? id : null;
  if (cy) { cy.elements().removeClass("dim lit"); paintGraph(); }
  drawDock();
  const node = S.selected && cy && cy.getElementById(S.selected);
  if (node && node.length) { const at = node.renderedPosition(); if (at.x < 60 || at.y < 90 || at.x > cy.width() - 60 || at.y > cy.height() - 90) cy.animate({ center: { eles: node }, duration: 200 }); }
}
function route(id) {
  const from = new Map([[id, null]]), line = [id];
  while (line.length) {
    const at = line.shift();
    if (at === "root") { const path = []; for (let i = "root"; i; i = from.get(i)) path.unshift(i); return path; }
    for (const next of S.up.get(at) || []) if (!from.has(next)) { from.set(next, at); line.push(next); }
  }
  return null;
}
function drawDock() {
  const dock = $("#dock"), n = S.nodes.get(S.selected);
  const keep = dock.dataset.view === (S.selected || "queue") ? dock.querySelector(".body")?.scrollTop || 0 : 0;
  dock.dataset.view = S.selected || "queue";
  dock.replaceChildren(...(n ? detail(n) : fixQueue()));
  dock.querySelector(".body").scrollTop = keep;
}
function fixQueue() {
  const list = queue(), left = list.filter((n) => !S.plan.includes(n.id)), top = left.slice(0, Math.max(1, Math.floor((share / 100) * S.project.scan.summary.libs)));
  const metric = { dependents: (n) => count(n.dependents, "dependent"), hub: (n) => `${n.k_in} × ${n.k_out} = ${n.hub}`, between: (n) => `Betweenness ${n.between.toFixed(4)}`, score: (n) => (n.score ? `CVSS ${n.score}` : "Unrated"), threat: (n) => `EPSS ${odds(n.epss)}, reaches ${1 + n.dependents}` }[strategy];
  return [h("div", { class: "top" }, h("h2", {}, "Fix first"), h("label", { class: "row" }, "Order by", select("Order by", strategy, Object.entries(STRATEGIES).map(([k, v]) => [k, v[0]]), (v) => { strategy = v; drawDock(); }, { style: "flex:1" })),
    h("p", { class: "muted" }, STRATEGIES[strategy][1]),
    h("div", { class: "row" }, h("label", { class: "row nowrap", style: "flex:1" }, "Immunize top", h("input", { type: "range", min: 1, max: 14, step: 1, value: share, style: "flex:1;min-width:60px", "aria-label": "Share of the network to immunize", oninput: (e) => { share = +e.target.value; drawDock(); $("#dock input[type=range]").focus(); } }), h("b", { class: "num" }, `${share}%`)),
      button(top.length ? `Plan ${libs(top.length)}` : "All planned", () => changePlan([...S.plan, ...top.map((n) => n.id)]), "main", { id: "immunize", disabled: !top.length }))),
  h("div", { class: "body" }, list.length ? h("ol", {}, list.map((n, i) => h("li", { class: `item l-${n.level} ${S.plan.includes(n.id) ? "planned" : ""}`, onclick: () => pick(n.id) }, h("span", { class: "n num" }, i + 1), h("div", { class: "t" }, h("button", { class: "link", type: "button" }, h("b", {}, n.name), ` ${n.version}`), tags(n), h("div", { class: "s" }, `${metric(n)}. ${nextStep(n)}`)), planButton(n))))
    : h("p", { class: "muted", style: "padding:16px" }, S.project.scan.summary.vulnerable ? "No vulnerable library matches these filters." : "No known vulnerabilities in this project."))];
}
function detail(n) {
  const path = route(n.id), list = n.vulns.filter(vulnMatch), hidden = n.vulns.length - list.length, stat = (k, v, title) => h("div", { title }, h("dt", {}, k), h("dd", {}, v));
  return [h("div", { class: "top" }, h("button", { class: "link", type: "button", onclick: () => pick(null) }, "Back to the queue")), h("div", { class: "body" }, h("div", { class: "detail" },
    h("div", {}, h("h2", {}, n.name, tags(n)), h("p", { class: "muted" }, `${n.version}${n.exact ? "" : " (estimated)"}, ${n.direct ? "direct" : "transitive"}, ${n.ecosystem}${n.ai ? `, ${AI[n.ai]}` : ""}`)),
    n.removed && !n.malicious && h("div", { class: "advice bad" }, h("b", {}, "This version was removed from PyPI. "), "Find out why before using it. If it was compromised, rotate the secrets of the environments where it ran and change versions."),
    n.vulns.length ? advice(n) : !n.removed && h("div", { class: "advice" }, n.internal ? "Internal package. It was not looked up, so nothing is known about its vulnerabilities." : health().exposed.has(n.id) ? "Not vulnerable itself, but it depends on a library at risk." : "No known vulnerabilities here or below it."),
    n.vulns.length > 0 && planButton(n, S.plan.includes(n.id) ? "" : "main"),
    S.plan.includes(n.id) && !immune(n) && h("p", { class: "muted" }, `Planned, but still a risk source: ${blockers(n).length ? "something still blocks the upgrade." : "a vulnerability remains after the upgrade."}`),
    h("dl", {}, stat("Dependents", n.dependents, "Libraries that use this one, directly or not"), stat("k_out", n.k_out, "Libraries that use this one directly"), stat("k_in", n.k_in, "Direct dependencies it uses"), stat("k_in × k_out", n.hub), stat("Betweenness", n.between.toFixed(4)), stat("Community", n.community || "none"), stat("Risk score", risk(n)), stat("Worst CVSS", n.score || "-"), stat("Highest EPSS", odds(n.epss), "Chance of being exploited in the next 30 days")),
    path && path.length > 2 && h("p", {}, h("b", {}, "Shortest path: "), path.map((i) => (i === "root" ? "project" : S.nodes.get(i).name)).join(" › ")),
    n.vulns.length > 0 && h("div", {}, h("h3", { style: "margin-bottom:8px" }, count(list.length, "vulnerability", "vulnerabilities")), h("ul", { class: "vulns" }, list.map((v) => h("li", {}, sev(v.level), h("div", {}, h("a", { href: `https://osv.dev/vulnerability/${encodeURIComponent(v.osv)}`, target: "_blank", rel: "noreferrer" }, v.id), ` ${v.malicious ? "Malware" : LEVEL_LABEL[v.level]}${v.score && !v.malicious ? ` ${v.score}` : ""}${v.kev ? ", known to be exploited" : ""}`, h("p", {}, v.summary || "No summary in the record."), h("p", { class: "muted" }, [v.published && `Published ${day(`${v.published}T12:00:00`)}`, v.epss != null && `EPSS ${odds(v.epss)}`, ...v.cwes.map((c) => `${c} ${cweName(c)}`.trim())].filter(Boolean).join(", ")))))), hidden > 0 && h("p", { class: "muted" }, `${hidden} hidden by the filters.`))))];
}
