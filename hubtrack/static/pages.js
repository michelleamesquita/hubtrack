"use strict";
const PAGES = { network: "Network", libraries: "Libraries", findings: "Findings", plan: "Plan", insights: "Insights" };
const table = { libraries: { sort: ["hub", -1], page: 0 }, findings: { sort: ["score", -1], page: 0 } };
const PER_PAGE = 100;
const go = (page) => { location.hash = `#/${S.project.id}/${page}`; };

/* ------------------------------------------------------------ frame */
function topbar() {
  const dark = document.documentElement.dataset.theme === "dark";
  const theme = h("button", { type: "button", class: "quiet", onclick: () => { document.documentElement.dataset.theme = dark ? "light" : "dark"; remember("theme", dark ? "light" : "dark"); topbar(); if (cy) drawGraph(); } }, dark ? "Light" : "Dark");
  const { project } = S;
  $("#top").replaceChildren(h("a", { class: "brand", href: "#/", "aria-label": "HubTrack, all projects" }, h("img", { src: "/static/bat.svg", alt: "" }), h("span", {}, "HubTrack")),
    ...(project ? [h("div", { class: "where", title: project.source ? `${project.source.server}/${project.source.path}` : null }, h("b", {}, project.name), h("span", {}, `${libs(project.scan.summary.libs)}, ${day(project.scan.created)}`)),
      h("nav", { "aria-label": "Project" }, Object.entries(PAGES).map(([key, label]) => h("a", { href: `#/${project.id}/${key}`, "aria-current": S.page === key ? "page" : null }, label, key === "plan" && S.plan.length ? h("i", { class: "num" }, S.plan.length) : ""))),
      h("div", { class: "end" }, project.scan.warnings.length > 0 && h("button", { type: "button", class: "quiet", onclick: notes }, count(project.scan.warnings.length, "note")), h("button", { type: "button", class: "quiet", onclick: attempt(async () => follow(await getJSON(`/projects/${project.id}/rescan`, { method: "POST" }))) }, "Rescan"), theme)] : [h("div", { class: "end" }, h("a", { class: "quiet", href: "/docs" }, "API docs"), theme)]));
}
function render() {
  if (cy) { cy.destroy(); cy = null; }
  document.title = `${S.project.name} - HubTrack`;
  topbar(); alerts();
  const faceted = ["network", "libraries", "findings"].includes(S.page);
  $("#rail").hidden = !faceted;
  $("#rail").replaceChildren(...(faceted ? rail() : []));
  $("#page").replaceChildren({ network: networkPage, libraries: () => tablePage("libraries"), findings: () => tablePage("findings"), plan: planPage, insights: insightsPage }[S.page]());
  $("#page").scrollTop = 0;
  refresh(true);
}
/** Redraws whatever depends on filters and plan. `layout` rebuilds the graph when it shows risk paths. */
function refresh(layout) {
  topbar(); planbar();
  if ($("#vitals")) $("#vitals").replaceWith(vitals());
  if (S.page === "network") {
    if (layout && S.selected && filtered() && !matches(S.nodes.get(S.selected))) S.selected = null;
    if (!cy || (layout && G.scope === "risk")) drawGraph(); else { cy.elements().removeClass("dim lit"); paintGraph(); }
    drawDock();
  }
  if ($("#rows")) { if (layout) table[S.page].page = 0; drawTable(); }
  if (!layout && S.page === "plan") $("#page").replaceChildren(planPage());
}
function planbar() {
  const now = health(), start = health([]), had = !!$("#planbar").firstChild;
  $("#planbar").replaceChildren(...(S.plan.length && S.page !== "plan" ? [h("span", {}, h("b", {}, libs(S.plan.length)), " to immunize"), h("span", {}, "Protected ", h("b", {}, `${percent(start.safe)} → ${percent(now.safe)}`)), h("span", {}, "Vulnerabilities ", h("b", {}, `${start.vulns} → ${now.vulns}`)), h("button", { type: "button", class: "quiet", onclick: () => changePlan([]) }, "Clear"), button("Review plan", () => go("plan"), "main small")] : []));
  if (cy && had !== !!$("#planbar").firstChild) setTimeout(() => { if (cy) cy.resize(); }, 0);
}
function alerts() {
  if (!S.project) { $("#alerts").replaceChildren(); return; }
  const { nodes } = S.project.scan, show = (n) => h("button", { type: "button", onclick: () => { S.selected = n.id; if (S.page === "network") pick(n.id); else go("network"); } }, "What to do"), names = (list) => `${list.slice(0, 4).map((n) => `${n.name} ${n.version}`).join(", ")}${list.length > 4 ? ` and ${list.length - 4} more` : ""}`;
  const bad = nodes.filter((n) => n.malicious), gone = nodes.filter((n) => n.removed && !n.malicious), hot = nodes.filter((n) => n.exploited && !n.malicious);
  $("#alerts").replaceChildren(...[bad.length > 0 && h("div", {}, h("b", {}, `Compromised release: ${names(bad)}.`), " Handle this before any other fix.", show(bad[0])), hot.length > 0 && h("div", {}, h("b", {}, `Known to be exploited: ${names(hot)}.`), " Fix it before the rest of the queue.", show(hot[0])), gone.length > 0 && h("div", { class: "gone" }, h("b", {}, `Removed from PyPI: ${names(gone)}.`), " It may have been compromised, even with no OSV record.", show(gone[0]))].filter(Boolean));
}
function notes() {
  const { source } = S.project;
  const box = modal(h("h2", {}, "Scan notes"), h("ul", { class: "notes" }, S.project.scan.warnings.map((w) => h("li", {}, w))), h("p", { class: "muted" }, `Files read: ${S.project.scan.manifests.map((m) => m.file).join(", ")}.`), source && h("p", { class: "muted" }, `Imported from ${source.server}/${source.path}${source.ref ? ` at ${source.ref}` : ""}.`), h("div", {}, button("Close", () => box.close())));
}

/* ------------------------------------------------------------ tables */
const COLUMNS = {
  libraries: [["name", "Library"], ["dependents", "Dependents", 1, 1], ["k_in", "k_in", 1], ["k_out", "k_out", 1], ["hub", "k_in × k_out", 1], ["between", "Betweenness", 1], ["risk", "Risk score", 1], ["count", "Vulnerabilities", 1, 1], ["target", "Fix version"], [null, ""]],
  findings: [["id", "Vulnerability"], ["lib", "Library"], ["level", "Severity", 1, 1], ["score", "CVSS", 1], ["epss", "EPSS", 1], ["cwe", "Weakness"], ["published", "Published", 1, 1], ["fixed", "Fixed in"], ["dependents", "Dependents", 1]],
};
const VALUE = { risk, count: (n) => n.vulns.length, target: (n) => (n.fix ? n.fix.version : "") };
function tablePage(kind) { return h("div", { class: "pad" }, h("section", { class: "panel", id: "rows", "data-kind": kind })); }
function drawTable() {
  const kind = $("#rows").dataset.kind, state = table[kind], [key, dir] = state.sort, columns = COLUMNS[kind], list = S.project.scan.nodes.filter(matches);
  const rows = kind === "libraries" ? list.map((n) => ({ n, get: (k) => (VALUE[k] ? VALUE[k](n) : n[k]) }))
    : list.flatMap((n) => n.vulns.filter(vulnMatch).map((v) => ({ n, v, get: (k) => ({ id: v.id, lib: n.name, level: -LEVELS.indexOf(v.level), score: v.score || 0, epss: v.epss ?? -1, cwe: v.cwes[0] || "", published: v.published, fixed: v.fixed || "", dependents: n.dependents })[k] })));
  rows.sort((a, b) => { const x = a.get(key), y = b.get(key); return (typeof x === "number" ? x - y : String(x).localeCompare(String(y), "en", { numeric: true })) * dir || b.n.dependents - a.n.dependents || a.n.name.localeCompare(b.n.name); });
  const pages = Math.max(1, Math.ceil(rows.length / PER_PAGE)); state.page = Math.min(state.page, pages - 1);
  const most = Math.max(1, ...S.project.scan.nodes.map((n) => n.dependents));
  const open = (n) => h("button", { class: "link", type: "button", onclick: () => { S.selected = n.id; go("network"); } }, n.name);
  const line = kind === "libraries" ? ({ n }) => h("tr", { class: S.plan.includes(n.id) ? "planned" : "" }, h("td", { class: "name" }, open(n), tags(n), h("div", { class: "muted", title: n.exact ? null : "Estimated: there is no lockfile" }, `${n.version}${n.exact ? "" : " est."}, ${n.direct ? "direct" : "transitive"}`)), h("td", {}, h("div", { class: "reach" }, h("b", { class: "num" }, n.dependents), h("span", {}, h("i", { style: `width:${(n.dependents / most) * 100}%` })))), [n.k_in, n.k_out, n.hub, n.between.toFixed(4), risk(n)].map((v) => h("td", { class: "r" }, v)), h("td", {}, severityBar(n.vulns)), h("td", {}, n.vulns.length ? (n.fix ? [n.fix.version, n.fix.prerelease && h("span", { class: "tag", title: "Test it before using it in production" }, "pre-release")] : h("span", { class: "muted" }, "None")) : ""), h("td", { class: "r" }, n.vulns.length > 0 && planButton(n)))
    : ({ n, v }) => h("tr", {}, h("td", { style: "white-space:nowrap" }, h("a", { href: `https://osv.dev/vulnerability/${encodeURIComponent(v.osv)}`, target: "_blank", rel: "noreferrer", title: v.summary }, v.id)), h("td", { class: "name" }, open(n), ` ${n.version}`, tags(n)), h("td", { style: "white-space:nowrap" }, sev(v.level), ` ${v.malicious ? "Malware" : LEVEL_LABEL[v.level]}`, v.kev && h("span", { class: "tag mal", title: "In CISA's list of known exploited vulnerabilities (KEV)" }, "Exploited")), h("td", { class: "r" }, v.score || "-"), h("td", { class: "r" }, odds(v.epss)), h("td", {}, v.cwes.slice(0, 2).map((c) => `${c} ${cweName(c)}`.trim()).join(", ")), h("td", { style: "white-space:nowrap" }, v.published && day(`${v.published}T12:00:00`)), h("td", {}, v.fixed || h("span", { class: "muted" }, "None")), h("td", { class: "r" }, n.dependents));
  const step = (d) => { state.page += d; drawTable(); $("#page").scrollTop = 0; };
  $("#rows").replaceChildren(rows.length ? h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, columns.map(([k, label, num, left]) => h("th", { class: num && !left ? "r" : null }, k && h("button", { type: "button", "aria-sort": key === k ? (dir > 0 ? "ascending" : "descending") : null, onclick: () => { state.sort = [k, key === k ? -dir : num ? -1 : 1]; state.page = 0; drawTable(); } }, label))))), h("tbody", {}, rows.slice(state.page * PER_PAGE, (state.page + 1) * PER_PAGE).map(line)))) : h("p", { class: "in" }, "Nothing matches these filters."),
    h("div", { class: "pager" }, h("span", {}, count(rows.length, kind === "libraries" ? "library" : "vulnerability", kind === "libraries" ? "libraries" : "vulnerabilities")), h("span", { class: "spacer" }), pages > 1 && [button("Previous", () => step(-1), "small", { disabled: !state.page }), `Page ${state.page + 1} of ${pages}`, button("Next", () => step(1), "small", { disabled: state.page === pages - 1 })]));
}

/* ------------------------------------------------------------ plan: an ordered path, each step showing the protection reached */
function planPage() {
  const nodes = S.plan.map((i) => S.nodes.get(i)), now = health(), start = health([]), { manifests } = S.project.scan;
  if (!nodes.length) return h("div", { class: "pad narrow empty" }, h("img", { src: "/static/bat.svg", alt: "", width: 120 }), h("h1", {}, "Nothing to immunize yet"), h("p", { class: "muted" }, "Pick libraries in the network, or take the top of the queue."), h("div", { class: "row" }, button("Open the network", () => go("network"), "main")));
  const move = (i, d) => { const ids = [...S.plan]; [ids[i], ids[i + d]] = [ids[i + d], ids[i]]; changePlan(ids); };
  const get = (kind) => attempt(async () => {
    clearTimeout(saveTimer); await savePlan(S.project.id, S.plan);
    const response = await api(`/projects/${S.project.id}/export/${kind}`), link = h("a", { href: URL.createObjectURL(await response.blob()), download: /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition"))[1] });
    link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 5000);
  });
  const sorted = () => { const order = S.project.scan.nodes.filter((n) => n.vulns.length).sort(byStrategy).map((n) => n.id); changePlan([...S.plan].sort((a, b) => order.indexOf(a) - order.indexOf(b))); };
  return h("div", { class: "pad narrow" }, h("div", { class: "hero" }, h("img", { src: coreIcon(now.safe), alt: "", width: 112 }), h("div", {}, h("h1", {}, `${percent(start.safe)} → ${percent(now.safe)} protected`), h("p", { class: "muted" }, `${start.vulns} vulnerabilities become ${now.vulns}. New versions can bring new dependencies, so import the project again after applying the plan.`),
    h("div", { class: "row" }, button("Download plan (.md)", get("plan.md"), "main"), manifests.some((m) => m.kind === "requirements") && button("Download patched requirements", get("requirements")), nodes.some((n) => n.ecosystem === "npm" && !n.direct) && button("Download npm overrides", get("overrides"))))),
    h("div", { class: "row" }, h("h2", { class: "grow" }, count(nodes.length, "step")), button(`Sort by ${STRATEGIES[strategy][0].toLowerCase().split(" (")[0]}`, sorted, "small"), button("Clear plan", () => changePlan([]), "small danger")),
    h("ol", { class: "steps" }, nodes.map((n, i) => h("li", {}, h("div", { class: "mark" }, h("b", { class: "num" }, i + 1), h("span", { class: "num", title: "Network protected after this step" }, percent(health(S.plan.slice(0, i + 1)).safe))),
      h("div", { class: "card" }, h("div", { class: "row" }, h("h3", { class: "grow" }, n.name, h("span", { class: "ver" }, ` ${n.version}${n.fix ? ` → ${n.fix.version}` : ""}`), tags(n)), h("div", { style: "width:170px" }, severityBar(n.vulns))), advice(n),
        h("div", { class: "row end" }, button("Move up", () => move(i, -1), "small", { disabled: !i, "aria-label": `Move ${n.name} up` }), button("Move down", () => move(i, 1), "small", { disabled: i === nodes.length - 1, "aria-label": `Move ${n.name} down` }), button("Remove", () => toggle(n.id), "small", { "aria-label": `Remove ${n.name}` })))))));
}

/* ------------------------------------------------------------ insights */
function insightsPage() {
  const { scan, previous } = S.project, s = scan.summary, all = scan.nodes.flatMap((n) => n.vulns), diff = previous ? s.vulns - previous.vulns : 0;
  const tally = (key) => { const map = new Map(); all.forEach((v) => key(v).forEach((k) => map.set(k, (map.get(k) || 0) + 1))); return [...map]; }, jump = (set) => () => { F = noFilters(); set(); go("findings"); };
  const total = scan.nodes.reduce((sum, n) => sum + risk(n), 0);
  if (!all.length) return h("div", { class: "pad narrow empty" }, h("h1", {}, "No known vulnerabilities"), h("p", { class: "muted" }, "There is nothing to analyze in the imported libraries."));
  return h("div", { class: "pad wide" }, h("p", { class: "sum" }, h("b", {}, count(s.vulns, "vulnerability", "vulnerabilities")), ` in ${s.vulnerable} of ${libs(s.libs)}, `, h("b", {}, `${s.ai_vulnerable} of ${s.ai}`), " AI libraries affected, risk score ", h("b", { title: "Critical 10, High 5, Medium 3, Low 1, Unrated 5" }, total.toLocaleString("en-US")), diff ? `. ${Math.abs(diff)} ${diff < 0 ? "fewer" : "more"} than the last scan.` : "."),
    strategySection(), communitySection(),
    h("div", { class: "two" }, h("section", {}, h("h2", {}, "When they were published"), h("div", { class: "panel in" }, bars(tally((v) => [v.published.slice(0, 4) || "Unknown"]).sort((a, b) => b[0].localeCompare(a[0])).slice(0, 8).map(([y, n]) => [y, n, "var(--s1)", null, jump(() => { F.year = y; })])))),
      h("section", {}, h("h2", {}, "Most common weaknesses"), h("div", { class: "panel in" }, bars(tally((v) => v.cwes).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([c, n]) => [cweName(c) || c, n, "var(--s4)", c, jump(() => { F.cwe = c; })]), "wide")))));
}
function strategySection() {
  const body = h("div", { class: "in form" }, "Simulating…"); let blocks = true, versus = "dependents";
  const load = async () => {
    try { draw(await getJSON(`/projects/${S.project.id}/strategies?blocks=${blocks ? 1 : 0}`)); }
    catch (error) { body.replaceChildren(h("p", {}, error.message)); }
  };
  const draw = (data) => {
    const best = [...data.curves].sort((a, b) => a.area - b.area), tie = best[1].area - best[0].area < 0.01, letter = { hub: "A", random: "B", combined: "C", acquaintance: "D" };
    const name = (c) => (c.paper ? `${letter[c.key]}. ${c.label}` : c.label), rows = [...data.curves].sort((a, b) => b.paper - a.paper || (a.paper ? letter[a.key].localeCompare(letter[b.key]) : 0));
    const lines = rows.filter((c) => c.paper || c.key === versus), mode = (value, label) => button(label, () => { blocks = value; load(); }, "small", { "aria-pressed": String(blocks === value) });
    body.replaceChildren(h("h3", {}, tie ? `In this project, "${best[0].label}" and "${best[1].label}" are practically tied` : `In this project, "${best[0].label}" lowers risk soonest`),
      h("div", { class: "row" }, h("span", { class: "muted" }, "A fixed library"), mode(true, "leaves the network (as in the paper)"), mode(false, "stops being a source"), h("label", { class: "row nowrap", style: "display:flex;margin-left:auto" }, "Compare with", select("Compare with", versus, data.curves.filter((c) => !c.paper).map((c) => [c.key, c.label]), (v) => { versus = v; draw(data); }))),
      h("div", { class: "keys" }, lines.map((c) => h("span", {}, h("i", { style: `background:var(${SERIES[c.key]})` }), name(c)))), strategyChart({ ...data, curves: lines }),
      h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Remaining risk"), data.x.map((x) => h("th", { class: "r" }, x)), h("th", { class: "r", title: "Area under the curve: lower is better" }, "Average"))), h("tbody", {}, rows.map((c) => h("tr", {}, h("td", {}, name(c)), c.values.map((v) => h("td", { class: "r" }, `${Math.round(v * 100)}%`)), h("td", { class: "r" }, h("b", {}, `${Math.round(c.area * 100)}%`))))))),
      h("p", { class: "muted", style: "max-width:90ch" }, `A to D are the paper's strategies. SIS simulation with ${data.runs} replicas and ${data.steps} steps, γ = ${data.gamma}, β = ${data.beta.toFixed(3)}${data.threshold ? `, epidemic threshold λc = ${data.threshold.toFixed(3)}` : ""}. Risk is steady-state prevalence relative to fixing nothing. Two things differ from the paper: only vulnerable libraries can be fixed, and an unfixed one is a permanent source, because on an almost acyclic project network pure SIS always dies out. So these percentages are not comparable with the paper's.`));
  };
  load();
  return h("section", {}, h("h2", {}, "Which order works best here"), h("p", { class: "muted lead" }, "Each line fixes the libraries in a different order. The sooner it drops, the better that order suits this project."), h("div", { class: "panel" }, body));
}
function communitySection() {
  const { cwe, communities } = S.project.scan, max = Math.max(1, ...cwe.rows.flatMap((r) => r.values)), show = (community, code) => { F = noFilters(); F.community = community; F.cwe = code; go("network"); };
  const cell = (v, title, onclick) => { const a = v / max; return v ? h(onclick ? "button" : "span", { type: onclick ? "button" : null, class: "num", title, style: `background:color-mix(in srgb, var(--s1) ${Math.round(18 + a * 82)}%, var(--panel));color:${a > 0.45 ? "var(--on)" : "var(--ink)"}`, onclick }, v) : h("span", { class: "z" }, "0"); };
  return h("section", {}, h("h2", {}, "Where each weakness concentrates"), h("p", { class: "muted lead" }, "Communities are groups of libraries that depend heavily on each other. When one of them cannot be upgraded, the dominant weakness shows what to mitigate in your code. Select a number to see it in the network."),
    h("div", { class: "panel" }, cwe.columns.length ? h("div", { class: "scroll in" }, h("table", { class: "heat" }, h("thead", {}, h("tr", {}, h("th", {}, "Community"), cwe.columns.map((c) => h("th", {}, h("b", {}, c), cweName(c))))), h("tbody", {}, cwe.rows.map((r) => {
      const c = communities.find((x) => x.id === r.community);
      return h("tr", {}, h("th", {}, c ? h("button", { class: "link", type: "button", onclick: () => show(String(c.id), "") }, h("b", {}, `${c.id}. ${c.label}`)) : h("b", {}, "No community"), h("div", { class: "muted" }, c ? `${libs(c.size)}, ${c.vulnerable} vulnerable` : "Not linked to other libraries")), r.values.map((v, i) => h("td", { class: "c" }, cell(v, `${cwe.columns[i]} ${cweName(cwe.columns[i])}: ${v}`, c && v ? () => show(String(c.id), cwe.columns[i]) : null))));
    })))) : h("p", { class: "in" }, "No vulnerability with a CWE in this project.")));
}

/* ------------------------------------------------------------ projects and import */
const WANTED = /(^|\/)(uv\.lock|poetry\.lock|pdm\.lock|Pipfile(\.lock)?|pyproject\.toml|setup\.(cfg|py)|package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|pom\.xml|build\.gradle(\.kts)?|go\.mod|Cargo\.lock|pubspec\.(lock|yaml)|[^/]*requirements[^/]*\.(txt|in)|[^/]*(bom|cdx|cyclonedx)[^/]*\.json)$/i;
const SKIP = /(^|\/)(node_modules|\.git|\.venv|venv|env|site-packages|__pycache__|dist|build|\.tox|vendor|_vendor|fixtures|testdata)\//;
/** GitHub or GitLab, in the cloud or self-hosted. The token is sent once and never saved. */
function repositoryForm(settings, name, python) {
  let hosted = settings.servers.length > 0 || recall("hosted") === "1";
  const box = h("div", { class: "form" });
  const last = settings.servers[0] || { provider: recall("provider") || "gitlab", server: recall("server") || "" };
  const provider = select("Server type", last.provider, [["gitlab", "GitLab"], ["github", "GitHub Enterprise"]], (v) => { const known = settings.servers.find((s) => s.provider === v); if (known) server.value = known.server; draw(); }, { id: "provider" });
  const server = h("input", { class: "field", id: "server", placeholder: "https://gitlab.company.com", inputmode: "url", value: last.server, onchange: () => draw() });
  const repository = h("input", { class: "field", id: "repo", inputmode: "url" }), ref = h("input", { class: "field", id: "ref", placeholder: "Default branch" });
  const token = h("input", { class: "field", id: "token", type: "password", autocomplete: "off", placeholder: "Only for private repositories" });
  const run = attempt(async () => {
    if (!repository.value.trim()) throw new Error("Enter the repository address.");
    if (hosted && !server.value.trim()) throw new Error("Enter the server address.");
    const body = { repository: repository.value, ref: ref.value, token: token.value, name: name.value, python: python.value, ...(hosted ? { provider: provider.value, server: server.value } : {}) };
    if (hosted) { remember("provider", provider.value); remember("server", server.value); }
    const started = await getJSON("/projects/repository", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    token.value = "";
    await follow(started);
  });
  const draw = () => {
    const mode = (value, label) => button(label, () => { hosted = value; remember("hosted", value ? "1" : ""); draw(); }, "small", { "aria-pressed": String(hosted === value) });
    const ready = hosted ? settings.servers.some((s) => s.token && s.provider === provider.value && s.server === server.value.trim().replace(/\/+$/, "")) : settings.cloud_tokens.github || settings.cloud_tokens.gitlab;
    repository.placeholder = hosted ? (provider.value === "gitlab" ? "group/project" : "owner/repo") : "https://github.com/owner/repo or https://gitlab.com/group/project";
    box.replaceChildren(h("div", { class: "row" }, h("h2", { class: "grow" }, "From a repository"), h("div", { class: "row", role: "group", "aria-label": "Where the repository is" }, mode(false, "Cloud"), mode(true, "Self-hosted"))),
      ...(hosted ? [h("div", { class: "pair" }, h("label", {}, "Server type", provider), h("label", {}, "Server address", server))] : []), h("label", {}, "Repository", repository),
      h("div", { class: "pair" }, h("label", {}, "Branch or tag", ref), h("label", {}, "Access token", token)),
      h("p", { class: "muted small" }, ready ? "A token is already configured on this server, so you can leave the field empty." : "The token is used for this download and never saved. It needs read access: Contents on GitHub, read_api on GitLab."), h("div", {}, button("Import repository", run, "main")));
  };
  draw();
  return box;
}
function internalForm(settings) {
  const field = h("textarea", { class: "field", id: "internal", rows: 3, placeholder: "acme-*, @acme/*, com.acme:*", spellcheck: "false" });
  field.value = settings.internal.join("\n");
  const save = attempt(async () => { const saved = await getJSON("/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ internal: field.value.split(/[\s,;]+/).filter(Boolean) }) }); field.value = saved.internal.join("\n"); toast("Internal packages saved. They apply from the next scan."); });
  const total = settings.internal.length + settings.internal_from_environment.length;
  return h("details", {}, h("summary", {}, `Internal packages${total ? ` (${total})` : ""}`), h("div", { class: "form" }, h("p", { class: "muted small" }, "Library names and versions are sent to PyPI, npm and OSV. Your code never is. Names listed here are not sent either; use * as a wildcard."), field, settings.internal_from_environment.length > 0 && h("p", { class: "muted small" }, `Also from the environment: ${settings.internal_from_environment.join(", ")}`), h("div", {}, button("Save internal packages", save, "small"))));
}
async function home() {
  if (cy) { cy.destroy(); cy = null; }
  S.project = null; document.title = "HubTrack"; topbar(); alerts(); $("#planbar").replaceChildren(); $("#rail").hidden = true; $("#page").scrollTop = 0;
  const [info, settings] = await Promise.all([getJSON("/projects"), getJSON("/settings")]);
  const python = select("Python version", settings.pythons.includes(settings.python) ? settings.python : "3.12", settings.pythons.map((v) => [v, v]), () => {}, { id: "py" }), name = h("input", { class: "field", id: "pname", placeholder: "Optional", maxlength: 80 });
  const post = async (fill) => { const form = new FormData(); form.append("name", name.value); form.append("python", python.value); fill(form); await follow(await getJSON("/projects", { method: "POST", body: form })); };
  const send = attempt(async (files) => {
    const useful = files.filter(({ path, file }) => /\.zip$/i.test(path) || (!SKIP.test(path) && (WANTED.test(path) || (files.length === 1 && /\.(json|txt)$/i.test(file.name)))));
    if (!useful.length) throw new Error("No dependency manifest there. HubTrack looks for requirements.txt, pyproject.toml, lockfiles, an SBOM or a .zip.");
    const loose = files.length === 1 && /\.txt$/i.test(useful[0].path) && !WANTED.test(useful[0].path);
    await post((form) => useful.forEach(({ path, file }) => form.append("files", file, loose ? "requirements.txt" : path)));
  });
  const chosen = (e) => { const list = [...e.target.files].map((file) => ({ path: file.webkitRelativePath || file.name, file })); e.target.value = ""; if (list.length) send(list); };
  const pickFile = h("input", { type: "file", multiple: true, hidden: true, onchange: chosen }), pickFolder = h("input", { type: "file", webkitdirectory: true, hidden: true, onchange: chosen });
  const drop = h("div", { class: "drop", ondragover: (e) => { e.preventDefault(); drop.classList.add("over"); }, ondragleave: () => drop.classList.remove("over"), ondrop: attempt(async (e) => { e.preventDefault(); drop.classList.remove("over"); send(await dropped(e.dataTransfer)); }) },
    h("img", { src: "/static/bat.svg", alt: "", width: 150 }), h("h2", {}, "Drop a project here"), h("p", { class: "muted" }, "Folder, .zip, requirements.txt, pyproject.toml, lockfile (uv, Poetry, PDM, Pipenv, npm, pub) or CycloneDX SBOM"), h("div", { class: "row" }, button("Choose folder", () => pickFolder.click(), "main"), button("Choose files", () => pickFile.click())), pickFile, pickFolder);
  $("#page").replaceChildren(h("div", { class: "pad wide" }, h("div", { class: "intro" }, h("h1", {}, "Find what spreads. Immunize it first."), h("p", { class: "muted" }, "HubTrack maps how risk travels through your dependencies and ranks which library to fix first.")),
    h("div", { class: "import" }, drop, h("div", { class: "panel in form" }, repositoryForm(settings, name, python), h("details", {}, h("summary", {}, "Import options"), h("div", { class: "form" }, h("label", {}, "Project name", name), h("label", {}, "Python version, used when there is no lockfile", python))), internalForm(settings),
      h("button", { class: "link", type: "button", onclick: attempt(async () => follow(await getJSON("/projects/sample", { method: "POST" }))) }, "Open the sample project"))),
    info.projects.length > 0 && h("section", {}, h("h2", {}, "Your projects"), h("ul", { class: "tiles", id: "projects" }, info.projects.map((p) => {
      const s = p.summary, safe = s.libs ? 1 - s.exposed / s.libs : 1;
      return h("li", {}, h("a", { href: `#/${p.id}/network` }, h("img", { src: coreIcon(safe), alt: "", width: 76 }), h("div", {}, h("b", {}, p.name), h("span", {}, `${percent(safe)} protected`), h("span", { class: "muted" }, `${s.vulnerable} of ${s.libs} vulnerable, ${day(p.created * 1000)}`), h("span", { class: "chips" }, s.malicious > 0 && h("span", { class: "tag mal" }, "Malware"), s.exploited > 0 && h("span", { class: "tag mal" }, "Exploited"), LEVELS.slice(0, 4).filter((l) => s.levels[l]).map((l) => h("span", {}, sev(l), s.levels[l]))))), h("button", { type: "button", class: "quiet", onclick: () => removeProject(p), "aria-label": `Delete ${p.name}` }, "Delete"));
    })))));
}
/** Reads dropped folders, skipping node_modules and the like. */
async function dropped(transfer) {
  const out = [];
  const walk = async (entry, prefix) => {
    if (SKIP.test(`${prefix}${entry.name}/`)) return;
    if (entry.isFile) { out.push({ path: prefix + entry.name, file: await new Promise((ok, no) => entry.file(ok, no)) }); return; }
    const reader = entry.createReader();
    for (;;) { const batch = await new Promise((ok, no) => reader.readEntries(ok, no)); if (!batch.length) break; for (const child of batch) await walk(child, `${prefix}${entry.name}/`); }
  };
  const entries = [...transfer.items].map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
  if (!entries.length) return [...transfer.files].map((file) => ({ path: file.name, file }));
  for (const entry of entries) await walk(entry, "");
  return out;
}
function removeProject(p) {
  const box = modal(h("h2", {}, "Delete project?"), h("p", {}, `${p.name}: its scans and plan will be deleted. Your code is not affected.`), h("div", { class: "row" }, button("Delete", attempt(async () => { await api(`/projects/${p.id}`, { method: "DELETE" }); box.close(); home(); }), "danger"), button("Cancel", () => box.close())));
}
async function follow({ job }) {
  const text = h("p", { class: "muted", "aria-live": "polite" }, "Preparing"), box = modal(h("h2", {}, "Scanning"), h("div", { class: "busy", "aria-hidden": "true" }, h("i")), text);
  box.addEventListener("cancel", (e) => e.preventDefault());
  try {
    for (;;) {
      const state = await getJSON(`/jobs/${job}`);
      if (state.status === "error") throw new Error(state.message);
      if (state.status === "done") { box.close(); S.project = null; const target = `#/${state.project}/network`; if (location.hash === target) await navigate(); else location.hash = target; return; }
      text.textContent = state.message;
      await new Promise((r) => setTimeout(r, 400));
    }
  } catch (error) { box.close(); const fail = modal(h("h2", {}, "The scan did not finish"), h("p", {}, error.message), h("div", {}, button("Close", () => fail.close(), "main"))); }
}

/* ------------------------------------------------------------ routes */
async function load(id) {
  S.project = await getJSON(`/projects/${id}`);
  S.nodes = new Map(S.project.scan.nodes.map((n) => [n.id, n])); S.up = new Map(); S.down = new Map();
  const link = (map, a, b) => (map.has(a) ? map.get(a).push(b) : map.set(a, [b]));
  for (const [child, parent] of S.project.scan.edges) { link(S.up, child, parent); link(S.down, parent, child); }
  S.plan = S.project.plan.filter((i) => S.nodes.get(i)?.vulns.length); S.selected = null; F = noFilters(); moreFilters = false;
}
const navigate = attempt(async () => {
  $("#layer").replaceChildren();
  const match = /^#\/(\d+)\/(\w+)$/.exec(location.hash);
  if (!match) return home();
  try { if (S.project?.id !== +match[1]) await load(+match[1]); } catch (error) { location.hash = "#/"; throw error; }
  S.page = PAGES[match[2]] ? match[2] : "network";
  render();
});
document.documentElement.dataset.theme = recall("theme") || "dark";
window.addEventListener("hashchange", navigate);
// A file dropped outside the drop area would replace the page, and the desktop window has no back button.
for (const type of ["dragover", "drop"]) window.addEventListener(type, (e) => e.preventDefault());
document.fonts.load('14px "Lexend"').finally(navigate);
