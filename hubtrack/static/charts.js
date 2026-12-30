"use strict";
// At most one of the orders outside the paper's comparison is drawn at a time, so they share a color.
const SERIES = { hub: "--s1", combined: "--s3", acquaintance: "--s4", random: "--s0", dependents: "--s2", between: "--s2", score: "--s2", threat: "--s2" };
const svg = (tag, attrs, ...kids) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(attrs || {}).forEach(([k, v]) => node.setAttribute(k, v));
  node.append(...kids);
  return node;
};
function strategyChart(data) {
  const W = 900, H = 340, M = { l: 48, r: 16, t: 12, b: 42 }, last = data.x[data.x.length - 1] || 1, top = Math.max(1, ...data.curves.flatMap((c) => c.values));
  const x = (v) => M.l + (v / last) * (W - M.l - M.r), y = (v) => H - M.b - (v / top) * (H - M.t - M.b);
  const plot = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": "Remaining risk as more libraries are fixed, by strategy. Values are in the table below." });
  for (const t of [0, 0.25, 0.5, 0.75, 1]) plot.append(svg("line", { x1: M.l, x2: W - M.r, y1: y(t), y2: y(t), class: "grid" }), svg("text", { x: M.l - 8, y: y(t) + 4, "text-anchor": "end" }, `${t * 100}%`));
  data.x.forEach((v) => plot.append(svg("text", { x: x(v), y: H - M.b + 18, "text-anchor": "middle" }, String(v))));
  plot.append(svg("text", { x: (M.l + W - M.r) / 2, y: H - 5, "text-anchor": "middle" }, "Libraries fixed"));
  for (const c of data.curves) {
    const color = `var(${SERIES[c.key]})`;
    plot.append(svg("path", { d: c.values.map((v, i) => `${i ? "L" : "M"}${x(data.x[i])},${y(v)}`).join(""), fill: "none", style: `stroke:${color}`, "stroke-width": 2, "stroke-linejoin": "round", "stroke-dasharray": c.key === "random" ? "6 4" : "none" }));
    c.values.forEach((v, i) => plot.append(svg("circle", { cx: x(data.x[i]), cy: y(v), r: 4, style: `fill:${color};stroke:var(--panel)`, "stroke-width": 2 })));
  }
  const cursor = svg("line", { y1: M.t, y2: H - M.b, class: "cursor", visibility: "hidden" });
  const tip = h("div", { class: "hint", hidden: true }), box = h("div", { class: "chart-box" }, plot, tip);
  plot.append(cursor);
  plot.addEventListener("pointermove", (event) => {
    const rect = plot.getBoundingClientRect(), px = ((event.clientX - rect.left) / rect.width) * W;
    let best = 0;
    data.x.forEach((v, i) => { if (Math.abs(x(v) - px) < Math.abs(x(data.x[best]) - px)) best = i; });
    const at = x(data.x[best]);
    cursor.setAttribute("x1", at); cursor.setAttribute("x2", at); cursor.setAttribute("visibility", "visible");
    tip.hidden = false;
    tip.replaceChildren(h("b", {}, `${data.x[best]} fixed`), ...[...data.curves].sort((a, b) => a.values[best] - b.values[best]).map((c) => h("div", {}, h("i", { style: `background:var(${SERIES[c.key]})` }), `${c.label}: ${Math.round(c.values[best] * 100)}%`)));
    const left = (at / W) * rect.width;
    tip.style.left = `${left > rect.width * 0.65 ? left - tip.offsetWidth - 12 : left + 12}px`;
  });
  plot.addEventListener("pointerleave", () => { tip.hidden = true; cursor.setAttribute("visibility", "hidden"); });
  return box;
}
/** Horizontal bars: rows of [label, value, css color, title?, onclick?]. */
function bars(rows, cls = "") {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return h("div", { class: `hbars ${cls}` }, rows.map(([label, value, color, title, onclick]) => h("div", { title }, onclick ? h("button", { class: "link", type: "button", onclick }, label) : h("span", {}, label), h("div", { class: "track" }, value ? h("i", { style: `width:${(value / max) * 100}%;background:${color}` }) : ""), h("b", {}, value.toLocaleString("en-US")))));
}
/** Stacked severity bar for one component. */
function severityBar(vulns) {
  const counts = LEVELS.map((l) => [l, vulns.filter((v) => v.level === l).length]).filter(([, n]) => n);
  return h("div", { class: "vbar", "aria-label": counts.map(([l, n]) => `${n} ${LEVEL_LABEL[l]}`).join(", ") || "None" }, counts.length ? counts.map(([l, n]) => h("i", { class: l, style: `flex:${n}`, title: `${n} ${LEVEL_LABEL[l]}` }, n)) : h("i", { class: "none" }, "0"));
}
