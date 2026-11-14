// SPDX-License-Identifier: AGPL-3.0-or-later
// dnsweb front end: fetches api/stats and draws plain SVG charts (no dependencies).
"use strict";
(() => {
  const NS = "http://www.w3.org/2000/svg";
  const $ = (id) => document.getElementById(id);
  const RANGE_LABEL = { "6h": "6 hours", "24h": "24 hours", "3d": "3 days", "7d": "7 days", "30d": "30 days" };
  const REFRESH_MS = 60_000;
  const state = { range: "24h", data: null, groups: [], timer: null, seq: 0 };
  try {
    const saved = localStorage.getItem("dnsweb.range");
    if (saved && RANGE_LABEL[saved]) state.range = saved;
  } catch (_) { /* storage disabled */ }

  // ------------------------------------------------------------------ helpers
  const el = (tag, attrs = {}, text) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const sv = (tag, attrs = {}, style = {}) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    Object.assign(n.style, style);
    return n;
  };
  const fmtInt = (n) => (n == null ? "–" : Math.round(n).toLocaleString("en-US"));
  const fmtMs = (v) => (v == null ? "–" : v < 100 ? v.toFixed(1) : String(Math.round(v)));
  const pct = (a, b, d = 1) => (b ? `${((100 * a) / b).toFixed(d)}%` : "–");
  const axisNum = (v, max) => (max >= 10000 ? `${+(v / 1000).toFixed(1)}K` : v.toLocaleString("en-US"));
  const short = (lbl) => lbl.replace(/^\w+:\/\//, "");
  // end-label name: first DNS label of long hostnames (dns.tier3.example.net -> dns)
  const nick = (lbl) => {
    const host = short(lbl).replace(/:\d+$/, "");
    const parts = host.split(".");
    return /^[\d.]+$|:/.test(host) || parts.length <= 2 ? host : parts[0];
  };
  const isDark = () => matchMedia("(prefers-color-scheme: dark)").matches;
  const pad2 = (n) => String(n).padStart(2, "0");
  const fmtTime = (t, withDate) => {
    const d = new Date(t * 1000);
    const hm = `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
    return withDate ? `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${hm}` : hm;
  };
  const tzOff = (t) => -new Date(t * 1000).getTimezoneOffset() * 60;

  function niceTicks(max, count = 4) {
    if (!(max > 0)) return [0, 1];
    const raw = max / count;
    const mag = 10 ** Math.floor(Math.log10(raw));
    const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) || 10 * mag;
    const out = [];
    for (let v = 0; v < max + step * 0.999; v += step) out.push(+v.toFixed(10));
    if (out.length < 2) out.push(step);
    return out;
  }
  const intTicks = (max) => (max <= 4 ? Array.from({ length: Math.max(1, Math.ceil(max)) + 1 }, (_, i) => i) : niceTicks(max).map(Math.round).filter((v, i, a) => a.indexOf(v) === i));

  // ------------------------------------------------------------------ entities
  // Colour follows the entity: cache = slot 1, default upstreams (alphabetical) = slots 2-4,
  // domain-rule upstreams folded = slot 5, anything else = neutral "Other".
  function buildGroups(d) {
    const roles = {};
    for (const [k, v] of Object.entries(d.upstreams || {})) roles[k] = v.role;
    for (const [k, v] of Object.entries(d.answered_by || {})) if (!(k in roles)) roles[k] = v.role;
    const defaults = Object.keys(roles).filter((k) => roles[k] === "default").sort();
    const groups = [{ key: "cache", name: "Cache", color: "var(--series-1)", ink: "light" }];
    defaults.slice(0, 3).forEach((k, i) => groups.push({ key: k, name: short(k), nick: nick(k), color: `var(--series-${i + 2})`, ink: i === 2 ? "dark-on-light" : "light", up: k }));
    groups.push({ key: "@domain", name: "Domain rules", color: "var(--series-5)", ink: "light" });
    groups.push({ key: "@other", name: "Other", color: "var(--other)", ink: "dark-on-light" });
    const of = (src) => {
      if (src === "cache") return "cache";
      if (defaults.slice(0, 3).includes(src)) return src;
      if (roles[src] === "domain") return "@domain";
      return "@other";
    };
    return { groups, of, defaults: defaults.slice(0, 3) };
  }
  const bucketBy = (answered, of) => {
    const out = {};
    for (const [src, n] of Object.entries(answered || {})) out[of(src)] = (out[of(src)] || 0) + n;
    return out;
  };

  // ------------------------------------------------------------------ tooltip
  const tip = $("tooltip");
  function showTip(title, rows, x, y) {
    tip.replaceChildren(el("div", { class: "when" }, title));
    for (const r of rows) {
      const row = el("div", { class: "row" });
      const key = el("i");
      key.style.background = r.color || "transparent";
      row.append(key, el("b", {}, r.value), el("span", {}, r.name));
      tip.append(row);
    }
    tip.hidden = false;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    let left = x + 14, top = y + 14;
    if (left + w > innerWidth - 8) left = x - w - 14;
    if (top + h > innerHeight - 8) top = y - h - 14;
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${Math.max(8, top)}px`;
  }
  const hideTip = () => { tip.hidden = true; };

  // ------------------------------------------------------------------ time chart
  // opts: {kind: "stack"|"line", series: [{name, color, get(b) -> number|null}], fmt(v), int, height,
  //        extra(b) -> [{name, value}], endLabels, emptyText}
  function timeChart(host, d, opts) {
    const buckets = d.buckets;
    const n = buckets.length;
    const W = Math.max(280, Math.round(host.getBoundingClientRect().width) || 800);
    const H = opts.height || 220;
    const m = { l: 46, r: opts.endLabels ? 96 : 12, t: 10, b: 24 };
    const pw = W - m.l - m.r, ph = H - m.t - m.b;
    const slot = pw / n;
    const xc = (i) => m.l + (i + 0.5) * slot;
    const has = (b) => b.records > 0;

    let max = 0;
    for (const b of buckets) {
      if (!has(b)) continue;
      if (opts.kind === "stack") max = Math.max(max, opts.series.reduce((s, sr) => s + (sr.get(b) || 0), 0));
      else for (const sr of opts.series) { const v = sr.get(b); if (v != null) max = Math.max(max, v); }
    }
    const ticks = opts.int ? intTicks(max) : niceTicks(max);
    const top = ticks[ticks.length - 1];
    const y = (v) => m.t + ph - (v / top) * ph;

    const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, tabindex: "0", role: "img", "aria-label": `${opts.label}. Use the left and right arrow keys to read values; the table view lists every value.` });
    for (const t of ticks) {
      svg.append(sv("line", { class: t === 0 ? "base" : "grid", x1: m.l, x2: W - m.r, y1: Math.round(y(t)) + 0.5, y2: Math.round(y(t)) + 0.5 }));
      const lab = sv("text", { class: "tick", x: m.l - 6, y: y(t) + 4, "text-anchor": "end" });
      lab.textContent = axisNum(t, top);
      svg.append(lab);
    }
    // x ticks at local-time boundaries
    const span = n * d.step;
    const steps = [3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];
    const maxLabels = Math.max(2, Math.floor(pw / 84));
    const every = steps.find((s) => span / s <= maxLabels) || 604800;
    for (let i = 0; i < n; i++) {
      const t = buckets[i].t;
      if ((t + tzOff(t)) % every !== 0) continue;
      const x = m.l + i * slot;
      const lab = sv("text", { class: "tick", x, y: H - 6, "text-anchor": "middle" });
      const dayStart = (t + tzOff(t)) % 86400 === 0;
      lab.textContent = every >= 86400 || dayStart ? fmtTime(t, true).slice(0, 5) : fmtTime(t, false);
      svg.append(lab);
      svg.append(sv("line", { class: "grid", x1: Math.round(x) + 0.5, x2: Math.round(x) + 0.5, y1: H - m.b, y2: H - m.b + 4 }));
    }

    const hl = sv("rect", { class: "hit", y: m.t, height: ph, width: Math.max(1, slot) });
    hl.style.display = "none";
    svg.append(hl);

    if (opts.kind === "stack") {
      const bw = slot >= 4 ? Math.min(24, slot * 0.72) : Math.max(1, slot - 0.5);
      const gap = bw >= 4 ? 2 : 0;
      buckets.forEach((b, i) => {
        if (!has(b)) return;
        let cum = 0;
        const segs = opts.series.map((sr) => ({ sr, v: sr.get(b) || 0 })).filter((s) => s.v > 0);
        segs.forEach((s, k) => {
          const yTop = y(cum + s.v);
          let yBot = y(cum);
          if (k > 0) yBot -= gap;
          cum += s.v;
          const h = yBot - yTop;
          if (h <= 0.3) return;
          const x0 = xc(i) - bw / 2;
          const r = k === segs.length - 1 ? Math.min(4, bw / 2, h) : 0;
          const p = sv("path", { d: `M${x0},${yBot}V${yTop + r}Q${x0},${yTop} ${x0 + r},${yTop}H${x0 + bw - r}Q${x0 + bw},${yTop} ${x0 + bw},${yTop + r}V${yBot}Z` }, { fill: s.sr.color });
          svg.append(p);
        });
      });
    } else {
      const ends = [];
      for (const sr of opts.series) {
        let dstr = "", pen = false, last = null;
        buckets.forEach((b, i) => {
          const v = has(b) ? sr.get(b) : null;
          if (v == null) { pen = false; return; }
          dstr += `${pen ? "L" : "M"}${xc(i).toFixed(1)},${y(v).toFixed(1)}`;
          pen = true;
          last = { i, v };
        });
        if (!dstr) continue;
        svg.append(sv("path", { d: dstr, fill: "none", "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }, { stroke: sr.color }));
        if (last) ends.push({ sr, ...last });
      }
      // single-point runs are invisible as a path: dot them
      for (const sr of opts.series) {
        buckets.forEach((b, i) => {
          const v = has(b) ? sr.get(b) : null;
          if (v == null) return;
          const prev = i > 0 && has(buckets[i - 1]) ? sr.get(buckets[i - 1]) : null;
          const next = i < n - 1 && has(buckets[i + 1]) ? sr.get(buckets[i + 1]) : null;
          if (prev == null && next == null) svg.append(sv("circle", { cx: xc(i), cy: y(v), r: 2.5 }, { fill: sr.color }));
        });
      }
      const used = [];
      for (const e of ends.sort((a, b) => y(a.v) - y(b.v))) {
        svg.append(sv("circle", { cx: xc(e.i), cy: y(e.v), r: 4, "stroke-width": 2 }, { fill: e.sr.color, stroke: "var(--surface-1)" }));
        if (!opts.endLabels) continue;
        const ly = y(e.v) + 4;
        if (used.some((u) => Math.abs(u - ly) < 13)) continue; // collides: legend + tooltip carry it
        used.push(ly);
        const t = sv("text", { class: "tick", x: xc(e.i) + 9, y: ly }, { fill: "var(--text-secondary)" });
        t.textContent = `${e.sr.nick || e.sr.name} ${opts.fmt ? opts.fmt(e.v) : e.v}`;
        svg.append(t);
      }
    }

    if (max === 0) {
      const t = sv("text", { class: "empty", x: m.l + pw / 2, y: m.t + ph / 2, "text-anchor": "middle" });
      t.textContent = opts.emptyText || "No data in this range";
      svg.append(t);
    }

    // crosshair + tooltip; the overlay is the hit target for the whole column
    const cross = sv("line", { class: "cross", y1: m.t, y2: m.t + ph });
    cross.style.display = "none";
    const dots = opts.kind === "line" ? opts.series.map((sr) => { const c = sv("circle", { r: 4, "stroke-width": 2 }, { fill: sr.color, stroke: "var(--surface-1)", display: "none", pointerEvents: "none" }); svg.append(c); return c; }) : [];
    svg.append(cross);
    const overlay = sv("rect", { x: m.l, y: m.t, width: pw, height: ph, fill: "transparent" });
    svg.append(overlay);
    let cur = -1;
    const show = (i, cx, cy) => {
      cur = Math.max(0, Math.min(n - 1, i));
      const b = buckets[cur];
      const end = b.t + d.step;
      const title = `${fmtTime(b.t, d.step >= 3600 || span > 86400)} – ${fmtTime(end, false)}`;
      let rows;
      if (!has(b)) rows = [{ name: "no stats record (service down or not yet written)", value: "" }];
      else {
        rows = opts.series.map((sr) => ({ name: sr.name, color: sr.color, value: opts.fmt ? opts.fmt(sr.get(b)) : fmtInt(sr.get(b) || 0) }));
        if (opts.kind === "stack" && opts.series.length > 1) rows.unshift({ name: "total", value: fmtInt(opts.series.reduce((s, sr) => s + (sr.get(b) || 0), 0)) });
        if (opts.extra) rows.push(...opts.extra(b));
      }
      if (opts.kind === "stack") {
        hl.style.display = "";
        hl.setAttribute("x", m.l + cur * slot);
        hl.classList.add("on");
      } else {
        cross.style.display = "";
        cross.setAttribute("x1", xc(cur)); cross.setAttribute("x2", xc(cur));
        opts.series.forEach((sr, k) => {
          const v = has(b) ? sr.get(b) : null;
          if (v == null) { dots[k].style.display = "none"; return; }
          dots[k].style.display = "";
          dots[k].setAttribute("cx", xc(cur)); dots[k].setAttribute("cy", y(v));
        });
      }
      if (cx === undefined) {
        const r = svg.getBoundingClientRect();
        cx = r.left + (xc(cur) / W) * r.width; cy = r.top + r.height / 3;
      }
      showTip(title, rows, cx, cy);
    };
    const clear = () => { cur = -1; hl.style.display = "none"; cross.style.display = "none"; dots.forEach((c) => (c.style.display = "none")); hideTip(); };
    overlay.addEventListener("pointermove", (ev) => {
      const r = svg.getBoundingClientRect();
      const px = ((ev.clientX - r.left) / r.width) * W;
      show(Math.floor((px - m.l) / slot), ev.clientX, ev.clientY);
    });
    overlay.addEventListener("pointerleave", clear);
    svg.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowLeft" || ev.key === "ArrowRight") {
        ev.preventDefault();
        show(cur < 0 ? n - 1 : cur + (ev.key === "ArrowLeft" ? -1 : 1));
      } else if (ev.key === "Escape") clear();
    });
    svg.addEventListener("blur", clear);
    host.replaceChildren(svg);
  }

  // ------------------------------------------------------------------ pieces
  function legend(host, series, kind) {
    host.replaceChildren();
    for (const s of series) {
      const i = el("i", kind === "line" ? { class: "line" } : {});
      i.style.background = s.color;
      const span = el("span");
      span.append(i, document.createTextNode(s.name));
      host.append(span);
    }
  }

  function table(host, header, rows) {
    const t = el("table");
    const tr = el("tr");
    header.forEach((h) => tr.append(el("th", { scope: "col" }, h)));
    const thead = el("thead"); thead.append(tr);
    const tbody = el("tbody");
    for (const r of rows) {
      const row = el("tr");
      r.forEach((c) => {
        const td = el("td");
        if (c && typeof c === "object") {
          const k = el("span", { class: "key" }); k.style.background = c.color;
          td.append(k, document.createTextNode(c.text));
        } else td.textContent = c;
        row.append(td);
      });
      tbody.append(row);
    }
    t.append(thead, tbody);
    host.replaceChildren(t);
  }

  function tile(label, value, detail, status) {
    const t = el("div", { class: "tile" });
    t.append(el("div", { class: "label" }, label), el("div", { class: "value" }, value));
    if (detail) t.append(el("div", { class: "detail" }, detail));
    if (status) t.append(el("div", { class: `status ${status[0]}` }, status[1]));
    return t;
  }

  // ------------------------------------------------------------------ render
  const charts = {};
  let rt, lastW = 0;
  // redraw charts at the real width (text stays 11px instead of being scaled)
  function redrawIfResized() {
    const w = Math.round($("content").getBoundingClientRect().width);
    if (!state.data || w === lastW) return;
    lastW = w;
    Object.values(charts).forEach((f) => f());
  }
  function render() {
    const d = state.data;
    if (!d) return;
    const G = buildGroups(d);
    state.groups = G;
    const answeredTotal = Object.values(d.answered_by || {}).reduce((s, v) => s + v.count, 0);
    const cached = d.answered_by?.cache?.count || 0;
    const u = d.latency?.uncached || {};
    const defaults = Object.entries(d.upstreams || {}).filter(([, v]) => v.role === "default");
    const exchanges = defaults.reduce((s, [, v]) => s + v.sent, 0);
    const errPct = exchanges ? (100 * d.default_err) / exchanges : 0;

    // freshness
    const now = Date.now() / 1000;
    const age = d.last_end ? now - d.last_end : null;
    const stepMin = d.step >= 3600 ? `${d.step / 3600}-hour` : `${d.step / 60}-minute`;
    $("freshness").textContent = d.last_end
      ? `Last record ends ${fmtTime(d.last_end, true)} (${Math.max(0, Math.round(age / 60))} min ago) · ${RANGE_LABEL[d.range]} in ${stepMin} buckets · refreshes every minute`
      : `No records in the last ${RANGE_LABEL[d.range]}`;
    const banner = $("banner");
    if (!d.last_end) { banner.hidden = false; banner.className = "banner warn"; banner.textContent = "No stats records in this range."; }
    else if (age > 900) { banner.hidden = false; banner.className = "banner"; banner.textContent = `No new stats for ${Math.round(age / 60)} minutes. Records are written every 5 minutes, so dnsproxy may be down.`; }
    else banner.hidden = true;

    // tiles
    const tiles = $("tiles");
    tiles.replaceChildren(
      tile("Queries", fmtInt(d.queries), `${(d.qps || 0).toFixed(2)} per second · ${(d.seconds / 3600).toFixed(1)} h covered`),
      tile("Cache hits", pct(cached, answeredTotal), `${fmtInt(cached)} answers`),
      tile("Uncached latency, p50", `${fmtMs(u.p50)} ms`, `p90 ${fmtMs(u.p90)} · p99 ${fmtMs(u.p99)} ms`),
      tile("Upstream errors", fmtInt(d.default_err), `of ${fmtInt(exchanges)} exchanges`, d.default_err === 0 ? ["good", "None"] : errPct < 1 ? ["warn", `${errPct.toFixed(2)}%`] : ["bad", `${errPct.toFixed(1)}%`]),
      tile("SERVFAIL", fmtInt(d.servfail), `${pct(d.servfail, d.queries, 2)} of queries`, d.servfail === 0 ? ["good", "None"] : ["warn", "Check upstreams"]),
      tile("Rejected requests", fmtInt(d.rejected), "wrong or missing credentials", d.rejected === 0 ? ["good", "None"] : ["warn", "See chart below"]),
    );

    // queries by source
    const qSeries = G.groups.map((g) => ({ name: g.name, color: g.color, get: (b) => bucketBy(b.answered, G.of)[g.key] || 0 }))
      .filter((s, i) => !G.groups[i].key.startsWith("@") || Object.keys(d.answered_by || {}).some((src) => G.of(src) === G.groups[i].key));
    $("queries-note").textContent = `Queries per ${stepMin.replace("-", " ")} bucket, by where the answer came from.`;
    legend($("queries-legend"), qSeries, "bar");
    charts.queries = () => timeChart($("queries-chart"), d, { kind: "stack", series: qSeries, int: true, label: "Queries by answer source", height: 230 });

    // latency percentiles (ordinal ramp: p50 is the strongest step)
    const lSeries = [
      { name: "p50", color: "var(--ord-1)", get: (b) => b.uncached?.p50 ?? null },
      { name: "p90", color: "var(--ord-2)", get: (b) => b.uncached?.p90 ?? null },
      { name: "p99", color: "var(--ord-3)", get: (b) => b.uncached?.p99 ?? null },
    ];
    legend($("latency-legend"), lSeries, "line");
    charts.latency = () => timeChart($("latency-chart"), d, { kind: "line", series: lSeries, fmt: (v) => (v == null ? "–" : `${fmtMs(v)}`), label: "Uncached end-to-end latency in milliseconds", endLabels: true, extra: (b) => [{ name: "uncached answers", value: fmtInt(b.uncached?.n) }] });

    // per-upstream p50
    const uSeries = G.groups.filter((g) => g.up).map((g) => ({ name: g.name, nick: g.nick, color: g.color, get: (b) => b.ups?.[g.up]?.p50 ?? null }));
    legend($("ups-legend"), uSeries, "line");
    charts.ups = () => timeChart($("ups-chart"), d, { kind: "line", series: uSeries, fmt: (v) => (v == null ? "–" : fmtMs(v)), label: "Upstream exchange time p50 in milliseconds", endLabels: true });

    charts.errors = () => timeChart($("errors-chart"), d, {
      kind: "stack", int: true, height: 160, label: "Upstream errors plus SERVFAIL",
      series: [{ name: "errors + SERVFAIL", color: "var(--critical)", get: (b) => (b.default_err || 0) + (b.servfail || 0) }],
      extra: (b) => [{ name: "upstream errors", value: fmtInt(b.default_err) }, { name: "SERVFAIL", value: fmtInt(b.servfail) }],
      emptyText: "None in this range",
    });
    charts.rejected = () => timeChart($("rejected-chart"), d, {
      kind: "stack", int: true, height: 160, label: "Rejected requests",
      series: [{ name: "rejected", color: "var(--warning)", get: (b) => b.rejected || 0 }],
      emptyText: "None in this range",
    });
    for (const f of Object.values(charts)) f();
    requestAnimationFrame(() => { lastW = 0; redrawIfResized(); });

    // answer share (tall segmented bar)
    const shares = G.groups.map((g) => ({ g, n: Object.entries(d.answered_by || {}).filter(([src]) => G.of(src) === g.key).reduce((s, [, v]) => s + v.count, 0) })).filter((s) => s.n > 0);
    const bar = $("share-bar");
    bar.replaceChildren();
    const dark = isDark();
    for (const s of shares) {
      const part = el("div", { role: "img", "aria-label": `${s.g.name}: ${fmtInt(s.n)} answers, ${pct(s.n, answeredTotal)}`, title: `${s.g.name}: ${fmtInt(s.n)} (${pct(s.n, answeredTotal)})` });
      part.style.background = s.g.color;
      part.style.flex = `${s.n} 1 0`;
      if (s.g.ink === "dark-on-light" && !dark) part.classList.add("dark-ink");
      bar.append(part);
      const label = pct(s.n, answeredTotal, 0);
      requestAnimationFrame(() => { if (part.clientWidth >= label.length * 7.5 + 12) part.textContent = label; });
    }
    legend($("share-legend"), shares.map((s) => ({ name: s.g.name, color: s.g.color })), "bar");

    // upstream table
    const colorOf = Object.fromEntries(G.groups.filter((g) => g.up).map((g) => [g.up, g.color]));
    const ups = Object.entries(d.upstreams || {}).sort((a, b) => (a[1].role !== "default") - (b[1].role !== "default") || b[1].sent - a[1].sent);
    table($("ups-table"), ["upstream", "role", "sent", "ok", "errors", "error %", "SERVFAIL", "HTTP/3", "p50 ms", "p90 ms", "p99 ms", "error kinds"], ups.map(([k, v]) => {
      const canceled = v.errors?.canceled || 0;
      const err = v.err - canceled;
      const done = v.ok + v.err - canceled;
      const rc = v.rcodes || {};
      const rcTotal = Object.values(rc).reduce((s, n) => s + n, 0);
      const sf = rcTotal ? `${fmtInt(rc.SERVFAIL || 0)} (${pct(rc.SERVFAIL || 0, rcTotal, 2)})` : "–";
      const h3 = /^(https|h3):\/\//.test(k) ? pct(v.proto?.udp || 0, v.sent) : "–";
      const kinds = Object.entries(v.errors || {}).filter(([e]) => e !== "canceled").map(([e, c]) => `${e} ${c}`).join(", ") || "–";
      return [{ text: short(k), color: colorOf[k] || (v.role === "domain" ? "var(--series-5)" : "var(--other)") }, v.role, fmtInt(v.sent), fmtInt(v.ok), fmtInt(err), pct(err, done, 2), sf, h3, fmtMs(v.latency?.p50), fmtMs(v.latency?.p90), fmtMs(v.latency?.p99), kinds];
    }));
    const counts = (obj) => { const tot = Object.values(obj || {}).reduce((s, v) => s + v, 0); return Object.entries(obj || {}).map(([k, v]) => [k, fmtInt(v), pct(v, tot)]); };
    // queries by DoH login (only in records written since dnsproxy.rs 9b6e71a)
    const lq = d.login_queries || 0;
    $("users-note").textContent = !lq
      ? "No login counts in this range. dnsproxy.rs records them from the build with per-login stats onwards."
      : lq < d.queries
        ? `DoH/DoH3 username each query authenticated as. Covers ${fmtInt(lq)} of ${fmtInt(d.queries)} queries; older records have no login counts.`
        : "DoH/DoH3 username each query authenticated as.";
    const loginRows = Object.entries(d.users || {}).map(([k, v]) => [k, fmtInt(v), pct(v, lq)]);
    if (d.anonymous) loginRows.push(["(no login)", fmtInt(d.anonymous), pct(d.anonymous, lq)]);
    table($("users-table"), ["login", "queries", "share"], loginRows);
    table($("rcode-table"), ["code", "count", "share"], counts(d.rcode));
    table($("qtype-table"), ["type", "count", "share"], counts(d.qtype).slice(0, 12));

    // table views (rendered when opened, and refreshed with the data)
    for (const det of document.querySelectorAll("details[data-table]")) if (det.open) renderTable(det);
  }

  function renderTable(det) {
    const d = state.data, G = state.groups;
    if (!d || !G) return;
    const host = det.querySelector(".tablewrap");
    const when = (b) => fmtTime(b.t, true);
    const rows = d.buckets.slice().reverse();
    const kind = det.dataset.table;
    if (kind === "queries") {
      table(host, ["bucket start", "total", ...G.groups.map((g) => g.name)], rows.map((b) => { const by = bucketBy(b.answered, G.of); return b.records ? [when(b), fmtInt(b.queries), ...G.groups.map((g) => fmtInt(by[g.key] || 0))] : [when(b), "no record", ...G.groups.map(() => "")]; }));
    } else if (kind === "latency") {
      table(host, ["bucket start", "uncached answers", "p50 ms", "p90 ms", "p99 ms"], rows.map((b) => (b.records ? [when(b), fmtInt(b.uncached?.n), fmtMs(b.uncached?.p50), fmtMs(b.uncached?.p90), fmtMs(b.uncached?.p99)] : [when(b), "no record", "", "", ""])));
    } else if (kind === "ups") {
      const ups = G.groups.filter((g) => g.up);
      table(host, ["bucket start", ...ups.flatMap((g) => [`${g.name} p50 ms`, "sent"])], rows.map((b) => [when(b), ...ups.flatMap((g) => { const v = b.ups?.[g.up]; return v ? [fmtMs(v.p50), fmtInt(v.sent)] : ["–", "0"]; })]));
    } else if (kind === "errors") {
      table(host, ["bucket start", "upstream errors", "SERVFAIL"], rows.map((b) => (b.records ? [when(b), fmtInt(b.default_err), fmtInt(b.servfail)] : [when(b), "no record", ""])));
    } else if (kind === "rejected") {
      table(host, ["bucket start", "rejected"], rows.map((b) => (b.records ? [when(b), fmtInt(b.rejected)] : [when(b), "no record"])));
    }
  }
  for (const det of document.querySelectorAll("details[data-table]")) det.addEventListener("toggle", () => det.open && renderTable(det));

  // ------------------------------------------------------------------ data
  async function load() {
    const seq = ++state.seq;
    $("content").classList.add("loading");
    try {
      const r = await fetch(`api/stats?range=${encodeURIComponent(state.range)}`, { cache: "no-store", credentials: "same-origin" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = await r.json();
      if (seq !== state.seq) return;
      state.data = d;
      render();
    } catch (e) {
      if (seq !== state.seq) return;
      const b = $("banner");
      b.hidden = false; b.className = "banner";
      b.textContent = `Could not load stats (${e.message}). Showing the last loaded data; retrying every minute.`;
    } finally {
      if (seq === state.seq) $("content").classList.remove("loading");
    }
  }
  function schedule() {
    clearInterval(state.timer);
    state.timer = setInterval(() => { if (!document.hidden) load(); }, REFRESH_MS);
  }
  function setRange(r) {
    state.range = r;
    try { localStorage.setItem("dnsweb.range", r); } catch (_) { /* ignore */ }
    for (const b of document.querySelectorAll(".filters button")) b.setAttribute("aria-pressed", String(b.dataset.range === r));
    load();
    schedule();
  }
  for (const b of document.querySelectorAll(".filters button")) b.addEventListener("click", () => setRange(b.dataset.range));
  document.addEventListener("visibilitychange", () => { if (!document.hidden) load(); });
  new ResizeObserver(() => { clearTimeout(rt); rt = setTimeout(redrawIfResized, 120); }).observe($("content"));
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", render);
  setRange(state.range);
})();
