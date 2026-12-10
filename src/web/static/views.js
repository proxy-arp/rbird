// rbird web UI — Dashboard & Protocols views.
"use strict";

function chartSvg(pts) {
  const W = 800, H = 190, P = 28;
  if (pts.length < 2) return `<div class="empty small">Collecting data… (sampled every 5 s)</div>`;
  const xs = pts.map((p) => p[0]), t0 = Math.min(...xs), t1 = Math.max(...xs);
  const max = Math.max(1, ...pts.map((p) => Math.max(p[1], p[2])));
  const x = (t) => P + (W - 2 * P) * (t - t0) / Math.max(1, t1 - t0);
  const y = (v) => H - P - (H - 2 * P) * v / max;
  const path = (i) => {
    const line = pts.map((p, k) => `${k ? "L" : "M"}${x(p[0]).toFixed(1)},${y(p[i]).toFixed(1)}`).join("");
    return `${line}L${x(t1)},${H - P}L${x(t0)},${H - P}Z`;
  };
  const grid = [0, 0.5, 1].map((f) => `<line x1="${P}" x2="${W - P}" y1="${y(max * f)}" y2="${y(max * f)}"/><text x="2" y="${y(max * f) + 4}">${fmtNum(Math.round(max * f))}</text>`).join("");
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <defs><linearGradient id="ga" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#22d3ee" stop-opacity=".35"/><stop offset="1" stop-color="#22d3ee" stop-opacity="0"/></linearGradient>
    <linearGradient id="gb" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#a855f7" stop-opacity=".3"/><stop offset="1" stop-color="#a855f7" stop-opacity="0"/></linearGradient></defs>
    ${grid}<path class="a" d="${path(1)}"/><path class="b" d="${path(2)}"/></svg>`;
}

V.dashboard = {
  title: "Dashboard", every: 5000,
  async render(el) {
    el.innerHTML = `<div class="cards" id="d-cards"></div>
      <div class="two"><div class="glass panel"><div class="row"><h2 class="grow">Routes over time</h2>
        <div class="legend"><span>IPv4</span><span class="v">IPv6</span></div></div><div id="d-chart"></div></div>
        <div class="glass panel"><h2>Tables</h2><div id="d-tables"></div></div></div>
      <div class="glass panel"><h2>BGP sessions</h2><div id="d-bgp"></div></div>`;
    await this.tick(el);
  },
  async tick(el) {
    const [st, hist, pr] = await Promise.all([api("/api/status"), api("/api/history"), api("/api/protocols")]);
    const t = Object.fromEntries(st.tables.map((x) => [x.name, x]));
    const r4 = t.master4 ? t.master4.routes : 0, r6 = t.master6 ? t.master6.routes : 0;
    $("#d-cards", el).innerHTML = `
      <div class="glass card"><h3>BGP sessions</h3><div class="stat grad">${st.bgp.up}<small> / ${st.bgp.total} up</small></div></div>
      <div class="glass card"><h3>IPv4 routes</h3><div class="stat">${fmtNum(r4)}</div></div>
      <div class="glass card"><h3>IPv6 routes</h3><div class="stat">${fmtNum(r6)}</div></div>
      <div class="glass card"><h3>Protocols</h3><div class="stat">${st.protocols.up}<small> up · ${st.protocols.down} down · ${st.protocols.start} start</small></div></div>
      <div class="glass card"><h3>Uptime</h3><div class="stat">${fmtDur(st.uptime)}</div><div class="muted small">${esc(st.hostname)} · v${esc(st.version)}</div></div>`;
    $("#d-chart", el).innerHTML = chartSvg(hist);
    $("#d-tables", el).innerHTML = `<table><tr><th>Table</th><th>Networks</th><th>Routes</th></tr>${st.tables.map((x) =>
      `<tr><td class="mono">${esc(x.name)}</td><td>${fmtNum(x.nets)}</td><td>${fmtNum(x.routes)}</td></tr>`).join("")}</table>
      <div class="muted small" style="margin-top:12px">Last reconfiguration: ${esc(st.reconfigured)}</div>`;
    const bgp = pr.filter((p) => p.proto === "BGP");
    $("#d-bgp", el).innerHTML = bgp.length ? `<table><tr><th>Name</th><th>Neighbor</th><th>AS</th><th>State</th><th>Info</th><th>Routes in / out</th><th>Since</th></tr>${bgp.map((p) => {
      const i = p.channels.reduce((a, c) => a + c.imported, 0), o = p.channels.reduce((a, c) => a + c.exported, 0);
      return `<tr class="click" data-go="protocols"><td><b>${esc(p.name)}</b><div class="muted small">${esc(p.description || "")}</div></td>
        <td class="mono">${esc(p.bgp.neighbor)}</td><td class="mono">${esc(p.bgp.neighbor_as)}</td><td>${pill(p.state)}</td>
        <td>${esc(p.info)}${p.state !== "up" && p.last_error ? `<div class="muted small">${esc(p.last_error)}</div>` : ""}</td>
        <td class="mono">${fmtNum(i)} / ${fmtNum(o)}</td><td class="muted small">${esc(p.since)}</td></tr>`;
    }).join("")}</table>` : `<div class="empty">No BGP protocols configured</div>`;
    $$("[data-go]", el).forEach((r) => r.onclick = () => location.hash = r.dataset.go);
  },
};

V.protocols = {
  title: "Protocols", every: 4000, open: new Set(),
  async render(el) {
    el.innerHTML = `<div class="glass panel"><div class="row" style="margin-bottom:12px"><input id="p-q" class="grow" placeholder="Filter protocols…">
      <button class="btn" data-all="enable">Enable all</button><button class="btn" data-all="reload">Reload all</button></div><div id="p-list"></div></div>`;
    $("#p-q", el).oninput = () => this.tick(el);
    $$("[data-all]", el).forEach((b) => b.onclick = () => this.act("all", b.dataset.all, el));
    await this.tick(el);
  },
  async act(name, a, el) {
    if ((a === "disable" || a === "restart") && !confirm(`${a} ${name}?`)) return;
    try { const r = await api(`/api/protocols/${encodeURIComponent(name)}/${a}`, {}); toast(`${r.protocols.join(", ")}: ${a}`, "ok"); }
    catch (e) { toast(e.message, "bad"); }
    setTimeout(() => this.tick(el), 600);
  },
  async tick(el) {
    const q = ($("#p-q", el)?.value || "").toLowerCase();
    const pr = (await api("/api/protocols")).filter((p) => !q || (p.name + p.proto + p.info).toLowerCase().includes(q));
    const rows = pr.map((p) => {
      const on = this.open.has(p.name);
      const chans = p.channels.map((c) => `<div class="glass panel" style="margin:10px 0 0"><div class="row"><b class="mono">${c.afi}</b>
        <span class="tag g">${esc(c.table)}</span><span class="tag">import: ${esc(c.import)}</span><span class="tag v">export: ${esc(c.export)}</span><span class="tag g">pref ${c.preference}</span></div>
        <div class="kv" style="margin-top:10px"><div>Routes</div><div>${c.imported} imported · ${c.filtered} filtered · ${c.exported} exported</div>
        <div>Import</div><div>${c.import_updates} updates · ${c.import_withdraws} withdraws · ${c.import_rejected} rejected</div>
        <div>Export</div><div>${c.export_updates} updates · ${c.export_withdraws} withdraws · ${c.export_rejected} rejected</div></div></div>`).join("");
      const det = on ? `<tr class="det"><td colspan="6">${p.description ? `<div class="muted">${esc(p.description)}</div>` : ""}
        ${p.last_error ? `<div class="result bad">Last error: ${esc(p.last_error)}</div>` : ""}
        ${p.details.length ? `<pre class="mono small" style="margin:10px 0 0;white-space:pre-wrap">${esc(p.details.join("\n"))}</pre>` : ""}${chans}</td></tr>` : "";
      return `<tr class="click" data-n="${esc(p.name)}"><td><b>${esc(p.name)}</b></td><td><span class="tag g">${esc(p.proto)}</span></td><td>${pill(p.state)}</td>
        <td>${esc(p.info)}</td><td class="muted small">${esc(p.since)}</td><td><div class="row end">
        ${p.state === "down" ? `<button class="btn sm ok" data-a="enable">Enable</button>` : `<button class="btn sm danger" data-a="disable">Disable</button>`}
        <button class="btn sm" data-a="restart">Restart</button><button class="btn sm" data-a="reload">Reload</button></div></td></tr>${det}`;
    }).join("");
    $("#p-list", el).innerHTML = pr.length ? `<table><tr><th>Name</th><th>Type</th><th>State</th><th>Info</th><th>Since</th><th></th></tr>${rows}</table>` : `<div class="empty">No protocols</div>`;
    $$("tr[data-n]", el).forEach((tr) => {
      tr.onclick = (e) => {
        const b = e.target.closest("[data-a]");
        if (b) { e.stopPropagation(); return this.act(tr.dataset.n, b.dataset.a, el); }
        this.open.has(tr.dataset.n) ? this.open.delete(tr.dataset.n) : this.open.add(tr.dataset.n);
        this.tick(el);
      };
    });
  },
};
