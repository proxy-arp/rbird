// rbird web UI — Routes, Config, Console, Logs, Settings.
"use strict";

V.routes = {
  title: "Routes", open: new Set(),
  async render(el) {
    el.innerHTML = `<div class="glass panel"><div class="row">
      <input id="r-q" class="grow" placeholder="IP (longest match), prefix (and subnets), AS number or text…">
      <select id="r-t"><option value="">All tables</option></select><select id="r-p"><option value="">All protocols</option></select>
      <label class="row" style="flex-direction:row;text-transform:none"><input type="checkbox" id="r-best"> best only</label>
      <label class="row" style="flex-direction:row;text-transform:none"><input type="checkbox" id="r-filt"> filtered</label></div>
      <div class="row" style="margin-top:10px"><input id="r-w" class="grow mono" placeholder="where … e.g. bgp_path.len > 3 && bgp_community ~ [(65000, *)]">
      <button class="btn primary" id="r-go">Search</button></div></div><div class="glass panel"><div id="r-sum" class="muted small"></div><div id="r-list"></div></div>`;
    const go = () => this.load(el);
    $("#r-go", el).onclick = go;
    ["#r-q", "#r-w"].forEach((s) => $(s, el).onkeydown = (e) => e.key === "Enter" && go());
    ["#r-t", "#r-p", "#r-best", "#r-filt"].forEach((s) => $(s, el).onchange = go);
    await this.load(el, true);
  },
  async load(el, first) {
    const p = new URLSearchParams({ q: $("#r-q", el).value, table: $("#r-t", el).value, proto: $("#r-p", el).value,
      where: $("#r-w", el).value, primary: $("#r-best", el).checked ? 1 : 0, filtered: $("#r-filt", el).checked ? 1 : 0, limit: 1000 });
    let d;
    try { d = await api("/api/routes?" + p); } catch (e) { $("#r-sum", el).innerHTML = `<div class="result bad">${esc(e.message)}</div>`; return; }
    if (first) {
      $("#r-t", el).innerHTML += d.tables.map((t) => `<option>${esc(t)}</option>`).join("");
      $("#r-p", el).innerHTML += d.protocols.map((t) => `<option>${esc(t)}</option>`).join("");
    }
    $("#r-sum", el).textContent = `${fmtNum(d.total)} routes for ${fmtNum(d.nets)} networks${d.truncated ? ` · showing first ${d.routes.length}` : ""}`;
    this.data = d.routes;
    this.draw(el);
  },
  draw(el) {
    const rows = this.data.map((r, i) => {
      const b = r.bgp, k = r.table + r.net + r.proto + i;
      const path = b ? b.as_path.split(" ").filter(Boolean).map((a) => `<span class="tag">${esc(a)}</span>`).join("") || `<span class="tag g">local</span>` : "";
      const det = this.open.has(k) ? `<tr class="det"><td colspan="6"><div class="kv">
        <div>Table</div><div class="mono">${esc(r.table)}</div><div>Source</div><div>${esc(r.source)} · preference ${r.preference}${r.igp_metric != null ? ` · igp metric ${r.igp_metric}` : ""}</div>
        <div>Destination</div><div>${esc(r.dest)}${r.gw ? ` via <span class="mono">${esc(r.gw)}</span>` : ""}${r.iface ? ` on ${esc(r.iface)}` : ""}</div>
        ${r.from ? `<div>Learned from</div><div class="mono">${esc(r.from)}</div>` : ""}<div>Since</div><div>${esc(r.since)}</div>
        ${b ? `<div>Origin</div><div>${esc(b.origin)}</div><div>AS path</div><div>${path} <span class="muted small">(${b.path_len})</span></div>
        <div>Next hop</div><div class="mono">${esc(b.next_hop || "-")}</div><div>Local pref / MED</div><div>${b.local_pref ?? "-"} / ${b.med ?? "-"}</div>
        <div>Session</div><div>${b.ibgp ? "iBGP" : "eBGP"} · peer AS ${b.peer_as}</div>
        ${b.communities.length ? `<div>Communities</div><div>${b.communities.map((c) => `<span class="tag v">${esc(c)}</span>`).join("")}</div>` : ""}
        ${b.large_communities.length ? `<div>Large communities</div><div>${b.large_communities.map((c) => `<span class="tag v">${esc(c)}</span>`).join("")}</div>` : ""}
        ${b.ext_communities.length ? `<div>Ext communities</div><div>${b.ext_communities.map((c) => `<span class="tag v">${esc(c)}</span>`).join("")}</div>` : ""}
        ${b.originator_id ? `<div>Originator / clusters</div><div class="mono">${esc(b.originator_id)} · ${esc(b.cluster_list.join(" "))}</div>` : ""}` : ""}</div></td></tr>` : "";
      return `<tr class="click" data-k="${esc(k)}"><td class="mono"><b>${esc(r.net)}</b></td><td>${r.best ? `<span class="star">★</span>` : ""}</td>
        <td>${esc(r.proto)}</td><td class="mono small">${esc(r.gw || r.dest)}</td><td>${path}</td><td class="muted small">${b ? `LP ${b.local_pref ?? "-"}` : esc(r.source)}</td></tr>${det}`;
    }).join("");
    $("#r-list", el).innerHTML = this.data.length ? `<table><tr><th>Network</th><th></th><th>Protocol</th><th>Next hop</th><th>AS path</th><th></th></tr>${rows}</table>` : `<div class="empty">No routes match</div>`;
    $$("tr[data-k]", el).forEach((tr) => tr.onclick = () => { const k = tr.dataset.k; this.open.has(k) ? this.open.delete(k) : this.open.add(k); this.draw(el); });
  },
};

V.config = {
  title: "Configuration",
  async render(el) {
    const c = await api("/api/config");
    el.innerHTML = `<div class="row" style="margin-bottom:10px"><span class="chip">${esc(c.path)}</span><span class="grow"></span>
      <button class="btn" id="c-check">Check</button><button class="btn" id="c-soft">Apply (soft)</button><button class="btn primary" id="c-apply">Save &amp; apply</button></div>
      <div class="editor"><div class="gutter" id="c-g"></div><textarea id="c-t" spellcheck="false"></textarea></div><div id="c-res"></div>`;
    const t = $("#c-t", el), g = $("#c-g", el);
    t.value = c.text;
    const lines = () => { g.innerHTML = Array.from({ length: t.value.split("\n").length }, (_, i) => i + 1).join("<br>"); g.scrollTop = t.scrollTop; };
    t.oninput = lines; t.onscroll = () => g.scrollTop = t.scrollTop; lines();
    t.onkeydown = (e) => { if (e.key === "Tab") { e.preventDefault(); const s = t.selectionStart; t.setRangeText("    ", s, t.selectionEnd, "end"); lines(); }
      if (e.key === "s" && e.ctrlKey) { e.preventDefault(); $("#c-apply", el).click(); } };
    const res = (ok, m) => $("#c-res", el).innerHTML = `<div class="result ${ok ? "ok" : "bad"}">${esc(m)}</div>`;
    $("#c-check", el).onclick = async () => { const r = await api("/api/config/check", { text: t.value }); res(r.ok, r.ok ? `Configuration OK · ${r.protocols} protocols` : r.error); };
    const apply = async (soft) => {
      if (!confirm("Save configuration and reconfigure the daemon?")) return;
      try { const r = await api("/api/config/apply", { text: t.value, soft });
        res(r.ok, r.ok ? ["Reconfigured", ...r.messages].join("\n") : r.error); if (r.ok) toast("Configuration applied", "ok"); }
      catch (e) { res(false, e.message); }
    };
    $("#c-apply", el).onclick = () => apply(false); $("#c-soft", el).onclick = () => apply(true);
  },
};

V.console = {
  title: "Console", hist: [], hi: 0,
  async render(el) {
    el.innerHTML = `<div class="term" id="k-o"><span class="i">rbird console — same commands as birdc. Try: show protocols all, show route count, eval 1+2, help</span>\n</div>
      <div class="prompt"><input id="k-i" placeholder="show route for 10.0.0.1" autocomplete="off"><button class="btn primary" id="k-go">Run</button></div>`;
    const o = $("#k-o", el), i = $("#k-i", el);
    const run = async () => {
      const cmd = i.value.trim(); if (!cmd) return;
      this.hist.push(cmd); this.hi = this.hist.length; i.value = "";
      o.insertAdjacentHTML("beforeend", `<span class="cmd">rbird&gt; ${esc(cmd)}</span>\n`);
      try { const r = await api("/api/cli", { cmd }); o.insertAdjacentHTML("beforeend", `<span class="${r.code ? "e" : ""}">${esc(r.lines.join("\n"))}</span>\n`); }
      catch (e) { o.insertAdjacentHTML("beforeend", `<span class="e">${esc(e.message)}</span>\n`); }
      o.scrollTop = o.scrollHeight;
    };
    $("#k-go", el).onclick = run;
    i.onkeydown = (e) => {
      if (e.key === "Enter") run();
      if (e.key === "ArrowUp" && this.hi > 0) { i.value = this.hist[--this.hi]; e.preventDefault(); }
      if (e.key === "ArrowDown") { this.hi = Math.min(this.hist.length, this.hi + 1); i.value = this.hist[this.hi] || ""; }
    };
    i.focus();
  },
};

V.logs = {
  title: "Logs", every: 2000, last: 0,
  async render(el) {
    this.last = 0;
    el.innerHTML = `<div class="row" style="margin-bottom:10px"><input id="g-q" class="grow" placeholder="Filter log lines…">
      <label class="row" style="flex-direction:row;text-transform:none"><input type="checkbox" id="g-f" checked> follow</label><button class="btn" id="g-c">Clear</button></div><div class="term" id="g-o"></div>`;
    $("#g-c", el).onclick = () => $("#g-o", el).innerHTML = "";
    $("#g-q", el).oninput = () => { const q = $("#g-q", el).value.toLowerCase(); $$("#g-o div", el).forEach((d) => d.classList.toggle("hidden", !!q && !d.textContent.toLowerCase().includes(q))); };
    await this.tick(el);
  },
  async tick(el) {
    const l = await api("/api/logs?after=" + this.last), o = $("#g-o", el);
    if (!o || !l.length) return;
    const q = $("#g-q", el).value.toLowerCase();
    o.insertAdjacentHTML("beforeend", l.map(([n, t]) => {
      const c = t.includes("<ERR>") ? "e" : t.includes("<WARN>") ? "w" : t.includes("<DBG>") ? "d" : "i";
      return `<div class="${c}${q && !t.toLowerCase().includes(q) ? " hidden" : ""}">${esc(t)}</div>`;
    }).join(""));
    this.last = l[l.length - 1][0];
    while (o.children.length > 3000) o.firstChild.remove();
    if ($("#g-f", el).checked) o.scrollTop = o.scrollHeight;
  },
};

V.settings = {
  title: "Settings",
  async render(el) {
    const me = await api("/api/me");
    el.innerHTML = `<div class="glass panel" style="max-width:520px"><h2>Change login</h2><div class="row" style="flex-direction:column;align-items:stretch;gap:12px">
      <label>Username<input id="s-u" value="${esc(me.user)}" autocomplete="username"></label>
      <label>Current password<input id="s-o" type="password" autocomplete="current-password"></label>
      <label>New password (min 8 characters)<input id="s-n" type="password" autocomplete="new-password"></label>
      <label>Repeat new password<input id="s-r" type="password" autocomplete="new-password"></label>
      <button class="btn primary" id="s-go">Save</button><div id="s-res"></div></div></div>
      <div class="glass panel" style="max-width:520px"><h2>About</h2><div class="muted">rbird — BIRD-style BGP daemon written in Rust. Changing the password signs out all other sessions.</div></div>`;
    $("#s-go", el).onclick = async () => {
      const n = $("#s-n", el).value, res = $("#s-res", el);
      if (n !== $("#s-r", el).value) { res.innerHTML = `<div class="result bad">Passwords do not match</div>`; return; }
      try { await api("/api/passwd", { user: $("#s-u", el).value, old: $("#s-o", el).value, new: n });
        res.innerHTML = `<div class="result ok">Saved</div>`; toast("Login updated", "ok"); $("#who").textContent = "Signed in as " + $("#s-u", el).value; }
      catch (e) { res.innerHTML = `<div class="result bad">${esc(e.message)}</div>`; }
    };
  },
};
