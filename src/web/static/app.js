// rbird web UI — core: API client, login, router, toasts.
"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const V = {}; // views registry (filled by views.js)
let current = null, timer = null;

async function api(path, body, method) {
  const opt = { method: method || (body !== undefined ? "POST" : "GET"), headers: { "X-Rbird": "1" }, credentials: "same-origin" };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  let r;
  try { r = await fetch(path, opt); } catch (e) { setLive(false); throw new Error("Connection to rbird lost"); }
  setLive(true);
  if (r.status === 401 && path !== "/api/login") { showLogin(); throw new Error("Session expired"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

function toast(msg, kind = "") {
  const t = document.createElement("div");
  t.className = "toast " + kind;
  t.textContent = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => { t.style.transition = ".4s"; t.style.opacity = "0"; setTimeout(() => t.remove(), 400); }, 3800);
}

function setLive(on) {
  const l = $("#live");
  l.classList.toggle("off", !on);
  l.lastChild.textContent = on ? "connected" : "disconnected";
}

function fmtDur(s) {
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
}
const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");
const pill = (s) => `<span class="pill ${esc(s)}">${esc(s)}</span>`;

function showLogin() {
  stopTimer();
  $("#shell").classList.add("hidden");
  $("#login").classList.remove("hidden");
  setTimeout(() => $("#l-user").focus(), 50);
}

async function showShell() {
  $("#login").classList.add("hidden");
  $("#shell").classList.remove("hidden");
  try {
    const me = await api("/api/me");
    $("#who").textContent = "Signed in as " + me.user;
    const st = await api("/api/status");
    $("#rid").textContent = "router id " + st.router_id;
  } catch (e) { return; }
  route();
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("#login-form button"), err = $("#login-err");
  btn.disabled = true; err.textContent = "";
  try {
    await api("/api/login", { user: $("#l-user").value, password: $("#l-pass").value });
    $("#l-pass").value = "";
    showShell();
  } catch (x) {
    err.textContent = x.message;
    const c = $(".login-card"); c.classList.remove("shake"); void c.offsetWidth; c.classList.add("shake");
  } finally { btn.disabled = false; }
});

$("#logout").addEventListener("click", async () => {
  try { await api("/api/logout", {}); } catch (e) {}
  showLogin();
});

function stopTimer() { if (timer) clearInterval(timer); timer = null; }

async function route() {
  const name = (location.hash.slice(1) || "dashboard").split("?")[0];
  const v = V[name] || V.dashboard;
  if (current && current.leave) current.leave();
  stopTimer();
  current = v;
  $$("#nav a").forEach((a) => a.classList.toggle("on", a.dataset.view === name));
  $("#title").textContent = v.title;
  const el = $("#view");
  el.innerHTML = `<div class="empty"><span class="spin"></span></div>`;
  el.style.animation = "none"; void el.offsetWidth; el.style.animation = "";
  try { await v.render(el); } catch (e) { el.innerHTML = `<div class="empty">${esc(e.message)}</div>`; }
  if (v.tick && v.every) timer = setInterval(() => { if (current === v) v.tick(el).catch(() => {}); }, v.every);
}

$$("#nav a").forEach((a) => a.addEventListener("click", () => { location.hash = a.dataset.view; }));
window.addEventListener("hashchange", () => { if (!$("#shell").classList.contains("hidden")) route(); });

// Boot: check existing session
window.addEventListener("load", async () => {
  try { await api("/api/me"); showShell(); } catch (e) { showLogin(); }
});
