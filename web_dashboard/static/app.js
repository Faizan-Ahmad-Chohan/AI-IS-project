/* IDS Console — front-end logic. No external libraries. */
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const SEV_COLOR = {
  critical: "#f87171",
  high: "#fb923c",
  medium: "#fbbf24",
  low: "#38bdf8",
  info: "#94a3b8",
  normal: "#34d399",
};
const STAGE_COLORS = ["#38bdf8", "#10b981", "#f59e0b", "#8b5cf6", "#f87171", "#64748b"];

const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));

const fmt = (n) => Number(n || 0).toLocaleString("en-US");
const sevKey = (s) => String(s || "info").toLowerCase();

const ICONS = {
  alerts: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4a5 5 0 0 1 5 5v3.6l1.5 2.9H5.5L7 12.6V9a5 5 0 0 1 5-5z"/><path d="M10 19a2 2 0 0 0 4 0"/></svg>',
  attacks: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z"/></svg>',
  malware: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="13" r="6"/><path d="M9 4l1.5 3M15 4l-1.5 3M3 11l3 1M21 11l-3 1M4 18l3-1.5M20 18l-3-1.5M12 10v6"/></svg>',
  incidents: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/></svg>',
};

/* ---------- API ---------- */
async function api(path) {
  const res = await fetch(path, { cache: "no-store" });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

/* ---------- Overview ---------- */
function renderKpis(k) {
  const a = String(k.window?.a || "").slice(0, 10);
  const b = String(k.window?.b || "").slice(0, 10);
  const cards = [
    { label: "Total alerts", value: k.alerts, note: `${a || "—"} to ${b || "—"}`, color: "#22d3ee", icon: "alerts" },
    { label: "Attack detections", value: k.attacks, note: `${Number(k.attack_pct || 0).toFixed(1)}% of alerts`, color: "#ef4444", icon: "attacks" },
    { label: "Malware samples", value: k.malware, note: "TUANDROMD RF classifier", color: "#8b5cf6", icon: "malware" },
    { label: "Correlated incidents", value: k.incidents, note: "Alert + malware pairing", color: "#10b981", icon: "incidents" },
  ];
  $("#kpi-grid").innerHTML = cards.map((c) => `
    <article class="card kpi" style="--kpi-color:${c.color}">
      <div class="kpi-top">
        <div class="kpi-label">${esc(c.label)}</div>
        <div class="kpi-icon">${ICONS[c.icon]}</div>
      </div>
      <div class="kpi-value">${fmt(c.value)}</div>
      <div class="kpi-note">${esc(c.note)}</div>
    </article>`).join("");
}

function renderTimeline(points) {
  const box = $("#timeline-chart");
  const note = $("#timeline-note");
  if (!points || !points.length) {
    box.innerHTML = '<p class="card-note">No alerts to chart.</p>';
    note.textContent = "";
    return;
  }
  const W = 720, H = 230;
  const padL = 42, padR = 16, padT = 28, padB = 26;
  const gw = W - padL - padR, gh = H - padT - padB;
  const vals = points.map((p) => p.count);
  const vmax = Math.max(...vals) || 1;
  const n = vals.length;
  const x = (i) => padL + (n === 1 ? gw / 2 : (gw * i) / (n - 1));
  const y = (v) => padT + gh - gh * 0.9 * (v / vmax);
  const coords = vals.map((v, i) => [x(i), y(v)]);
  const line = coords.map(([px, py], i) => `${i ? "L" : "M"}${px.toFixed(1)},${py.toFixed(1)}`).join(" ");
  const area = `${line} L${(padL + gw).toFixed(1)},${(padT + gh).toFixed(1)} L${padL},${(padT + gh).toFixed(1)} Z`;
  const peakI = vals.indexOf(vmax);
  const label = (hr) => `${String(hr).replace("T", " ")}:00`;
  const firstT = label(points[0].hr);
  const lastT = label(points[n - 1].hr);

  let grid = "";
  for (let i = 0; i < 4; i++) {
    const gy = padT + (gh * i) / 3;
    grid += `<line class="grid-line" x1="${padL}" x2="${W - padR}" y1="${gy}" y2="${gy}"/>`;
  }

  box.innerHTML = `
  <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Alerts over time area chart">
    <defs>
      <linearGradient id="areaFill" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#22d3ee" stop-opacity="0.34"/>
        <stop offset="100%" stop-color="#22d3ee" stop-opacity="0.02"/>
      </linearGradient>
      <linearGradient id="lineStroke" x1="0" y1="0" x2="1" y2="0">
        <stop offset="0%" stop-color="#0891b2"/>
        <stop offset="100%" stop-color="#67e8f9"/>
      </linearGradient>
    </defs>
    ${grid}
    <text class="axis-text" x="${padL - 8}" y="${padT + 4}" text-anchor="end">${fmt(vmax)}</text>
    <text class="axis-text" x="${padL - 8}" y="${padT + gh + 3}" text-anchor="end">0</text>
    <path d="${area}" fill="url(#areaFill)"/>
    <path d="${line}" fill="none" stroke="url(#lineStroke)" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round"/>
    <circle cx="${coords[peakI][0]}" cy="${coords[peakI][1]}" r="5" fill="#34d399" stroke="#0f1b33" stroke-width="2.5"/>
    <text class="peak-text" x="${W - padR}" y="14" text-anchor="end">Peak ${fmt(vmax)}/hr @ ${esc(label(points[peakI].hr))}</text>
    <text class="axis-text" x="${padL}" y="${H - 6}" text-anchor="start">${esc(firstT)}</text>
    <text class="axis-text" x="${W - padR}" y="${H - 6}" text-anchor="end">${esc(lastT)}</text>
  </svg>`;
  note.textContent = `${n} hourly buckets`;
}

function renderDonut(items) {
  const box = $("#severity-chart");
  if (!items || !items.length) {
    box.innerHTML = '<p class="card-note">No alerts to chart.</p>';
    return;
  }
  const total = items.reduce((s, it) => s + it.count, 0);
  const denom = total || 1;
  const R = 52, C = 2 * Math.PI * R, SW = 17;
  let offset = 0;
  let arcs = "";
  items.forEach((it) => {
    const col = SEV_COLOR[sevKey(it.label)] || "#22d3ee";
    const frac = it.count / denom;
    const len = Math.max(frac * C, it.count ? 2.5 : 0);
    arcs += `<circle cx="70" cy="70" r="${R}" fill="none" stroke="${col}" stroke-width="${SW}"
      stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}"
      stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 70 70)"/>`;
    offset += frac * C;
  });
  const legend = items.map((it) => {
    const col = SEV_COLOR[sevKey(it.label)] || "#22d3ee";
    const pct = total ? ((100 * it.count) / total).toFixed(1) : "0.0";
    return `<div class="legend-row">
      <span class="legend-dot" style="background:${col}"></span>
      <span class="legend-label">${esc(it.label)}</span>
      <span class="legend-val">${fmt(it.count)} · ${pct}%</span>
    </div>`;
  }).join("");
  box.innerHTML = `
    <div class="donut-wrap">
      <svg class="donut-svg" viewBox="0 0 140 140" role="img" aria-label="Severity distribution donut chart">
        <circle cx="70" cy="70" r="${R}" fill="none" stroke="#14233f" stroke-width="${SW}"/>
        ${arcs}
        <text x="70" y="68" text-anchor="middle" fill="#eaf2ff" font-size="19" font-weight="700">${fmt(total)}</text>
        <text x="70" y="84" text-anchor="middle" fill="#6b7f9e" font-size="8.5" font-weight="700" letter-spacing="1.5">ALERTS</text>
      </svg>
      <div class="donut-legend">${legend}</div>
    </div>`;
}

function renderStages(items) {
  const box = $("#stage-chart");
  if (!items || !items.length) {
    box.innerHTML = '<p class="card-note">No alerts to chart.</p>';
    return;
  }
  const top = items.slice(0, 5);
  const vmax = Math.max(...top.map((it) => it.count)) || 1;
  box.innerHTML = `<div class="stage-list">${top.map((it, i) => {
    const col = STAGE_COLORS[i % STAGE_COLORS.length];
    const pct = Math.max((100 * it.count) / vmax, 2);
    return `<div class="stage-row">
      <div class="stage-head">
        <span class="stage-name">${esc(it.label)}</span>
        <span class="stage-count">${fmt(it.count)}</span>
      </div>
      <div class="stage-track">
        <div class="stage-fill" style="width:${pct.toFixed(1)}%;background:${col};color:${col}"></div>
      </div>
    </div>`;
  }).join("")}</div>`;
}

function renderLatest(rows) {
  const body = $("#latest-body");
  if (!rows || !rows.length) {
    body.innerHTML = '<tr><td colspan="9" class="card-note">No alerts.</td></tr>';
    return;
  }
  body.innerHTML = rows.map((r) => {
    const sev = sevKey(r.severity);
    const score = Number(r.score ?? 0).toFixed(3);
    return `<tr>
      <td class="mono">${esc(r.id)}</td>
      <td class="mono">${esc(String(r.ts || "").replace("T", " "))}</td>
      <td class="mono">${esc(r.src ?? "—")}</td>
      <td class="mono">${esc(r.dst ?? "—")}</td>
      <td>${esc(r.protocol ?? "—")}</td>
      <td>${esc(r.service ?? "—")}</td>
      <td>${esc(r.stage ?? "—")}</td>
      <td><span class="badge sev-${esc(sev)}">${esc(r.severity ?? "info")}</span></td>
      <td class="num">${score}</td>
    </tr>`;
  }).join("");
}

async function loadOverview() {
  try {
    const data = await api("/api/overview");
    renderKpis(data.kpis);
    renderTimeline(data.timeline);
    renderDonut(data.severity);
    renderStages(data.stages);
    renderLatest(data.latest);
    const w = data.kpis.window || {};
    $("#window-chip").textContent = w.a ? `${String(w.a).slice(0, 10)} → ${String(w.b).slice(0, 10)}` : "No data";
  } catch (err) {
    $("#kpi-grid").innerHTML = `<article class="card kpi"><div class="kpi-label">Error</div><div class="kpi-note">${esc(err.message)}</div></article>`;
  }
}

/* ---------- Alerts ---------- */
const alertsState = {
  page: 1, pages: 1, total: 0,
  filters: { severity: "Any", stage: "Any", q: "" },
  rows: [], selectedId: null,
};

function fillSelect(sel, values, current) {
  sel.innerHTML = values.map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join("");
  sel.value = values.includes(current) ? current : "Any";
}

function renderAlertDetail(row) {
  const badge = $("#detail-badge");
  const list = $("#detail-list");
  if (!row) {
    badge.textContent = "NO MATCH";
    badge.className = "badge sev-info";
    $("#detail-score-label").textContent = "SCORE —";
    $("#detail-score-fill").style.width = "0%";
    list.innerHTML = '<div><dt>Alert</dt><dd>No alert selected</dd></div>';
    return;
  }
  const sev = sevKey(row.severity);
  const score = Number(row.score ?? 0);
  badge.textContent = row.severity ?? "info";
  badge.className = `badge sev-${sev}`;
  $("#detail-score-label").textContent = `SCORE ${score.toFixed(3)}`;
  $("#detail-score-fill").style.width = `${Math.max(0, Math.min(100, score * 100)).toFixed(1)}%`;
  const ts = String(row.ts ?? "").replace("T", " ");
  const fields = [
    ["Alert ID / Timestamp", `#${row.id ?? "—"}  ·  ${ts || "—"}`],
    ["Source IP", row.src ?? "—"],
    ["Destination IP", row.dst ?? "—"],
    ["Protocol / Service", `${row.protocol ?? "—"} / ${row.service ?? "—"}`],
    ["TCP Flag", row.flag ?? "—"],
    ["Kill-Chain Stage", row.stage ?? "—"],
    ["Model Verdict", row.prediction ?? "—"],
  ];
  list.innerHTML = fields.map(([k, v]) =>
    `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`
  ).join("");
}

function selectAlertRow(id) {
  alertsState.selectedId = id;
  $$("#alerts-body tr.alert-row").forEach((tr) => {
    tr.classList.toggle("selected", tr.dataset.id === String(id));
  });
  const row = alertsState.rows.find((r) => String(r.id) === String(id));
  renderAlertDetail(row || null);
}

function renderAlertsPage(data) {
  alertsState.page = data.page;
  alertsState.pages = data.pages;
  alertsState.total = data.total;
  alertsState.rows = data.rows || [];

  const opts = data.filter_options || { severity: ["Any"], stage: ["Any"] };
  fillSelect($("#f-severity"), opts.severity, alertsState.filters.severity);
  fillSelect($("#f-stage"), opts.stage, alertsState.filters.stage);
  $("#f-search").value = alertsState.filters.q;

  const body = $("#alerts-body");
  if (!alertsState.rows.length) {
    body.innerHTML = '<tr><td colspan="10" class="empty">No alerts match these filters.</td></tr>';
    renderAlertDetail(null);
  } else {
    body.innerHTML = alertsState.rows.map((r) => {
      const sev = sevKey(r.severity);
      const score = Number(r.score ?? 0).toFixed(3);
      return `<tr class="alert-row" data-id="${esc(r.id)}">
        <td class="mono">${esc(r.id)}</td>
        <td class="mono">${esc(String(r.ts ?? "").replace("T", " "))}</td>
        <td class="mono">${esc(r.src ?? "—")}</td>
        <td class="mono">${esc(r.dst ?? "—")}</td>
        <td>${esc(r.protocol ?? "—")}</td>
        <td>${esc(r.service ?? "—")}</td>
        <td>${esc(r.flag ?? "—")}</td>
        <td>${esc(r.stage ?? "—")}</td>
        <td><span class="badge sev-${esc(sev)}">${esc(r.severity ?? "info")}</span></td>
        <td class="num">${score}</td>
      </tr>`;
    }).join("");
    selectAlertRow(alertsState.rows[0].id);
  }

  $("#alerts-count").textContent = `${fmt(alertsState.total)} alerts match`;
  $("#alerts-page-label").textContent = `Page ${alertsState.page} of ${alertsState.pages}`;
  $("#alerts-prev").disabled = alertsState.page <= 1;
  $("#alerts-next").disabled = alertsState.page >= alertsState.pages;
}

async function loadAlerts(page = 1) {
  const p = new URLSearchParams({
    page: String(page),
    severity: alertsState.filters.severity,
    stage: alertsState.filters.stage,
    q: alertsState.filters.q,
  });
  try {
    const data = await api(`/api/alerts?${p.toString()}`);
    renderAlertsPage(data);
  } catch (err) {
    $("#alerts-body").innerHTML = `<tr><td colspan="10" class="empty">${esc(err.message)}</td></tr>`;
    $("#alerts-count").textContent = "Error";
  }
}

function readAlertFilters() {
  alertsState.filters = {
    severity: $("#f-severity").value || "Any",
    stage: $("#f-stage").value || "Any",
    q: $("#f-search").value.trim(),
  };
}

function initAlerts() {
  $("#alert-filters").addEventListener("submit", (e) => {
    e.preventDefault();
    readAlertFilters();
    loadAlerts(1);
  });
  $("#f-reset").addEventListener("click", () => {
    $("#f-severity").value = "Any";
    $("#f-stage").value = "Any";
    $("#f-search").value = "";
    readAlertFilters();
    loadAlerts(1);
  });
  $("#alerts-prev").addEventListener("click", () => {
    if (alertsState.page > 1) loadAlerts(alertsState.page - 1);
  });
  $("#alerts-next").addEventListener("click", () => {
    if (alertsState.page < alertsState.pages) loadAlerts(alertsState.page + 1);
  });
  $("#alerts-body").addEventListener("click", (e) => {
    const tr = e.target.closest("tr.alert-row");
    if (tr) selectAlertRow(tr.dataset.id);
  });
}

/* ---------- Live Capture ---------- */
const liveState = { timer: null, status: null, ifacesLoaded: false, busy: false };

async function postLive(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function setLiveState(text, cls) {
  const el = $("#live-state");
  el.textContent = text || "";
  el.className = `live-state${cls ? " " + cls : ""}`;
}

function fillLiveInterfaces(items) {
  const sel = $("#live-iface");
  const prev = sel.value;
  const list = items && items.length ? items : [{ label: "Default card", name: "" }];
  sel.innerHTML = list.map((it) =>
    `<option value="${esc(it.name)}">${esc(it.label)}</option>`
  ).join("");
  if (list.some((it) => it.name === prev)) sel.value = prev;
}

function renderLiveNotice(data) {
  const box = $("#live-notice");
  if (!data.notice) {
    box.hidden = true;
    return;
  }
  $("#live-notice-text").textContent = data.notice;
  $("#live-notice-help").textContent = data.help || "";
  $("#live-notice-help").hidden = !data.help;
  box.hidden = false;
}

function renderLiveCounters(data) {
  const st = data.stats || {};
  $("#live-packets").textContent = fmt(st.packets);
  $("#live-flows").textContent = fmt(st.flows);
  $("#live-normal").textContent = fmt(st.normal);
  $("#live-suspicious").textContent = fmt(st.suspicious);
  $("#live-attacks").textContent = fmt(st.attacks);
  $("#live-suppressed").textContent = fmt(st.suppressed);
  const active = Boolean(st.packets || st.flows);
  $("#live-attacks-note").textContent = active
    ? `this session · ${fmt(data.saved_total)} saved total`
    : `saved in live_alerts.db: ${fmt(data.saved_total)}`;
}

function renderLiveRows(data) {
  const body = $("#live-body");
  const rows = data.flows || [];
  const endpoint = (ip, port) => {
    const p = Number(port);
    return p > 0 ? `${ip ?? "—"}:${p}` : String(ip ?? "—");
  };
  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="8" class="empty">No flows yet. Start capture to see traffic.</td></tr>';
    return;
  }
  body.innerHTML = rows.map((r) => {
    const label = String(r.label || "normal").toLowerCase();
    const cls = label === "attack" ? "lbl-attack" : label === "suspicious" ? "lbl-suspicious" : "lbl-normal";
    const score = Number(r.score ?? 0).toFixed(3);
    return `<tr>
      <td class="mono">${esc(r.ts ?? "—")}</td>
      <td class="mono">${esc(endpoint(r.src, r.sport))}</td>
      <td class="mono">${esc(endpoint(r.dst, r.dport))}</td>
      <td>${esc(r.protocol ?? "—")}</td>
      <td>${esc(r.service ?? "—")}</td>
      <td>${esc(r.flag ?? "—")}</td>
      <td><span class="badge ${cls}">${esc(label)}</span></td>
      <td class="num">${score}</td>
    </tr>`;
  }).join("");
  $("#live-note").textContent = data.mode === "live"
    ? `live session · ${fmt(rows.length)} flows in window`
    : `saved in output/live_alerts.db · ${fmt(rows.length)} rows`;
}

function renderLiveControls(data) {
  const st = data.stats || {};
  const running = Boolean(data.running);
  $("#live-iface").disabled = running || liveState.busy;
  $("#live-start").disabled = running || liveState.busy || !data.ready || !data.admin;
  $("#live-stop").disabled = !running || liveState.busy;
  if (st.error) {
    setLiveState(`Problem: ${st.error}`, "err");
  } else if (running) {
    setLiveState("Listening for packets…", "ok");
  } else if (st.packets || st.flows) {
    setLiveState("Stopped.", "");
  } else {
    setLiveState(data.ready_message || "", data.ready ? "ok" : "err");
  }
}

function applyLiveStatus(data) {
  liveState.status = data;
  if (!liveState.ifacesLoaded) {
    fillLiveInterfaces(data.interfaces);
    liveState.ifacesLoaded = true;
  }
  renderLiveNotice(data);
  renderLiveCounters(data);
  renderLiveRows(data);
  renderLiveControls(data);
}

async function loadLive() {
  try {
    applyLiveStatus(await api("/api/live/status"));
  } catch (err) {
    setLiveState(`Error: ${err.message}`, "err");
  }
}

async function startLive() {
  if (liveState.busy) return;
  liveState.busy = true;
  if (liveState.status) renderLiveControls(liveState.status);
  try {
    const res = await postLive("/api/live/start", { iface: $("#live-iface").value || "" });
    liveState.busy = false;
    if (res.status) applyLiveStatus(res.status);
    if (!res.ok) setLiveState(res.message || "Cannot start capture.", "err");
    else setLiveState("Listening for packets…", "ok");
  } catch (err) {
    liveState.busy = false;
    setLiveState(`Error: ${err.message}`, "err");
  } finally {
    liveState.busy = false;
    if (liveState.status) renderLiveControls(liveState.status);
  }
}

async function stopLive() {
  if (liveState.busy) return;
  liveState.busy = true;
  if (liveState.status) renderLiveControls(liveState.status);
  try {
    const res = await postLive("/api/live/stop", {});
    liveState.busy = false;
    if (res.status) applyLiveStatus(res.status);
    if (res.ok) setLiveState("Stopped.", "");
  } catch (err) {
    liveState.busy = false;
    setLiveState(`Error: ${err.message}`, "err");
  } finally {
    liveState.busy = false;
    if (liveState.status) renderLiveControls(liveState.status);
  }
}

function stopLivePolling() {
  if (liveState.timer) {
    clearInterval(liveState.timer);
    liveState.timer = null;
  }
}

function startLivePolling() {
  stopLivePolling();
  loadLive();
  liveState.timer = setInterval(() => {
    if (currentScreen === "live" && !liveState.busy) loadLive();
  }, 1000);
}

function initLive() {
  $("#live-start").addEventListener("click", startLive);
  $("#live-stop").addEventListener("click", stopLive);
}

/* ---------- Incidents ---------- */
const incidentsState = { page: 1, pages: 1, total: 0, rows: [], selectedId: null };

function renderIncidentDetail(row) {
  const badge = $("#incident-badge");
  const list = $("#incident-detail-list");
  if (!row) {
    badge.textContent = "NO INCIDENT";
    badge.className = "badge sev-info";
    $("#incident-risk-label").textContent = "RISK —";
    $("#incident-risk-fill").style.width = "0%";
    list.innerHTML = '<div><dt>Incident</dt><dd>No incident selected</dd></div>';
    return;
  }
  const sev = sevKey(row.severity);
  const risk = Number(row.risk_score ?? 0);
  badge.textContent = row.severity ?? "info";
  badge.className = `badge sev-${sev}`;
  $("#incident-risk-label").textContent = `RISK ${risk.toFixed(2)}`;
  $("#incident-risk-fill").style.width = `${Math.max(0, Math.min(100, (risk / 3) * 100)).toFixed(1)}%`;
  const ts = String(row.ts ?? "").replace("T", " ");
  const prob = row.probability == null ? "—" : Number(row.probability).toFixed(4);
  const fields = [
    ["Incident / Alert time", `#${row.id ?? "—"}  ·  ${ts || "—"}`],
    ["Endpoints", `${row.src ?? "—"} -> ${row.dst ?? "—"}`],
    ["Kill-Chain Stage", row.stage ?? "—"],
    ["Severity", row.severity ?? "—"],
    ["Malware sample", row.sample_id ?? "—"],
    ["P(malware)", prob],
    ["Risk score", risk.toFixed(2)],
    ["Note", row.note ?? "—"],
  ];
  list.innerHTML = fields.map(([k, v]) =>
    `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`
  ).join("");
}

function selectIncidentRow(id) {
  incidentsState.selectedId = id;
  $$("#incidents-body tr.incident-row").forEach((tr) => {
    tr.classList.toggle("selected", tr.dataset.id === String(id));
  });
  const row = incidentsState.rows.find((r) => String(r.id) === String(id));
  renderIncidentDetail(row || null);
}

function renderIncidentsPage(data) {
  incidentsState.page = data.page;
  incidentsState.pages = data.pages;
  incidentsState.total = data.total;
  incidentsState.rows = data.rows || [];
  const body = $("#incidents-body");
  if (!incidentsState.rows.length) {
    body.innerHTML = '<tr><td colspan="9" class="empty">No correlated incidents.</td></tr>';
    renderIncidentDetail(null);
  } else {
    body.innerHTML = incidentsState.rows.map((r) => {
      const sev = sevKey(r.severity);
      const prob = r.probability == null ? "—" : Number(r.probability).toFixed(4);
      const risk = Number(r.risk_score ?? 0).toFixed(2);
      const ts = String(r.ts ?? "—").replace("T", " ");
      return `<tr class="incident-row" data-id="${esc(r.id)}">
        <td class="mono">${esc(r.id)}</td>
        <td class="mono">${esc(ts)}</td>
        <td class="mono">${esc(r.src ?? "—")}</td>
        <td class="mono">${esc(r.dst ?? "—")}</td>
        <td>${esc(r.stage ?? "—")}</td>
        <td><span class="badge sev-${esc(sev)}">${esc(r.severity ?? "info")}</span></td>
        <td class="mono">${esc(r.sample_id ?? "—")}</td>
        <td class="num">${prob}</td>
        <td class="num">${risk}</td>
      </tr>`;
    }).join("");
    selectIncidentRow(incidentsState.rows[0].id);
  }
  $("#incidents-count").textContent = `${fmt(incidentsState.total)} incidents`;
  $("#incidents-page-label").textContent = `Page ${incidentsState.page} of ${incidentsState.pages}`;
  $("#incidents-prev").disabled = incidentsState.page <= 1;
  $("#incidents-next").disabled = incidentsState.page >= incidentsState.pages;
}

async function loadIncidents(page = 1) {
  try {
    const data = await api(`/api/incidents?page=${encodeURIComponent(page)}`);
    renderIncidentsPage(data);
  } catch (err) {
    $("#incidents-body").innerHTML = `<tr><td colspan="9" class="empty">${esc(err.message)}</td></tr>`;
    $("#incidents-count").textContent = "Error";
  }
}

function initIncidents() {
  $("#incidents-prev").addEventListener("click", () => {
    if (incidentsState.page > 1) loadIncidents(incidentsState.page - 1);
  });
  $("#incidents-next").addEventListener("click", () => {
    if (incidentsState.page < incidentsState.pages) loadIncidents(incidentsState.page + 1);
  });
  $("#incidents-body").addEventListener("click", (e) => {
    const tr = e.target.closest("tr.incident-row");
    if (tr) selectIncidentRow(tr.dataset.id);
  });
}

/* ---------- Predict ---------- */
const PREDICT_MAX_BYTES = 2 * 1024 * 1024;
const predictState = { busy: false };

function setPredictStatus(text, cls) {
  const el = $("#predict-status");
  el.textContent = text || "";
  el.className = `predict-status${cls ? " " + cls : ""}`;
}

function showPredictError(text) {
  const box = $("#predict-error");
  box.textContent = text || "";
  box.hidden = !text;
}

function renderPredictResult(data) {
  $("#predict-rows").textContent = fmt(data.rows_scored);
  $("#predict-attacks").textContent = fmt(data.attacks);
  $("#predict-normal").textContent = fmt(data.normal);
  $("#predict-mean").textContent = Number(data.mean_score ?? 0).toFixed(4);
  const rows = data.rows || [];
  $("#predict-note").textContent = `scored in memory · ${fmt(rows.length)} rows`;
  if (!rows.length) {
    $("#predict-body").innerHTML = '<tr><td colspan="7" class="empty">No rows scored.</td></tr>';
    return;
  }
  $("#predict-body").innerHTML = rows.map((r) => {
    const attack = String(r.prediction || "").toLowerCase() === "attack";
    const cls = attack ? "lbl-attack" : "lbl-normal";
    const sev = sevKey(r.severity);
    const score = Number(r.score ?? 0).toFixed(3);
    return `<tr>
      <td class="mono">${esc(r.row)}</td>
      <td><span class="badge ${cls}">${esc(r.prediction)}</span></td>
      <td class="num">${score}</td>
      <td><span class="badge sev-${esc(sev)}">${esc(r.severity)}</span></td>
      <td>${esc(r.protocol_type ?? "—")}</td>
      <td>${esc(r.service ?? "—")}</td>
      <td>${esc(r.flag ?? "—")}</td>
    </tr>`;
  }).join("");
}

function resetPredict() {
  $("#predict-file").value = "";
  showPredictError("");
  setPredictStatus("No file selected.", "");
  renderPredictResult({ rows_scored: 0, attacks: 0, normal: 0, mean_score: 0, rows: [] });
  $("#predict-note").textContent = "—";
}

async function scorePredict(e) {
  e.preventDefault();
  if (predictState.busy) return;
  const file = ($("#predict-file").files || [])[0];
  showPredictError("");
  if (!file) {
    setPredictStatus("Choose a CSV file first.", "err");
    return;
  }
  if (file.size > PREDICT_MAX_BYTES) {
    setPredictStatus("The CSV file is too large.", "err");
    showPredictError("The CSV file is too large. The limit is 2 MB.");
    return;
  }
  predictState.busy = true;
  $("#predict-run").disabled = true;
  setPredictStatus(`Scoring ${file.name}…`, "");
  try {
    const text = await file.text();
    const res = await postLive("/api/predict", { csv: text });
    renderPredictResult(res);
    const extra = (res.extra_columns || []).length
      ? ` Ignored extra columns: ${res.extra_columns.join(", ")}.`
      : "";
    setPredictStatus(`Scored ${fmt(res.rows_scored)} rows from ${file.name}.${extra}`, "ok");
  } catch (err) {
    $("#predict-body").innerHTML = '<tr><td colspan="7" class="empty">No rows scored.</td></tr>';
    $("#predict-note").textContent = "—";
    setPredictStatus("Scoring failed.", "err");
    showPredictError(err.message);
  } finally {
    predictState.busy = false;
    $("#predict-run").disabled = false;
  }
}

function initPredict() {
  $("#predict-form").addEventListener("submit", scorePredict);
  $("#predict-clear").addEventListener("click", resetPredict);
  renderPredictResult({ rows_scored: 0, attacks: 0, normal: 0, mean_score: 0, rows: [] });
  $("#predict-note").textContent = "—";
}

/* ---------- Router ---------- */
const SCREEN_META = {
  overview: ["Overview", "Saved alert data from output/alerts.db", loadOverview],
  alerts: ["Alerts", "Filter and inspect the saved alert log", () => loadAlerts(alertsState.page)],
  live: ["Live Capture", "Score flows on this laptop in real time", loadLive],
  incidents: ["Incidents", "Correlated alert and malware pairs", () => loadIncidents(incidentsState.page)],
  predict: ["Predict", "Score a CSV of NSL-KDD rows with the saved model", null],
};

let currentScreen = "overview";

function showScreen(key) {
  if (!SCREEN_META[key]) return;
  const changed = currentScreen !== key;
  currentScreen = key;
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.screen === key));
  $$(".screen").forEach((s) => s.classList.toggle("active", s.id === `screen-${key}`));
  const [title, sub] = SCREEN_META[key];
  $("#page-title").textContent = title;
  $("#page-sub").textContent = sub;
  if (changed) {
    if (key === "alerts") loadAlerts(alertsState.page);
    if (key === "incidents") loadIncidents(incidentsState.page);
    if (key === "live") startLivePolling();
    else stopLivePolling();
  }
}

function refreshCurrent() {
  const fn = SCREEN_META[currentScreen][2];
  if (fn) fn();
}

$$(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => showScreen(btn.dataset.screen));
});
$("#refresh-btn").addEventListener("click", refreshCurrent);

initAlerts();
initLive();
initIncidents();
initPredict();
showScreen("overview");
loadOverview();
