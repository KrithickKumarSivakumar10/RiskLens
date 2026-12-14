/* ==========================================================================
   RiskLens — vanilla JS SPA, no build step, no external dependencies.
   Talks to the FastAPI backend (see backend/app/main.py for the contract).
   ========================================================================== */

const BAND_COLORS = { Critical: "#e6486a", High: "#d98a3d", Medium: "#c9a53b", Low: "#4fae7f" }; // must match styles.css :root --critical/--high/--medium/--low
const BAND_ORDER = ["Critical", "High", "Medium", "Low"];

// Display-only friendly names for known local scan targets. Deliberately
// NOT part of app/assets.py's normalize_asset() on the backend -- that
// module's whole design principle is "never guess app identity from a
// port, only collapse verified machine-identity aliases." This list is
// the opposite: an explicit, human-confirmed mapping of "this exact
// port on this exact machine is this exact app," safe to hardcode
// because a person verified it, not inferred it. asset/port in the data
// itself are untouched -- this only changes what the UI *displays*.
// Add a line here any time a new local target gets stood up.
const KNOWN_TARGETS = {
  "localhost:3000": "Juice Shop",
  "juice-shop.local:3000": "Juice Shop",
  "juice-shop.local": "Juice Shop",
  "localhost:9080": "WebGoat",
  "webgoat.local:9080": "WebGoat",
  "webgoat.local": "WebGoat",
  "localhost:8888": "Log4Shell App",
  "payments-api.local:8888": "Payments API (Log4Shell)",
  "payments-api.local": "Payments API",
  "demo.testfire.net": "Altoro Mutual Banking",
  "demo.testfire.net:80": "Altoro Mutual Banking",
  "demo.testfire.net:443": "Altoro Mutual Banking",
  "host.docker.internal": "Host Docker System",
  "localhost": "Host Infrastructure",
};

function assetKey(asset, port) { return port ? `${asset}:${port}` : asset; }
function assetLabel(asset, port) {
  return KNOWN_TARGETS[assetKey(asset, port)] || assetKey(asset, port);
}
// mirrors backend/app/ticketing/github_ticket.py SLA_DAYS exactly -- keep in sync
const SLA_DAYS = { Critical: 2, High: 7, Medium: 30, Low: 90 };
const PAGE_SIZE = 12;

function getFindingScanners(f) {
  if (!f) return [];
  if (Array.isArray(f.contributing_scanners) && f.contributing_scanners.length) {
    return f.contributing_scanners;
  }
  if (typeof f.contributing_scanners === "string" && f.contributing_scanners.trim()) {
    try {
      const parsed = JSON.parse(f.contributing_scanners);
      if (Array.isArray(parsed) && parsed.length) return parsed;
    } catch (_) {
      return f.contributing_scanners.split(",").map((s) => s.trim()).filter(Boolean);
    }
  }
  if (f.source_scanner) return [f.source_scanner];
  return [];
}

function renderScannerChips(scanners) {
  if (!scanners || !scanners.length) return `<span class="scanner-chip">unknown</span>`;
  return scanners.map((s) => `<span class="scanner-chip scanner-chip-${escapeHtml(String(s).toLowerCase())}">${escapeHtml(s)}</span>`).join("");
}

const state = {
  apiBase: localStorage.getItem("risklens_api") || "http://localhost:8000",
  token: sessionStorage.getItem("risklens_token") || null,
  username: sessionStorage.getItem("risklens_user") || null,
  role: sessionStorage.getItem("risklens_role") || null,
  metric: null,
  history: [],
  findings: [],
  bandFilter: "All",
  assetFilter: "",
  statusFilter: "Open", // default hides Resolved/False Positive noise — the whole point of tracking status
  search: "",
  sortKey: "risk_score",
  sortDir: "desc",
  page: 1,
  selected: new Set(),
  ticketSelection: null, // array of finding_ids when ticketing a hand-picked set
  ticketsCreated: [],
  uploadFiles: { zap: null, nuclei: null, nmap: null },
};

// ---------------------------------------------------------------------
// API helpers
// ---------------------------------------------------------------------
async function api(path, opts = {}) {
  const headers = opts.headers || {};
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  const res = await fetch(`${state.apiBase}${path}`, { ...opts, headers });
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = j.detail || msg; } catch (_) {}
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return res.status === 204 ? null : res.json();
}

function toast(message, type = "info") {
  const stack = document.getElementById("toastStack");
  const el = document.createElement("div");
  el.className = `toast toast-${type}`;
  const iconName = { success: "checkCircle", error: "alertTriangle", info: "info" }[type] || "info";
  el.innerHTML = `<span>${icon(iconName)}</span><span>${escapeHtml(message)}</span>`;
  stack.appendChild(el);
  setTimeout(() => { el.classList.add("toast-out"); setTimeout(() => el.remove(), 220); }, 3800);
}

function escapeHtml(s) {
  if (s === null || s === undefined) return "";
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Rows/cards built as plain <div>/<tr> with a click handler (asset rows,
// the spotlight card, SLA rows, asset cards, findings table rows) are
// invisible to keyboard and screen-reader users by default -- a <div>
// never receives focus and Enter/Space do nothing on it. This makes one
// already-clickable element properly operable instead: focusable,
// announced as a button, and answering Enter/Space the same as a click.
function makeKeyClickable(el) {
  el.tabIndex = 0;
  el.setAttribute("role", "button");
  el.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); el.click(); }
  });
}

// ---------------------------------------------------------------------
// Icon set -- single-stroke, currentColor, matches the hand-drawn nav
// icons already in index.html (1.5-1.6 stroke-width, rounded caps).
// Every dynamic template string uses this instead of emoji -- a raw
// emoji icon set is one of the most recognizable "generated dashboard"
// tells, and it can't be recolored, sized, or theme-matched consistently
// the way a real icon system can.
// ---------------------------------------------------------------------
const ICONS = {
  inbox: '<path d="M2.5 9.5h4l1.3 2h4.4l1.3-2h4" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M2.5 9.5 4 3.5a1 1 0 0 1 1-.8h8a1 1 0 0 1 1 .8l1.5 6v4a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1v-4Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/>',
  checkCircle: '<circle cx="9" cy="9" r="6.75" stroke="currentColor" stroke-width="1.5"/><path d="M6 9.2l2 2 4-4.4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>',
  trendDown: '<path d="M2.5 5.5l5 5 3-3 4.5 4.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M11.5 12h3.5v-3.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>',
  flame: '<path d="M9 2.5c.4 2 2 2.8 2 5a2 2 0 0 1-4 0c0-.7.3-1.1.6-1.6C6.3 7 6 9 6 10.5a3 3 0 0 0 6 0c0-3-1.5-4.5-3-8Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>',
  target: '<circle cx="9" cy="9" r="6.5" stroke="currentColor" stroke-width="1.4"/><circle cx="9" cy="9" r="3.4" stroke="currentColor" stroke-width="1.4"/><circle cx="9" cy="9" r=".9" fill="currentColor"/>',
  ticket: '<path d="M2.8 6.5A1.8 1.8 0 0 1 4.6 4.7h8.8a1.8 1.8 0 0 1 1.8 1.8v.9a1.3 1.3 0 0 0 0 2.5v.9a1.8 1.8 0 0 1-1.8 1.8H4.6a1.8 1.8 0 0 1-1.8-1.8v-.9a1.3 1.3 0 0 0 0-2.5v-.9Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>',
  bolt: '<path d="M9.8 2 4.5 10h3.3l-.6 6L12.5 8H9.2l.6-6Z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/>',
  bug: '<circle cx="9" cy="10" r="4" stroke="currentColor" stroke-width="1.4"/><path d="M9 6V4M6.5 7 4.5 5M11.5 7l2-2M5 10H2.5M15.5 10H13M6.5 13l-2 2M11.5 13l2 2" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>',
  mapPin: '<path d="M9 16s5-4.5 5-8.5a5 5 0 0 0-10 0C4 11.5 9 16 9 16Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><circle cx="9" cy="7.3" r="1.7" stroke="currentColor" stroke-width="1.4"/>',
  trash: '<path d="M3.5 5.5h11M7.2 5.5V3.8a1 1 0 0 1 1-1h1.6a1 1 0 0 1 1 1v1.7M5.3 5.5l.6 8.4a1.2 1.2 0 0 0 1.2 1.1h4a1.2 1.2 0 0 0 1.2-1.1l.6-8.4" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>',
  checkSm: '<path d="M3.5 9l3.2 3.2L14.5 4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>',
  xSm: '<path d="M4.5 4.5l9 9M13.5 4.5l-9 9" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
  alertTriangle: '<path d="M9 2.5 16 15H2L9 2.5Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M9 7.2v3.3" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/><circle cx="9" cy="12.6" r=".9" fill="currentColor"/>',
  pin: '<path d="M9 15.5s4.3-4 4.3-7.5a4.3 4.3 0 1 0-8.6 0c0 3.5 4.3 7.5 4.3 7.5Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><circle cx="9" cy="7.7" r="1.5" stroke="currentColor" stroke-width="1.4"/>',
  search: '<circle cx="7.8" cy="7.8" r="5" stroke="currentColor" stroke-width="1.4"/><path d="M15 15l-3.3-3.3" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>',
  compass: '<circle cx="9" cy="9" r="6.5" stroke="currentColor" stroke-width="1.4"/><path d="M11.5 6.5 9.8 9.8 6.5 11.5 8.2 8.2z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/>',
  arrowRight: '<path d="M3 9h11.5M10 4.5 14.5 9 10 13.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>',
  radar: '<circle cx="9" cy="9" r="7" stroke="currentColor" stroke-width="1.3"/><circle cx="9" cy="9" r="4" stroke="currentColor" stroke-width="1.1" opacity=".6"/><path d="M9 9V3.2" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/><circle cx="9" cy="9" r=".9" fill="currentColor"/>',
  info: '<circle cx="9" cy="9" r="6.5" stroke="currentColor" stroke-width="1.4"/><path d="M9 8.2v4M9 5.8h.01" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
  shieldAlert: '<path d="M9 2.2 3 4.6v4.2c0 4 2.6 6.9 6 7.4 3.4-.5 6-3.4 6-7.4V4.6L9 2.2Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M9 6.2v3.3M9 12h.01" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
};
function icon(name, extra = "") {
  return `<svg class="icon-svg ${extra}" width="1em" height="1em" viewBox="0 0 18 18" fill="none" aria-hidden="true">${ICONS[name] || ""}</svg>`;
}

function sourceBadge(dataSource) {
  // Distinguishes findings from a real scan against a live target from
  // bundled demo/fixture data -- never let the two look indistinguishable
  // in the UI (see conversation: a mixed real+demo dataset must be labeled).
  if (dataSource === "demo_fixture") {
    return '<span class="source-badge source-demo" title="Bundled demo/fixture data -- not from a live scan"><span class="source-dot source-dot-demo"></span>Demo</span>';
  }
  return '<span class="source-badge source-live" title="From a real scan against a live target"><span class="source-dot source-dot-live"></span>Live</span>';
}
function hexAlpha(hex, alpha) {
  const c = hex.replace("#", "");
  const r = parseInt(c.substring(0, 2), 16), g = parseInt(c.substring(2, 4), 16), b = parseInt(c.substring(4, 6), 16);
  return `rgba(${r},${g},${b},${alpha})`;
}

// ---------------------------------------------------------------------
// SLA helpers (mirrors backend SLA_DAYS)
// ---------------------------------------------------------------------
function slaInfo(f) {
  // Anchored to first_seen_at (set once, preserved across every re-scan --
  // see db.record_findings) NOT scan_timestamp (which is overwritten on
  // every re-ingest, including a scan that just re-confirms an
  // already-open finding is still there). Anchoring to scan_timestamp
  // was a real bug: it silently reset the SLA clock to full every time
  // a Critical finding got re-detected, hiding how overdue it actually
  // was. Falls back to scan_timestamp for any pre-migration row that
  // predates first_seen_at.
  const slaDays = SLA_DAYS[f.risk_band] ?? 30;
  const anchor = f.first_seen_at || f.scan_timestamp;
  if (!anchor) return { slaDays, daysElapsed: null, daysRemaining: null, status: "ok", label: `SLA ${slaDays}d` };
  const scanned = new Date(anchor).getTime();
  if (isNaN(scanned)) return { slaDays, daysElapsed: null, daysRemaining: null, status: "ok", label: `SLA ${slaDays}d` };
  const daysElapsed = (Date.now() - scanned) / 86400000;
  const daysRemaining = slaDays - daysElapsed;
  let status = "ok";
  if (daysRemaining < 0) status = "breached";
  else if (daysRemaining <= slaDays * 0.25) status = "soon";
  const label = daysRemaining < 0
    ? `${Math.abs(Math.round(daysRemaining))}d overdue`
    : `${Math.round(daysRemaining)}d left`;
  return { slaDays, daysElapsed, daysRemaining, status, label };
}

function timeAgo(iso) {
  if (!iso) return "—";
  const ms = Date.now() - new Date(iso).getTime();
  if (isNaN(ms)) return "—";
  const s = Math.floor(ms / 1000);
  if (s < 60) return "just now";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

// ---------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------
function initTheme() {
  const saved = localStorage.getItem("risklens_theme");
  const theme = saved || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  applyTheme(theme);
}
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("risklens_theme", theme);
  document.querySelector(".icon-sun").hidden = theme !== "dark";
  document.querySelector(".icon-moon").hidden = theme === "dark";
  document.getElementById("themeToggleLabel").textContent = theme === "dark" ? "Dark mode" : "Light mode";
}
document.getElementById("themeToggle").addEventListener("click", () => {
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
});
initTheme();

// ---------------------------------------------------------------------
// Sidebar collapse / mobile
// ---------------------------------------------------------------------
const sidebarEl = document.getElementById("sidebar");
document.getElementById("sidebarCollapse").addEventListener("click", () => {
  sidebarEl.classList.toggle("collapsed");
  localStorage.setItem("risklens_sidebar_collapsed", sidebarEl.classList.contains("collapsed") ? "1" : "0");
});
if (localStorage.getItem("risklens_sidebar_collapsed") === "1") sidebarEl.classList.add("collapsed");

document.getElementById("mobileNavToggle").addEventListener("click", () => sidebarEl.classList.toggle("mobile-open"));

// ---------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------
document.getElementById("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = document.getElementById("loginUser").value.trim();
  const password = document.getElementById("loginPass").value;
  const btn = document.getElementById("loginBtn");
  const errBox = document.getElementById("loginError");
  errBox.hidden = true;
  btn.disabled = true;
  btn.querySelector("span").textContent = "Signing in…";
  try {
    const data = await api("/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    state.token = data.token;
    state.username = username;
    try {
      const payload = JSON.parse(atob(data.token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
      state.role = payload.role;
    } catch (_) { state.role = "analyst"; }
    sessionStorage.setItem("risklens_token", state.token);
    sessionStorage.setItem("risklens_user", state.username);
    sessionStorage.setItem("risklens_role", state.role || "");
    enterApp();
  } catch (err) {
    errBox.textContent = err.status === 401 ? "Invalid username or password." : `Login failed: ${err.message}`;
    errBox.hidden = false;
  } finally {
    btn.disabled = false;
    btn.querySelector("span").textContent = "Sign in";
  }
});

document.getElementById("logoutBtn").addEventListener("click", () => { sessionStorage.clear(); location.reload(); });

document.getElementById("apiBaseSave").addEventListener("click", () => {
  const v = document.getElementById("apiBaseInput").value.trim();
  if (v) { state.apiBase = v.replace(/\/$/, ""); localStorage.setItem("risklens_api", state.apiBase); toast("API endpoint saved.", "success"); }
});
document.getElementById("apiBaseInput").value = state.apiBase;

function enterApp() {
  document.getElementById("loginScreen").hidden = true;
  document.getElementById("app").hidden = false;
  document.getElementById("userName").textContent = state.username;
  document.getElementById("userRole").textContent = state.role || "";
  document.getElementById("userAvatar").textContent = (state.username || "?")[0].toUpperCase();
  refreshAll();
}

// ---------------------------------------------------------------------
// Nav / view routing
// ---------------------------------------------------------------------
const VIEW_META = {
  overview: { title: "Overview", sub: "Executive summary of the last pipeline run" },
  findings: { title: "Findings", sub: "Ranked, deduplicated, ticket-ready" },
  assets: { title: "Assets", sub: "Exposure grouped by host" },
  run: { title: "Run Pipeline", sub: "Ingest scanner output and re-score" },
  tickets: { title: "Tickets", sub: "Auto-create and track remediation tickets" },
};

document.querySelectorAll(".nav-item").forEach((btn) => btn.addEventListener("click", () => showView(btn.dataset.view)));
document.querySelectorAll("[data-goto]").forEach((btn) => btn.addEventListener("click", () => showView(btn.dataset.goto)));

function showView(name) {
  document.querySelectorAll(".view").forEach((v) => (v.hidden = true));
  document.getElementById(`view-${name}`).hidden = false;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  document.getElementById("pageTitle").textContent = VIEW_META[name].title;
  document.getElementById("pageSubtitle").textContent = VIEW_META[name].sub;
  sidebarEl.classList.remove("mobile-open");
  if (name === "assets") renderAssets();
  if (name === "findings") renderFindings();
  if (name === "tickets") renderTicketsView();
}

// ---------------------------------------------------------------------
// Global search (topbar)
// ---------------------------------------------------------------------
const globalSearch = document.getElementById("globalSearch");
globalSearch.addEventListener("input", (e) => {
  state.search = e.target.value.toLowerCase();
  state.page = 1;
  if (document.getElementById("view-findings").hidden && state.search) showView("findings");
  else renderFindings();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "/" && document.activeElement !== globalSearch && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
    e.preventDefault();
    globalSearch.focus();
  }
  if (e.key === "Escape") { closeDrawer(); }
});

// ---------------------------------------------------------------------
// Data loading
// ---------------------------------------------------------------------
async function refreshAll() {
  try {
    const [metric, findingsRes, historyRes] = await Promise.all([
      api("/metrics/noise-reduction").catch((e) => (e.status === 404 ? null : Promise.reject(e))),
      api("/findings").catch((e) => (e.status === 404 ? { findings: [] } : Promise.reject(e))),
      api("/metrics/history").catch(() => ({ history: [] })),
    ]);
    state.metric = metric;
    state.findings = findingsRes.findings || [];
    state.history = historyRes.history || [];
    renderOverview();
    renderFindings();
    renderAssets();
    updateNavBadges();
    updateLiveIndicator();
  } catch (err) {
    if (err.status === 401) {
      toast("Session expired — please log in again.", "error");
      sessionStorage.clear();
      location.reload();
    } else {
      toast(`Failed to load data: ${err.message}`, "error");
    }
  }
}

function updateNavBadges() {
  const critical = openFindings().filter((f) => f.risk_band === "Critical").length;
  const badge = document.getElementById("navFindingsBadge");
  if (critical > 0) { badge.textContent = critical; badge.hidden = false; } else { badge.hidden = true; }
  document.getElementById("notifDot").hidden = critical === 0;
}

function updateLiveIndicator() {
  const el = document.getElementById("liveIndicator");
  if (!state.history.length) { el.hidden = true; return; }
  el.hidden = false;
  document.getElementById("lastRunText").textContent = `Last run ${timeAgo(state.history[state.history.length - 1].timestamp)}`;
}

// ---------------------------------------------------------------------
// Overview rendering
// ---------------------------------------------------------------------
function animateNumber(el, target, suffix = "") {
  const duration = 900;
  const t0 = performance.now();
  let done = false;
  function finish() { if (done) return; done = true; el.textContent = target + suffix; }
  function step(now) {
    if (done) return;
    const p = Math.min((now - t0) / duration, 1);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(0 + target * eased) + suffix;
    if (p < 1) requestAnimationFrame(step); else finish();
  }
  requestAnimationFrame(step);
  setTimeout(finish, duration + 150); // safety net for throttled/hidden tabs
}

// Findings still needing action — everything the Overview surfaces (donut,
// spotlight, SLA watchlist, top assets) is scoped to these, not the raw
// findings list, so resolving/dismissing a finding visibly moves the
// dashboard instead of being cosmetic.
function openFindings() {
  return state.findings.filter((f) => (f.status || "Open") === "Open");
}

function bandCounts() {
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  openFindings().forEach((f) => { if (counts[f.risk_band] !== undefined) counts[f.risk_band]++; });
  return counts;
}

function renderOverview() {
  const empty = document.getElementById("emptyState");
  const content = document.getElementById("overviewContent");
  if (!state.metric) { empty.hidden = false; content.hidden = true; return; }
  empty.hidden = true; content.hidden = false;

  const m = state.metric;
  const counts = bandCounts();
  animateNumber(document.getElementById("metricRaw"), m.raw_findings);
  animateNumber(document.getElementById("metricFinal"), m.final_findings);
  animateNumber(document.getElementById("metricNoise"), m.noise_reduction_pct, "%");
  animateNumber(document.getElementById("metricCritical"), counts.Critical);
  document.getElementById("metricCriticalLabel").innerHTML =
    (counts.Critical === 1 ? "Critical, needs action now" : "Critical, need action now") +
    ` <span class="metric-scope">database-wide</span>`;

  // The 4 cards above mix two different scopes -- raw/final/noise are
  // this-run-only (that's what a dedup % even means), while Critical
  // count is the live database total. Without this line that reads as
  // the dashboard being stuck/broken (raw findings ingested pinned at
  // whatever the last upload contained) rather than working as designed.
  const runWord = state.history.length === 1 ? "run" : "runs";
  document.getElementById("overviewScopeNote").innerHTML =
    `${icon("inbox")} The 4 cards above describe <b>only the run you just triggered</b>. ` +
    `<b>${state.findings.length}</b> findings total are stored in the database, accumulated across ` +
    `<b>${state.history.length}</b> pipeline ${runWord} — that's what the chart, tables, and everything below reflect.`;

  const rawMax = Math.max(m.raw_findings, 1);
  requestAnimationFrame(() => {
    document.getElementById("compareRawBar").style.width = "100%";
    document.getElementById("compareFinalBar").style.width = `${(m.final_findings / rawMax) * 100}%`;
  });
  document.getElementById("compareRawCount").textContent = m.raw_findings;
  document.getElementById("compareFinalCount").textContent = m.final_findings;

  renderDonut(counts);
  renderTrend();
  renderTopAssets();
  renderSpotlight();
  renderSlaWatchlist();
}

function renderDonut(counts) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const svg = document.getElementById("donutChart");
  const R = 50, C = 2 * Math.PI * R;
  let html = `<circle cx="60" cy="60" r="${R}" fill="none" stroke="var(--panel-border)" stroke-width="14"/>`;
  let cumulative = 0;
  if (total > 0) {
    BAND_ORDER.forEach((band) => {
      const count = counts[band];
      if (!count) return;
      const len = (count / total) * C;
      html += `<circle cx="60" cy="60" r="${R}" fill="none" stroke="${BAND_COLORS[band]}" stroke-width="14"
        stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-cumulative}" stroke-linecap="butt"
        data-band="${band}"><title>${band}: ${count}</title></circle>`;
      cumulative += len;
    });
  }
  svg.innerHTML = html;
  svg.querySelectorAll("circle[data-band]").forEach((c) => {
    c.addEventListener("click", () => {
      showView("findings");
      setBandFilter(c.dataset.band);
    });
  });
  document.getElementById("donutCenterValue").textContent = total;

  const legend = document.getElementById("bandLegend");
  legend.innerHTML = BAND_ORDER.map((band) => `
    <div class="band-legend-item" data-band="${band}">
      <span class="band-dot" style="background:${BAND_COLORS[band]}"></span>${band} <b>${counts[band]}</b>
    </div>`).join("");
  legend.querySelectorAll(".band-legend-item").forEach((el) => {
    el.addEventListener("click", () => { showView("findings"); setBandFilter(el.dataset.band); });
  });
}

function setBandFilter(band) {
  state.bandFilter = band;
  state.page = 1;
  document.querySelectorAll("#bandChips .chip").forEach((c) => c.classList.toggle("active", c.dataset.band === band));
  renderFindings();
}

function renderTrend() {
  const el = document.getElementById("trendPanel");
  if (state.history.length < 2) {
    el.innerHTML = `<div class="trend-empty">Run the pipeline more than once this session to see a trend across runs.</div>`;
    return;
  }
  const vals = state.history.map((h) => h.noise_reduction_pct);
  const w = 300, h = 60, pad = 4;
  const max = Math.max(...vals, 1), min = Math.min(...vals, 0);
  const range = Math.max(max - min, 1);
  const pts = vals.map((v, i) => {
    const x = pad + (i / (vals.length - 1)) * (w - pad * 2);
    const y = h - pad - ((v - min) / range) * (h - pad * 2);
    return [x, y];
  });
  const line = pts.map((p) => p.join(",")).join(" ");
  const area = `${pad},${h - pad} ${line} ${w - pad},${h - pad}`;
  el.innerHTML = `
    <svg class="trend-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <polygon points="${area}" fill="url(#trendGrad)" opacity="0.25"/>
      <polyline points="${line}" fill="none" stroke="var(--accent-2)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
      ${pts.map((p) => `<circle cx="${p[0]}" cy="${p[1]}" r="2.6" fill="var(--accent-2)"/>`).join("")}
      <defs><linearGradient id="trendGrad" x1="0" y1="0" x2="0" y2="1"><stop stop-color="var(--accent-2)"/><stop offset="1" stop-color="var(--accent-2)" stop-opacity="0"/></linearGradient></defs>
    </svg>
    <div class="trend-legend"><span>Run 1</span><span>Run ${vals.length} · ${vals[vals.length - 1]}% noise reduction</span></div>
  `;
}

// Grouped by asset+port, not asset alone -- multiple real, unrelated
// targets can share one machine (Juice Shop/WebGoat/Log4Shell all run
// on "localhost", just different ports). Grouping by asset alone would
// silently merge three different apps' exposure into one misleading
// card. Findings with no port at all still bucket together per asset.
function assetAggregates() {
  const map = new Map();
  openFindings().forEach((f) => {
    const key = assetKey(f.asset, f.port);
    if (!map.has(key)) {
      map.set(key, {
        key, asset: f.asset, port: f.port || "", label: assetLabel(f.asset, f.port),
        counts: { Critical: 0, High: 0, Medium: 0, Low: 0 }, exposure: 0, count: 0,
      });
    }
    const a = map.get(key);
    a.counts[f.risk_band] = (a.counts[f.risk_band] || 0) + 1;
    a.exposure += f.risk_score;
    a.count += 1;
  });
  return [...map.values()].sort((a, b) => b.exposure - a.exposure);
}

function renderTopAssets() {
  const el = document.getElementById("topAssetsPanel");
  const assets = assetAggregates().slice(0, 5);
  if (!assets.length) { el.innerHTML = `<div class="assets-empty-inline">No assets yet.</div>`; return; }
  const maxExposure = Math.max(...assets.map((a) => a.exposure), 1);
  el.innerHTML = assets.map((a) => `
    <div class="asset-row" data-asset="${escapeHtml(a.key)}">
      <div>
        <div class="asset-row-name">${escapeHtml(a.label)}${a.label !== a.key ? `<span class="asset-row-sub">${escapeHtml(a.key)}</span>` : ""}</div>
        <div class="asset-row-track"><div class="asset-row-fill" style="width:${(a.exposure / maxExposure) * 100}%;background:${BAND_COLORS[topBand(a.counts)]}"></div></div>
      </div>
      <div class="asset-row-count">${a.count} finding${a.count === 1 ? "" : "s"}</div>
    </div>
  `).join("");
  el.querySelectorAll(".asset-row").forEach((row) => {
    row.addEventListener("click", () => { showView("findings"); state.assetFilter = row.dataset.asset; syncAssetFilterSelect(); renderFindings(); });
    makeKeyClickable(row);
  });
}

function topBand(counts) {
  for (const b of BAND_ORDER) if (counts[b]) return b;
  return "Low";
}

function renderSpotlight() {
  const body = document.getElementById("spotlightBody");
  const open = openFindings();
  if (!open.length) { body.innerHTML = `<div class="spotlight-none">${icon("checkCircle")} ${state.findings.length ? "Nothing open — everything's triaged." : "No findings to prioritize yet."}</div>`; return; }
  const top = [...open].sort((a, b) => b.risk_score - a.risk_score)[0];
  const color = BAND_COLORS[top.risk_band] || "#8b93a8";
  const topScanners = getFindingScanners(top);
  body.innerHTML = `
    <div class="spotlight-card">
      <div class="spotlight-band" style="background:${hexAlpha(color, 0.16)};color:${color};border:1px solid ${hexAlpha(color, 0.35)}">${Math.round(top.risk_score)}</div>
      <div class="spotlight-info">
        <div class="spotlight-title">${escapeHtml(top.title)}</div>
        <span class="band-pill band-${top.risk_band}">${top.risk_band}</span>
        <div class="spotlight-meta">
          <span class="tag">${icon("pin")} ${escapeHtml(top.asset)}${top.port ? ":" + escapeHtml(top.port) : ""}</span>
          ${top.cve_id ? `<span class="tag tag-cve">${escapeHtml(top.cve_id)}</span>` : ""}
          ${top.kev_listed ? `<span class="tag tag-kev">${icon("flame")} Actively exploited (KEV)</span>` : ""}
          <span class="tag">${icon("search")} ${escapeHtml(topScanners.join(", "))}</span>
        </div>
      </div>
    </div>`;
  const card = body.querySelector(".spotlight-card");
  card.addEventListener("click", () => openDrawer(top));
  makeKeyClickable(card);
}

function renderSlaWatchlist() {
  const el = document.getElementById("slaWatchlist");
  const withSla = openFindings().map((f) => ({ f, sla: slaInfo(f) })).filter((x) => x.sla.daysRemaining !== null);
  withSla.sort((a, b) => a.sla.daysRemaining - b.sla.daysRemaining);
  const top = withSla.slice(0, 5);
  if (!top.length) { el.innerHTML = `<div class="sla-empty">No SLA data available.</div>`; return; }
  el.innerHTML = top.map(({ f, sla }) => `
    <div class="sla-row" data-id="${escapeHtml(f.finding_id)}">
      <span class="band-pill band-${f.risk_band}">${f.risk_band}</span>
      <span class="sla-row-title">${escapeHtml(f.title)}</span>
      <span class="sla-badge sla-${sla.status}">${sla.label}</span>
    </div>`).join("");
  el.querySelectorAll(".sla-row").forEach((row) => {
    row.addEventListener("click", () => { const f = state.findings.find((x) => x.finding_id === row.dataset.id); if (f) openDrawer(f); });
    makeKeyClickable(row);
  });
}

// ---------------------------------------------------------------------
// Assets view
// ---------------------------------------------------------------------
function renderAssets() {
  const grid = document.getElementById("assetsGrid");
  const emptyEl = document.getElementById("assetsEmpty");
  const assets = assetAggregates();
  if (!assets.length) { grid.innerHTML = ""; emptyEl.hidden = false; return; }
  emptyEl.hidden = true;
  grid.innerHTML = assets.map((a) => {
    const total = a.count;
    const segs = BAND_ORDER.filter((b) => a.counts[b]).map((b) => `<div class="asset-card-seg" style="width:${(a.counts[b] / total) * 100}%;background:${BAND_COLORS[b]}"></div>`).join("");
    return `
      <div class="asset-card" data-asset="${escapeHtml(a.key)}">
        <div class="asset-card-head">
          <span class="asset-card-name">${escapeHtml(a.label)}</span>
          <span class="band-pill band-${topBand(a.counts)}">${topBand(a.counts)}</span>
        </div>
        <div class="asset-card-count">${total} finding${total === 1 ? "" : "s"} · exposure score ${Math.round(a.exposure)}</div>
        <div class="asset-card-bar">${segs}</div>
        <div class="asset-card-ports"><span class="tag">${escapeHtml(a.key)}</span></div>
      </div>`;
  }).join("");
  grid.querySelectorAll(".asset-card").forEach((card) => {
    card.addEventListener("click", () => { showView("findings"); state.assetFilter = card.dataset.asset; syncAssetFilterSelect(); renderFindings(); });
    makeKeyClickable(card);
  });
}

// ---------------------------------------------------------------------
// Findings table: filter / sort / paginate / bulk-select
// ---------------------------------------------------------------------
document.querySelectorAll("#bandChips .chip").forEach((chip) => {
  chip.addEventListener("click", () => setBandFilter(chip.dataset.band));
});

const statusFilterSelect = document.getElementById("statusFilter");
statusFilterSelect.value = state.statusFilter;
statusFilterSelect.addEventListener("change", () => {
  state.statusFilter = statusFilterSelect.value;
  state.page = 1;
  renderFindings();
});

function statusFilteredFindings() {
  if (state.statusFilter === "All") return state.findings;
  return state.findings.filter((f) => (f.status || "Open") === state.statusFilter);
}

const assetFilterSelect = document.getElementById("assetFilter");
// Keyed by asset+port (same composite key assetAggregates() uses), not
// asset alone -- otherwise picking "localhost" here would mix Juice
// Shop, WebGoat, and the Log4Shell app back together in one filter.
function syncAssetFilterOptions() {
  const seen = new Map();
  state.findings.forEach((f) => {
    const key = assetKey(f.asset, f.port);
    if (!seen.has(key)) seen.set(key, assetLabel(f.asset, f.port));
  });
  const entries = [...seen.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const current = assetFilterSelect.value;
  assetFilterSelect.innerHTML = `<option value="">All assets</option>` +
    entries.map(([key, label]) => `<option value="${escapeHtml(key)}">${escapeHtml(label)}${label !== key ? ` (${escapeHtml(key)})` : ""}</option>`).join("");
  assetFilterSelect.value = seen.has(current) ? current : "";
}
function syncAssetFilterSelect() { syncAssetFilterOptions(); assetFilterSelect.value = state.assetFilter; }
assetFilterSelect.addEventListener("change", () => { state.assetFilter = assetFilterSelect.value; state.page = 1; renderFindings(); });

document.querySelectorAll(".findings-table thead th.sortable").forEach((th) => {
  th.addEventListener("click", () => {
    const key = th.dataset.sort;
    if (state.sortKey === key) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
    else { state.sortKey = key; state.sortDir = key === "title" || key === "asset" ? "asc" : "desc"; }
    renderFindings();
  });
});

function getFilteredSortedFindings() {
  let rows = statusFilteredFindings();
  if (state.bandFilter !== "All") rows = rows.filter((f) => f.risk_band === state.bandFilter);
  if (state.assetFilter) rows = rows.filter((f) => assetKey(f.asset, f.port) === state.assetFilter);
  if (state.search) {
    rows = rows.filter((f) =>
      (f.title || "").toLowerCase().includes(state.search) ||
      (f.asset || "").toLowerCase().includes(state.search) ||
      (f.cve_id || "").toLowerCase().includes(state.search)
    );
  }
  const dir = state.sortDir === "asc" ? 1 : -1;
  rows.sort((a, b) => {
    let av, bv;
    if (state.sortKey === "age") { av = slaInfo(a).daysRemaining ?? 9999; bv = slaInfo(b).daysRemaining ?? 9999; }
    else { av = a[state.sortKey]; bv = b[state.sortKey]; }
    if (typeof av === "string") return av.localeCompare(bv) * dir;
    return ((av ?? 0) - (bv ?? 0)) * dir;
  });
  return rows;
}

function renderFindings() {
  syncAssetFilterOptions();
  const statusScoped = statusFilteredFindings();
  const counts = { All: statusScoped.length, Critical: 0, High: 0, Medium: 0, Low: 0 };
  statusScoped.forEach((f) => { if (counts[f.risk_band] !== undefined) counts[f.risk_band]++; });
  document.querySelectorAll("#bandChips .chip").forEach((chip) => {
    chip.textContent = `${chip.dataset.band} (${counts[chip.dataset.band]})`;
  });

  document.querySelectorAll(".findings-table thead th.sortable").forEach((th) => {
    const active = th.dataset.sort === state.sortKey;
    th.classList.toggle("sort-active", active);
    th.querySelector(".sort-arrow").textContent = active ? (state.sortDir === "asc" ? "▲" : "▼") : "";
  });

  const filtered = getFilteredSortedFindings();
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  state.page = Math.min(state.page, totalPages);
  const pageRows = filtered.slice((state.page - 1) * PAGE_SIZE, state.page * PAGE_SIZE);

  const tbody = document.getElementById("findingsBody");
  const emptyEl = document.getElementById("findingsEmpty");
  if (!filtered.length) { tbody.innerHTML = ""; emptyEl.hidden = false; renderPagination(0); updateBulkBar(); return; }
  emptyEl.hidden = true;

  tbody.innerHTML = pageRows.map((f) => {
    const color = BAND_COLORS[f.risk_band] || "#8b93a8";
    const scanners = getFindingScanners(f);
    const sla = slaInfo(f);
    const checked = state.selected.has(f.finding_id) ? "checked" : "";
    const status = f.status || "Open";
    return `
      <tr data-id="${escapeHtml(f.finding_id)}" class="${state.selected.has(f.finding_id) ? "row-selected" : ""}">
        <td class="col-check"><input type="checkbox" class="row-checkbox" ${checked}></td>
        <td class="col-band"><span class="band-pill band-${f.risk_band}">${f.risk_band}</span></td>
        <td class="col-title">
          <div class="f-title-row">
            <span class="f-title">${escapeHtml(f.title)}</span>${f.kev_listed ? `<span title="Actively exploited (KEV)" class="kev-flame">${icon("flame")}</span>` : ""}
            ${f.ticket_url ? `<span title="Ticketed" class="ticketed-mark">${icon("ticket")}</span>` : ""}
            ${sourceBadge(f.data_source)}
          </div>
          <div class="score-mini"><div class="score-mini-track"><div class="score-mini-fill" style="width:${f.risk_score}%;background:${color}"></div></div><span class="score-mini-num">${f.risk_score}</span></div>
        </td>
        <td class="col-where"><span class="f-where">${escapeHtml(f.asset)}${f.port ? ":" + escapeHtml(f.port) : ""}</span></td>
        <td class="col-cve">${f.cve_id ? `<span class="tag tag-cve">${escapeHtml(f.cve_id)}</span>` : `<span class="f-where">—</span>`}</td>
        <td class="col-scanners"><div class="f-scanners">${renderScannerChips(scanners)}</div></td>
        <td class="col-sla"><span class="sla-badge sla-${sla.status}">${sla.label}</span></td>
        <td class="col-status"><span class="status-pill status-${status.replace(/\s+/g, "")}">${escapeHtml(status)}</span></td>
      </tr>`;
  }).join("");

  tbody.querySelectorAll("tr").forEach((tr) => {
    const id = tr.dataset.id;
    makeKeyClickable(tr);
    tr.addEventListener("click", (e) => {
      if (e.target.classList.contains("row-checkbox")) return;
      const f = state.findings.find((x) => x.finding_id === id);
      if (f) openDrawer(f);
    });
    tr.querySelector(".row-checkbox").addEventListener("click", (e) => {
      e.stopPropagation();
      if (e.target.checked) state.selected.add(id); else state.selected.delete(id);
      tr.classList.toggle("row-selected", e.target.checked);
      updateBulkBar();
      updateSelectAllCheckbox(pageRows);
    });
  });

  updateSelectAllCheckbox(pageRows);
  renderPagination(totalPages);
  updateBulkBar();
}

function updateSelectAllCheckbox(pageRows) {
  const box = document.getElementById("selectAllCheckbox");
  if (!pageRows.length) { box.checked = false; box.indeterminate = false; return; }
  const selectedOnPage = pageRows.filter((f) => state.selected.has(f.finding_id)).length;
  box.checked = selectedOnPage === pageRows.length;
  box.indeterminate = selectedOnPage > 0 && selectedOnPage < pageRows.length;
}
document.getElementById("selectAllCheckbox").addEventListener("change", (e) => {
  const filtered = getFilteredSortedFindings();
  const pageRows = filtered.slice((state.page - 1) * PAGE_SIZE, state.page * PAGE_SIZE);
  pageRows.forEach((f) => { if (e.target.checked) state.selected.add(f.finding_id); else state.selected.delete(f.finding_id); });
  renderFindings();
});

function updateBulkBar() {
  const bar = document.getElementById("bulkBar");
  if (state.selected.size > 0) { bar.hidden = false; document.getElementById("bulkCount").textContent = state.selected.size; }
  else bar.hidden = true;
}
document.getElementById("bulkClearBtn").addEventListener("click", () => { state.selected.clear(); renderFindings(); });
document.getElementById("bulkTicketBtn").addEventListener("click", () => {
  state.ticketSelection = [...state.selected];
  showView("tickets");
});

function renderPagination(totalPages) {
  const el = document.getElementById("pagination");
  if (totalPages <= 1) { el.innerHTML = ""; return; }
  let html = `<button class="page-btn" id="pagePrev" ${state.page === 1 ? "disabled" : ""}>‹</button>`;
  for (let i = 1; i <= totalPages; i++) html += `<button class="page-btn ${i === state.page ? "active" : ""}" data-page="${i}">${i}</button>`;
  html += `<button class="page-btn" id="pageNext" ${state.page === totalPages ? "disabled" : ""}>›</button>`;
  el.innerHTML = html;
  el.querySelectorAll("[data-page]").forEach((b) => b.addEventListener("click", () => { state.page = parseInt(b.dataset.page, 10); renderFindings(); }));
  const prev = document.getElementById("pagePrev"), next = document.getElementById("pageNext");
  if (prev) prev.addEventListener("click", () => { state.page--; renderFindings(); });
  if (next) next.addEventListener("click", () => { state.page++; renderFindings(); });
}

// ---------------------------------------------------------------------
// CSV export
// ---------------------------------------------------------------------
document.getElementById("exportCsvBtn").addEventListener("click", () => {
  const rows = getFilteredSortedFindings();
  if (!rows.length) { toast("Nothing to export for this filter.", "error"); return; }
  const cols = ["risk_score", "risk_band", "status", "data_source", "asset", "port", "title", "cve_id", "kev_listed", "cvss_score", "epss_score", "dedup_type", "contributing_scanners", "scan_timestamp"];
  const csv = [cols.join(",")].concat(
    rows.map((f) => cols.map((c) => {
      let v = f[c];
      if (Array.isArray(v)) v = v.join("|");
      v = v === null || v === undefined ? "" : String(v);
      if (v.includes(",") || v.includes('"')) v = `"${v.replace(/"/g, '""')}"`;
      return v;
    }).join(","))
  ).join("\n");
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = `risklens_findings_${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(a); a.click(); a.remove();
  URL.revokeObjectURL(url);
  toast(`Exported ${rows.length} finding(s) to CSV.`, "success");
});

// ---------------------------------------------------------------------
// Finding detail drawer
// ---------------------------------------------------------------------
const drawer = document.getElementById("drawer");
const drawerOverlay = document.getElementById("drawerOverlay");
document.getElementById("drawerClose").addEventListener("click", closeDrawer);
drawerOverlay.addEventListener("click", closeDrawer);
function closeDrawer() { drawer.hidden = true; drawerOverlay.hidden = true; }

function openDrawer(f) {
  const color = BAND_COLORS[f.risk_band] || "#8b93a8";
  const bd = f.score_breakdown || {};
  const scanners = getFindingScanners(f);
  const sla = slaInfo(f);
  const status = f.status || "Open";

  document.getElementById("drawerBody").innerHTML = `
    <div class="drawer-band-header">
      <span class="band-pill band-${f.risk_band}">${f.risk_band}</span>
      <span class="drawer-score" style="color:${color}">${f.risk_score}</span>
      <span style="color:var(--text-dimmer);font-size:12px">/ 100</span>
      <span class="status-pill status-${status.replace(/\s+/g, "")}" style="margin-left:auto">${escapeHtml(status)}</span>
    </div>
    <div class="drawer-title">${escapeHtml(f.title)} ${sourceBadge(f.data_source)}</div>
    <div class="drawer-sla"><span class="sla-badge sla-${sla.status}">${sla.label} · SLA ${sla.slaDays}d</span></div>

    <div class="status-actions">
      <button class="status-action-btn resolve" data-status="Resolved" ${status === "Resolved" ? "disabled" : ""}>${icon("checkSm")} Mark Resolved</button>
      <button class="status-action-btn false-positive" data-status="False Positive" ${status === "False Positive" ? "disabled" : ""}>${icon("xSm")} False Positive</button>
      <button class="status-action-btn risk-accept" data-status="Risk Accepted" ${status === "Risk Accepted" ? "disabled" : ""}>${icon("alertTriangle")} Risk Accept</button>
      ${status !== "Open" ? `<button class="status-action-btn reopen" data-status="Open">${icon("arrowRight")} Reopen</button>` : ""}
    </div>

    <div class="drawer-section">
      <div class="drawer-section-label">${icon("pin")} Where</div>
      <div class="drawer-grid">
        <div class="drawer-kv"><div class="drawer-kv-label">Asset</div><div class="drawer-kv-value">${escapeHtml(f.asset)}</div></div>
        <div class="drawer-kv"><div class="drawer-kv-label">Port</div><div class="drawer-kv-value">${escapeHtml(f.port || "n/a")}</div></div>
        <div class="drawer-kv"><div class="drawer-kv-label">CVE</div><div class="drawer-kv-value">${escapeHtml(f.cve_id || "none mapped")}</div></div>
        <div class="drawer-kv"><div class="drawer-kv-label">Detected by</div><div class="drawer-kv-value">${escapeHtml(scanners.join(", "))}</div></div>
        <div class="drawer-kv"><div class="drawer-kv-label">First seen</div><div class="drawer-kv-value" title="When the SLA clock started -- preserved across re-scans">${escapeHtml(f.first_seen_at || f.scan_timestamp || "n/a")}</div></div>
        <div class="drawer-kv"><div class="drawer-kv-label">Last scanned</div><div class="drawer-kv-value" title="Most recent scan that re-confirmed this finding">${escapeHtml(f.scan_timestamp || "n/a")}</div></div>
      </div>
    </div>

    <div class="drawer-section">
      <div class="drawer-section-label">${icon("search")} How it was found</div>
      <div class="spotlight-meta">
        ${scanners.map((s) => `<span class="tag scanner-tag scanner-chip-${escapeHtml(String(s).toLowerCase())}">${icon("search")} ${escapeHtml(s)}</span>`).join("")}
        <span class="tag">dedup: ${escapeHtml(f.dedup_type || "unique")}</span>
        ${scanners.length >= 2 ? `<span class="tag" style="color:#a9c3dc;background:rgba(91,138,184,0.14)">${icon("checkSm")} confirmed by ${scanners.length} scanners (${scanners.join(", ")})</span>` : ""}
      </div>
    </div>

    <div class="drawer-section">
      <div class="drawer-section-label">${icon("shieldAlert")} Threat intel</div>
      <div class="drawer-grid">
        <div class="drawer-kv"><div class="drawer-kv-label">CVSS</div><div class="drawer-kv-value">${f.cvss_score ?? "n/a"}</div></div>
        <div class="drawer-kv"><div class="drawer-kv-label">EPSS</div><div class="drawer-kv-value">${f.epss_score !== null && f.epss_score !== undefined ? (f.epss_score * 100).toFixed(2) + "%" : "n/a"}</div></div>
        <div class="drawer-kv"><div class="drawer-kv-label">KEV listed</div><div class="drawer-kv-value" style="color:${f.kev_listed ? "var(--critical)" : "inherit"}">${f.kev_listed ? "YES — active exploitation" : "no"}</div></div>
        <div class="drawer-kv"><div class="drawer-kv-label">Asset criticality</div><div class="drawer-kv-value">${escapeHtml(bd.asset_criticality || "medium")}</div></div>
      </div>
    </div>

    <div class="drawer-section">
      <div class="drawer-section-label">${icon("compass")} Why this band?</div>
      <div class="escalation-box">
        <b>Impact:</b> ${escapeHtml(bd.impact_tier || "—")} (from CVSS ${f.cvss_score ?? "fallback"})<br>
        <b>Likelihood:</b> ${escapeHtml(bd.likelihood_tier || "—")} (from EPSS${f.kev_listed ? " + KEV" : ""})<br>
        <b>Matrix result:</b> ${escapeHtml(bd.matrix_lookup || "")}
      </div>
      ${bd.degraded ? `<div class="escalation-floor-note">${icon("alertTriangle")} Scored with partial data (${escapeHtml(bd.cvss_source || "")}${bd.epss_source ? ", " + escapeHtml(bd.epss_source) : ""}) — a live feed may have been unavailable.</div>` : ""}
      <div class="score-band-track"><div class="score-band-fill" style="width:${f.risk_score}%;background:${color}"></div></div>
    </div>

    ${f.description ? `<div class="drawer-section"><div class="drawer-section-label">Description</div><div class="desc-text">${escapeHtml(f.description)}</div></div>` : ""}

    ${f.evidence ? `
    <div class="drawer-section">
      <div class="drawer-section-label">Evidence <button class="copy-btn" id="copyEvidenceBtn">Copy</button></div>
      <div class="evidence-block">${escapeHtml(f.evidence)}</div>
    </div>` : ""}

    ${f.ticket_url
      ? `<a class="btn btn-outline btn-block drawer-ticket-btn" href="${escapeHtml(f.ticket_url)}" target="_blank" rel="noopener">${icon("ticket")} View ticket ↗</a>`
      : `<button class="btn btn-outline btn-block drawer-ticket-btn" id="drawerTicketBtn">${icon("ticket")} Create ticket for this finding</button>`}

    <div class="drawer-section" style="margin-top:18px">
      <div class="raw-json-toggle" id="rawJsonToggle">▸ Full finding record (raw JSON)</div>
      <div class="raw-json" id="rawJsonBlock" hidden>${escapeHtml(JSON.stringify(f, null, 2))}</div>
    </div>
  `;

  const toggle = document.getElementById("rawJsonToggle");
  const block = document.getElementById("rawJsonBlock");
  toggle.addEventListener("click", () => { block.hidden = !block.hidden; toggle.textContent = (block.hidden ? "▸" : "▾") + " Full finding record (raw JSON)"; });

  const copyBtn = document.getElementById("copyEvidenceBtn");
  if (copyBtn) copyBtn.addEventListener("click", () => {
    navigator.clipboard?.writeText(f.evidence || "").then(() => toast("Evidence copied to clipboard.", "success")).catch(() => toast("Copy failed — select the text manually.", "error"));
  });

  const ticketBtn = document.getElementById("drawerTicketBtn");
  if (ticketBtn) ticketBtn.addEventListener("click", () => {
    state.ticketSelection = [f.finding_id];
    closeDrawer();
    showView("tickets");
  });

  document.querySelectorAll(".status-action-btn").forEach((btn) => {
    btn.addEventListener("click", () => updateFindingStatus(f.finding_id, btn.dataset.status));
  });

  drawer.hidden = false;
  drawerOverlay.hidden = false;
}

async function updateFindingStatus(findingId, newStatus) {
  try {
    await api(`/findings/${encodeURIComponent(findingId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: newStatus }),
    });
    const f = state.findings.find((x) => x.finding_id === findingId);
    if (f) f.status = newStatus;
    toast(`Marked as ${newStatus}.`, "success");
    renderOverview();
    renderFindings();
    renderAssets();
    updateNavBadges();
    if (f) openDrawer(f); // re-render drawer with updated status/buttons
  } catch (err) {
    toast(`Couldn't update status: ${err.message}`, "error");
  }
}

// ---------------------------------------------------------------------
// Run pipeline / upload
// ---------------------------------------------------------------------
document.querySelectorAll(".dropzone").forEach((zone) => {
  const kind = zone.dataset.kind;
  const input = zone.querySelector(`input[data-input="${kind}"]`);
  zone.addEventListener("click", () => input.click());
  input.addEventListener("change", () => setUploadFile(kind, input.files[0]));
  zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("drag-over"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("drag-over"));
  zone.addEventListener("drop", (e) => { e.preventDefault(); zone.classList.remove("drag-over"); if (e.dataTransfer.files[0]) setUploadFile(kind, e.dataTransfer.files[0]); });
});

function setUploadFile(kind, file) {
  state.uploadFiles[kind] = file || null;
  const zone = document.querySelector(`.dropzone[data-kind="${kind}"]`);
  const slot = zone.querySelector(`[data-slot="${kind}"]`);
  // innerHTML (not textContent) so the icon SVG renders -- file.name is
  // local-only (the user's own selected filesystem file) but still run
  // through escapeHtml since it's now going through innerHTML.
  if (file) { zone.classList.add("has-file"); slot.innerHTML = `${icon("checkSm")} ${escapeHtml(file.name)}`; }
  else { zone.classList.remove("has-file"); slot.innerHTML = ""; }
  updateRunButton();
}
function updateRunButton() {
  const anyFile = Object.values(state.uploadFiles).some(Boolean);
  const btn = document.getElementById("runBtn");
  btn.disabled = !anyFile;
  document.getElementById("runBtnLabel").innerHTML = anyFile ? `${icon("arrowRight")} Ingest & score` : "Select at least one file";
}

async function runPipelineRequest(fd, successLabel, endpoint = "/scans/run-demo?scale=quick") {
  const progress = document.getElementById("runProgress");
  const demoBtn = document.getElementById("demoRunBtn");
  const fullDemoBtn = document.getElementById("fullDemoRunBtn");
  document.getElementById("runBtn").disabled = true;
  if (demoBtn) demoBtn.disabled = true;
  if (fullDemoBtn) fullDemoBtn.disabled = true;
  progress.hidden = false;
  try {
    const opts = fd ? { method: "POST", body: fd } : { method: "POST" };
    const url = fd ? "/scans/upload" : endpoint;
    const result = await api(url, opts);
    toast(`${successLabel}: this batch had ${result.metric.raw_findings} raw → ${result.metric.final_findings} after dedup (${result.metric.noise_reduction_pct}%). Database total is now updated below.`, "success");

    let ticketLine = "";
    const tk = result.ticketing;
    if (tk && tk.enabled) {
      const bandWord = tk.min_band === "Critical" ? "Critical" : `${tk.min_band}+`;
      if (tk.error) {
        toast(`Auto-ticketing failed: ${tk.error}`, "error");
      } else if (tk.created > 0) {
        toast(`Auto-created ${tk.created} GitHub ticket${tk.created === 1 ? "" : "s"} for new ${bandWord} findings.`, "success");
        ticketLine = `<br>${icon("ticket")} <b>Auto-ticketed:</b> ${tk.created} new GitHub issue${tk.created === 1 ? "" : "s"} filed automatically.`;
      } else if (tk.attempted === 0) {
        ticketLine = `<br>${icon("ticket")} Auto-ticketing is on — nothing new to ticket this run (no new Critical+ findings, or they're already ticketed).`;
      }
    }

    const card = document.getElementById("lastRunCard");
    card.hidden = false;
    card.innerHTML = `${icon("checkCircle")} <b>This batch:</b> ${result.metric.raw_findings} raw → ${result.metric.final_findings} after dedup (${result.metric.noise_reduction_pct}% noise reduction) — just now.
      <br>This is <i>not</i> your total findings count — findings accumulate across every run by design (see the "Clear all findings" option below to reset).${ticketLine}`;
    await refreshAll();
    showView("overview");
  } catch (err) {
    toast(`Pipeline failed: ${err.message}`, "error");
  } finally {
    progress.hidden = true;
    if (demoBtn) demoBtn.disabled = false;
    if (fullDemoBtn) fullDemoBtn.disabled = false;
    updateRunButton();
  }
}

document.getElementById("runBtn").addEventListener("click", () => {
  const fd = new FormData();
  if (state.uploadFiles.zap) fd.append("zap_file", state.uploadFiles.zap);
  if (state.uploadFiles.nuclei) fd.append("nuclei_file", state.uploadFiles.nuclei);
  if (state.uploadFiles.nmap) fd.append("nmap_file", state.uploadFiles.nmap);
  runPipelineRequest(fd, "Pipeline complete");
});

const fullDemoBtn = document.getElementById("fullDemoRunBtn");
if (fullDemoBtn) {
  fullDemoBtn.addEventListener("click", () => runPipelineRequest(null, "Enterprise multi-target scan complete", "/scans/run-demo?scale=full"));
}
document.getElementById("demoRunBtn").addEventListener("click", () => runPipelineRequest(null, "Quick demo complete", "/scans/run-demo?scale=quick"));

document.getElementById("clearFindingsBtn").addEventListener("click", async () => {
  const totalNow = state.findings.length;
  const confirmed = confirm(
    `This will permanently delete all ${totalNow} findings, their status history, and all run history from the database.\n\nThis cannot be undone. Continue?`
  );
  if (!confirmed) return;
  const btn = document.getElementById("clearFindingsBtn");
  btn.disabled = true;
  try {
    const result = await api("/findings", { method: "DELETE" });
    toast(`Cleared ${result.cleared} finding(s). Database is now empty.`, "success");
    document.getElementById("lastRunCard").hidden = true;
    await refreshAll();
    showView("overview");
  } catch (err) {
    toast(`Couldn't clear findings: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------
// Tickets view
// ---------------------------------------------------------------------
document.getElementById("ticketsBtn").addEventListener("click", () => { state.ticketSelection = null; showView("tickets"); });

function renderTicketsView() {
  const note = document.getElementById("ticketSelectionNote");
  const bandFields = document.getElementById("ticketBandFields");
  if (state.ticketSelection && state.ticketSelection.length) {
    note.hidden = false;
    note.innerHTML = `Creating tickets for <b>${state.ticketSelection.length}</b> hand-picked finding(s). <a href="#" id="clearSelectionLink" style="color:var(--accent-2)">Switch to top-N mode instead</a>`;
    bandFields.hidden = true;
    document.getElementById("clearSelectionLink").addEventListener("click", (e) => { e.preventDefault(); state.ticketSelection = null; renderTicketsView(); });
  } else {
    note.hidden = true;
    bandFields.hidden = false;
  }
  renderTicketsHistory();
  loadAutoTicketSettings();
}

// ---------------------------------------------------------------------
// Auto-ticket settings -- lives server-side (settings table in db.py) so
// changing the threshold here takes effect on the very next pipeline
// run, from any device, with no restart. Re-fetched every time the
// Tickets view opens so this always reflects reality, not a stale
// client-side guess.
// ---------------------------------------------------------------------
async function loadAutoTicketSettings() {
  try {
    const cfg = await api("/settings/auto-ticket");
    document.getElementById("autoTicketEnabled").value = String(cfg.enabled && !!cfg.repo);
    document.getElementById("autoTicketMinBand").value = cfg.min_band;
    document.getElementById("autoTicketRepo").value = cfg.repo || "";
    document.getElementById("autoTicketMax").value = cfg.max;
    renderAutoTicketStatus(cfg);
  } catch (err) {
    document.getElementById("autoTicketStatus").textContent = `Couldn't load auto-ticket settings: ${err.message}`;
  }
}

function renderAutoTicketStatus(cfg) {
  const el = document.getElementById("autoTicketStatus");
  const live = cfg.enabled && !!cfg.repo;
  el.className = `auto-ticket-status ${live ? "is-on" : "is-off"}`;
  el.innerHTML = live
    ? `${icon("checkCircle")} <b>Live</b> — every scan auto-files a GitHub issue in <b>${escapeHtml(cfg.repo)}</b> for open ${escapeHtml(cfg.min_band)}${cfg.min_band === "Critical" ? " " : "+ "}findings that aren't already ticketed (max ${cfg.max}/run).`
    : `${icon("xSm")} <b>Off</b> — tickets are only created when you click "Create tickets" below.`;
}

document.getElementById("autoTicketSave").addEventListener("click", async () => {
  const btn = document.getElementById("autoTicketSave");
  const repo = document.getElementById("autoTicketRepo").value.trim();
  const enabled = document.getElementById("autoTicketEnabled").value === "true";
  if (enabled && !repo) { toast("Enter a GitHub repo before turning auto-ticketing on.", "error"); return; }
  btn.disabled = true;
  btn.textContent = "Saving…";
  try {
    const cfg = await api("/settings/auto-ticket", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled, repo,
        min_band: document.getElementById("autoTicketMinBand").value,
        max: parseInt(document.getElementById("autoTicketMax").value, 10) || 20,
      }),
    });
    renderAutoTicketStatus(cfg);
    toast("Auto-ticket settings saved — applies to the next pipeline run.", "success");
  } catch (err) {
    toast(`Couldn't save auto-ticket settings: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Save auto-ticket settings";
  }
});

function renderTicketsHistory() {
  const el = document.getElementById("ticketsHistory");
  if (!state.ticketsCreated.length) { el.innerHTML = `<div class="table-empty">No tickets created yet.</div>`; return; }
  el.innerHTML = state.ticketsCreated.slice().reverse().map((t) => {
    // Three distinct outcomes, must never be conflated: a real created
    // issue (has a url), a dry-run (no token configured, nothing was
    // attempted), and a real attempt that GitHub rejected (has an
    // "error" -- bad repo, expired token, validation failure). Showing
    // "created" for the error case is exactly the bug that made failed
    // tickets look successful in the UI.
    let statusTag;
    if (t.error) {
      statusTag = `<span class="tag" style="color:var(--critical)" title="${escapeHtml(String(t.http_status || ""))}">failed: ${escapeHtml(t.error)}</span>`;
    } else if (t.dry_run) {
      statusTag = '<span class="tag">dry-run (no GITHUB_TICKET_TOKEN set)</span>';
    } else {
      statusTag = '<span class="tag" style="color:var(--low)">created</span>';
    }
    return `
    <div class="ticket-item">
      <div class="ticket-item-title">${escapeHtml(t.title || "Untitled finding")}</div>
      <div class="ticket-item-meta">
        ${statusTag}
        ${t.owner ? `<span class="tag">owner: ${escapeHtml(t.owner)}</span>` : ""}
        ${t.sla_days ? `<span class="tag">SLA ${t.sla_days}d</span>` : ""}
        ${t.url ? `<a href="${escapeHtml(t.url)}" target="_blank" rel="noopener">View issue ↗</a>` : ""}
      </div>
    </div>`;
  }).join("");
}

document.getElementById("ticketsSubmit").addEventListener("click", async () => {
  const repo = document.getElementById("ticketRepo").value.trim();
  if (!repo) { toast("Enter a GitHub repo (owner/name).", "error"); return; }
  const btn = document.getElementById("ticketsSubmit");
  btn.disabled = true;
  btn.textContent = "Creating…";
  try {
    const body = { repo };
    if (state.ticketSelection && state.ticketSelection.length) {
      body.finding_ids = state.ticketSelection;
    } else {
      body.min_band = document.getElementById("ticketBand").value;
      body.n = parseInt(document.getElementById("ticketN").value, 10) || 10;
    }
    const result = await api("/tickets/create", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    state.ticketsCreated.push(...result.tickets);
    const failed = result.tickets.filter((t) => t.error);
    if (failed.length) {
      // Surface the FIRST real reason, not a generic count -- "3 failed"
      // tells you nothing actionable; the actual GitHub error does.
      toast(`${result.created}/${result.attempted} created — ${failed.length} failed: ${failed[0].error}`, "error");
    } else {
      toast(`${result.created} ticket(s) created.`, "success");
    }
    state.ticketSelection = null;
    state.selected.clear();
    renderTicketsView();
    renderFindings();
  } catch (err) {
    toast(`Ticket creation failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Create tickets";
  }
});

// ---------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------
if (state.token) enterApp();
