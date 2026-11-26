const $ = (selector) => document.querySelector(selector);
const state = { sessions: [], user: "", view: "overview", report: null };
const rates = { Student: 25, Faculty: 40, Guest: 60 };

function localDateString(date = new Date()) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
}
function money(value) {
  return new Intl.NumberFormat("en-PH", { style: "currency", currency: "PHP" }).format(Number(value) || 0);
}
function prettyDate(value, options = { year: "numeric", month: "short", day: "numeric" }) {
  if (!value) return "—";
  return new Date(`${value}T00:00:00`).toLocaleDateString("en-PH", options);
}
async function api(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", ...options, headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...(options.headers || {}) } });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}
function showAuth(mode = "login") {
  $("#appShell").hidden = true;
  $("#authScreen").hidden = false;
  setAuthMode(mode);
}
function setAuthMode(mode) {
  const signup = mode === "signup";
  const form = $("#authForm");
  form.dataset.mode = signup ? "signup" : "login";
  $("#authCard").classList.remove("auth-changing");
  void $("#authCard").offsetWidth;
  $("#authCard").classList.add("auth-changing");
  $("#authEyebrow").textContent = signup ? "INVITE-ONLY ACCESS" : "WELCOME BACK";
  $("#authTitle").textContent = signup ? "Create your account" : "Sign in to your lab";
  $("#authDescription").textContent = signup ? "Enter the verification code shared by an authorized lab contact." : "Use your authorized account to continue.";
  $("#authSubmit").innerHTML = signup ? "Create account <span aria-hidden=\"true\">→</span>" : "Sign in <span aria-hidden=\"true\">→</span>";
  $("#authPassword").autocomplete = signup ? "new-password" : "current-password";
  $("#authPassword").placeholder = signup ? "At least 10 characters" : "Your password";
  $("#authPassword").setAttribute("minlength", signup ? "10" : "1");
  $("#inviteField").hidden = !signup;
  $("#authInviteCode").required = signup;
  $("#authInviteCode").value = "";
  $("#authSwitchText").textContent = signup ? "Already have an account?" : "Need an account?";
  $("#authToggle").textContent = signup ? "Sign in" : "Create account";
  $("#authMessage").textContent = "";
  $("#authMessage").classList.remove("auth-help");
}
async function showApp() {
  const me = await api("/api/me");
  state.user = me.username;
  $("#currentUsername").textContent = me.username;
  $("#userAvatar").textContent = me.username.slice(0, 1).toUpperCase();
  $("#authScreen").hidden = true;
  $("#appShell").hidden = false;
  $("#todayLabel").textContent = prettyDate(localDateString(), { weekday: "long", year: "numeric", month: "long", day: "numeric" });
  $("#reportDate").value = localDateString();
  const computerSelect = $("#computerSelect");
  computerSelect.innerHTML = Array.from({ length: 30 }, (_, i) => `<option value="${i + 1}">Computer ${i + 1}</option>`).join("");
  await refreshSessions();
  await refreshReport();
}
async function initialize() {
  showAuth("login");
  try {
    await api("/api/status");
  } catch (error) {
    $("#authMessage").textContent = `Could not reach the local C++ server. Start CODE_LARPERS_FINAL.exe first. ${error.message}`;
  }
}

$("#authForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const authForm = event.currentTarget;
  const form = new FormData(authForm);
  const mode = authForm.dataset.mode;
  const message = $("#authMessage");
  const button = $("#authSubmit");
  message.textContent = "";
  button.disabled = true;
  try {
    const payload = { username: form.get("username").trim(), password: form.get("password") };
    if (mode === "signup") payload.verificationCode = form.get("verificationCode").trim().toLowerCase();
    await api(mode === "signup" ? "/api/signup" : "/api/login", { method: "POST", body: JSON.stringify(payload) });
    authForm.reset();
    await showApp();
  } catch (error) { message.textContent = error.message; }
  finally { button.disabled = false; }
});
$("#authToggle").addEventListener("click", () => setAuthMode($("#authForm").dataset.mode === "signup" ? "login" : "signup"));

async function refreshSessions() {
  const data = await api("/api/sessions");
  state.sessions = data.sessions || [];
  renderOverview();
  renderSessions();
}
function sessionRows(sessions, limit = null) {
  const visible = limit ? sessions.slice(0, limit) : sessions;
  if (!visible.length) return `<div class="empty-state">No usage sessions found. Add a completed session to get started.</div>`;
  return `<table class="data-table"><thead><tr><th>SESSION</th><th>USER</th><th>TYPE</th><th>DATE</th><th>COMPUTER</th><th>MINUTES</th><th>FEE</th></tr></thead><tbody>${visible.map((s) => `<tr>
    <td>${escapeHtml(s.sessionId)}</td>
    <td><div class="user-cell"><span class="mini-avatar">${escapeHtml(s.userName.slice(0, 1).toUpperCase())}</span><span class="user-details"><strong>${escapeHtml(s.userName)}</strong><small>${escapeHtml(s.userId)}</small></span></div></td>
    <td><span class="type-pill">${escapeHtml(s.userType)}</span></td><td>${prettyDate(s.date)}</td>
    <td><span class="computer-chip">PC ${Number(s.computerNumber)}</span></td><td>${Number(s.minutesUsed)} min</td><td class="fee-cell">${money(s.usageFee)}</td>
  </tr>`).join("")}</tbody></table>`;
}
function renderOverview() {
  const today = localDateString();
  const todays = state.sessions.filter((s) => s.date === today);
  const minutes = todays.reduce((sum, s) => sum + Number(s.minutesUsed), 0);
  const fees = todays.reduce((sum, s) => sum + Number(s.usageFee), 0);
  const computers = new Set(todays.map((s) => Number(s.computerNumber)));
  $("#statSessions").textContent = state.sessions.length.toLocaleString();
  $("#statMinutes").textContent = minutes.toLocaleString();
  $("#statFees").textContent = money(fees);
  $("#statComputers").innerHTML = `${computers.size} <em>/ 30</em>`;
  const recent = [...state.sessions].sort((a, b) => b.date.localeCompare(a.date) || b.sessionId.localeCompare(a.sessionId));
  $("#recentTable").innerHTML = sessionRows(recent, 5);
  const computerTotals = new Map();
  todays.forEach((s) => computerTotals.set(Number(s.computerNumber), (computerTotals.get(Number(s.computerNumber)) || 0) + Number(s.minutesUsed)));
  const ranked = [...computerTotals.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  $("#computerActivity").innerHTML = ranked.length ? ranked.map(([pc, total]) => `<span class="pc-tile used"><b>PC ${pc}</b>${total} min</span>`).join("") : `<div class="pc-empty">No computer sessions recorded today.</div>`;
}
function renderSessions() {
  const query = $("#searchInput").value.trim().toLowerCase();
  const computer = $("#computerFilter").value;
  const sort = $("#sortSelect").value;
  const options = new Set(state.sessions.map((s) => Number(s.computerNumber)));
  const currentValue = $("#computerFilter").value;
  $("#computerFilter").innerHTML = `<option value="">All computers</option>${[...options].sort((a, b) => a - b).map((pc) => `<option value="${pc}">Computer ${pc}</option>`).join("")}`;
  $("#computerFilter").value = currentValue;
  const filtered = state.sessions.filter((s) => {
    const matchesText = !query || [s.sessionId, s.userId, s.userName, s.userType].some((value) => String(value).toLowerCase().includes(query));
    return matchesText && (!computer || Number(s.computerNumber) === Number(computer));
  });
  if (sort === "fee") filtered.sort((a, b) => Number(b.usageFee) - Number(a.usageFee));
  else filtered.sort((a, b) => sort === "oldest" ? a.date.localeCompare(b.date) : b.date.localeCompare(a.date));
  $("#sessionsTable").innerHTML = sessionRows(filtered);
  $("#sessionCount").textContent = `${filtered.length} ${filtered.length === 1 ? "session" : "sessions"}`;
}
async function refreshReport() {
  const date = $("#reportDate").value || localDateString();
  try {
    state.report = await api(`/api/report?date=${encodeURIComponent(date)}`);
    renderReport();
  } catch (error) { $("#reportContent").innerHTML = `<div class="report-empty">${escapeHtml(error.message)}</div>`; }
}
function renderReport() {
  const report = state.report;
  if (!report) return;
  if (report.totalSessions === 0) {
    $("#reportContent").innerHTML = `<div class="report-empty">No usage sessions were recorded on ${prettyDate(report.date)}.</div>`;
    return;
  }
  const leaders = report.mostUsedComputers.map((pc) => `<div class="leader-item"><span class="leader-number">${pc.computerNumber}</span><span><strong>Computer ${pc.computerNumber}</strong><small>${Number(pc.minutes).toLocaleString()} total minutes</small></span></div>`).join("");
  $("#reportContent").innerHTML = `<article class="report-metric"><span>Total sessions</span><strong>${Number(report.totalSessions).toLocaleString()}</strong></article>
    <article class="report-metric"><span>Total minutes used</span><strong>${Number(report.totalMinutes).toLocaleString()}</strong></article>
    <article class="report-metric"><span>Total fees</span><strong>${money(report.totalFees)}</strong></article>
    <section class="report-computers"><h2>Most-used computer${report.mostUsedComputers.length > 1 ? "s" : ""}</h2><p>${report.mostUsedComputers.length > 1 ? "Tied for the most usage on " : "Highest total usage on "}${prettyDate(report.date)}.</p><div class="leader-list">${leaders}</div></section>`;
}

function setView(view) {
  state.view = view;
  document.querySelectorAll(".view").forEach((section) => section.classList.toggle("active-view", section.id === `view-${view}`));
  document.querySelectorAll(".nav-link").forEach((button) => button.classList.toggle("active", button.dataset.view === view));
  $("#currentPage").textContent = { overview: "Overview", sessions: "Usage sessions", reports: "Daily reports" }[view];
}
function openSessionDialog() {
  const form = $("#sessionForm");
  form.reset();
  form.elements.date.value = localDateString();
  form.elements.computerNumber.value = "1";
  $("#sessionMessage").textContent = "";
  $("#sessionDialog").showModal();
  updateFeePreview();
}
function updateFeePreview() {
  const form = $("#sessionForm");
  const minutes = Math.max(0, Number(form.elements.minutesUsed.value) || 0);
  const rate = rates[form.elements.userType.value] || 25;
  let amount = minutes / 60 * rate;
  const discounted = minutes > 120;
  if (discounted) amount *= .9;
  $("#feePreview").textContent = money(Math.round(amount * 100) / 100);
  $("#discountHint").textContent = discounted ? "10% discount applied for sessions over 120 minutes" : "Minute-based billing · PHP";
}
async function saveSession(event) {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const button = $("#saveSessionButton");
  const message = $("#sessionMessage");
  message.textContent = "";
  button.disabled = true;
  const payload = Object.fromEntries(form.entries());
  payload.computerNumber = Number(payload.computerNumber);
  payload.minutesUsed = Number(payload.minutesUsed);
  try {
    const result = await api("/api/sessions", { method: "POST", body: JSON.stringify(payload) });
    $("#sessionDialog").close();
    await refreshSessions();
    await refreshReport();
    toast(`Session saved · ${money(result.usageFee)}`);
  } catch (error) { message.textContent = error.message; }
  finally { button.disabled = false; }
}
let toastTimer;
function toast(message) {
  const item = $("#toast");
  item.textContent = message;
  item.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => item.classList.remove("show"), 2800);
}

document.querySelectorAll(".nav-link").forEach((button) => button.addEventListener("click", () => setView(button.dataset.view)));
document.querySelectorAll("[data-goto]").forEach((button) => button.addEventListener("click", () => setView(button.dataset.goto)));
$("#topAddButton").addEventListener("click", openSessionDialog);
$("#sessionsAddButton").addEventListener("click", openSessionDialog);
document.querySelectorAll(".close-dialog").forEach((button) => button.addEventListener("click", () => $("#sessionDialog").close()));
$("#sessionForm").addEventListener("submit", saveSession);
$("#sessionForm").elements.userType.addEventListener("change", updateFeePreview);
$("#sessionForm").elements.minutesUsed.addEventListener("input", updateFeePreview);
$("#searchInput").addEventListener("input", renderSessions);
$("#computerFilter").addEventListener("change", renderSessions);
$("#sortSelect").addEventListener("change", renderSessions);
$("#reportDate").addEventListener("change", refreshReport);
$("#logoutButton").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST", body: "{}" }); } catch {}
  $("#appShell").hidden = true;
  showAuth("login");
});
initialize();
