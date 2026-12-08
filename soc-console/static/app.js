/**
 * 100% Self-Hosted Pure Vanilla JS SOC, Deception & UBA Operations Engine.
 * Zero External CDN Links - Operates on Air-Gapped Physical Local Networks.
 */

// Application State
let ubaEntities = [];
let recentEvents = [];
let hardwareData = { cpu_usage_pct: 0.0, ram_usage_pct: 0.0, soc_temp_c: 42.0 };
let wafMode = "BLOCKING";
let categoryCounts = { "SQLi": 0, "XSS": 0, "LFI/RCE": 0, "Honeypot": 0, "UBA/Bot": 0, "Other": 0 };
let mitreCounts = {};

const MITRE_TECHNIQUES = [
  { id: "T1190", name: "Exploit Public Application", tactic: "Initial Access", desc: "SQLi / JNDI Injection" },
  { id: "T1059.007", name: "JavaScript Execution", tactic: "Execution", desc: "Reflected / DOM XSS" },
  { id: "T1083", name: "File & Directory Discovery", tactic: "Discovery", desc: "Path Traversal / LFI" },
  { id: "T1059", name: "Command Interpreter", tactic: "Execution", desc: "OS Command Injection" },
  { id: "T1078", name: "Valid Accounts Abuse", tactic: "Defense Evasion", desc: "Honey-Token / mTLS Failure" },
  { id: "T1110", name: "Brute Force", tactic: "Credential Access", desc: "Login Rate-Limit Spikes" },
  { id: "T1005", name: "Data from Local System", tactic: "Collection", desc: "Outbound DLP Leaks" },
  { id: "T1071.001", name: "Web Protocols (Automated)", tactic: "Command & Control", desc: "Robotic Cadence / Bot" },
  { id: "T1595.003", name: "Wordlist 4xx Recon", tactic: "Reconnaissance", desc: "High Error Velocity" },
  { id: "T1539", name: "Steal Web Session Cookie", tactic: "Credential Access", desc: "Session Token IP Drift" },
  { id: "T1036", name: "Masquerading", tactic: "Defense Evasion", desc: "TLS Fingerprint Mismatch" },
  { id: "T1087", name: "Account Discovery", tactic: "Discovery", desc: "Sequential IDOR Probes" },
];

// Toast Notification Controller
function showToast(message, isError = false) {
  const container = document.getElementById("toastContainer");
  if (!container) return;
  const toast = document.createElement("div");
  toast.className = `toast ${isError ? "toast-error" : "toast-success"}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => toast.classList.add("show"), 10);
  setTimeout(() => {
    toast.classList.remove("show");
    setTimeout(() => toast.remove(), 350);
  }, 3500);
}

// HTML Entity Escaper for Strict DOM-XSS Protection (CWE-79)
function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// -----------------------------------------------------------------------------
// Native HTML5 Canvas Donut Chart (Zero External CDN Libraries)
// -----------------------------------------------------------------------------
function drawNativeDonutChart(data) {
  const canvas = document.getElementById("donutChartCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const width = canvas.width;
  const height = canvas.height;
  const centerX = width / 2;
  const centerY = height / 2;
  const radius = Math.min(centerX, centerY) - 25;
  const innerRadius = radius * 0.58;

  ctx.clearRect(0, 0, width, height);

  const colors = {
    "SQLi": "#ef4444",
    "XSS": "#f59e0b",
    "LFI/RCE": "#8b5cf6",
    "Honeypot": "#ec4899",
    "UBA/Bot": "#06b6d4",
    "Other": "#64748b"
  };

  const entries = Object.entries(data);
  const total = entries.reduce((acc, [, val]) => acc + val, 0);

  if (total === 0) {
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, 0, 2 * Math.PI);
    ctx.arc(centerX, centerY, innerRadius, 2 * Math.PI, 0, true);
    ctx.fillStyle = "#1e293b";
    ctx.fill();

    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("No Attacks Logged", centerX, centerY);
    return;
  }

  let startAngle = -Math.PI / 2;
  for (const [key, val] of entries) {
    if (val === 0) continue;
    const sliceAngle = (val / total) * 2 * Math.PI;
    const endAngle = startAngle + sliceAngle;

    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, startAngle, endAngle);
    ctx.arc(centerX, centerY, innerRadius, endAngle, startAngle, true);
    ctx.closePath();
    ctx.fillStyle = colors[key] || "#94a3b8";
    ctx.fill();

    startAngle = endAngle;
  }

  ctx.fillStyle = "#ffffff";
  ctx.font = "bold 20px sans-serif";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(String(total), centerX, centerY - 6);

  ctx.fillStyle = "#94a3b8";
  ctx.font = "10px sans-serif";
  ctx.fillText("ALERTS", centerX, centerY + 14);

  renderLegend(entries, colors, total);
}

function renderLegend(entries, colors, total) {
  const legendDiv = document.getElementById("chartLegend");
  if (!legendDiv) return;
  legendDiv.innerHTML = "";
  legendDiv.style.display = "grid";
  legendDiv.style.gridTemplateColumns = "1fr 1fr";
  legendDiv.style.gap = "4px";

  entries.forEach(([key, val]) => {
    const pct = total > 0 ? Math.round((val / total) * 100) : 0;
    const item = document.createElement("div");
    item.style.display = "flex";
    item.style.alignItems = "center";
    item.style.fontSize = "0.72rem";
    item.style.gap = "6px";
    item.innerHTML = `
      <span style="width:8px;height:8px;border-radius:2px;background:${colors[key]||'#fff'};display:inline-block;"></span>
      <span style="color:#cbd5e1;">${key}</span>
      <span style="color:#64748b;margin-left:auto;font-family:monospace;">${val} (${pct}%)</span>
    `;
    legendDiv.appendChild(item);
  });
}

// -----------------------------------------------------------------------------
// MITRE ATT&CK Matrix Renderer
// -----------------------------------------------------------------------------
function renderMitreMatrix() {
  const grid = document.getElementById("mitreMatrixGrid");
  if (!grid) return;
  grid.innerHTML = "";

  MITRE_TECHNIQUES.forEach(t => {
    let count = 0;
    // Match by ID prefix or exact
    for (const [techKey, val] of Object.entries(mitreCounts)) {
      if (techKey.includes(t.id)) {
        count += val;
      }
    }

    const card = document.createElement("div");
    card.className = "mitre-card";
    card.innerHTML = `
      <div>
        <div class="mitre-id">${t.id}</div>
        <div class="mitre-name">${t.name}</div>
        <div style="font-size:0.68rem;color:#64748b;margin-bottom:0.4rem;">${t.desc}</div>
      </div>
      <div class="mitre-footer">
        <span class="mitre-tactic">${t.tactic}</span>
        <span class="mitre-count ${count === 0 ? 'zero' : ''}">${count}</span>
      </div>
    `;
    grid.appendChild(card);
  });
}

// -----------------------------------------------------------------------------
// Telemetry & Data Fetching
// -----------------------------------------------------------------------------
async function fetchMetrics() {
  try {
    const res = await fetch("/api/metrics");
    if (!res.ok) return;
    const data = await res.json();
    hardwareData = data;

    document.getElementById("hwCpu").textContent = (data.cpu_usage_pct || 0).toFixed(1) + "%";
    document.getElementById("hwRam").textContent = (data.ram_usage_pct || 0).toFixed(1) + "%";
    document.getElementById("hwTemp").textContent = data.soc_temp_c ? `${data.soc_temp_c}°C` : "42.0°C";

    document.getElementById("kpiActiveBans").textContent = data.active_bans_count || 0;
    document.getElementById("kpiPowChallenges").textContent = data.pow_challenged_count || 0;
  } catch (err) {
    console.debug("Metrics poll failed:", err);
  }
}

async function fetchMitre() {
  try {
    const res = await fetch("/api/mitre");
    if (!res.ok) return;
    const data = await res.json();
    mitreCounts = data.techniques || {};
    renderMitreMatrix();
  } catch (err) {
    console.debug("MITRE fetch failed:", err);
  }
}

async function fetchUbaProfiles() {
  try {
    const res = await fetch("/api/uba");
    if (!res.ok) return;
    ubaEntities = await res.json();
    renderUbaTable();
  } catch (err) {
    console.debug("UBA fetch failed:", err);
  }
}

async function fetchRecentEvents() {
  try {
    const res = await fetch("/api/events?limit=50");
    if (!res.ok) return;
    recentEvents = await res.json();
    recalculateCategories();
    renderEventsTable();
  } catch (err) {
    console.debug("Events fetch failed:", err);
  }
}

function recalculateCategories() {
  categoryCounts = { "SQLi": 0, "XSS": 0, "LFI/RCE": 0, "Honeypot": 0, "UBA/Bot": 0, "Other": 0 };
  let wafCount = 0;
  let honeyCount = 0;

  recentEvents.forEach(evt => {
    const msg = (evt.rule_msg || "").toLowerCase();
    const rule = String(evt.rule_id || "");

    if (evt.event_type === "HONEYPOT_TRAP" || rule === "DECEPTION-01") {
      categoryCounts["Honeypot"]++;
      honeyCount++;
    } else if (rule.startsWith("942") || msg.includes("sql") || msg.includes("sqli")) {
      categoryCounts["SQLi"]++;
      wafCount++;
    } else if (rule.startsWith("941") || msg.includes("xss") || msg.includes("script")) {
      categoryCounts["XSS"]++;
      wafCount++;
    } else if (rule.startsWith("930") || rule.startsWith("932") || msg.includes("traversal") || msg.includes("rce")) {
      categoryCounts["LFI/RCE"]++;
      wafCount++;
    } else if (evt.event_type === "UBA_ANOMALY" || rule.startsWith("3000") || msg.includes("cadence") || msg.includes("idor") || msg.includes("bot")) {
      categoryCounts["UBA/Bot"]++;
    } else {
      categoryCounts["Other"]++;
      if (evt.event_type === "CRS_BLOCK") wafCount++;
    }
  });

  document.getElementById("kpiTotalEvents").textContent = recentEvents.length;
  document.getElementById("kpiWafBlocks").textContent = wafCount;
  document.getElementById("kpiHoneypot").textContent = honeyCount;

  drawNativeDonutChart(categoryCounts);
}

// -----------------------------------------------------------------------------
// Render Tables
// -----------------------------------------------------------------------------
function renderUbaTable() {
  const tbody = document.getElementById("ubaTableBody");
  if (!tbody) return;

  if (ubaEntities.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:1.5rem;color:var(--text-dim);">No active client behavioral profiles. Trigger a test attack above.</td></tr>`;
    return;
  }

  tbody.innerHTML = "";
  ubaEntities.forEach(ent => {
    const tr = document.createElement("tr");

    // Tier badge class
    let tierClass = "tier-clear";
    const tier = (ent.tier || "CLEAR").toUpperCase();
    if (tier.includes("POW")) tierClass = "tier-pow";
    else if (tier.includes("L7") || tier.includes("BAN")) tierClass = "tier-l7";
    else if (tier.includes("KERNEL")) tierClass = "tier-kernel";

    // Risk Meter color
    const score = Math.round(ent.risk_score || 0);
    let fillColor = "#10b981";
    if (score >= 80) fillColor = "#ef4444";
    else if (score >= 45) fillColor = "#f59e0b";

    const tags = (ent.active_tags || []).join(", ") || "Baseline Traffic";
    const jitter = ent.last_jitter_ms !== undefined ? `${ent.last_jitter_ms}ms` : "-";
    const fp = ent.tls_fingerprint || "unknown";

    tr.innerHTML = `
      <td><strong style="color:#fff;font-family:monospace;">${escapeHtml(ent.ip)}</strong></td>
      <td><span class="tier-badge ${escapeHtml(tierClass)}">${escapeHtml(tier)}</span></td>
      <td>
        <div class="risk-meter">
          <div class="risk-bar"><div class="risk-fill" style="width:${score}%;background:${fillColor};"></div></div>
          <span style="font-weight:700;color:${fillColor};font-family:monospace;">${score}</span>
        </div>
      </td>
      <td><code style="color:var(--accent-cyan);font-size:0.72rem;">${escapeHtml(fp)}</code></td>
      <td><span style="color:#cbd5e1;font-family:monospace;">${escapeHtml(jitter)}</span></td>
      <td><span style="color:var(--text-muted);font-size:0.72rem;">${escapeHtml(tags)}</span></td>
      <td style="text-align:right;">
        <div style="display:inline-flex;gap:4px;">
          <button class="btn-attack" style="padding:0.2rem 0.45rem;font-size:0.68rem;" onclick="manageBanAction('${escapeHtml(ent.ip)}', 'ban')">L7 Ban</button>
          <button class="btn-attack" style="padding:0.2rem 0.45rem;font-size:0.68rem;background:rgba(139,92,246,0.2);border-color:rgba(139,92,246,0.4);color:#c084fc;" onclick="manageBanAction('${escapeHtml(ent.ip)}', 'promote_kernel')">Kernel</button>
          <button class="btn-attack" style="padding:0.2rem 0.45rem;font-size:0.68rem;" onclick="manageBanAction('${escapeHtml(ent.ip)}', 'unban')">Unban</button>
        </div>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

function renderEventsTable() {
  const tbody = document.getElementById("eventsTableBody");
  if (!tbody) return;

  if (recentEvents.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:1.5rem;color:var(--text-dim);">Awaiting incoming events...</td></tr>`;
    return;
  }

  tbody.innerHTML = "";
  recentEvents.forEach(evt => {
    const tr = document.createElement("tr");
    tr.style.cursor = "pointer";

    const timeStr = evt.timestamp ? evt.timestamp.split("T")[1]?.slice(0, 8) : "--:--:--";
    const src = evt.event_type || "WAF";
    const ip = evt.client_ip || "unknown";
    const uri = evt.uri || "/";
    const mitre = evt.mitre_technique || "T1190";
    const entropy = evt.entropy !== undefined ? evt.entropy : "-";
    const pcapTarget = evt.capture_id || evt.incident_id || (evt.raw_data && evt.raw_data.capture_id) || 'recent';

    tr.innerHTML = `
      <td style="color:#94a3b8;font-family:monospace;">${escapeHtml(timeStr)}</td>
      <td><span class="badge-tag" style="background:rgba(59,130,246,0.15);">${escapeHtml(src)}</span></td>
      <td><strong style="color:#fff;font-family:monospace;">${escapeHtml(ip)}</strong></td>
      <td style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:monospace;color:#cbd5e1;">${escapeHtml(uri)}</td>
      <td><span style="color:var(--accent-cyan);font-weight:600;font-size:0.72rem;">${escapeHtml(mitre)}</span></td>
      <td><span style="font-family:monospace;color:#a5b4fc;">${escapeHtml(entropy)}</span></td>
      <td style="text-align:right;">
        <div style="display:inline-flex;gap:6px;align-items:center;">
          <a class="btn-pcap" href="/api/pcap/${encodeURIComponent(pcapTarget)}" target="_blank" onclick="event.stopPropagation();">
            <span>&#x1F4BE;</span> PCAP
          </a>
          <button class="btn-attack btn-inspect" style="padding:0.2rem 0.45rem;font-size:0.68rem;">Inspect</button>
        </div>
      </td>
    `;
    const inspectBtn = tr.querySelector(".btn-inspect");
    if (inspectBtn) {
      inspectBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        inspectEvent(evt);
      });
    }
    tr.onclick = () => inspectEvent(evt);
    tbody.appendChild(tr);
  });
}

// -----------------------------------------------------------------------------
// Admin Token (required by POST /api/ban, /api/mode, /api/demo/attack)
// -----------------------------------------------------------------------------
const SOC_TOKEN_KEY = "socAdminToken";

function readStoredToken() {
  try { return sessionStorage.getItem(SOC_TOKEN_KEY) || ""; } catch (e) { return ""; }
}

function storeToken(value) {
  try {
    if (value) sessionStorage.setItem(SOC_TOKEN_KEY, value);
    else sessionStorage.removeItem(SOC_TOKEN_KEY);
  } catch (e) { /* storage unavailable: token is asked for again next time */ }
}

let socAdminToken = readStoredToken();

function askForToken() {
  const entered = window.prompt("SOC admin token (SOC_ADMIN_TOKEN in the Pi's .env):", "");
  socAdminToken = (entered || "").trim();
  storeToken(socAdminToken);
  return socAdminToken;
}

// POST JSON to an admin endpoint; asks for the token once more if it is rejected.
async function adminPost(url, payload) {
  for (let attempt = 0; attempt < 2; attempt++) {
    if (!socAdminToken && !askForToken()) {
      return new Response(null, { status: 401 });
    }
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SOC-Token": socAdminToken },
      body: JSON.stringify(payload)
    });
    if (res.status !== 401) return res;
    showToast("Admin token rejected.", true);
    socAdminToken = "";
    storeToken("");
  }
  return new Response(null, { status: 401 });
}

// -----------------------------------------------------------------------------
// Interactive Action Handlers
// -----------------------------------------------------------------------------
async function triggerDemoAttack(scenario) {
  showToast(`Dispatching demo test: ${scenario.toUpperCase()}...`);
  try {
    const res = await adminPost("/api/demo/attack", { scenario: scenario });
    if (res.ok) {
      showToast(`Test ${scenario} sent! Check event stream.`);
      setTimeout(refreshAll, 1200);
    } else {
      showToast("Attack dispatch failed.", true);
    }
  } catch (err) {
    showToast("Network error dispatching test.", true);
  }
}

async function manageBanAction(ip, action) {
  showToast(`Applying ${action} to ${ip}...`);
  try {
    const res = await adminPost("/api/ban", { ip: ip, action: action });
    if (res.ok) {
      showToast(`Success: ${ip} -> ${action}`);
      setTimeout(refreshAll, 600);
    } else {
      showToast(`Action failed for ${ip}`, true);
    }
  } catch (err) {
    showToast("Network error executing ban action.", true);
  }
}

async function submitManualBan() {
  const input = document.getElementById("manualBanInput");
  if (!input || !input.value.trim()) return;
  const ip = input.value.trim();
  await manageBanAction(ip, "ban");
  input.value = "";
}

async function toggleWafMode() {
  const newMode = wafMode === "BLOCKING" ? "DETECTION_ONLY" : "BLOCKING";
  showToast(`Switching WAF Mode to ${newMode}...`);
  try {
    const res = await adminPost("/api/mode", { mode: newMode });
    if (!res.ok) {
      showToast("WAF mode change was rejected.", true);
      return;
    }
    wafMode = newMode;
    const btn = document.getElementById("btnWafMode");
    if (btn) {
      btn.textContent = `MODE: ${wafMode}`;
      btn.style.color = wafMode === "BLOCKING" ? "var(--alert-red)" : "var(--alert-yellow)";
    }
    showToast(`WAF Engine is now in ${wafMode} mode.`);
  } catch (err) {
    showToast("Failed to switch WAF mode.", true);
  }
}

// -----------------------------------------------------------------------------
// Modal Inspector
// -----------------------------------------------------------------------------
function inspectEvent(evt) {
  const modal = document.getElementById("inspectModal");
  const content = document.getElementById("modalEventContent");
  const banBtn = document.getElementById("modalBanBtn");
  if (!modal || !content) return;

  banBtn.onclick = () => {
    manageBanAction(evt.client_ip, "ban");
    closeModal();
  };

  content.innerHTML = `
    <div style="display:grid;grid-template-columns:120px 1fr;gap:8px;padding-bottom:8px;border-bottom:1px solid var(--card-border);">
      <span style="color:var(--text-muted);">Timestamp:</span><span style="color:#fff;font-family:monospace;">${escapeHtml(evt.timestamp)}</span>
      <span style="color:var(--text-muted);">Event Type:</span><span style="color:var(--accent-blue);font-weight:700;">${escapeHtml(evt.event_type)}</span>
      <span style="color:var(--text-muted);">Client IP:</span><span style="color:#fff;font-family:monospace;">${escapeHtml(evt.client_ip)}</span>
      <span style="color:var(--text-muted);">Target URI:</span><span style="color:#38bdf8;font-family:monospace;word-break:break-all;">${escapeHtml(evt.uri || '/')}</span>
      <span style="color:var(--text-muted);">Rule ID:</span><span style="color:var(--alert-red);font-family:monospace;">${escapeHtml(evt.rule_id)}</span>
      <span style="color:var(--text-muted);">MITRE Mapping:</span><span style="color:var(--accent-cyan);font-weight:600;">${escapeHtml(evt.mitre_tactic)} &bull; ${escapeHtml(evt.mitre_technique)}</span>
      <span style="color:var(--text-muted);">Shannon Entropy:</span><span style="color:#a5b4fc;font-family:monospace;">${escapeHtml(evt.entropy !== undefined ? evt.entropy : 'N/A')} bits/byte</span>
    </div>
    <div>
      <div style="font-weight:700;color:#fff;margin-bottom:4px;">Rule Description / Anomaly Details:</div>
      <div style="background:#020617;padding:8px;border-radius:4px;border:1px solid var(--card-border);color:#cbd5e1;font-family:monospace;">${escapeHtml(evt.rule_msg || 'No additional message logged.')}</div>
    </div>
  `;
  modal.style.display = "flex";
}

function closeModal() {
  const modal = document.getElementById("inspectModal");
  if (modal) modal.style.display = "none";
}

// -----------------------------------------------------------------------------
// Real-Time Server-Sent Events (SSE) Stream
// -----------------------------------------------------------------------------
function connectEventStream() {
  const streamStatus = document.getElementById("streamStatus");
  const eventSource = new EventSource("/api/stream");

  eventSource.onopen = () => {
    if (streamStatus) streamStatus.textContent = "Telemetry Stream: Live";
  };

  eventSource.addEventListener("security_alert", e => {
    try {
      const data = JSON.parse(e.data);
      recentEvents.unshift(data);
      if (recentEvents.length > 50) recentEvents.pop();
      recalculateCategories();
      renderEventsTable();
      fetchUbaProfiles();
      fetchMitre();
      showToast(`Alert: ${data.rule_id} from ${data.client_ip}`, data.severity === "CRITICAL");
    } catch (err) {
      console.error("SSE parse error:", err);
    }
  });

  eventSource.onerror = () => {
    if (streamStatus) streamStatus.textContent = "Telemetry Stream: Reconnecting...";
    eventSource.close();
    setTimeout(connectEventStream, 3000);
  };
}

function refreshAll() {
  fetchMetrics();
  fetchMitre();
  fetchUbaProfiles();
  fetchRecentEvents();
}

window.addEventListener("load", () => {
  renderMitreMatrix();
  refreshAll();
  connectEventStream();
  setInterval(fetchMetrics, 5000);
});
