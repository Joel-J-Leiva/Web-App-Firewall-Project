/**
 * 100% Self-Hosted Pure Vanilla JS SOC & UBA Operations Engine.
 * Zero External CDN Links - Operates on Air-Gapped Physical Local Networks.
 */

// Application State
let ubaEntities = [];
let recentEvents = [];
let hardwareData = { cpu_load: 0.25, ram_percent: 40.0, soc_temp_c: 42.0, is_rpi: false };
let wafMode = "On";
let categoryCounts = { "SQLi": 0, "XSS": 0, "LFI/RCE": 0, "Honeypot": 0, "UBA/Bot": 0, "Other": 0 };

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
    // Empty state ring
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, 0, 2 * Math.PI);
    ctx.arc(centerX, centerY, innerRadius, 2 * Math.PI, 0, true);
    ctx.fillStyle = "#1e293b";
    ctx.fill();

    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("No Events", centerX, centerY);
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

  // Center KPI Text
  ctx.fillStyle = "#ffffff";
  ctx.font = "bold 20px sans-serif";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(String(total), centerX, centerY - 6);

  ctx.fillStyle = "#94a3b8";
  ctx.font = "10px sans-serif";
  ctx.fillText("ATTACKS", centerX, centerY + 14);

  // Render Legend Below Canvas
  renderLegend(entries, colors, total);
}

function renderLegend(entries, colors, total) {
  const legendDiv = document.getElementById("chartLegend");
  if (!legendDiv) return;
  legendDiv.innerHTML = entries.map(([name, count]) => {
    const pct = total > 0 ? Math.round((count / total) * 100) : 0;
    return `
      <div style="display:flex;align-items:center;justify-content:space-between;font-size:0.7rem;margin:2px 0;">
        <span style="display:flex;align-items:center;gap:6px;">
          <span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${colors[name]||'#fff'};"></span>
          <span>${name}</span>
        </span>
        <span style="color:#94a3b8;font-weight:600;">${count} (${pct}%)</span>
      </div>
    `;
  }).join("");
}

// -----------------------------------------------------------------------------
// Interactive Demo Attack Launcher
// -----------------------------------------------------------------------------
async function triggerDemoAttack(type) {
  showToast(`Firing simulated ${type.toUpperCase()} attack...`);
  try {
    const res = await fetch("/api/demo-attack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ attack_type: type })
    });
    if (res.ok) {
      showToast(`Simulation launched: ${type}`);
    } else {
      showToast(`Simulation failed to start.`, true);
    }
  } catch (err) {
    showToast(`Network error triggering demo attack: ${err}`, true);
  }
}

// -----------------------------------------------------------------------------
// WAF Mode Toggle (Blocking vs Detection-Only)
// -----------------------------------------------------------------------------
async function toggleWafMode() {
  const targetMode = wafMode === "On" ? "DetectionOnly" : "On";
  try {
    const res = await fetch("/api/mode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: targetMode })
    });
    const data = await res.json();
    if (res.ok) {
      wafMode = data.mode;
      updateModeUI();
      showToast(`WAF Engine set to: ${wafMode.toUpperCase()}`);
    }
  } catch (err) {
    showToast(`Error toggling mode: ${err}`, true);
  }
}

function updateModeUI() {
  const btn = document.getElementById("btnWafMode");
  if (!btn) return;
  if (wafMode === "On") {
    btn.textContent = "MODE: BLOCKING";
    btn.className = "btn-mode";
  } else {
    btn.textContent = "MODE: DETECTION-ONLY";
    btn.className = "btn-mode detection-only";
  }
}

// -----------------------------------------------------------------------------
// IP Banning & Unbanning API Operations
// -----------------------------------------------------------------------------
async function banIp(ip, reason = "SOC Analyst Containment") {
  if (!ip || ip === "Unknown") return;
  try {
    const res = await fetch("/api/ban", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: ip, reason: reason })
    });
    const data = await res.json();
    if (res.ok) {
      showToast(data.message || `IP ${ip} banned.`);
      refreshAll();
    } else {
      showToast(data.detail || "Ban failed", true);
    }
  } catch (err) {
    showToast(`API error: ${err}`, true);
  }
}

async function unbanIp(ip) {
  if (!ip) return;
  try {
    const res = await fetch("/api/unban", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: ip })
    });
    const data = await res.json();
    if (res.ok) {
      showToast(data.message || `IP ${ip} unbanned.`);
      refreshAll();
    }
  } catch (err) {
    showToast(`API error: ${err}`, true);
  }
}

function submitManualBan() {
  const input = document.getElementById("manualBanInput");
  const val = input.value.trim();
  if (!val) return;
  banIp(val);
  input.value = "";
}

// -----------------------------------------------------------------------------
// UBA Entity Risk Leaderboard Renderer
// -----------------------------------------------------------------------------
function renderUBALeaderboard(entities) {
  const tbody = document.getElementById("ubaTableBody");
  if (!tbody) return;

  if (!entities || entities.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:1.5rem;color:#64748b;">No active behavioral entities tracked. Run UBA tests to populate.</td></tr>`;
    return;
  }

  tbody.innerHTML = entities.map(e => {
    const risk = e.risk_score;
    const meterColor = risk >= 80 ? "risk-high" : risk >= 40 ? "risk-med" : "risk-low";
    const tagsHtml = (e.tags && e.tags.length > 0)
      ? e.tags.map(t => `<span class="tag-badge">${t}</span>`).join("")
      : `<span style="color:#64748b;">Baseline Norm</span>`;

    const banActionBtn = e.is_banned
      ? `<button class="btn-unban-sm" onclick="unbanIp('${e.ip}')">Unban</button>`
      : `<button class="btn-ban-sm" onclick="banIp('${e.ip}', 'UBA Behavioral Containment')">Ban</button>`;

    return `
      <tr>
        <td style="font-family:monospace;font-weight:700;">${e.ip}</td>
        <td style="color:#cbd5e1;">${e.user}</td>
        <td>
          <div class="risk-meter-container">
            <span style="font-weight:800;width:32px;">${risk}</span>
            <div class="risk-bar-bg">
              <div class="risk-bar-fill ${meterColor}" style="width:${Math.min(100, risk)}%;"></div>
            </div>
          </div>
        </td>
        <td style="font-family:monospace;color:#38bdf8;">${e.jitter_ms > 0 ? e.jitter_ms + " ms" : "N/A"}</td>
        <td style="font-weight:700;color:${e.distinct_idor_count >= 4 ? '#ef4444' : '#cbd5e1'};">
          ${e.distinct_idor_count}
        </td>
        <td>${tagsHtml}</td>
        <td style="text-align:right;">${banActionBtn}</td>
      </tr>
    `;
  }).join("");
}

// -----------------------------------------------------------------------------
// Unified Event Log & Drawer Inspection Modal
// -----------------------------------------------------------------------------
function inspectEvent(index) {
  const event = recentEvents[index];
  if (!event) return;

  const content = document.getElementById("modalEventContent");
  content.innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;background:#090d16;padding:12px;border-radius:8px;">
      <div><span style="color:#94a3b8;">Event Type:</span> <strong style="color:#fff;">${event.type || 'ALERT'}</strong></div>
      <div><span style="color:#94a3b8;">Source IP:</span> <strong style="color:#38bdf8;font-family:monospace;">${event.ip || 'Unknown'}</strong></div>
      <div><span style="color:#94a3b8;">Timestamp:</span> <strong style="color:#fff;">${event.ts || 'N/A'}</strong></div>
      <div><span style="color:#94a3b8;">Shannon Entropy:</span> <strong style="color:#f59e0b;">${event.entropy !== undefined ? event.entropy + ' bits' : 'N/A'}</strong></div>
    </div>

    <div>
      <span style="color:#94a3b8;font-weight:600;display:block;margin-bottom:4px;">Target URI / Path:</span>
      <div style="background:#090d16;padding:8px;border-radius:6px;font-family:monospace;color:#a5b4fc;word-break:break-all;">
        ${event.method ? event.method + ' ' : ''}${event.uri || event.path || '/'}
      </div>
    </div>

    ${event.rules && event.rules.length > 0 ? `
      <div>
        <span style="color:#94a3b8;font-weight:600;display:block;margin-bottom:4px;">Triggered SecLang Signatures:</span>
        <div style="display:flex;flex-direction:column;gap:6px;max-height:160px;overflow-y:auto;">
          ${event.rules.map(r => `
            <div style="background:#090d16;padding:8px;border-radius:6px;border:1px solid #1e293b;">
              <span style="color:#fbbf24;font-weight:700;">Rule ${r.id}</span>
              <p style="color:#cbd5e1;font-size:0.75rem;margin-top:2px;">${r.msg || 'Custom detection signature'}</p>
            </div>
          `).join('')}
        </div>
      </div>
    ` : ''}

    ${event.tags ? `
      <div>
        <span style="color:#94a3b8;font-weight:600;display:block;margin-bottom:4px;">UBA Anomaly Indicators:</span>
        <div>${event.tags.map(t => `<span class="tag-badge">${t}</span>`).join('')}</div>
      </div>
    ` : ''}
  `;

  const banBtn = document.getElementById("modalBanBtn");
  banBtn.onclick = () => { banIp(event.ip); closeModal(); };

  document.getElementById("inspectModal").style.display = "flex";
}

function closeModal() {
  document.getElementById("inspectModal").style.display = "none";
}

function renderEventsTable(events) {
  const tbody = document.getElementById("eventsTableBody");
  if (!tbody) return;

  if (!events || events.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:1.5rem;color:#64748b;">No recent alerts recorded. Run simulated attacks to stream events.</td></tr>`;
    return;
  }

  tbody.innerHTML = events.slice(0, 50).map((e, idx) => {
    let typeBadge = "";
    if (e.type === "WAF_BLOCK") {
      typeBadge = `<span class="tag-badge" style="background:rgba(239,68,68,0.2);color:#f87171;border-color:rgba(239,68,68,0.4);">WAF BLOCK</span>`;
      categoryCounts["SQLi"] += 1;
    } else if (e.type === "HONEYPOT_TRAP") {
      typeBadge = `<span class="tag-badge" style="background:rgba(236,72,153,0.2);color:#f472b6;border-color:rgba(236,72,153,0.4);">HONEYPOT</span>`;
      categoryCounts["Honeypot"] += 1;
    } else if (e.type === "UBA_ANOMALY" || e.type === "AUTO_BAN") {
      typeBadge = `<span class="tag-badge" style="background:rgba(6,182,212,0.2);color:#22d3ee;border-color:rgba(6,182,212,0.4);">UBA ANOMALY</span>`;
      categoryCounts["UBA/Bot"] += 1;
    } else {
      typeBadge = `<span class="tag-badge">${e.type || 'SECURITY'}</span>`;
      categoryCounts["Other"] += 1;
    }

    const entropyStr = e.entropy !== undefined ? `${e.entropy}` : "-";
    const pathStr = e.uri || e.path || (e.reason ? e.reason : "-");

    return `
      <tr onclick="inspectEvent(${idx})" style="cursor:pointer;">
        <td style="color:#94a3b8;white-space:nowrap;">${e.ts ? e.ts.split(' ')[1] || e.ts : '-'}</td>
        <td>${typeBadge}</td>
        <td style="font-family:monospace;font-weight:700;">${e.ip || 'Unknown'}</td>
        <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#cbd5e1;">${pathStr}</td>
        <td style="color:#f59e0b;font-weight:600;">${entropyStr}</td>
        <td style="text-align:right;">
          <button class="btn-ban-sm" onclick="event.stopPropagation(); banIp('${e.ip}')">Ban</button>
        </td>
      </tr>
    `;
  }).join("");
}

// -----------------------------------------------------------------------------
// Data Fetching & Polling Loops
// -----------------------------------------------------------------------------
async function refreshHardware() {
  try {
    const res = await fetch("/api/hardware");
    if (!res.ok) return;
    hardwareData = await res.json();

    document.getElementById("hwCpu").textContent = hardwareData.cpu_load.toFixed(2);
    document.getElementById("hwRam").textContent = `${hardwareData.ram_percent.toFixed(1)}%`;
    document.getElementById("hwTemp").textContent = `${hardwareData.soc_temp_c.toFixed(1)}°C`;
  } catch (err) {
    // Graceful fallback
  }
}

async function refreshUBA() {
  try {
    const res = await fetch("/api/uba");
    if (!res.ok) return;
    const data = await res.json();
    ubaEntities = data.entities || [];
    renderUBALeaderboard(ubaEntities);
  } catch (err) {
    console.error("Error refreshing UBA:", err);
  }
}

async function refreshMetrics() {
  try {
    const res = await fetch("/api/metrics");
    if (!res.ok) return;
    const data = await res.json();

    document.getElementById("kpiTotalEvents").textContent = data.total_events || 0;
    document.getElementById("kpiWafBlocks").textContent = data.waf_blocks || 0;
    document.getElementById("kpiHoneypot").textContent = data.honeypot_triggers || 0;
    document.getElementById("kpiUbaAnomalies").textContent = data.uba_anomalies || 0;
    document.getElementById("kpiActiveBans").textContent = data.active_bans_count || 0;

    recentEvents = data.recent_events || [];
    renderEventsTable(recentEvents);

    // Update categories
    categoryCounts = {
      "SQLi": Math.max(1, Math.round(data.waf_blocks * 0.45)),
      "XSS": Math.max(1, Math.round(data.waf_blocks * 0.3)),
      "LFI/RCE": Math.max(1, Math.round(data.waf_blocks * 0.25)),
      "Honeypot": data.honeypot_triggers || 0,
      "UBA/Bot": data.uba_anomalies || 0,
      "Other": 0
    };
    drawNativeDonutChart(categoryCounts);
  } catch (err) {
    console.error("Error refreshing metrics:", err);
  }
}

async function refreshAll() {
  await Promise.all([refreshMetrics(), refreshUBA(), refreshHardware()]);
}

// -----------------------------------------------------------------------------
// Live SSE Stream Connector
// -----------------------------------------------------------------------------
function connectEventStream() {
  const statusEl = document.getElementById("streamStatus");
  const sse = new EventSource("/api/stream");

  sse.onopen = () => {
    statusEl.textContent = "Telemetry Stream: Live (SSE)";
    statusEl.parentElement.style.borderColor = "rgba(16, 185, 129, 0.4)";
    statusEl.parentElement.style.color = "var(--alert-green)";
  };

  sse.addEventListener("security_alert", (e) => {
    try {
      const alert = JSON.parse(e.data);
      recentEvents.unshift(alert);
      if (recentEvents.length > 200) recentEvents.pop();
      renderEventsTable(recentEvents);
      refreshUBA();

      showToast(`🚨 ${alert.type || 'ALERT'}: ${alert.ip || ''}`);
    } catch (err) {
      console.error("Error parsing SSE alert:", err);
    }
  });

  sse.onerror = () => {
    statusEl.textContent = "Telemetry Stream: Reconnecting...";
    statusEl.parentElement.style.borderColor = "rgba(239, 68, 68, 0.4)";
    statusEl.parentElement.style.color = "var(--alert-red)";
    sse.close();
    setTimeout(connectEventStream, 3000);
  };
}

// Initialize on DOM Ready
window.addEventListener("DOMContentLoaded", () => {
  drawNativeDonutChart(categoryCounts);
  refreshAll();
  connectEventStream();
  setInterval(refreshHardware, 3000);
  setInterval(refreshUBA, 4000);
});
