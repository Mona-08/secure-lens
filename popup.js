// ============================================================
// SECURE LENS v2.0 - POPUP CONTROLLER & THREAT FORENSICS
// ============================================================

let currentTabId = null;
let currentTabUrl = "";

// DOM Elements - Navigation
const tabButtons = document.querySelectorAll(".tab-btn");
const tabContents = document.querySelectorAll(".tab-content");

// DOM Elements - Overview
const gaugeCircle = document.getElementById("gaugeCircle");
const riskScoreEl = document.getElementById("riskScore");
const statusHeadlineEl = document.getElementById("statusHeadline");
const statusSubtextEl = document.getElementById("statusSubtext");
const findingsCountEl = document.getElementById("findingsCount");
const findingsContainer = document.getElementById("findingsContainer");
const rescanBtn = document.getElementById("rescanBtn");

// Sub-Score Metrics
const metricBehaviorVal = document.getElementById("metric-behavior-val");
const metricBehaviorBar = document.getElementById("metric-behavior-bar");
const metricImageVal = document.getElementById("metric-image-val");
const metricImageBar = document.getElementById("metric-image-bar");
const metricTextVal = document.getElementById("metric-text-val");
const metricTextBar = document.getElementById("metric-text-bar");
const metricDomainVal = document.getElementById("metric-domain-val");
const metricDomainBar = document.getElementById("metric-domain-bar");

// Threat Inspector
const inspFormCount = document.getElementById("insp-form-count");
const inspectorForms = document.getElementById("inspectorForms");
const inspHost = document.getElementById("insp-host");
const inspProto = document.getElementById("insp-proto");
const inspWhois = document.getElementById("insp-whois");
const inspHomoglyph = document.getElementById("insp-homoglyph");
const inspBrandTarget = document.getElementById("insp-brand-target");
const inspFaviconMatch = document.getElementById("insp-favicon-match");
const inspScriptCount = document.getElementById("insp-script-count");
const inspScriptList = document.getElementById("insp-script-list");
const inspNlpIntent = document.getElementById("insp-nlp-intent");

// Settings & Modes
const profileRadios = document.querySelectorAll('input[name="protectionProfile"]');
const toggleOverlay = document.getElementById("settingShowOverlay");
const toggleOffline = document.getElementById("settingOfflineOnly");
const btnReportPhish = document.getElementById("btnReportPhish");
const btnReportSafe = document.getElementById("btnReportSafe");
const reportToast = document.getElementById("reportToast");

// --- Tab Switching Logic ---
tabButtons.forEach(btn => {
  btn.addEventListener("click", () => {
    tabButtons.forEach(b => b.classList.remove("active"));
    tabContents.forEach(c => c.classList.remove("active"));

    btn.classList.add("active");
    const target = document.getElementById(btn.getAttribute("data-tab"));
    if (target) target.classList.add("active");
  });
});

// --- Helper: Format Risk Color ---
function getRiskColor(score) {
  if (score >= 70) return "#ef4444"; // red
  if (score >= 40) return "#f59e0b"; // yellow/orange
  return "#10b981"; // green
}

// Helper to check if URL is restricted by Chrome policies
function isRestrictedUrl(url) {
  if (!url) return true;
  const restrictedProtocols = [
    "chrome:",
    "chrome-extension:",
    "about:",
    "edge:",
    "devtools:",
    "view-source:"
  ];
  return restrictedProtocols.some(proto => url.startsWith(proto)) || url.includes("chrome.google.com/webstore");
}

// Safe wrapper for chrome.tabs.sendMessage that ALWAYS consumes runtime.lastError
function safeSendTabMessage(tabId, message) {
  return new Promise(resolve => {
    try {
      chrome.tabs.sendMessage(tabId, message, resp => {
        const lastError = chrome.runtime.lastError; // Consumed immediately
        if (lastError) {
          resolve({ error: lastError.message, data: null });
        } else {
          resolve({ error: null, data: resp });
        }
      });
    } catch (e) {
      resolve({ error: e.message, data: null });
    }
  });
}

// Safe wrapper for chrome.runtime.sendMessage that ALWAYS consumes runtime.lastError
function safeSendRuntimeMessage(message) {
  return new Promise(resolve => {
    try {
      chrome.runtime.sendMessage(message, resp => {
        const lastError = chrome.runtime.lastError; // Consumed immediately
        if (lastError) {
          resolve({ error: lastError.message, data: null });
        } else {
          resolve({ error: null, data: resp });
        }
      });
    } catch (e) {
      resolve({ error: e.message, data: null });
    }
  });
}

// Render friendly informational fallback when page cannot be scanned
function renderNotice(title, subtext, actionHtml = "") {
  riskScoreEl.innerText = "--";
  riskScoreEl.style.color = "#94a3b8";
  gaugeCircle.style.background = "#334155";
  statusHeadlineEl.innerText = title;
  statusHeadlineEl.style.color = "#94a3b8";
  statusSubtextEl.innerText = subtext;

  findingsContainer.innerHTML = `
    <div class="empty-findings" style="text-align: center; padding: 16px;">
      <p style="margin: 0 0 10px; font-weight: 500;">${escapeHtml(subtext)}</p>
      ${actionHtml}
    </div>
  `;
}

// --- Render Overview UI ---
function renderOverview(data) {
  if (!data) return;
  const score = data.overallRisk || 0;
  const color = getRiskColor(score);

  // Update Gauge
  riskScoreEl.innerText = score;
  riskScoreEl.style.color = color;
  gaugeCircle.style.background = `conic-gradient(${color} 0% ${score}%, #334155 ${score}% 100%)`;

  if (score >= 70) {
    statusHeadlineEl.innerText = "Severe Threat Detected";
    statusHeadlineEl.style.color = "#ef4444";
    statusSubtextEl.innerText = "High-risk credential harvesting or brand spoofing signatures found.";
  } else if (score >= 40) {
    statusHeadlineEl.innerText = "Suspicious Indicators";
    statusHeadlineEl.style.color = "#f59e0b";
    statusSubtextEl.innerText = "Heuristic anomalies detected. Proceed with heightened vigilance.";
  } else {
    statusHeadlineEl.innerText = "Verified & Low Risk";
    statusHeadlineEl.style.color = "#10b981";
    statusSubtextEl.innerText = "No deceptive forms, visual clones, or coercive prompts detected.";
  }

  // Update Sub-Score Metrics
  const setBar = (valEl, barEl, val) => {
    valEl.innerText = `${val}%`;
    barEl.style.width = `${val}%`;
    barEl.style.background = getRiskColor(val);
  };

  setBar(metricBehaviorVal, metricBehaviorBar, data.behaviorRisk || 0);
  setBar(metricImageVal, metricImageBar, data.imageRisk || 0);
  setBar(metricTextVal, metricTextBar, data.textRisk || 0);
  setBar(metricDomainVal, metricDomainBar, data.domainRisk || 0);

  // Update Actionable Findings
  const findings = data.findings || [];
  findingsCountEl.innerText = `${findings.length} Finding${findings.length === 1 ? "" : "s"}`;

  if (findings.length === 0) {
    findingsContainer.innerHTML = `
      <div class="empty-findings">
        ✅ <b>Clean Environment:</b> No unauthorized credential forms, brand spoofing, or obfuscation detected.
      </div>
    `;
  } else {
    findingsContainer.innerHTML = findings.map(f => `
      <div class="finding-card ${f.severity}">
        <div class="finding-top">
          <span class="finding-title">${escapeHtml(f.title)}</span>
          <span class="finding-badge ${f.severity}">${f.severity}</span>
        </div>
        <p class="finding-desc">${escapeHtml(f.description)}</p>
        ${f.remediation ? `<p style="font-size: 10px; color: #60a5fa; margin: 4px 0 0;"><b>Action:</b> ${escapeHtml(f.remediation)}</p>` : ""}
      </div>
    `).join("");
  }
}

// --- Render Threat Inspector UI ---
function renderThreatInspector(data) {
  if (!data) return;
  const inspector = data.inspectorData || {};
  const findings = data.findings || [];

  // Host & Protocol
  inspHost.innerText = inspector.host || "--";
  inspProto.innerText = inspector.protocol ? inspector.protocol.toUpperCase().replace(":", "") : "--";
  inspProto.style.color = inspector.isHttps ? "#10b981" : "#ef4444";

  // WHOIS Age
  const whoisFinding = findings.find(f => f.code === "NEWLY_REGISTERED_DOMAIN");
  inspWhois.innerText = whoisFinding ? whoisFinding.title.match(/\((.*?)\)/)?.[1] || "New (<90d)" : "Established (>90d)";
  inspWhois.style.color = whoisFinding ? "#f59e0b" : "#10b981";

  // Homoglyphs
  const homoglyphFinding = findings.find(f => f.code === "HOMOGLYPH_CHAR_SPOOF" || f.code === "PUNYCODE_IDN_SPOOF");
  if (homoglyphFinding) {
    inspHomoglyph.innerText = "⚠️ Spoof Detected";
    inspHomoglyph.style.color = "#ef4444";
  } else {
    inspHomoglyph.innerText = "Clean (ASCII)";
    inspHomoglyph.style.color = "#10b981";
  }

  // Visual Identity
  inspBrandTarget.innerText = data.brandImpersonated || "None";
  inspBrandTarget.style.color = data.brandImpersonated ? "#ef4444" : "#f8fafc";

  const faviconFinding = findings.find(f => f.code === "FAVICON_BRAND_IMPERSONATION");
  if (faviconFinding) {
    inspFaviconMatch.innerText = "⚠️ Mismatched Brand Favicon";
    inspFaviconMatch.style.color = "#ef4444";
  } else {
    inspFaviconMatch.innerText = "Verified Domain Origin";
    inspFaviconMatch.style.color = "#10b981";
  }

  // Forms
  const forms = inspector.forms || [];
  inspFormCount.innerText = forms.length;
  if (forms.length > 0) {
    inspectorForms.innerHTML = `
      <div class="inspector-row">
        <span class="inspector-label">Forms on page:</span>
        <span class="inspector-val">${forms.length}</span>
      </div>
    ` + forms.map(f => `
      <div style="background: #0f172a; padding: 8px; border-radius: 6px; margin-top: 6px; font-size: 11px;">
        <div style="display: flex; justify-content: space-between;">
          <b>Form #${f.index} (${f.method})</b>
          <span style="color: ${f.isExternal ? '#ef4444' : '#10b981'}">${f.isExternal ? '⚠️ External Host' : 'Same-Origin'}</span>
        </div>
        <div style="color: #94a3b8; word-break: break-all; margin-top: 2px;">
          Destination: <span class="code-pill">${escapeHtml(f.targetHost)}</span>
        </div>
        <div style="margin-top: 2px; color: ${f.hasPassword ? '#fca5a5' : '#94a3b8'};">
          ${f.hasPassword ? '🔑 Collects Passwords' : `Inputs: ${f.inputCount}`}
        </div>
      </div>
    `).join("");
  } else {
    inspectorForms.innerHTML = `
      <div class="inspector-row">
        <span class="inspector-label">Forms on page:</span>
        <span class="inspector-val">0</span>
      </div>
    `;
  }

  // Scripts
  const scripts = inspector.thirdPartyScriptHosts || [];
  inspScriptCount.innerText = scripts.length;
  if (scripts.length > 0) {
    inspScriptList.innerHTML = scripts.map(h => `<span class="code-pill" style="display:inline-block; margin: 2px;">${escapeHtml(h)}</span>`).join(" ");
  } else {
    inspScriptList.innerText = "No external third-party script origins detected.";
  }

  // Local ML Intent
  inspNlpIntent.innerText = data.primaryIntent || "Neutral";
  inspNlpIntent.style.color = data.primaryIntent && data.primaryIntent !== "Neutral" ? "#f59e0b" : "#10b981";
}

// Helper to escape HTML strings
function escapeHtml(str) {
  if (!str) return "";
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// Show Toast Message
function showToast(text) {
  reportToast.innerText = text;
  reportToast.style.display = "block";
  setTimeout(() => {
    reportToast.style.display = "none";
  }, 2500);
}

// Fetch report or inject script on demand
async function requestScan() {
  if (!currentTabId) return;

  // 1. First try direct message to content script
  const directResult = await safeSendTabMessage(currentTabId, { action: "GET_SCORE" });
  if (directResult.data) {
    renderOverview(directResult.data);
    renderThreatInspector(directResult.data);
    return;
  }

  // 2. Check if connection failed because content script is not yet injected
  if (directResult.error && directResult.error.includes("Could not establish connection")) {
    // Attempt programmatic on-demand script injection
    try {
      await chrome.scripting.executeScript({
        target: { tabId: currentTabId },
        files: ["content.js"]
      });

      // Brief pause for script evaluation
      await new Promise(r => setTimeout(r, 120));

      const retryResult = await safeSendTabMessage(currentTabId, { action: "GET_SCORE" });
      if (retryResult.data) {
        renderOverview(retryResult.data);
        renderThreatInspector(retryResult.data);
        return;
      }
    } catch (injectErr) {
      // Injection disallowance (e.g. file:// without permission or protected page)
    }
  }

  // 3. Fallback: Query background service worker cache
  const bgResult = await safeSendRuntimeMessage({ action: "FULL_RISK_REPORT", tabId: currentTabId });
  if (bgResult.data) {
    renderOverview(bgResult.data);
    renderThreatInspector(bgResult.data);
    return;
  }

  // 4. If still unreachable, handle specific URL cases gracefully
  if (currentTabUrl.startsWith("file://")) {
    renderNotice(
      "File URL Access Needed",
      "Chrome requires permission to inspect local HTML files.",
      `<div style="margin-top: 8px;">
        <p style="font-size: 11px; color: #94a3b8; margin: 0 0 8px;">Enable <b>"Allow access to file URLs"</b> in extension details, then reload.</p>
        <button id="btnReloadTab" class="action-btn" style="padding: 6px 12px; font-size: 11px;">🔄 Reload Tab</button>
      </div>`
    );
    const reloadBtn = document.getElementById("btnReloadTab");
    if (reloadBtn) reloadBtn.onclick = () => chrome.tabs.reload(currentTabId);
  } else {
    renderNotice(
      "Page Needs Reload",
      "This tab was open before Secure Lens was initialized.",
      `<button id="btnReloadTab" class="action-btn" style="padding: 6px 12px; font-size: 11px;">🔄 Reload Tab to Activate</button>`
    );
    const reloadBtn = document.getElementById("btnReloadTab");
    if (reloadBtn) reloadBtn.onclick = () => chrome.tabs.reload(currentTabId);
  }
}

// --- Initialize Settings & Active Tab ---
async function init() {
  // Load Preferences
  chrome.storage.sync.get(["protectionProfile", "showOverlay", "offlineOnly"], data => {
    if (data && data.protectionProfile) {
      const targetRadio = document.querySelector(`input[name="protectionProfile"][value="${data.protectionProfile}"]`);
      if (targetRadio) targetRadio.checked = true;
    }
    if (data && typeof data.showOverlay === "boolean") toggleOverlay.checked = data.showOverlay;
    if (data && typeof data.offlineOnly === "boolean") toggleOffline.checked = data.offlineOnly;
  });

  // Query Active Tab
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) {
      renderNotice("No Active Tab", "Navigate to a webpage to inspect.");
      return;
    }

    currentTabId = tab.id;
    currentTabUrl = tab.url || "";

    // Check if on a browser system page
    if (isRestrictedUrl(currentTabUrl)) {
      renderNotice(
        "System Page",
        "Chrome internal pages are protected by browser sandbox and cannot be scanned."
      );
      return;
    }

    // Run Scan Request
    await requestScan();
  } catch (err) {
    renderNotice("Scan Unavailable", err.message || "Could not access tab.");
  }
}

// Rescan Button Handler
rescanBtn.addEventListener("click", async () => {
  if (!currentTabId) return;
  statusHeadlineEl.innerText = "Re-Scanning...";
  statusHeadlineEl.style.color = "#38bdf8";

  const res = await safeSendTabMessage(currentTabId, { action: "RESCAN_PAGE" });
  if (res.data) {
    renderOverview(res.data);
    renderThreatInspector(res.data);
  } else {
    await requestScan();
  }
});

// Profile Selection Handler
profileRadios.forEach(radio => {
  radio.addEventListener("change", e => {
    const profile = e.target.value;
    chrome.storage.sync.set({ protectionProfile: profile }, () => {
      showToast(`Profile updated: ${profile.toUpperCase()}`);
      if (currentTabId) {
        safeSendTabMessage(currentTabId, { action: "RESCAN_PAGE" }).then(res => {
          if (res.data) renderOverview(res.data);
        });
      }
    });
  });
});

// Overlay Toggle Handler
toggleOverlay.addEventListener("change", e => {
  const isChecked = e.target.checked;
  chrome.storage.sync.set({ showOverlay: isChecked });
  if (currentTabId) {
    safeSendTabMessage(currentTabId, { action: "TOGGLE_OVERLAY", show: isChecked });
  }
});

// Offline Mode Toggle Handler
toggleOffline.addEventListener("change", e => {
  chrome.storage.sync.set({ offlineOnly: e.target.checked }, () => {
    showToast(`Offline Mode: ${e.target.checked ? "ENABLED" : "DISABLED"}`);
  });
});

// Community Feedback Buttons
btnReportPhish.addEventListener("click", async () => {
  await safeSendRuntimeMessage({
    action: "SUBMIT_THREAT_REPORT",
    reportType: "phishing",
    url: currentTabUrl,
    score: parseInt(riskScoreEl.innerText, 10) || 0
  });
  showToast("Report submitted to decentralized intelligence!");
});

btnReportSafe.addEventListener("click", async () => {
  await safeSendRuntimeMessage({
    action: "SUBMIT_THREAT_REPORT",
    reportType: "false_positive",
    url: currentTabUrl,
    score: parseInt(riskScoreEl.innerText, 10) || 0
  });
  showToast("Feedback noted! False positive queued for calibration.");
});

// Run Init
document.addEventListener("DOMContentLoaded", init);