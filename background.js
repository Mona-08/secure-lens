// ==============================
// 🔐 SECURE LENS v2.0 - BACKGROUND SERVICE WORKER
// ==============================

const tabReports = new Map();

// Update extension icon badge
function updateBadge(tabId, score) {
  if (typeof score !== "number" || score === 0) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }

  const text = score >= 70 ? "RISK" : score >= 40 ? "WARN" : `${score}`;
  const color = score >= 70 ? "#ef4444" : score >= 40 ? "#f59e0b" : "#10b981";

  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color });
}

// Clean URL for privacy-preserving community telemetry
function sanitizeUrlForReport(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    // Strip query parameters and fragment to prevent PII leakage
    return `${parsed.protocol}//${parsed.hostname}${parsed.pathname}`;
  } catch {
    return rawUrl;
  }
}

// Message Dispatcher
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Update from content script
  if (msg.type === "RISK_REPORT_UPDATE" && sender.tab) {
    const tabId = sender.tab.id;
    tabReports.set(tabId, msg.data);
    updateBadge(tabId, msg.data.overallRisk);
    return false;
  }

  // Request for report from popup
  if (msg.action === "FULL_RISK_REPORT") {
    const tabId = msg.tabId;
    if (tabReports.has(tabId)) {
      sendResponse(tabReports.get(tabId));
      return false;
    }

    // Forward to content script
    chrome.tabs.sendMessage(tabId, { action: "GET_SCORE" }, resp => {
      if (chrome.runtime.lastError || !resp) {
        sendResponse(null);
      } else {
        tabReports.set(tabId, resp);
        updateBadge(tabId, resp.overallRisk);
        sendResponse(resp);
      }
    });
    return true; // Keep message channel open for async response
  }

  // Community Threat Intelligence Feedback
  if (msg.action === "SUBMIT_THREAT_REPORT") {
    const sanitizedUrl = sanitizeUrlForReport(msg.url);
    const reportPayload = {
      type: msg.reportType, // 'phishing' or 'false_positive'
      url: sanitizedUrl,
      timestamp: new Date().toISOString(),
      score: msg.score,
      comment: msg.comment || ""
    };

    console.log("[SecureLens:Intel] Queued sanitized threat intelligence report:", reportPayload);

    // Persist locally in extension reports log
    chrome.storage.local.get(["communityReports"], data => {
      const reports = data.communityReports || [];
      reports.push(reportPayload);
      chrome.storage.local.set({ communityReports: reports.slice(-50) }, () => {
        sendResponse({ success: true, count: reports.length });
      });
    });

    return true;
  }
});

// Clean up memory when tabs close
chrome.tabs.onRemoved.addListener(tabId => {
  tabReports.delete(tabId);
});

// Clear badges on extension restart
chrome.runtime.onInstalled.addListener(() => {
  tabReports.clear();
  console.log("[Secure Lens v2.0] Service Worker active with Zero-Knowledge Defense.");
});