// content.js
// Secure Lens v2.0 - Core In-Page Orchestrator
// Coordinates Behavioral DOM, Client-Side ML, Perceptual Vision, and Domain Forensics.

(() => {
  if (window.__SECURE_LENS_INITIALIZED__) {
    // Already running in this page
    return;
  }
  window.__SECURE_LENS_INITIALIZED__ = true;

  let latestReport = null;
  let currentProfile = "balanced"; // "strict", "balanced", or "developer"
  let showOverlaySetting = true;
  let offlineOnlySetting = false;

  // Safe dynamic module loader using chrome.runtime.getURL
  async function loadModules() {
    const [behaviorMod, textMod, imageMod, domainMod, inspectorMod] = await Promise.all([
      import(chrome.runtime.getURL("modules/behavioral-analysis.js")),
      import(chrome.runtime.getURL("modules/text-analysis.js")),
      import(chrome.runtime.getURL("modules/image-analysis.js")),
      import(chrome.runtime.getURL("modules/checkDomain.js")),
      import(chrome.runtime.getURL("modules/threat-inspector.js"))
    ]);
    return { behaviorMod, textMod, imageMod, domainMod, inspectorMod };
  }

  // Load user preferences
  async function loadSettings() {
    return new Promise(resolve => {
      try {
        chrome.storage.sync.get(["protectionProfile", "showOverlay", "offlineOnly"], data => {
          if (data && data.protectionProfile) currentProfile = data.protectionProfile;
          if (data && typeof data.showOverlay === "boolean") showOverlaySetting = data.showOverlay;
          if (data && typeof data.offlineOnly === "boolean") offlineOnlySetting = data.offlineOnly;
          resolve();
        });
      } catch {
        resolve();
      }
    });
  }

  // Inject protective warning banner/overlay
  function injectProtectiveOverlay(overallScore, criticalFindings) {
    if (!showOverlaySetting) return;
    if (document.getElementById("secure-lens-protection-overlay")) return;

    const overlay = document.createElement("div");
    overlay.id = "secure-lens-protection-overlay";
    overlay.style.cssText = `
      position: fixed;
      top: 0;
      left: 0;
      width: 100vw;
      height: 100vh;
      background: rgba(15, 23, 42, 0.96);
      color: #ffffff;
      display: flex;
      flex-direction: column;
      justify-content: center;
      align-items: center;
      z-index: 2147483647;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      padding: 24px;
      box-sizing: border-box;
      backdrop-filter: blur(8px);
    `;

    const topReason = criticalFindings[0]?.title || "High Risk Phishing Signatures Detected";
    const detailText = criticalFindings[0]?.description || "This website displays anomalies consistent with deceptive credential harvesting.";

    overlay.innerHTML = `
      <div style="background: #1e293b; border: 1px solid #ef4444; border-radius: 16px; padding: 32px; max-width: 500px; text-align: center; box-shadow: 0 25px 50px -12px rgba(0,0,0,0.5);">
        <div style="width: 64px; height: 64px; background: rgba(239,68,68,0.2); border-radius: 50%; display: flex; align-items: center; justify-content: center; margin: 0 auto 16px;">
          <span style="font-size: 32px;">⚠️</span>
        </div>
        <h1 style="font-size: 22px; font-weight: 700; margin: 0 0 10px; color: #f87171;">Threat Blocked by Secure Lens</h1>
        <p style="font-size: 14px; color: #cbd5e1; margin: 0 0 16px; line-height: 1.5;">${topReason}</p>
        <div style="background: #0f172a; border-radius: 8px; padding: 12px; margin-bottom: 20px; font-size: 13px; color: #94a3b8; text-align: left;">
          <p style="margin: 0; color: #fca5a5;"><b>Analysis Detail:</b> ${detailText}</p>
          <p style="margin: 8px 0 0; color: #94a3b8;"><b>Overall Calculated Threat Index:</b> <span style="color: #ef4444; font-weight: bold;">${overallScore}/100</span></p>
        </div>
        <div style="display: flex; gap: 12px; justify-content: center;">
          <button id="sl-btn-escape" style="background: #2563eb; color: #fff; border: none; padding: 12px 24px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 14px;">Leave Site (Safe)</button>
          <button id="sl-btn-bypass" style="background: transparent; color: #94a3b8; border: 1px solid #475569; padding: 12px 20px; border-radius: 8px; font-weight: 500; cursor: pointer; font-size: 13px;">Proceed Anyway</button>
        </div>
      </div>
    `;

    document.documentElement.appendChild(overlay);

    overlay.querySelector("#sl-btn-escape").onclick = () => {
      window.location.href = "about:blank";
    };
    overlay.querySelector("#sl-btn-bypass").onclick = () => {
      overlay.remove();
    };
  }

  // Full page analysis orchestration
  async function runFullScan() {
    await loadSettings();

    // In developer mode, skip localhost/127.0.0.1 warnings
    const isLocalhost = window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1";
    if (currentProfile === "developer" && isLocalhost) {
      latestReport = {
        overallRisk: 0,
        behaviorRisk: 0,
        textRisk: 0,
        imageRisk: 0,
        domainRisk: 0,
        findings: [{
          severity: "info",
          title: "Developer Mode Active",
          description: "Local development host bypassed by security policy.",
          remediation: "Standard checks suppressed for local origins."
        }],
        inspectorData: { forms: [], thirdPartyScriptHosts: [] }
      };
      return latestReport;
    }

    try {
      const { behaviorMod, textMod, imageMod, domainMod, inspectorMod } = await loadModules();

      // Execute detection pipelines concurrently
      const [behaviorResult, textResult, imageResult, domainResult, inspectorData] = await Promise.all([
        behaviorMod.analyzeBehavior(),
        textMod.analyzeText(),
        imageMod.analyzeImages(),
        domainMod.checkDomainRisk(window.location.href, { allowRemote: !offlineOnlySetting }),
        inspectorMod.extractThreatInspectorData()
      ]);

      // Aggregate findings
      const allFindings = [
        ...behaviorResult.findings,
        ...imageResult.findings,
        ...domainResult.findings,
        ...textResult.findings
      ];

      // Compute base weighted score
      let computedScore = Math.round(
        behaviorResult.score * 0.35 +
        imageResult.score * 0.25 +
        domainResult.score * 0.25 +
        textResult.score * 0.15
      );

      // Critical Overrides: If hard phishing indicators exist, boost score
      const hasCriticalFormPost = behaviorResult.findings.some(f => f.code === "FORM_ACTION_IP" || f.code === "CROSS_ORIGIN_CREDENTIAL_POST");
      const hasBrandSpoof = imageResult.findings.some(f => f.code === "FAVICON_BRAND_IMPERSONATION" || f.code === "HOMOGLYPH_CHAR_SPOOF");

      if (hasCriticalFormPost) computedScore = Math.max(computedScore, 85);
      if (hasBrandSpoof) computedScore = Math.max(computedScore, 90);

      const overallRisk = Math.min(100, computedScore);

      latestReport = {
        overallRisk,
        behaviorRisk: behaviorResult.score,
        textRisk: textResult.score,
        imageRisk: imageResult.score,
        domainRisk: domainResult.score,
        brandImpersonated: imageResult.brandImpersonated || null,
        primaryIntent: textResult.primaryIntent || "Neutral",
        findings: allFindings,
        inspectorData,
        profile: currentProfile
      };

      // Notify background worker
      try {
        chrome.runtime.sendMessage({
          type: "RISK_REPORT_UPDATE",
          data: latestReport
        }, () => {
          if (chrome.runtime.lastError) { /* ignore background worker wake delay */ }
        });
      } catch {}

      // Evaluate Overlay Display Threshold based on Profile
      const overlayThreshold = currentProfile === "strict" ? 45 : currentProfile === "developer" ? 90 : 65;
      const criticals = allFindings.filter(f => f.severity === "critical");

      if (overallRisk >= overlayThreshold || criticals.length >= 2) {
        injectProtectiveOverlay(overallRisk, criticals.length > 0 ? criticals : allFindings);
      }

      return latestReport;
    } catch (err) {
      console.error("[SecureLens] Analysis error:", err);
      return null;
    }
  }

  // Runtime message listener for popup queries
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "GET_SCORE" || message.action === "FULL_RISK_REPORT") {
      if (latestReport) {
        sendResponse(latestReport);
        return false;
      }
      runFullScan().then(res => {
        sendResponse(res || { overallRisk: 0, findings: [] });
      }).catch(() => {
        sendResponse({ overallRisk: 0, findings: [] });
      });
      return true; // Keep channel open for async
    }

    if (message.action === "RESCAN_PAGE") {
      runFullScan().then(res => {
        sendResponse(res || { overallRisk: 0, findings: [] });
      }).catch(() => {
        sendResponse({ overallRisk: 0, findings: [] });
      });
      return true;
    }

    if (message.action === "TOGGLE_OVERLAY") {
      showOverlaySetting = !!message.show;
      const overlay = document.getElementById("secure-lens-protection-overlay");
      if (overlay) overlay.style.display = showOverlaySetting ? "flex" : "none";
      sendResponse({ success: true });
      return false;
    }
  });

  // Auto-run on page idle
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => runFullScan());
  } else {
    runFullScan();
  }
})();