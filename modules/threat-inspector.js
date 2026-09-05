// modules/threat-inspector.js
// Secure Lens v2.0 - Threat Inspector Telemetry Aggregator
// Compiles granular technical forensics for the popup's Threat Inspector tab.

export function extractThreatInspectorData() {
  const currentHost = window.location.hostname.toLowerCase();
  const currentOrigin = window.location.origin;

  // 1. Script Origins
  const scriptElements = Array.from(document.querySelectorAll("script[src]"));
  const scriptOrigins = new Set();
  const thirdPartyScripts = [];

  scriptElements.forEach(s => {
    try {
      const url = new URL(s.src, window.location.href);
      scriptOrigins.add(url.hostname);
      if (url.hostname !== currentHost && !url.hostname.endsWith("." + currentHost)) {
        thirdPartyScripts.push({
          host: url.hostname,
          path: url.pathname.slice(-30),
          full: url.href
        });
      }
    } catch {}
  });

  // 2. Form Telemetry
  const formElements = Array.from(document.querySelectorAll("form"));
  const formsData = formElements.map((f, idx) => {
    let target = f.getAttribute("action") || window.location.href;
    let targetHost = currentHost;
    let isExternal = false;

    try {
      const parsed = new URL(target, window.location.href);
      targetHost = parsed.hostname;
      isExternal = targetHost !== currentHost && !targetHost.endsWith("." + currentHost);
    } catch {}

    const hasPassword = f.querySelectorAll('input[type="password"]').length > 0;
    const inputCount = f.querySelectorAll("input, select, textarea").length;

    return {
      index: idx + 1,
      action: target,
      targetHost,
      isExternal,
      hasPassword,
      inputCount,
      method: (f.method || "GET").toUpperCase()
    };
  });

  // 3. Security & Protocol
  const isHttps = window.location.protocol === "https:";
  const mixedContent = isHttps && document.querySelectorAll('script[src^="http:"], link[href^="http:"], img[src^="http:"]').length > 0;

  // 4. DOM Counters
  const passwordInputsCount = document.querySelectorAll('input[type="password"]').length;
  const hiddenElementsCount = document.querySelectorAll('[style*="display: none"], [style*="visibility: hidden"]').length;
  const iframesCount = document.querySelectorAll("iframe").length;

  return {
    url: window.location.href,
    host: currentHost,
    protocol: window.location.protocol,
    isHttps,
    mixedContent,
    passwordInputsCount,
    hiddenElementsCount,
    iframesCount,
    forms: formsData,
    thirdPartyScriptsCount: thirdPartyScripts.length,
    thirdPartyScriptHosts: Array.from(scriptOrigins)
  };
}
