// modules/checkDomain.js
// Secure Lens v2.0 - Privacy-Respecting Domain Forensics & Typosquatting Engine

// Comprehensive high-value target brands
const HIGH_VALUE_BRANDS = [
  "google.com", "paypal.com", "microsoft.com", "apple.com", "amazon.com",
  "netflix.com", "facebook.com", "instagram.com", "bankofamerica.com",
  "chase.com", "wellsfargo.com", "citibank.com", "dropbox.com", "dhl.com",
  "fedex.com", "ups.com", "binance.com", "coinbase.com", "linkedin.com"
];

// High-risk top-level domains commonly abused in phishing
const SUSPICIOUS_TLDS = [
  ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".work",
  ".click", ".buzz", ".rest", ".fit", ".monster", ".cam", ".country"
];

// Levenshtein distance for typosquatting detection
export function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  const matrix = [];
  for (let i = 0; i <= b.length; i++) matrix[i] = [i];
  for (let j = 0; j <= a.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      matrix[i][j] =
        b.charAt(i - 1) === a.charAt(j - 1)
          ? matrix[i - 1][j - 1]
          : Math.min(
              matrix[i - 1][j - 1] + 1,
              matrix[i][j - 1] + 1,
              matrix[i - 1][j] + 1
            );
    }
  }
  return matrix[b.length][a.length];
}

// Check if hostname is an IP address
function isRawIp(hostname) {
  const ipv4 = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  return ipv4.test(hostname);
}

// Extract root domain from hostname (e.g. sub.example.co.uk -> example.co.uk)
function getRegisteredDomain(hostname) {
  const parts = hostname.split(".");
  if (parts.length <= 2) return hostname;
  // Handle two-part TLDs (co.uk, com.au, etc.)
  if (parts.length > 2 && (parts[parts.length - 2] === "co" || parts[parts.length - 2] === "com")) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

// Local cache check to preserve user privacy and reduce redundant network calls
async function getCachedWhois(domain) {
  return new Promise(resolve => {
    try {
      chrome.storage.local.get([`whois_${domain}`], res => {
        resolve(res[`whois_${domain}`] || null);
      });
    } catch {
      resolve(null);
    }
  });
}

async function setCachedWhois(domain, data) {
  try {
    chrome.storage.local.set({ [`whois_${domain}`]: data });
  } catch {}
}

// Query WHOIS registration age safely
export async function getDomainAge(domain, allowRemote = true) {
  if (!allowRemote) return null;
  const cached = await getCachedWhois(domain);
  if (cached && typeof cached.ageDays === "number") return cached.ageDays;

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2500); // Strict 2.5s timeout

    const response = await fetch(`https://api.api-ninjas.com/v1/whois?domain=${domain}`, {
      headers: { "X-Api-Key": "snqb9KqoBLtiM3Rg7vqHNw==BDhDCXfYBJwNugnz" },
      signal: controller.signal
    });
    clearTimeout(timeout);

    if (!response.ok) return null;
    const data = await response.json();
    const creationDate = data.creation_date || data.created || data.registration_date;
    if (!creationDate) return null;

    const created = new Date(creationDate);
    const now = new Date();
    const ageDays = Math.floor((now - created) / (1000 * 60 * 60 * 24));

    await setCachedWhois(domain, { ageDays, timestamp: Date.now() });
    return ageDays;
  } catch {
    return null;
  }
}

// Main Domain Forensic Evaluator
export async function checkDomainRisk(rawUrl, options = { allowRemote: true }) {
  let hostname = "";
  let protocol = "";
  try {
    const parsed = new URL(rawUrl.startsWith("http") ? rawUrl : `https://${rawUrl}`);
    hostname = parsed.hostname.toLowerCase();
    protocol = parsed.protocol;
  } catch {
    hostname = rawUrl.toLowerCase();
  }

  const registered = getRegisteredDomain(hostname);
  const findings = [];
  let score = 0;

  // 1. IP Address as Hostname Check
  if (isRawIp(hostname)) {
    score += 55;
    findings.push({
      severity: "critical",
      category: "domain_forensics",
      code: "RAW_IP_HOSTNAME",
      title: "Raw IP Address Navigation",
      description: `The website address "${hostname}" is a numerical IP address without domain validation or reputation history.`,
      remediation: "Legitimate institutions operate on registered domain names, never bare IPs."
    });
  }

  // 2. Subdomain Deception Chaining
  // e.g., paypal.com.verify-login.biz (target brand is part of subdomain)
  for (const brand of HIGH_VALUE_BRANDS) {
    const brandName = brand.replace(".com", "");
    if (hostname.includes(brandName) && registered !== brand) {
      score += 45;
      findings.push({
        severity: "critical",
        category: "domain_forensics",
        code: "SUBDOMAIN_BRAND_DECEPTION",
        title: `Subdomain Spoofing (${brandName})`,
        description: `This site uses "${brandName}" inside its subdomain hierarchy, but its actual registered root domain is "${registered}".`,
        remediation: `This page is NOT operated by ${brandName}. Do not proceed.`
      });
      break;
    }
  }

  // 3. Typosquatting & Levenshtein Distance
  for (const brand of HIGH_VALUE_BRANDS) {
    if (registered === brand) continue;
    const dist = levenshtein(registered, brand);
    if (dist > 0 && dist <= 2) {
      score += 50;
      findings.push({
        severity: "critical",
        category: "domain_forensics",
        code: "TYPOSQUATTING_TARGET",
        title: `Typosquatting Detected (Target: ${brand})`,
        description: `Domain "${registered}" differs from legitimate "${brand}" by only ${dist} character edit(s).`,
        remediation: "Check for subtle spelling tricks or letter swaps in the address bar."
      });
      break;
    }
  }

  // 4. Suspicious Phishing TLD Check
  const matchedTld = SUSPICIOUS_TLDS.find(tld => hostname.endsWith(tld));
  if (matchedTld) {
    score += 25;
    findings.push({
      severity: "warning",
      category: "domain_forensics",
      code: "HIGH_RISK_TLD",
      title: `High-Risk TLD Abuse (${matchedTld})`,
      description: `The domain uses a top-level extension ("${matchedTld}") disproportionately associated with short-lived malicious campaigns.`,
      remediation: "Exercise heightened caution when entering sensitive data."
    });
  }

  // 5. Short / Suspicious Domain Pattern
  if (hostname.length < 6 && !hostname.includes("google") && !hostname.includes("apple")) {
    score += 15;
    findings.push({
      severity: "info",
      category: "domain_forensics",
      code: "SHORT_HOSTNAME",
      title: "Abbreviated Hostname",
      description: `Domain length is very short (${hostname.length} characters), typical of URL shorteners or ephemeral domains.`,
      remediation: "Verify the ultimate destination URL."
    });
  }

  // 6. Registration Age (WHOIS)
  const ageDays = await getDomainAge(registered, options.allowRemote);
  const isNew = ageDays !== null && ageDays < 90;
  if (isNew) {
    score += 35;
    findings.push({
      severity: "warning",
      category: "domain_forensics",
      code: "NEWLY_REGISTERED_DOMAIN",
      title: `Newly Registered Domain (${ageDays} days old)`,
      description: `This domain was registered only ${ageDays} days ago. Over 70% of credential phishing occurs on domains under 90 days old.`,
      remediation: "Treat newly created portals with extreme skepticism."
    });
  }

  return {
    domain: hostname,
    registeredDomain: registered,
    score: Math.min(100, score),
    ageDays,
    isNew,
    findings
  };
}

// Chrome runtime message listener for cross-context calls
if (typeof chrome !== "undefined" && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "check_domain") {
      checkDomainRisk(message.domain, { allowRemote: message.allowRemote !== false }).then(sendResponse);
      return true;
    }
  });
}