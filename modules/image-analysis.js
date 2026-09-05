// modules/image-analysis.js
// Secure Lens v2.0 - Perceptual Hashing & Brand Impersonation Tracking Engine
// Computes 64-bit dHash (Difference Hash) & checks for Favicon Forgery, Logo Cloning, and Homoglyph Attacks.

// Known Official Brand Profiles (Domains + Reference dHashes for Favicons and Logos)
const BRAND_REGISTRY = {
  paypal: {
    name: "PayPal",
    officialDomains: ["paypal.com", "paypal-community.com"],
    faviconDhash: "183c7e7e3c181818",
    logoDhashes: ["0f0f1e3c78f0e0c0", "187e5e183c181818"]
  },
  google: {
    name: "Google",
    officialDomains: ["google.com", "accounts.google.com", "google.co.in", "google.co.uk"],
    faviconDhash: "3c3c7e7e7e3c1800",
    logoDhashes: ["0f0f0f0f0f0f0f0f", "3c3c3c3c3c3c3c3c"]
  },
  microsoft: {
    name: "Microsoft",
    officialDomains: ["microsoft.com", "live.com", "login.microsoftonline.com", "office.com"],
    faviconDhash: "f0f00f0ff0f00f0f",
    logoDhashes: ["ffff0000ffff0000", "0f0f0f0ff0f0f0f0"]
  },
  apple: {
    name: "Apple",
    officialDomains: ["apple.com", "icloud.com", "appleid.apple.com"],
    faviconDhash: "00183c3e3e1c0800",
    logoDhashes: ["1c3e7f7f7f3e1c00"]
  },
  facebook: {
    name: "Facebook / Meta",
    officialDomains: ["facebook.com", "fb.com", "messenger.com"],
    faviconDhash: "0e1c387070381c0e",
    logoDhashes: ["187e5e183c181818"]
  },
  netflix: {
    name: "Netflix",
    officialDomains: ["netflix.com"],
    faviconDhash: "c3c3c3c3c3c3c3c3",
    logoDhashes: ["e7e7e7e7e7e7e7e7"]
  },
  bankofamerica: {
    name: "Bank of America",
    officialDomains: ["bankofamerica.com"],
    faviconDhash: "007e7e7e7e7e7e00",
    logoDhashes: ["007e3c18183c7e00"]
  }
};

// Compute 64-bit dHash (Difference Hash) using an offscreen canvas
// Resizes to 9x8, converts to grayscale, and compares adjacent pixels
export function computeDhash(imgSource) {
  return new Promise((resolve, reject) => {
    try {
      const canvas = document.createElement("canvas");
      canvas.width = 9;
      canvas.height = 8;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      if (!ctx) return reject(new Error("Canvas 2D context unavailable"));

      const doHash = () => {
        try {
          ctx.drawImage(imgSource, 0, 0, 9, 8);
          const imgData = ctx.getImageData(0, 0, 9, 8).data;
          let bits = "";

          // For each row (8 rows), compare adjacent columns (8 comparisons per row = 64 bits)
          for (let row = 0; row < 8; row++) {
            for (let col = 0; col < 8; col++) {
              const idxLeft = (row * 9 + col) * 4;
              const idxRight = (row * 9 + (col + 1)) * 4;

              const grayLeft = (imgData[idxLeft] * 299 + imgData[idxLeft + 1] * 587 + imgData[idxLeft + 2] * 114) / 1000;
              const grayRight = (imgData[idxRight] * 299 + imgData[idxRight + 1] * 587 + imgData[idxRight + 2] * 114) / 1000;

              bits += grayLeft > grayRight ? "1" : "0";
            }
          }

          // Convert 64 bits to 16-character hex string
          let hex = "";
          for (let i = 0; i < 64; i += 4) {
            hex += parseInt(bits.substr(i, 4), 2).toString(16);
          }
          resolve(hex);
        } catch (e) {
          reject(e);
        }
      };

      if (imgSource instanceof HTMLImageElement && !imgSource.complete) {
        imgSource.onload = doHash;
        imgSource.onerror = () => reject(new Error("Image failed to load"));
      } else {
        doHash();
      }
    } catch (err) {
      reject(err);
    }
  });
}

// Compute Hamming distance between two 16-character hex hashes (0 to 64)
export function hammingDistanceHex(h1, h2) {
  if (!h1 || !h2 || h1.length !== h2.length) return 64;
  try {
    const b1 = BigInt("0x" + h1);
    const b2 = BigInt("0x" + h2);
    const xor = b1 ^ b2;
    return xor.toString(2).replace(/0/g, "").length;
  } catch {
    let diff = 0;
    for (let i = 0; i < h1.length; i++) {
      if (h1[i] !== h2[i]) diff += 4;
    }
    return diff;
  }
}

// Check whether the current hostname belongs to the brand's official domains
function isDomainAuthorizedForBrand(hostname, officialDomains) {
  const host = (hostname || "").toLowerCase();
  return officialDomains.some(official => host === official || host.endsWith("." + official));
}

// Detect Punycode (xn--) and Cyrillic / Greek homoglyph attacks in hostname
function detectHomographAttack(hostname) {
  const findings = [];
  let score = 0;
  const host = (hostname || "").toLowerCase();

  // Check Punycode encoding (xn--)
  if (host.includes("xn--")) {
    score += 45;
    findings.push({
      severity: "critical",
      category: "domain_identity",
      code: "PUNYCODE_IDN_SPOOF",
      title: "Punycode (IDN) Hostname Detected",
      description: `Domain "${host}" uses internationalized punycode encoding. Attackers use this to craft visually identical lookalike URLs (e.g. Cyrillic letters mimicking Latin characters).`,
      remediation: "Verify the authentic decoded domain spelling carefully."
    });
  }

  // Check for common Cyrillic / Greek homoglyphs mixed in ASCII strings
  // Cyrillic: а (\u0430), с (\u0441), е (\u0435), о (\u043e), р (\u0440), х (\u0445), і (\u0456), у (\u0443)
  const homoglyphRegex = /[\u0430\u0441\u0435\u043e\u0440\u0445\u0456\u0443\u03bf\u03c1]/g;
  if (homoglyphRegex.test(host)) {
    score += 55;
    findings.push({
      severity: "critical",
      category: "domain_identity",
      code: "HOMOGLYPH_CHAR_SPOOF",
      title: "Cyrillic/Greek Homoglyph Character Detected",
      description: `The domain "${host}" contains non-Latin glyphs designed to deceive the human eye into seeing trusted brand names (Homograph attack).`,
      remediation: "Do not trust this URL or enter any credentials."
    });
  }

  return { score, findings };
}

// Inspect page Favicon for Brand Impersonation
async function analyzeFavicon(currentHost) {
  const findings = [];
  let score = 0;
  let brandImpersonated = null;

  try {
    const iconLink = document.querySelector('link[rel*="icon"]') || document.querySelector('link[rel="apple-touch-icon"]');
    let iconUrl = iconLink?.href || `${window.location.origin}/favicon.ico`;

    const img = new Image();
    img.crossOrigin = "anonymous";
    img.src = iconUrl;

    const hash = await computeDhash(img);

    // Compare favicon against known brand favicons
    for (const [key, brand] of Object.entries(BRAND_REGISTRY)) {
      const dist = hammingDistanceHex(hash, brand.faviconDhash);
      if (dist <= 6) { // Very close match
        if (!isDomainAuthorizedForBrand(currentHost, brand.officialDomains)) {
          score += 50;
          brandImpersonated = brand.name;
          findings.push({
            severity: "critical",
            category: "visual_identity",
            code: "FAVICON_BRAND_IMPERSONATION",
            title: `Favicon Impersonation: ${brand.name}`,
            description: `This page displays the official favicon of "${brand.name}", but the current domain ("${currentHost}") is NOT authorized by ${brand.name}.`,
            remediation: `This is a high-confidence phishing forgery mimicking ${brand.name}. Leave this page immediately.`
          });
        }
        break;
      }
    }
  } catch (err) {
    // Cross-origin favicon reading blocked by CORS is common; continue gracefully
  }

  return { score, findings, brandImpersonated };
}

// Scan in-page images for brand logos on unauthorized hosts
async function analyzeLogos(currentHost) {
  const images = Array.from(document.querySelectorAll("img"));
  const findings = [];
  let score = 0;
  let matchesFound = 0;

  // Filter for candidate logo images
  const candidateLogos = images.filter(img => {
    const w = img.naturalWidth || img.width || 0;
    const h = img.naturalHeight || img.height || 0;
    const src = (img.src || "").toLowerCase();
    const isSmall = w > 16 && w < 350 && h > 16 && h < 200;
    const isLogoNamed = /logo|brand|sign-in|header/i.test(src) || /logo|brand/i.test(img.alt || "");
    return isSmall || isLogoNamed;
  }).slice(0, 10); // Check top 10 candidates

  for (const imgEl of candidateLogos) {
    try {
      imgEl.crossOrigin = "anonymous";
      const hash = await computeDhash(imgEl);

      for (const [key, brand] of Object.entries(BRAND_REGISTRY)) {
        for (const refHash of brand.logoDhashes) {
          const dist = hammingDistanceHex(hash, refHash);
          if (dist <= 8) {
            matchesFound++;
            if (!isDomainAuthorizedForBrand(currentHost, brand.officialDomains)) {
              score += 35;
              findings.push({
                severity: "critical",
                category: "visual_identity",
                code: "LOGO_FORGERY",
                title: `Unauthorized Brand Logo: ${brand.name}`,
                description: `Detected visual logo asset for ${brand.name} hosted on untrusted domain "${currentHost}".`,
                remediation: `Verify URL carefully before entering account credentials.`
              });
            }
            break;
          }
        }
      }
    } catch {
      // Ignore canvas CORS taint errors on external CDN images
    }
  }

  return { score, findings, matchesFound };
}

// Main exported function: Evaluates all visual identity factors
export async function analyzeImages() {
  const currentHost = window.location.hostname.toLowerCase();
  const homograph = detectHomographAttack(currentHost);
  const favicon = await analyzeFavicon(currentHost);
  const logos = await analyzeLogos(currentHost);

  const rawScore = homograph.score + favicon.score + logos.score;
  const score = Math.min(100, Math.round(rawScore));

  const allFindings = [
    ...homograph.findings,
    ...favicon.findings,
    ...logos.findings
  ];

  return {
    score,
    brandImpersonated: favicon.brandImpersonated || null,
    mismatches: favicon.findings.length + logos.findings.length,
    homographDetected: homograph.findings.length > 0,
    findings: allFindings
  };
}