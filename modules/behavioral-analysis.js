// modules/behavioral-analysis.js
// Secure Lens v2.0 - Behavioral DOM & JavaScript Obfuscation Engine
// Analyzes runtime DOM behavior, credential harvesting targets, hidden iframes, and obfuscation.

// Helper to check if a string is an IP address
function isIpAddress(hostname) {
  if (!hostname) return false;
  // IPv4 regex
  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  // IPv6 regex
  const ipv6Regex = /^\[?[0-9a-fA-F:]+\]?$/;
  return ipv4Regex.test(hostname) || (hostname.includes(":") && ipv6Regex.test(hostname));
}

// Check for sensitive credential fields inside a form
function containsCredentialInputs(form) {
  const passwordInputs = form.querySelectorAll('input[type="password"]');
  if (passwordInputs.length > 0) return { hasCredentials: true, type: 'password', count: passwordInputs.length };

  const inputs = Array.from(form.querySelectorAll('input, select, textarea'));
  const sensitivePatterns = /pass(word)?|pwd|login|user(name)?|auth|token|secret|credit|card|cvv|pin|ssn/i;
  
  const matches = inputs.filter(inp => {
    const name = inp.name || '';
    const id = inp.id || '';
    const autocomplete = inp.getAttribute('autocomplete') || '';
    const placeholder = inp.placeholder || '';
    return sensitivePatterns.test(name) || 
           sensitivePatterns.test(id) || 
           sensitivePatterns.test(autocomplete) ||
           sensitivePatterns.test(placeholder);
  });

  return {
    hasCredentials: matches.length > 0,
    type: matches.length > 0 ? 'sensitive_fields' : 'none',
    count: matches.length
  };
}

// Analyze all forms on the page for credential harvesting & destination mismatches
function analyzeForms() {
  const forms = Array.from(document.querySelectorAll('forms, form'));
  const currentHost = window.location.hostname.toLowerCase();
  const currentProtocol = window.location.protocol;
  const findings = [];
  let formRiskScore = 0;
  let externalPostForms = 0;

  forms.forEach((form, index) => {
    try {
      const rawAction = form.getAttribute('action') || '';
      let targetUrl;
      try {
        targetUrl = new URL(rawAction, window.location.href);
      } catch {
        targetUrl = new URL(window.location.href);
      }

      const targetHost = targetUrl.hostname.toLowerCase();
      const targetProtocol = targetUrl.protocol;
      const credentialCheck = containsCredentialInputs(form);

      // Check 1: Insecure HTTP post from an HTTPS origin
      if (currentProtocol === 'https:' && targetProtocol === 'http:') {
        formRiskScore += 35;
        findings.push({
          severity: 'critical',
          category: 'form_security',
          code: 'MIXED_HTTP_POST',
          title: 'Insecure Credential Transmission',
          description: `Form #${index + 1} posts data over insecure HTTP to "${targetUrl.hostname}". Data can be intercepted via MITM.`,
          remediation: 'Never submit credentials or sensitive info over unencrypted HTTP.'
        });
      }

      // Check 2: Form action points directly to an IP address
      if (isIpAddress(targetHost)) {
        formRiskScore += 45;
        findings.push({
          severity: 'critical',
          category: 'form_security',
          code: 'FORM_ACTION_IP',
          title: 'Form Posts to Unverified External IP',
          description: `Form #${index + 1} targets a raw IP address (${targetHost}) instead of an authenticated domain name. This is a common phishing exfiltration pattern.`,
          remediation: 'Do not enter passwords or personal information into this form.'
        });
      }

      // Check 3: Form posts credentials cross-origin to an unknown external domain
      if (credentialCheck.hasCredentials && targetHost && targetHost !== currentHost) {
        // Exempt known federated OAuth redirects if standard, otherwise flag
        const isSubdomain = targetHost.endsWith('.' + currentHost) || currentHost.endsWith('.' + targetHost);
        if (!isSubdomain) {
          externalPostForms++;
          formRiskScore += 40;
          findings.push({
            severity: 'critical',
            category: 'form_security',
            code: 'CROSS_ORIGIN_CREDENTIAL_POST',
            title: 'Credential Exfiltration Target Mismatch',
            description: `Form #${index + 1} with ${credentialCheck.type} fields submits credentials to external host "${targetHost}", which differs from current host "${currentHost}".`,
            remediation: 'Verify you intended to send credentials to this external third party.'
          });
        }
      }

      // Check 4: Suspicious schemes (data: or javascript: actions)
      if (targetProtocol === 'javascript:' || targetProtocol === 'data:') {
        formRiskScore += 50;
        findings.push({
          severity: 'critical',
          category: 'form_security',
          code: 'SUSPICIOUS_SCHEME_ACTION',
          title: 'Form Uses Script or Data Action',
          description: `Form #${index + 1} specifies an unusual execution scheme "${targetProtocol}" in its action attribute.`,
          remediation: 'This behavior is highly abnormal and typically malicious.'
        });
      }

      // Check 5: Password field without secure enclosing form
      if (form.querySelectorAll('input[type="password"]').length > 0 && currentProtocol === 'http:') {
        formRiskScore += 30;
        findings.push({
          severity: 'warning',
          category: 'form_security',
          code: 'PLAINTEXT_PASSWORD_PAGE',
          title: 'Unencrypted Password Input Page',
          description: 'This page collects passwords on an unencrypted HTTP connection.',
          remediation: 'Avoid entering credentials on non-HTTPS web pages.'
        });
      }

    } catch (e) {
      console.warn('[SecureLens:Behavior] Error analyzing form:', e);
    }
  });

  // Check standalone password inputs not wrapped in any <form>
  const orphanPasswords = Array.from(document.querySelectorAll('input[type="password"]'))
    .filter(inp => !inp.closest('form'));
  if (orphanPasswords.length > 0) {
    formRiskScore += 20;
    findings.push({
      severity: 'warning',
      category: 'form_security',
      code: 'ORPHAN_PASSWORD_FIELDS',
      title: 'Script-Controlled Password Fields',
      description: `Detected ${orphanPasswords.length} password input(s) not bound to standard HTML forms. Keystrokes may be captured directly via JavaScript listeners.`,
      remediation: 'Inspect scripts before entering account passwords.'
    });
  }

  return { formRiskScore, findings, formsCount: forms.length, externalPostForms };
}

// Analyze hidden, invisible, or disguised iframes injected in DOM
function analyzeIframes() {
  const iframes = Array.from(document.querySelectorAll('iframe'));
  const findings = [];
  let iframeRiskScore = 0;
  let hiddenIframes = 0;

  iframes.forEach((iframe, idx) => {
    try {
      const style = window.getComputedStyle(iframe);
      const width = iframe.offsetWidth || parseInt(iframe.getAttribute('width') || '100', 10);
      const height = iframe.offsetHeight || parseInt(iframe.getAttribute('height') || '100', 10);
      const src = iframe.src || iframe.getAttribute('src') || '';

      const isHidden = (
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        parseFloat(style.opacity || '1') < 0.05 ||
        width <= 1 ||
        height <= 1 ||
        (parseInt(style.left || '0', 10) < -500) ||
        (parseInt(style.top || '0', 10) < -500)
      );

      if (isHidden) {
        hiddenIframes++;
        iframeRiskScore += 25;
        findings.push({
          severity: 'warning',
          category: 'hidden_elements',
          code: 'HIDDEN_IFRAME_INJECTION',
          title: 'Hidden Background Iframe Detected',
          description: `Iframe #${idx + 1} (${src ? new URL(src, window.location.href).hostname : 'inline'}) is completely hidden from view (0px or opacity 0). Common in drive-by downloads and token harvesting.`,
          remediation: 'Hidden iframes may operate covert background operations.'
        });
      }

      // Full screen invisible overlay clickjacking
      const isOverlay = (
        parseFloat(style.opacity || '1') < 0.1 &&
        width > window.innerWidth * 0.8 &&
        height > window.innerHeight * 0.8
      );
      if (isOverlay) {
        iframeRiskScore += 50;
        findings.push({
          severity: 'critical',
          category: 'clickjacking',
          code: 'CLICKJACKING_OVERLAY',
          title: 'Invisible Full-Page Clickjacking Overlay',
          description: `Detected an invisible full-page iframe covering user viewport (potential UI redressing/clickjacking attack).`,
          remediation: 'Do not click anywhere on the page.'
        });
      }

    } catch (e) {
      console.warn('[SecureLens:Behavior] Error analyzing iframe:', e);
    }
  });

  return { iframeRiskScore, findings, hiddenIframes, totalIframes: iframes.length };
}

// Analyze in-page script tags for obfuscation techniques
function analyzeScriptObfuscation() {
  const scripts = Array.from(document.querySelectorAll('script:not([src])'));
  const findings = [];
  let scriptRiskScore = 0;
  let obfuscatedScripts = 0;

  scripts.forEach((script, idx) => {
    try {
      const code = script.textContent || '';
      if (!code || code.length < 50) return;

      // Heavy hex or unicode escape density
      const hexMatches = (code.match(/\\x[0-9a-fA-F]{2}/g) || []).length;
      const unicodeMatches = (code.match(/\\u[0-9a-fA-F]{4}/g) || []).length;
      const evalMatches = (code.match(/\beval\s*\(/g) || []).length;
      const charCodeMatches = (code.match(/String\.fromCharCode/g) || []).length;
      const packerSignature = /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)/.test(code);

      const totalEscapes = hexMatches + unicodeMatches;
      const escapeRatio = totalEscapes / (code.length / 10);

      if (packerSignature || (evalMatches > 0 && (escapeRatio > 0.3 || charCodeMatches > 2))) {
        obfuscatedScripts++;
        scriptRiskScore += 30;
        findings.push({
          severity: 'warning',
          category: 'code_obfuscation',
          code: 'PACKED_OBFUSCATED_SCRIPT',
          title: 'High-Entropy Obfuscated Script',
          description: `Inline script #${idx + 1} uses packed JS or heavy hex/eval encoding to hide its true runtime execution intent.`,
          remediation: 'Obfuscated code is frequently utilized by phishing kits to evade static extension filters.'
        });
      }
    } catch (e) {
      console.warn('[SecureLens:Behavior] Error analyzing script:', e);
    }
  });

  return { scriptRiskScore, findings, obfuscatedScripts };
}

// Main exported function: evaluates runtime behavioral risk
export async function analyzeBehavior() {
  const formAnalysis = analyzeForms();
  const iframeAnalysis = analyzeIframes();
  const scriptAnalysis = analyzeScriptObfuscation();

  const totalRawScore = formAnalysis.formRiskScore + iframeAnalysis.iframeRiskScore + scriptAnalysis.scriptRiskScore;
  const score = Math.min(100, Math.round(totalRawScore));

  const allFindings = [
    ...formAnalysis.findings,
    ...iframeAnalysis.findings,
    ...scriptAnalysis.findings
  ];

  return {
    score,
    findings: allFindings,
    stats: {
      formsCount: formAnalysis.formsCount,
      externalPostForms: formAnalysis.externalPostForms,
      totalIframes: iframeAnalysis.totalIframes,
      hiddenIframes: iframeAnalysis.hiddenIframes,
      obfuscatedScripts: scriptAnalysis.obfuscatedScripts
    }
  };
}
