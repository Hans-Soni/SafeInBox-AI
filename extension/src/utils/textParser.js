(function (root) {
  "use strict";

  const BRANDS = [
    { name: "PayPal", domains: ["paypal.com", "paypal.me"], terms: ["paypal", "pay pal"] },
    { name: "Netflix", domains: ["netflix.com"], terms: ["netflix"] },
    { name: "Microsoft", domains: ["microsoft.com", "office.com", "live.com", "outlook.com"], terms: ["microsoft", "office 365", "office365", "outlook"] },
    { name: "Apple", domains: ["apple.com", "icloud.com"], terms: ["apple", "icloud", "apple id"] },
    { name: "Google", domains: ["google.com", "gmail.com"], terms: ["google", "gmail"] },
    { name: "Amazon", domains: ["amazon.com", "amazon.co.uk"], terms: ["amazon", "prime"] },
    { name: "Chase", domains: ["chase.com"], terms: ["chase bank", "chase"] },
    { name: "DHL", domains: ["dhl.com"], terms: ["dhl"] },
    { name: "FedEx", domains: ["fedex.com"], terms: ["fedex"] }
  ];
  const FREE_MAIL_DOMAINS = new Set([
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "hotmail.com",
    "outlook.com", "live.com", "aol.com", "icloud.com", "proton.me", "protonmail.com"
  ]);
  const URGENCY_RE = /\b(?:urgent(?:ly)?|immediate(?:ly)?|action required|within\s+\d+\s+hours?|account (?:is )?(?:suspended|locked|terminated)|final warning|expires? today)\b/gi;
  const FINANCIAL_RE = /\b(?:unclaimed refund|refund pending|payment overdue|invoice(?:\s+#?\w+)?|wire transfer|gift card|prize(?: money)?|you(?:'|’)ve won|claim your reward|tax refund)\b/gi;
  const CREDENTIAL_RE = /\b(?:password|passcode|pin|one[- ]time code|2fa|multi[- ]factor|verification code|security code|login credentials|sign[ -]?in details)\b/gi;
  const COERCION_RE = /\b(?:legal action|police report|law enforcement|account termination|permanently deleted|arrest warrant|immediately or else|avoid prosecution)\b/gi;
  const AUTHORITY_EXEC_RE = /\b(?:executive (?:board|committee|office)|chief executive|c-suite|cfo|ceo|coo|director|managing partner|human resources|hr department|security operations|compliance officer|internal audit|mandatory compliance)\b/i;
  const AUTHORITY_CONFIDENTIAL_RE = /\b(?:strictly confidential|keep this (?:private|between us)|do not (?:discuss|share|forward|mention)|private matter|handle immediately|handle discreetly)\b/i;
  const SPF_RE = /\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b/i;
  const RECEIVED_SPF_RE = /Received-SPF:\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i;
  const DKIM_RE = /\bdkim=(pass|fail|neutral|none|temperror|permerror)\b/i;
  const DMARC_RE = /\bdmarc=(pass|fail|none|temperror|permerror)\b/i;
  const DMARC_POLICY_RE = /\bp=(reject|quarantine|none)\b/i;
  const HEADER_FROM_RE = /header\.from=([\w.-]+)/i;
  const SMTP_MAILFROM_RE = /smtp\.mailfrom=[\w.+-]+@([\w.-]+)/i;
  const RETURN_PATH_RE = /Return-Path:\s*<[\w.+-]+@([\w.-]+)>/i;
  const REPLY_TO_HEADER_RE = /Reply-To:\s*(?:[^<\r\n]*<[\w.+-]+@([\w.-]+)>|[\w.+-]+@([\w.-]+))/i;
  const DKIM_DOMAIN_RE = /(?:header\.i=@?|d=)([\w.-]+)/i;
  const ROLE_SENDER_RE = /\b(?:chief executive|ceo|cfo|coo|president|director|executive office|it helpdesk|it support|helpdesk|administrator|security team|compliance officer|human resources|hr department|payroll|accounting)\b/i;
  const EMAIL_RE = /[\w.+-]+@(?:[\w-]+\.)+[a-z]{2,63}/i;
  const TOKEN_RE = /\[URL\]|\[IP\]|\[MONEY\]|[a-z]+(?:'[a-z]+)?|\d+|[^\s]/gi;
  const DEFAULT_MAX_TOKENS = 512;

  function decodeEntities(text) {
    const named = { amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'", nbsp: " ", rsquo: "'", lsquo: "'", rdquo: "\"", ldquo: "\"" };
    return text.replace(/&(#x[\da-f]+|#\d+|[a-z]+);/gi, (entity, value) => {
      if (value[0] === "#") {
        const hex = value[1].toLowerCase() === "x";
        const code = Number.parseInt(value.slice(hex ? 2 : 1), hex ? 16 : 10);
        return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : entity;
      }
      return named[value.toLowerCase()] || entity;
    });
  }

  function stripHtml(value) {
    return decodeEntities(String(value || "")
      .replace(/<(script|style|head|title|svg|noscript)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, " ")
      .replace(/<(?:br|hr)\b[^>]*\/?>/gi, "\n")
      .replace(/<\/(?:p|div|li|tr|table|h[1-6]|blockquote|section|article)\s*>/gi, "\n")
      .replace(/<[^>]*>/g, " "))
      .replace(/\u00a0/g, " ")
      .replace(/[ \t\f\v]+/g, " ")
      .replace(/ *\n */g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  }

  function maskSensitiveTokens(text) {
    return String(text || "")
      .replace(/\b(?:https?:\/\/|www\.)[^\s<>"']*[^\s<>"'.,;!?)]/gi, "[URL]")
      .replace(/(^|[^a-z0-9_@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})(?:\/[^\s<>"']*)?)/gi, "$1[URL]")
      .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{0,4}:[0-9a-f:]{2,}\b/gi, "[IP]")
      .replace(/(?:[$€£]\s?\d[\d,]*(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP)\b)/gi, "[MONEY]");
  }

  function parseAddresses(value) {
    return String(value || "").match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}/gi) || [];
  }

  function parseHeader(text, header) {
    const match = String(text || "").match(new RegExp(`^${header}:\\s*([^\\r\\n]*)`, "im"));
    return match ? match[1].trim() : "";
  }

  function parseSender(value) {
    const str = String(value || "");
    const angleMatch = str.match(/<([\w.+-]+@(?:[\w-]+\.)+[a-z]{2,63})>/i);
    if (angleMatch) {
      const email = angleMatch[1].toLowerCase();
      const domain = email.slice(email.lastIndexOf("@") + 1);
      const displayName = str.replace(angleMatch[0], "").replace(/["']/g, "").trim();
      return { displayName: displayName || email, email, domain };
    }
    const emailMatch = str.match(EMAIL_RE);
    if (!emailMatch) return { displayName: str.trim(), email: "", domain: "" };
    const email = emailMatch[0].toLowerCase();
    return {
      displayName: str.replace(emailMatch[0], "").replace(/[<>"']/g, "").trim(),
      email,
      domain: email.slice(email.lastIndexOf("@") + 1)
    };
  }

  function countWords(text) {
    return String(text || "").match(/\b[\p{L}\p{N}]+\b/gu) || [];
  }

  function findMatches(pattern, value) {
    pattern.lastIndex = 0;
    return Array.from(String(value || "").matchAll(pattern), (match) => match[0]);
  }

  function makeFinding(ruleId, severity, evidence, remediation, threatVector) {
    return { rule_id: ruleId, severity, evidence, remediation, threat_vector: threatVector };
  }

  function computeManipulationRadar(subject, bodyText, senderValue, threatVectors) {
    const textCombined = `${subject}\n${bodyText}`.toLowerCase();
    const vecSet = new Set(Array.isArray(threatVectors) ? threatVectors : []);

    // Axis 1: Urgency Pressure
    let urgencyScore = 0;
    URGENCY_RE.lastIndex = 0;
    if (URGENCY_RE.test(subject)) urgencyScore += 45;
    URGENCY_RE.lastIndex = 0;
    const urgencyMatches = findMatches(URGENCY_RE, bodyText).length;
    urgencyScore += Math.min(55, urgencyMatches * 25);
    if (vecSet.has("ARTIFICIAL_URGENCY")) urgencyScore = Math.max(urgencyScore, 50);
    urgencyScore = Math.min(100, urgencyScore);

    // Axis 2: Authority Coercion
    let authorityScore = 0;
    COERCION_RE.lastIndex = 0;
    if (COERCION_RE.test(subject)) authorityScore += 40;
    COERCION_RE.lastIndex = 0;
    if (COERCION_RE.test(bodyText)) authorityScore += 35;
    if (AUTHORITY_EXEC_RE.test(textCombined)) authorityScore += 30;
    if (AUTHORITY_CONFIDENTIAL_RE.test(textCombined)) authorityScore += 25;
    if (vecSet.has("BEHAVIORAL_MANIPULATION") || vecSet.has("SENDER_SPOOFING")) {
      authorityScore = Math.max(authorityScore, 45);
    }
    authorityScore = Math.min(100, authorityScore);

    // Axis 3: Financial Hook
    let financialScore = 0;
    FINANCIAL_RE.lastIndex = 0;
    if (FINANCIAL_RE.test(subject)) financialScore += 40;
    FINANCIAL_RE.lastIndex = 0;
    const financialMatches = findMatches(FINANCIAL_RE, bodyText).length;
    financialScore += Math.min(60, financialMatches * 25);
    if (vecSet.has("FINANCIAL_SCAM")) financialScore = Math.max(financialScore, 50);
    financialScore = Math.min(100, financialScore);

    // Axis 4: Credential Harvest Cue
    let credentialScore = 0;
    CREDENTIAL_RE.lastIndex = 0;
    if (CREDENTIAL_RE.test(subject)) credentialScore += 45;
    CREDENTIAL_RE.lastIndex = 0;
    const credentialMatches = findMatches(CREDENTIAL_RE, bodyText).length;
    credentialScore += Math.min(55, credentialMatches * 25);
    if (vecSet.has("CREDENTIAL_HARVESTING")) credentialScore = Math.max(credentialScore, 55);
    credentialScore = Math.min(100, credentialScore);

    const scores = {
      URGENCY: urgencyScore,
      AUTHORITY: authorityScore,
      FINANCIAL: financialScore,
      CREDENTIAL: credentialScore
    };
    let maxAxis = "NONE";
    let maxVal = -1;
    for (const [axis, val] of Object.entries(scores)) {
      if (val > maxVal) {
        maxVal = val;
        maxAxis = axis;
      }
    }
    const dominantTactic = maxVal >= 25 ? maxAxis : "NONE";

    const avgScore = (urgencyScore + authorityScore + financialScore + credentialScore) / 4;
    let cognitiveLoadLevel = "LOW";
    if (maxVal >= 75) cognitiveLoadLevel = "SEVERE";
    else if (maxVal >= 50 || avgScore >= 35) cognitiveLoadLevel = "HIGH";
    else if (maxVal >= 25) cognitiveLoadLevel = "MODERATE";

    const detectedTactics = [];
    if (urgencyScore >= 35) detectedTactics.push(`Urgency Pressure (${urgencyScore}%)`);
    if (authorityScore >= 35) detectedTactics.push(`Authority Coercion (${authorityScore}%)`);
    if (financialScore >= 35) detectedTactics.push(`Financial Hook (${financialScore}%)`);
    if (credentialScore >= 35) detectedTactics.push(`Credential Harvest (${credentialScore}%)`);

    let radarSummary = "Low psychological manipulation detected. Message lacks overt cognitive coercion or urgency cues.";
    if (cognitiveLoadLevel === "SEVERE") {
      radarSummary = `Severe psychological manipulation detected (${dominantTactic}). Uses extreme pressure or intimidation to bypass rational verification.`;
    } else if (cognitiveLoadLevel === "HIGH") {
      radarSummary = `High social engineering cues detected (${dominantTactic}). Multiple coercive tactics active to prompt immediate unverified action.`;
    } else if (cognitiveLoadLevel === "MODERATE") {
      radarSummary = `Moderate cognitive pressure detected (${dominantTactic}). Contains persuasive or urgent cues warranting sender verification.`;
    }

    return {
      urgency_score: urgencyScore,
      authority_score: authorityScore,
      financial_score: financialScore,
      credential_score: credentialScore,
      dominant_tactic: dominantTactic,
      cognitive_load_level: cognitiveLoadLevel,
      detected_tactics: detectedTactics,
      radar_summary: radarSummary
    };
  }

  function levenshteinDistance(s1, s2) {
    if (s1.length < s2.length) return levenshteinDistance(s2, s1);
    if (s2.length === 0) return s1.length;
    let previousRow = Array.from({ length: s2.length + 1 }, (_, i) => i);
    for (let i = 0; i < s1.length; i++) {
      const currentRow = [i + 1];
      for (let j = 0; j < s2.length; j++) {
        const insertions = previousRow[j + 1] + 1;
        const deletions = currentRow[j] + 1;
        const substitutions = previousRow[j] + (s1[i] !== s2[j] ? 1 : 0);
        currentRow.push(Math.min(insertions, deletions, substitutions));
      }
      previousRow = currentRow;
    }
    return previousRow[previousRow.length - 1];
  }

  function computeEmailAuthAndSpoofing(headersText = "", senderRaw = "", replyTo = "", returnPath = "", bodyText = "") {
    const rawCombined = `${headersText}\n${bodyText}`;
    const parsed = parseSender(senderRaw);
    const displayName = parsed.displayName;
    const domain = parsed.domain ? parsed.domain.toLowerCase() : "";
    const displayNameLower = displayName.toLowerCase();

    // 1. Header Authentication Parsing (SPF, DKIM, DMARC)
    let spfStatus = "NONE";
    const spfMatch = rawCombined.match(SPF_RE) || rawCombined.match(RECEIVED_SPF_RE);
    if (spfMatch) spfStatus = spfMatch[1].toUpperCase();

    let dkimStatus = "NONE";
    const dkimMatch = rawCombined.match(DKIM_RE);
    if (dkimMatch) dkimStatus = dkimMatch[1].toUpperCase();

    let dmarcStatus = "NONE";
    const dmarcMatch = rawCombined.match(DMARC_RE);
    if (dmarcMatch) dmarcStatus = dmarcMatch[1].toUpperCase();

    let dmarcPolicy = "NONE";
    const policyMatch = rawCombined.match(DMARC_POLICY_RE);
    if (policyMatch) dmarcPolicy = policyMatch[1].toUpperCase();

    // Domain identifier alignment
    let headerFromDomain = "";
    const hFromMatch = rawCombined.match(HEADER_FROM_RE);
    if (hFromMatch) headerFromDomain = hFromMatch[1].toLowerCase();
    else if (domain) headerFromDomain = domain;

    let envelopeFromDomain = "";
    const envMatch = rawCombined.match(SMTP_MAILFROM_RE) || rawCombined.match(RETURN_PATH_RE);
    if (envMatch) envelopeFromDomain = envMatch[1].toLowerCase();
    else if (returnPath) envelopeFromDomain = parseSender(returnPath).domain.toLowerCase();

    let dkimDomain = "";
    const dkimDomMatch = rawCombined.match(DKIM_DOMAIN_RE);
    if (dkimDomMatch) dkimDomain = dkimDomMatch[1].toLowerCase();

    // Alignment check
    let alignmentStatus = "UNKNOWN";
    if (headerFromDomain) {
      const spfAligned = Boolean(envelopeFromDomain && (
        headerFromDomain === envelopeFromDomain ||
        envelopeFromDomain.endsWith(`.${headerFromDomain}`) ||
        headerFromDomain.endsWith(`.${envelopeFromDomain}`)
      ));
      const dkimAligned = Boolean(dkimDomain && (
        headerFromDomain === dkimDomain ||
        dkimDomain.endsWith(`.${headerFromDomain}`) ||
        headerFromDomain.endsWith(`.${dkimDomain}`)
      ));
      if (spfAligned || dkimAligned) {
        alignmentStatus = "ALIGNED";
      } else if (envelopeFromDomain || dkimDomain) {
        alignmentStatus = "MISMATCH";
      }
    }

    // 2. Sender Spoofing & Lookalike Analysis
    let spoofDetected = false;
    let spoofType = "NONE";
    let details = "";

    // A) Embedded Email Cloaking Trap (e.g. Display Name: "service@paypal.com <phisher@attacker.com>")
    const embeddedMatch = displayName.match(EMAIL_RE);
    if (embeddedMatch && domain) {
      const embeddedEmail = embeddedMatch[0].toLowerCase();
      const embeddedDomain = embeddedEmail.slice(embeddedEmail.lastIndexOf("@") + 1);
      if (embeddedDomain !== domain && !domain.endsWith(`.${embeddedDomain}`)) {
        spoofDetected = true;
        spoofType = "EMBEDDED_EMAIL_TRAP";
        details = `Display name cloaks a deceptive address '${embeddedEmail}' to simulate legitimate identity, but the actual sending address uses domain '@${domain}'.`;
      }
    }

    // B) Brand Lookalike / Cousin Domain Analysis
    if (!spoofDetected && domain) {
      for (const brand of BRANDS) {
        const canonicalDomains = brand.domains.map((d) => d.toLowerCase());
        if (canonicalDomains.some((d) => domain === d || domain.endsWith(`.${d}`))) {
          continue;
        }

        // Subdomain deception trick (e.g. "paypal.com.attacker-domain.xyz")
        for (const cDom of canonicalDomains) {
          if (domain.includes(`${cDom}.`) || domain.includes(`.${cDom}.`)) {
            spoofDetected = true;
            spoofType = "COUSIN_DOMAIN";
            details = `Sender domain '@${domain}' uses deceptive multi-part subdomains containing '${cDom}' to mislead recipients into trusting non-canonical infrastructure.`;
            break;
          }
        }
        if (spoofDetected) break;

        // Hyphenated/prefix/suffix lookalikes (e.g. "paypal-security-alert.com")
        const brandInDomain = brand.terms.some((term) => domain.replace(/[-.]/g, "").includes(term.replace(/\s+/g, "")));
        if (brandInDomain && !FREE_MAIL_DOMAINS.has(domain)) {
          spoofDetected = true;
          spoofType = "COUSIN_DOMAIN";
          details = `Sender domain '@${domain}' incorporates brand identifier '${brand.name}' in an unauthorized cousin domain outside official infrastructure (${brand.domains.join(", ")}).`;
          break;
        }

        // Typosquatting Levenshtein distance check
        const baseSender = domain.split(".")[0];
        for (const cDom of canonicalDomains) {
          const baseCanon = cDom.split(".")[0];
          const dist = levenshteinDistance(baseSender, baseCanon);
          if (dist >= 1 && dist <= 2 && Math.abs(baseSender.length - baseCanon.length) <= 1) {
            spoofDetected = true;
            spoofType = "COUSIN_DOMAIN";
            details = `Sender domain '@${domain}' is a visual typosquatting lookalike (Levenshtein distance: ${dist}) mimicking official brand domain '${cDom}'.`;
            break;
          }
        }
        if (spoofDetected) break;
      }
    }

    // C) Role / Executive Impersonation on Public Free-Mail
    if (!spoofDetected && domain && FREE_MAIL_DOMAINS.has(domain)) {
      if (ROLE_SENDER_RE.test(displayNameLower)) {
        spoofDetected = true;
        spoofType = "ROLE_IMPERSONATION";
        details = `Sender claims executive/administrative authority ('${displayName}') while dispatching from a public free email domain '@${domain}'.`;
      }
    }

    // D) Reply-To Domain Divergence Mismatch
    let actualReplyTo = replyTo;
    if (!actualReplyTo) {
      const replyMatch = rawCombined.match(REPLY_TO_HEADER_RE);
      if (replyMatch) actualReplyTo = replyMatch[1] || replyMatch[2];
    }
    if (!spoofDetected && actualReplyTo && domain) {
      const replyDomain = parseSender(actualReplyTo).domain.toLowerCase();
      if (replyDomain && replyDomain !== domain && !domain.endsWith(`.${replyDomain}`)) {
        if (!FREE_MAIL_DOMAINS.has(domain) && (FREE_MAIL_DOMAINS.has(replyDomain) || BRANDS.some((b) => b.terms.some((t) => displayNameLower.includes(t))))) {
          spoofDetected = true;
          spoofType = "REPLY_TO_MISMATCH";
          details = `Header From domain '@${domain}' diverges from Reply-To destination '@${replyDomain}'. Responses will be diverted to an alternate destination.`;
        }
      }
    }

    // E) DMARC / SPF Failure Flagging
    if (!spoofDetected && dmarcStatus === "FAIL") {
      spoofDetected = true;
      spoofType = "DMARC_FAIL";
      details = `DMARC validation failed (policy=${dmarcPolicy}). Sending server is unauthorized by domain owner.`;
    }

    return {
      spf_status: spfStatus,
      dkim_status: dkimStatus,
      dmarc_status: dmarcStatus,
      dmarc_policy: dmarcPolicy,
      alignment_status: alignmentStatus,
      spoof_detected: spoofDetected,
      spoof_type: spoofType,
      details
    };
  }

  function analyzeEmailText(input = {}) {
    const startedAt = typeof performance !== "undefined" ? performance.now() : Date.now();
    const rawText = typeof input.text === "string" ? input.text : "";
    const senderValue = input.sender || parseHeader(rawText, "From");
    const receiverValue = input.receiver || parseHeader(rawText, "To");
    const ccValue = input.cc || parseHeader(rawText, "Cc");
    const bccValue = input.bcc || parseHeader(rawText, "Bcc");
    const subject = String(input.subject || parseHeader(rawText, "Subject")).trim();
    const sender = parseSender(senderValue);
    const senderLower = sender.displayName.toLowerCase();
    const rawVisibleBody = input.body !== undefined ? input.body : rawText;
    const isOverLimit = typeof rawVisibleBody === "string" && rawVisibleBody.length > 1000000;
    const visibleBody = isOverLimit ? rawVisibleBody.slice(0, 1000000) : rawVisibleBody;
    const bodyText = stripHtml(visibleBody);
    const normalizedBody = maskSensitiveTokens(bodyText);
    const normalizedSubject = maskSensitiveTokens(stripHtml(subject));
    const normalizedSender = maskSensitiveTokens(stripHtml(senderValue));
    const normalizedReceiver = maskSensitiveTokens(stripHtml(receiverValue));
    const normalizedCc = maskSensitiveTokens(stripHtml(ccValue));
    const findings = [];
    const vectors = new Set();
    let heuristicRisk = 0;
    let claimedBrand = null;
    const searchable = `${senderValue}\n${subject}\n${bodyText}`.toLowerCase();

    for (const brand of BRANDS) {
      if (brand.terms.some((term) => senderLower.includes(term))) {
        claimedBrand = brand;
        break;
      }
    }

    if (claimedBrand && sender.email) {
      const verified = claimedBrand.domains.some((domain) =>
        sender.domain === domain || sender.domain.endsWith(`.${domain}`)
      ) && !FREE_MAIL_DOMAINS.has(sender.domain);
      if (!verified) {
        vectors.add("SENDER_SPOOFING");
        findings.push(makeFinding(
          "RULE_EMAIL_SENDER_DOMAIN_MISMATCH",
          "CRITICAL",
          `Sender display name claims to represent ${claimedBrand.name}, but the sender address does not match an official domain.`,
          "Verify the sender using a trusted contact method; do not rely on the display name.",
          "SENDER_SPOOFING"
        ));
        heuristicRisk += FREE_MAIL_DOMAINS.has(sender.domain) ? 0.7 : 0.55;
      }
    }

    if (claimedBrand && sender.email && FREE_MAIL_DOMAINS.has(sender.domain)) {
      findings.push(makeFinding(
        "RULE_EMAIL_FREE_MAIL_IMPERSONATION",
        "CRITICAL",
        "A trusted-brand display-name claim uses a free consumer email provider.",
        "Confirm the sender through the organization's official website or a known contact.",
        "SENDER_SPOOFING"
      ));
      heuristicRisk = Math.max(heuristicRisk, 0.8);
      vectors.add("SENDER_SPOOFING");
    }

    const bccAddresses = parseAddresses(bccValue);
    const recipients = [...parseAddresses(receiverValue), ...parseAddresses(ccValue), ...bccAddresses];
    const recipientCount = new Set(recipients.map((address) => address.toLowerCase())).size;
    if (bccAddresses.length >= 5 || recipientCount >= 25) {
      vectors.add("BEHAVIORAL_MANIPULATION");
      findings.push(makeFinding(
        "RULE_EMAIL_BULK_RECIPIENTS",
        "MEDIUM",
        `Broad recipient distribution detected (${recipientCount} visible recipients, including ${bccAddresses.length} Bcc recipients).`,
        "Check whether this message was expected and whether the request is relevant to you.",
        "BEHAVIORAL_MANIPULATION"
      ));
      heuristicRisk += 0.2;
    }

    const subjectUrgency = findMatches(URGENCY_RE, subject);
    if (subjectUrgency.length) {
      vectors.add("ARTIFICIAL_URGENCY");
      findings.push(makeFinding(
        "RULE_EMAIL_SUBJECT_URGENCY",
        "HIGH",
        "Subject contains urgency or account-pressure language.",
        "Do not let deadlines override normal verification steps.",
        "ARTIFICIAL_URGENCY"
      ));
      heuristicRisk += 0.25;
    }

    const financeMatches = findMatches(FINANCIAL_RE, `${subject}\n${bodyText}`);
    if (financeMatches.length) {
      vectors.add("FINANCIAL_SCAM");
      findings.push(makeFinding(
        "RULE_EMAIL_FINANCIAL_HOOK",
        "MEDIUM",
        "Financial, invoice, refund, or reward language was detected.",
        "Independently verify invoices, refunds, and prizes with the organization involved.",
        "FINANCIAL_SCAM"
      ));
      heuristicRisk += 0.2;
    }

    const credentialMatches = findMatches(CREDENTIAL_RE, searchable);
    if (credentialMatches.length) {
      vectors.add("CREDENTIAL_HARVESTING");
      findings.push(makeFinding(
        "RULE_EMAIL_CREDENTIAL_REQUEST",
        "HIGH",
        "Message references sensitive credentials or authentication codes.",
        "Never share passwords, PINs, or one-time authentication codes in response to an email.",
        "CREDENTIAL_HARVESTING"
      ));
      heuristicRisk += 0.3;
    }

    const coercionMatches = findMatches(COERCION_RE, searchable);
    if (coercionMatches.length) {
      vectors.add("BEHAVIORAL_MANIPULATION");
      findings.push(makeFinding(
        "RULE_EMAIL_COERCIVE_LANGUAGE",
        "HIGH",
        "Threatening or coercive language was detected.",
        "Pause and verify the claim through a separate trusted channel.",
        "BEHAVIORAL_MANIPULATION"
      ));
      heuristicRisk += 0.25;
    }

    // Feature 3: DMARC, SPF, DKIM & Sender Domain Spoofing Intelligence
    const rawHeaders = input.raw_headers || (typeof rawText === "string" && (rawText.includes("Authentication-Results:") || rawText.includes("Received-SPF:") || rawText.includes("Reply-To:")) ? rawText : "");
    const replyToValue = input.reply_to || parseHeader(rawText, "Reply-To");
    const returnPathValue = input.return_path || parseHeader(rawText, "Return-Path");

    const authInfo = computeEmailAuthAndSpoofing(rawHeaders, senderValue, replyToValue, returnPathValue, bodyText);

    if (authInfo.dmarc_status === "FAIL") {
      vectors.add("SENDER_SPOOFING");
      findings.push(makeFinding(
        "RULE_DMARC_AUTHENTICATION_FAILED",
        "CRITICAL",
        `DMARC validation failed (policy=${authInfo.dmarc_policy}). The sending server is not authorized to deliver mail for this domain.`,
        "Treat this message as unauthorized spoofing. Do not click links or respond.",
        "SENDER_SPOOFING"
      ));
      heuristicRisk += 0.60;
    } else if (authInfo.spf_status === "FAIL") {
      vectors.add("SENDER_SPOOFING");
      findings.push(makeFinding(
        "RULE_SPF_AUTHENTICATION_FAILED",
        "HIGH",
        "SPF validation failed: sending server IP is not designated as authorized by the sender domain SPF record.",
        "Verify sender identity directly through a known secondary channel.",
        "SENDER_SPOOFING"
      ));
      heuristicRisk += 0.45;
    } else if (authInfo.dkim_status === "FAIL") {
      vectors.add("SENDER_SPOOFING");
      findings.push(makeFinding(
        "RULE_DKIM_AUTHENTICATION_FAILED",
        "HIGH",
        "DKIM signature failed cryptographic verification: email body or headers were modified in transit.",
        "Cryptographic signature is invalid.",
        "SENDER_SPOOFING"
      ));
      heuristicRisk += 0.40;
    }

    if (authInfo.spoof_detected) {
      vectors.add("SENDER_SPOOFING");
      if (authInfo.spoof_type === "EMBEDDED_EMAIL_TRAP") {
        findings.push(makeFinding(
          "RULE_SENDER_EMBEDDED_EMAIL_TRAP",
          "CRITICAL",
          authInfo.details,
          "Do not trust the displayed address. The actual sending domain differs from the cloaked address in the display name.",
          "SENDER_SPOOFING"
        ));
        heuristicRisk += 0.70;
      } else if (authInfo.spoof_type === "COUSIN_DOMAIN") {
        findings.push(makeFinding(
          "RULE_SENDER_COUSIN_DOMAIN_LOOKALIKE",
          "CRITICAL",
          authInfo.details,
          "Check sender domain characters carefully. Attackers use lookalike typosquatted domains to mimic trusted services.",
          "SENDER_SPOOFING"
        ));
        heuristicRisk += 0.65;
      } else if (authInfo.spoof_type === "ROLE_IMPERSONATION") {
        findings.push(makeFinding(
          "RULE_SENDER_ROLE_IMPERSONATION",
          "HIGH",
          authInfo.details,
          "Executive and administrative requests should originate from official corporate email infrastructure, not public free-mail.",
          "SENDER_SPOOFING"
        ));
        heuristicRisk += 0.50;
      } else if (authInfo.spoof_type === "REPLY_TO_MISMATCH") {
        findings.push(makeFinding(
          "RULE_REPLY_TO_DOMAIN_MISMATCH",
          "HIGH",
          authInfo.details,
          "Inspect the reply-to destination before replying. Replies will be routed to a different domain than the sender.",
          "SENDER_SPOOFING"
        ));
        heuristicRisk += 0.40;
      }
    }

    // Feature 6: Suspicious Attachment File Extension & Double-Extension Trap
    let attachmentSummary = {
      total_attachments: 0,
      threat_count: 0,
      max_attachment_risk: 0,
      has_dangerous_attachment: false,
      attachments: []
    };
    const analyzer = typeof AttachmentAnalyzer !== "undefined"
      ? AttachmentAnalyzer
      : (typeof require === "function" ? (() => { try { return require("./attachmentAnalyzer.js"); } catch { return null; } })() : null);

    if (analyzer && typeof analyzer.analyzeEmailAttachments === "function") {
      attachmentSummary = analyzer.analyzeEmailAttachments(input.attachments || [], bodyText);
      if (attachmentSummary.has_dangerous_attachment) {
        vectors.add("SUSPICIOUS_ATTACHMENT");
        for (const att of attachmentSummary.attachments) {
          if (att.risk_score >= 50) {
            findings.push(makeFinding(
              `RULE_ATTACHMENT_${att.threat_type}`,
              att.risk_level,
              att.details,
              att.remediation,
              "SUSPICIOUS_ATTACHMENT"
            ));
            heuristicRisk += att.risk_score / 100.0;
          }
        }
      }
    }

    const normalizedText = [
      normalizedSubject && `subject: ${normalizedSubject}`,
      normalizedSender && `sender: ${normalizedSender}`,
      normalizedReceiver && `recipient: ${normalizedReceiver}`,
      normalizedCc && `cc: ${normalizedCc}`,
      normalizedBody && `body: ${normalizedBody}`
    ].filter(Boolean).join("\n");
    const riskScore = Math.min(1, heuristicRisk);
    const scorePercent = Math.round(riskScore * 100);
    const level = scorePercent >= 80 ? "CRITICAL" : scorePercent >= 60 ? "HIGH" : scorePercent >= 35 ? "MEDIUM" : "LOW";
    const urls = Array.from(rawText.matchAll(/(?:https?:\/\/|www\.)[^\s<>"']+/gi), (match) => match[0]);
    const elapsed = (typeof performance !== "undefined" ? performance.now() : Date.now()) - startedAt;

    return {
      target_type: "EMAIL",
      sender_name: sender.displayName,
      sender_email: sender.email,
      sender_domain: sender.domain,
      receiver: receiverValue,
      cc: ccValue,
      bcc_count: bccAddresses.length,
      recipient_count: recipientCount,
      subject,
      body_text: bodyText,
      normalized_text: normalizedText,
      token_count_estimate: countWords(normalizedText).length,
      truncated: isOverLimit || countWords(normalizedText).length > DEFAULT_MAX_TOKENS * 8,
      claimed_company: claimedBrand ? claimedBrand.name : null,
      company_intelligence: {
        claimed_brand: claimedBrand ? claimedBrand.name : null,
        status: findings.some((finding) => finding.threat_vector === "SENDER_SPOOFING")
          ? "IMPERSONATION_MISMATCH" : claimedBrand ? "VERIFIED_DOMAIN_MATCH" : "NONE_DETECTED",
        sender_domain: sender.domain,
        canonical_domains: claimedBrand ? claimedBrand.domains : []
      },
      manipulation_radar: computeManipulationRadar(subject, bodyText, senderValue, vectors),
      auth_intelligence: authInfo,
      attachments_analyzed: attachmentSummary,
      extracted_urls_count: urls.length,
      urls_analyzed: [],
      risk_level: level,
      risk_score: scorePercent,
      riskScore,
      heuristicRisk: riskScore,
      threat_vectors: Array.from(vectors),
      summary: findings.length
        ? `Detected ${findings.length} email threat indicator${findings.length === 1 ? "" : "s"} using local checks.`
        : "No configured email threat indicators were detected by local checks.",
      recommended_action: scorePercent >= 50
        ? "Do not click links or share credentials. Verify the sender through a separate trusted channel."
        : "Treat this heuristic assessment as one signal, not a guarantee of safety.",
      evidence: findings,
      model_available: false,
      model_risk: null,
      analysis_note: "Heuristic-only result; no trained email text model is installed.",
      latency_ms: Math.round(elapsed)
    };
  }

  function getVocabularyIds(vocabulary, maxLength) {
    if (!vocabulary || typeof vocabulary !== "object") throw new TypeError("A model-compatible WordPiece vocabulary is required.");
    const entries = Object.entries(vocabulary);
    if (entries.some(([, id]) => !Number.isInteger(Number(id)) || Number(id) < 0)) {
      throw new TypeError("Every WordPiece vocabulary entry must map to a non-negative integer ID.");
    }
    const ids = new Map(entries.map(([token, id]) => [token, Number(id)]));
    const clsId = ids.get("[CLS]");
    const sepId = ids.get("[SEP]");
    const padId = ids.get("[PAD]");
    const unkId = ids.get("[UNK]");
    if (![clsId, sepId, padId, unkId].every(Number.isInteger)) {
      throw new TypeError("The vocabulary must define integer IDs for [CLS], [SEP], [PAD], and [UNK].");
    }
    if (!Number.isInteger(maxLength) || maxLength < 3 || maxLength > 4096) {
      throw new RangeError("Token sequence length must be between 3 and 4096.");
    }
    return { ids, clsId, sepId, padId, unkId, maxLength };
  }

  function encodeWordPiece(original, ids, unkId) {
    if (/^\[(?:URL|IP|MONEY)\]$/i.test(original) && ids.has(original.toUpperCase())) {
      return [ids.get(original.toUpperCase())];
    }
    const word = original.toLowerCase();
    let start = 0;
    const pieces = [];
    let failed = false;
    while (start < word.length) {
      let end = word.length;
      let pieceId = null;
      while (end > start) {
        const piece = `${start ? "##" : ""}${word.slice(start, end)}`;
        if (ids.has(piece)) {
          pieceId = ids.get(piece);
          break;
        }
        end -= 1;
      }
      if (pieceId === null) {
        failed = true;
        break;
      }
      pieces.push(pieceId);
      start = end;
    }
    return failed ? [unkId] : pieces;
  }

  function wordPieceTokenizeChunks(text, vocabulary, maxLength = DEFAULT_MAX_TOKENS, maxChunks = Infinity) {
    if (maxChunks !== Infinity && (!Number.isInteger(maxChunks) || maxChunks < 1)) {
      throw new RangeError("Chunk limit must be a positive integer.");
    }
    const config = getVocabularyIds(vocabulary, maxLength);
    const words = String(text || "").match(TOKEN_RE) || [];
    const chunks = [];
    let active = [];
    let truncated = false;
    for (const original of words) {
      const pieces = encodeWordPiece(original, config.ids, config.unkId);
      if (active.length && active.length + pieces.length > maxLength - 2) {
        chunks.push(active);
        active = [];
        if (chunks.length >= maxChunks) {
          truncated = true;
          break;
        }
      }
      active.push(...(pieces.length > maxLength - 2 ? [config.unkId] : pieces));
    }
    if (active.length || chunks.length === 0) {
      if (chunks.length < maxChunks) chunks.push(active);
      else truncated = true;
    }

    const result = chunks.map((chunk, chunkIndex) => {
      const tokenIds = [config.clsId, ...chunk, config.sepId];
      const inputIds = new Int32Array(config.maxLength);
      const attentionMask = new Int32Array(config.maxLength);
      inputIds.fill(config.padId);
      for (let index = 0; index < tokenIds.length; index += 1) {
        inputIds[index] = tokenIds[index];
        attentionMask[index] = 1;
      }
      return {
        input_ids: inputIds,
        attention_mask: attentionMask,
        token_count: tokenIds.length,
        max_length: config.maxLength,
        chunk_index: chunkIndex
      };
    });
    result.truncated = truncated;
    return result;
  }

  function wordPieceTokenize(text, vocabulary, maxLength = DEFAULT_MAX_TOKENS) {
    return wordPieceTokenizeChunks(text, vocabulary, maxLength)[0];
  }

  function splitIntoChunks(text, maxWords = DEFAULT_MAX_TOKENS) {
    if (!Number.isInteger(maxWords) || maxWords < 1) throw new RangeError("Chunk size must be a positive integer.");
    const words = String(text || "").split(/\s+/).filter(Boolean);
    const chunks = [];
    for (let offset = 0; offset < words.length; offset += maxWords) {
      chunks.push(words.slice(offset, offset + maxWords).join(" "));
    }
    return chunks;
  }

  const api = { analyzeEmailText, computeEmailAuthAndSpoofing, computeManipulationRadar, maskSensitiveTokens, splitIntoChunks, stripHtml, wordPieceTokenize, wordPieceTokenizeChunks };
  root.EmailTextParser = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : self);
