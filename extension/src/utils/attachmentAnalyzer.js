/**
 * SafeInbox AI — Attachment File Threat & Double-Extension Trap Analyzer (Feature 6).
 *
 * Inspects attachment filenames for:
 * - Double-extension traps (e.g., .pdf.exe, .docx.vbs, .xlsx.scr)
 * - Right-to-Left Override (RTLO) Unicode disguises (\u202E)
 * - Zero-width spaces and cloaking characters (\u200B, \u200C, \u200D, \uFEFF)
 * - Whitespace padding traps (pushing .exe off-screen)
 * - Executable binaries (.exe, .scr, .bat, .cmd, .msi, etc.)
 * - Script execution payloads (.vbs, .js, .ps1, .hta, etc.)
 * - Windows shortcut & config traps (.lnk, .inf, .scf, etc.)
 * - Container & disk image formats (.iso, .img, .vhd, etc.)
 * - Macro-enabled Office documents (.docm, .xlsm, .pptm, etc.)
 * - Password-protected / evasive archives (.zip, .rar with body credentials)
 *
 * 100% standalone, pure JavaScript with zero external dependencies.
 */

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.AttachmentAnalyzer = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const EXECUTABLE_EXTENSIONS = new Set([
    "exe", "scr", "bat", "cmd", "com", "pif", "gadget", "cpl", "msi", "msp", "app", "bin"
  ]);

  const SCRIPT_EXTENSIONS = new Set([
    "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "ps1xml", "ps2", "psc1", "psc2", "sh", "bash", "hta", "jar"
  ]);

  const SHORTCUT_EXTENSIONS = new Set([
    "lnk", "inf", "scf", "url", "settingcontent-ms", "reg"
  ]);

  const CONTAINER_EXTENSIONS = new Set([
    "iso", "img", "vhd", "vhdx", "dmg"
  ]);

  const MACRO_EXTENSIONS = new Set([
    "docm", "xlsm", "pptm", "dotm", "xltm", "xlam"
  ]);

  const DECOY_EXTENSIONS = new Set([
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "jpg", "jpeg", "png", "gif", "bmp", "svg",
    "txt", "csv", "rtf", "mp3", "mp4", "wav", "zip"
  ]);

  const ARCHIVE_EXTENSIONS = new Set([
    "zip", "rar", "7z", "tar", "gz", "cab", "ace", "arj", "bz2", "xz"
  ]);

  const RTLO_CHARS = new Set([
    "\u202E", "\u202B", "\u202D", "\u2066", "\u2067", "\u2068", "\u202A", "\u202C"
  ]);

  const ZERO_WIDTH_CHARS = new Set([
    "\u200B", "\u200C", "\u200D", "\uFEFF", "\u00AD"
  ]);

  const PASSWORD_HINT_RE = /\b(?:password|passcode|pass|pwd|key|decrypt|unzip|extract)\s*[:=]\s*['"]?([a-zA-Z0-9@#$%^&*!_-]{2,32})['"]?/i;
  const WHITESPACE_PADDING_RE = /\.[a-zA-Z0-9]{2,5}\s{5,}\.[a-zA-Z0-9]{2,5}/;
  const ATTACHMENT_MENTION_RE = /(?:attached|attachment|enclosed|see attached|download file)\s*[:=]?\s*['"]?([a-zA-Z0-9_\-\. ]+\.[a-zA-Z0-9]{2,10}(?:\.[a-zA-Z0-9]{2,10})?)['"]?/gi;

  function defangFilename(filename) {
    let clean = String(filename || "");
    for (const rtlo of RTLO_CHARS) {
      clean = clean.split(rtlo).join("[RTLO]");
    }
    for (const zw of ZERO_WIDTH_CHARS) {
      clean = clean.split(zw).join("[ZW]");
    }
    return clean.replace(/\./g, "[.]");
  }

  function sanitizeFilenameForInspection(filename) {
    let hasRtlo = false;
    let hasZeroWidth = false;

    for (let i = 0; i < filename.length; i++) {
      if (RTLO_CHARS.has(filename[i])) hasRtlo = true;
      if (ZERO_WIDTH_CHARS.has(filename[i])) hasZeroWidth = true;
    }

    let cleaned = filename;
    for (const c of RTLO_CHARS) {
      cleaned = cleaned.split(c).join("");
    }
    for (const c of ZERO_WIDTH_CHARS) {
      cleaned = cleaned.split(c).join("");
    }
    return { cleaned: cleaned.trim(), hasRtlo, hasZeroWidth };
  }

  function analyzeAttachmentFilename(filename, emailBody = "") {
    const rawName = String(filename || "").trim();
    if (!rawName) {
      return {
        filename: "",
        defanged_name: "",
        extension: "",
        detected_extensions: [],
        risk_score: 0,
        risk_level: "SAFE",
        threat_type: "NONE",
        details: "Empty filename provided.",
        remediation: "No action needed."
      };
    }

    const { cleaned, hasRtlo, hasZeroWidth } = sanitizeFilenameForInspection(rawName);
    const hasWhitespacePadding = WHITESPACE_PADDING_RE.test(cleaned);
    const defanged = defangFilename(rawName);

    const parts = cleaned.split(".").map((p) => p.trim()).filter(Boolean);
    const detectedExtensions = [];
    if (parts.length >= 2) {
      for (let i = 1; i < parts.length; i++) {
        detectedExtensions.push(`.${parts[i].toLowerCase()}`);
      }
    }

    const primaryExt = detectedExtensions.length > 0 ? detectedExtensions[detectedExtensions.length - 1].slice(1) : "";
    const penultimateExt = detectedExtensions.length >= 2 ? detectedExtensions[detectedExtensions.length - 2].slice(1) : "";

    // 1. RTLO Unicode Cloaking
    if (hasRtlo) {
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: primaryExt ? `.${primaryExt}` : "",
        detected_extensions: detectedExtensions,
        risk_score: 95,
        risk_level: "CRITICAL",
        threat_type: "RTLO_CLOAKING",
        details: "Right-to-Left Override (RTLO) character detected. The filename characters are visually reversed to camouflage an executable extension as an innocent file type.",
        remediation: "Do not open, execute, or download this attachment. It is an active malware delivery mechanism."
      };
    }

    // 2. Double-Extension Trap
    const isDoubleExt = (
      detectedExtensions.length >= 2 &&
      DECOY_EXTENSIONS.has(penultimateExt) &&
      (EXECUTABLE_EXTENSIONS.has(primaryExt) || SCRIPT_EXTENSIONS.has(primaryExt) || SHORTCUT_EXTENSIONS.has(primaryExt) || CONTAINER_EXTENSIONS.has(primaryExt))
    );

    if (isDoubleExt || (hasWhitespacePadding && (EXECUTABLE_EXTENSIONS.has(primaryExt) || SCRIPT_EXTENSIONS.has(primaryExt)))) {
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: `.${primaryExt}`,
        detected_extensions: detectedExtensions,
        risk_score: 92,
        risk_level: "CRITICAL",
        threat_type: "DOUBLE_EXTENSION",
        details: `Double-extension trap detected (.${penultimateExt} -> .${primaryExt}). The file masquerades as an innocent document while concealing executable code.`,
        remediation: "Do not open or execute. Operating systems often hide known extensions, tricking users into launching malicious scripts or executables."
      };
    }

    // 3. Zero-Width Space Cloaking
    if (hasZeroWidth) {
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: primaryExt ? `.${primaryExt}` : "",
        detected_extensions: detectedExtensions,
        risk_score: 85,
        risk_level: "CRITICAL",
        threat_type: "ZERO_WIDTH_CLOAKING",
        details: "Zero-width Unicode characters detected inside filename. Used by threat actors to evade signature scanners and antispam keyword filters.",
        remediation: "Do not open this attachment. Filename tampering indicates an evasive malicious payload."
      };
    }

    // 4. Direct Executable Payload
    if (EXECUTABLE_EXTENSIONS.has(primaryExt)) {
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: `.${primaryExt}`,
        detected_extensions: detectedExtensions,
        risk_score: 90,
        risk_level: "CRITICAL",
        threat_type: "EXECUTABLE_PAYLOAD",
        details: `Dangerous executable attachment format (.${primaryExt}). Executable programs delivered via email are a primary delivery vector for ransomware and trojans.`,
        remediation: "Never run or execute software binaries received via unsolicited email."
      };
    }

    // 5. Script Payload
    if (SCRIPT_EXTENSIONS.has(primaryExt)) {
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: `.${primaryExt}`,
        detected_extensions: detectedExtensions,
        risk_score: 88,
        risk_level: "CRITICAL",
        threat_type: "SCRIPT_PAYLOAD",
        details: `Dangerous script attachment format (.${primaryExt}). Script files run directly on the operating system to download and execute secondary malware payloads.`,
        remediation: "Do not execute or double-click script attachments. Legitimate organizations do not send bare script files."
      };
    }

    // 6. Windows Shortcut / Config Trap
    if (SHORTCUT_EXTENSIONS.has(primaryExt)) {
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: `.${primaryExt}`,
        detected_extensions: detectedExtensions,
        risk_score: 86,
        risk_level: "CRITICAL",
        threat_type: "SHORTCUT_TRAP",
        details: `Dangerous shortcut or configuration file (.${primaryExt}). Used to trigger remote PowerShell execution, command injection, or registry tampering.`,
        remediation: "Do not open shortcut attachments. LNK and INF files are frequently weaponized in targeted spear-phishing."
      };
    }

    // 7. Container / Disk Image Payload
    if (CONTAINER_EXTENSIONS.has(primaryExt)) {
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: `.${primaryExt}`,
        detected_extensions: detectedExtensions,
        risk_score: 78,
        risk_level: "HIGH",
        threat_type: "CONTAINER_DISK_IMAGE",
        details: `Disk image container format (.${primaryExt}). Attackers mount ISO/IMG containers to bypass Windows Mark of the Web (MOTW) and email antivirus scanners.`,
        remediation: "Do not mount or explore disk image attachments received via email."
      };
    }

    // 8. Macro-Enabled Office Document
    if (MACRO_EXTENSIONS.has(primaryExt)) {
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: `.${primaryExt}`,
        detected_extensions: detectedExtensions,
        risk_score: 75,
        risk_level: "HIGH",
        threat_type: "MACRO_ENABLED",
        details: `Macro-enabled Office document format (.${primaryExt}). Contains embedded Visual Basic for Applications (VBA) code capable of executing arbitrary commands.`,
        remediation: "Do not enable macros or click 'Enable Content' in Office. Legitimate invoices and resumes rarely require macro code."
      };
    }

    // 9. Password-Protected or Evasive Archive
    if (ARCHIVE_EXTENSIONS.has(primaryExt)) {
      const hasPasswordInBody = PASSWORD_HINT_RE.test(emailBody);
      if (hasPasswordInBody) {
        return {
          filename: rawName,
          defanged_name: defanged,
          extension: `.${primaryExt}`,
          detected_extensions: detectedExtensions,
          risk_score: 68,
          risk_level: "HIGH",
          threat_type: "PASSWORD_PROTECTED_ARCHIVE",
          details: `Archive attachment (.${primaryExt}) accompanied by password credentials in email body. Used by attackers to prevent email gateways from inspecting malicious contents.`,
          remediation: "Exercise extreme caution before extracting password-protected archives. Verify sender authenticity through an independent channel."
        };
      }
      return {
        filename: rawName,
        defanged_name: defanged,
        extension: `.${primaryExt}`,
        detected_extensions: detectedExtensions,
        risk_score: 25,
        risk_level: "LOW",
        threat_type: "ARCHIVE_CONTAINER",
        details: `Compressed archive container (.${primaryExt}). May contain nested files; inspect archive contents before executing any enclosed files.`,
        remediation: "Scan extracted files before opening."
      };
    }

    // 10. Standard Benign Document / Media
    return {
      filename: rawName,
      defanged_name: defanged,
      extension: primaryExt ? `.${primaryExt}` : "",
      detected_extensions: detectedExtensions,
      risk_score: 0,
      risk_level: "SAFE",
      threat_type: "SAFE",
      details: `Standard file format (.${primaryExt}). No known double-extension or executable trap patterns detected.`,
      remediation: "Standard security precautions apply."
    };
  }

  function extractAttachmentMentionsFromBody(bodyText) {
    if (!bodyText) return [];
    const results = [];
    const matches = bodyText.matchAll(ATTACHMENT_MENTION_RE);
    for (const match of matches) {
      if (match[1]) {
        const candidate = match[1].trim().replace(/^['",:;]+|['",:;]+$/g, "");
        if (candidate && candidate.includes(".") && !results.includes(candidate)) {
          results.push(candidate);
        }
      }
    }
    return results.slice(0, 10);
  }

  function analyzeEmailAttachments(filenames, emailBody = "") {
    let candidates = Array.isArray(filenames) ? filenames.filter((f) => typeof f === "string" && f.trim()) : [];
    if (!candidates.length && emailBody) {
      candidates = extractAttachmentMentionsFromBody(emailBody);
    }

    const results = [];
    let threatCount = 0;
    let maxRisk = 0;

    for (const name of candidates.slice(0, 50)) {
      const analysis = analyzeAttachmentFilename(name, emailBody);
      results.push(analysis);
      if (analysis.risk_score >= 50) threatCount++;
      if (analysis.risk_score > maxRisk) maxRisk = analysis.risk_score;
    }

    const hasDangerous = threatCount > 0 || maxRisk >= 50;

    return {
      total_attachments: results.length,
      threat_count: threatCount,
      risk_score: maxRisk,
      max_attachment_risk: maxRisk,
      has_dangerous_attachment: hasDangerous,
      attachments: results
    };
  }

  return {
    defangFilename,
    sanitizeFilenameForInspection,
    analyzeAttachmentFilename,
    extractAttachmentMentionsFromBody,
    analyzeEmailAttachments,
    EXECUTABLE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    SHORTCUT_EXTENSIONS,
    CONTAINER_EXTENSIONS,
    MACRO_EXTENSIONS,
    DECOY_EXTENSIONS,
    ARCHIVE_EXTENSIONS,
    RTLO_CHARS,
    ZERO_WIDTH_CHARS
  };
});
