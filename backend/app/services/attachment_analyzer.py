"""Attachment File Threat & Double-Extension Trap Analyzer (Feature 6).

Detects dangerous attachment files, double-extension cloaking traps (e.g. .pdf.exe),
Right-to-Left Override (RTLO) Unicode disguises, macro-enabled documents,
disk image container evasions, and password-protected archives.
"""

from __future__ import annotations

import re
from typing import Any

# High-risk executable formats that execute code directly
EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "com", "pif", "gadget", "cpl", "msi", "msp", "app", "bin"
}

# Script formats that invoke system script hosts (wscript, powershell, cscript, etc.)
SCRIPT_EXTENSIONS = {
    "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "ps1xml", "ps2", "psc1", "psc2", "sh", "bash", "hta", "jar"
}

# Shortcut, config, and registry formats that can trigger command execution
SHORTCUT_EXTENSIONS = {
    "lnk", "inf", "scf", "url", "settingcontent-ms", "reg"
}

# Disk images and containers used to evade gateway scanners and Mark of the Web (MOTW)
CONTAINER_EXTENSIONS = {
    "iso", "img", "vhd", "vhdx", "dmg"
}

# Office macro-enabled formats used to drop second-stage payloads
MACRO_EXTENSIONS = {
    "docm", "xlsm", "pptm", "dotm", "xltm", "xlam"
}

# Common innocent document and media formats used as first-stage decoys in double extensions
DECOY_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "jpg", "jpeg", "png", "gif", "bmp", "svg",
    "txt", "csv", "rtf", "mp3", "mp4", "wav", "zip"
}

# Compressed archive containers
ARCHIVE_EXTENSIONS = {
    "zip", "rar", "7z", "tar", "gz", "cab", "ace", "arj", "bz2", "xz"
}

# Unicode Right-to-Left Override and directional formatting characters used to invert filenames
RTLO_CHARS = {
    "\u202E",  # Right-to-Left Override (RLO)
    "\u202B",  # Right-to-Left Embedding (RLE)
    "\u202D",  # Left-to-Right Override (LRO)
    "\u2066",  # Left-to-Right Isolate (LRI)
    "\u2067",  # Right-to-Left Isolate (RLI)
    "\u2068",  # First Strong Isolate (FSI)
    "\u202A",  # Left-to-Right Embedding (LRE)
    "\u202C",  # Pop Directional Formatting (PDF)
}

# Zero-width stealth characters used to evade simple string matching
ZERO_WIDTH_CHARS = {
    "\u200B",  # Zero-width space
    "\u200C",  # Zero-width non-joiner
    "\u200D",  # Zero-width joiner
    "\uFEFF",  # Zero-width no-break space / BOM
    "\u00AD",  # Soft hyphen
}

# Password credential hints in email body
PASSWORD_HINT_RE = re.compile(
    r"(?i)\b(?:password|passcode|pass|pwd|key|decrypt|unzip|extract)\s*[:=]\s*['\"]?([a-zA-Z0-9@#$%^&*!_-]{2,32})['\"]?"
)

# Whitespace padding trap pattern (5+ spaces between extension dots, pushing .exe off-screen)
WHITESPACE_PADDING_RE = re.compile(
    r"\.[a-zA-Z0-9]{2,5}\s{5,}\.[a-zA-Z0-9]{2,5}"
)

# Mentioned attachment pattern in body text (bounded repetition to prevent ReDoS)
ATTACHMENT_MENTION_RE = re.compile(
    r"(?i)(?:attached|attachment|enclosed|see attached|download file)\s*[:=]?\s*['\"]?([a-zA-Z0-9_\-\. ]{1,128}\.[a-zA-Z0-9]{2,10}(?:\.[a-zA-Z0-9]{2,10})?)['\"]?"
)


def defang_filename(filename: str) -> str:
    """Defangs a filename for safe presentation, defanging dots and annotating cloaking characters."""
    clean = str(filename or "")
    for rtlo in RTLO_CHARS:
        clean = clean.replace(rtlo, "[RTLO]")
    for zw in ZERO_WIDTH_CHARS:
        clean = clean.replace(zw, "[ZW]")
    # Replace dots with defanged dots
    return clean.replace(".", "[.]")


def sanitize_filename_for_inspection(filename: str) -> tuple[str, bool, bool]:
    """Strips directional and zero-width cloaking characters while tracking their presence."""
    has_rtlo = any(c in filename for c in RTLO_CHARS)
    has_zero_width = any(c in filename for c in ZERO_WIDTH_CHARS)

    cleaned = filename
    for c in RTLO_CHARS:
        cleaned = cleaned.replace(c, "")
    for c in ZERO_WIDTH_CHARS:
        cleaned = cleaned.replace(c, "")
    return cleaned.strip(), has_rtlo, has_zero_width


def analyze_attachment_filename(filename: str, email_body: str = "") -> dict[str, Any]:
    """Inspects an individual attachment filename for threat patterns.
    
    Returns a structured analysis dictionary matching the SafeInbox contract.
    """
    raw_name = str(filename or "").strip()
    if not raw_name:
        return {
            "filename": "",
            "defanged_name": "",
            "extension": "",
            "detected_extensions": [],
            "risk_score": 0,
            "risk_level": "SAFE",
            "threat_type": "NONE",
            "details": "Empty filename provided.",
            "remediation": "No action needed."
        }

    cleaned_name, has_rtlo, has_zero_width = sanitize_filename_for_inspection(raw_name)
    has_whitespace_padding = bool(WHITESPACE_PADDING_RE.search(cleaned_name))
    defanged = defang_filename(raw_name)

    # Extract all extensions (split by dot)
    # Filter empty parts from leading or repeated dots
    parts = [p.strip() for p in cleaned_name.split(".") if p.strip()]
    detected_extensions: list[str] = []
    if len(parts) >= 2:
        detected_extensions = [f".{p.lower()}" for p in parts[1:]]

    primary_ext = detected_extensions[-1].lstrip(".") if detected_extensions else ""
    penultimate_ext = detected_extensions[-2].lstrip(".") if len(detected_extensions) >= 2 else ""

    # Check 1: RTLO Unicode Cloaking
    if has_rtlo:
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}" if primary_ext else "",
            "detected_extensions": detected_extensions,
            "risk_score": 95,
            "risk_level": "CRITICAL",
            "threat_type": "RTLO_CLOAKING",
            "details": "Right-to-Left Override (RTLO) character detected. The filename characters are visually reversed to camouflage an executable extension as an innocent file type.",
            "remediation": "Do not open, execute, or download this attachment. It is an active malware delivery mechanism."
        }

    # Check 2: Double-Extension Trap (e.g. .pdf.exe, .docx.vbs, or whitespace-padded .pdf     .exe)
    is_double_extension = (
        len(detected_extensions) >= 2 and
        penultimate_ext in DECOY_EXTENSIONS and
        primary_ext in (EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS | SHORTCUT_EXTENSIONS | CONTAINER_EXTENSIONS)
    )

    if is_double_extension or (has_whitespace_padding and primary_ext in (EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS)):
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}",
            "detected_extensions": detected_extensions,
            "risk_score": 92,
            "risk_level": "CRITICAL",
            "threat_type": "DOUBLE_EXTENSION",
            "details": f"Double-extension trap detected (.{penultimate_ext} -> .{primary_ext}). The file masquerades as an innocent document while concealing executable code.",
            "remediation": "Do not open or execute. Operating systems often hide known extensions, tricking users into launching malicious scripts or executables."
        }

    # Check 3: Zero-Width Space Cloaking
    if has_zero_width:
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}" if primary_ext else "",
            "detected_extensions": detected_extensions,
            "risk_score": 85,
            "risk_level": "CRITICAL",
            "threat_type": "ZERO_WIDTH_CLOAKING",
            "details": "Zero-width Unicode characters detected inside filename. Used by threat actors to evade signature scanners and antispam keyword filters.",
            "remediation": "Do not open this attachment. Filename tampering indicates an evasive malicious payload."
        }

    # Check 4: Direct Executable Payload
    if primary_ext in EXECUTABLE_EXTENSIONS:
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}",
            "detected_extensions": detected_extensions,
            "risk_score": 90,
            "risk_level": "CRITICAL",
            "threat_type": "EXECUTABLE_PAYLOAD",
            "details": f"Dangerous executable attachment format (.{primary_ext}). Executable programs delivered via email are a primary delivery vector for ransomware and trojans.",
            "remediation": "Never run or execute software binaries received via unsolicited email."
        }

    # Check 5: Script Payload
    if primary_ext in SCRIPT_EXTENSIONS:
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}",
            "detected_extensions": detected_extensions,
            "risk_score": 88,
            "risk_level": "CRITICAL",
            "threat_type": "SCRIPT_PAYLOAD",
            "details": f"Dangerous script attachment format (.{primary_ext}). Script files run directly on the operating system to download and execute secondary malware payloads.",
            "remediation": "Do not execute or double-click script attachments. Legitimate organizations do not send bare script files."
        }

    # Check 6: Windows Shortcut / Config Trap
    if primary_ext in SHORTCUT_EXTENSIONS:
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}",
            "detected_extensions": detected_extensions,
            "risk_score": 86,
            "risk_level": "CRITICAL",
            "threat_type": "SHORTCUT_TRAP",
            "details": f"Dangerous shortcut or configuration file (.{primary_ext}). Used to trigger remote PowerShell execution, command injection, or registry tampering.",
            "remediation": "Do not open shortcut attachments. LNK and INF files are frequently weaponized in targeted spear-phishing."
        }

    # Check 7: Container / Disk Image Payload
    if primary_ext in CONTAINER_EXTENSIONS:
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}",
            "detected_extensions": detected_extensions,
            "risk_score": 78,
            "risk_level": "HIGH",
            "threat_type": "CONTAINER_DISK_IMAGE",
            "details": f"Disk image container format (.{primary_ext}). Attackers mount ISO/IMG containers to bypass Windows Mark of the Web (MOTW) and email antivirus scanners.",
            "remediation": "Do not mount or explore disk image attachments received via email."
        }

    # Check 8: Macro-Enabled Office Document
    if primary_ext in MACRO_EXTENSIONS:
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}",
            "detected_extensions": detected_extensions,
            "risk_score": 75,
            "risk_level": "HIGH",
            "threat_type": "MACRO_ENABLED",
            "details": f"Macro-enabled Office document format (.{primary_ext}). Contains embedded Visual Basic for Applications (VBA) code capable of executing arbitrary commands.",
            "remediation": "Do not enable macros or click 'Enable Content' in Office. Legitimate invoices and resumes rarely require macro code."
        }

    # Check 9: Password-Protected or Evasive Archive
    if primary_ext in ARCHIVE_EXTENSIONS:
        has_password_in_body = bool(PASSWORD_HINT_RE.search(email_body))
        if has_password_in_body:
            return {
                "filename": raw_name,
                "defanged_name": defanged,
                "extension": f".{primary_ext}",
                "detected_extensions": detected_extensions,
                "risk_score": 68,
                "risk_level": "HIGH",
                "threat_type": "PASSWORD_PROTECTED_ARCHIVE",
                "details": f"Archive attachment (.{primary_ext}) accompanied by password credentials in email body. Used by attackers to prevent email gateways from inspecting malicious contents.",
                "remediation": "Exercise extreme caution before extracting password-protected archives. Verify sender authenticity through an independent channel."
            }
        return {
            "filename": raw_name,
            "defanged_name": defanged,
            "extension": f".{primary_ext}",
            "detected_extensions": detected_extensions,
            "risk_score": 25,
            "risk_level": "LOW",
            "threat_type": "ARCHIVE_CONTAINER",
            "details": f"Compressed archive container (.{primary_ext}). May contain nested files; inspect archive contents before executing any enclosed files.",
            "remediation": "Scan extracted files before opening."
        }

    # Check 10: Standard Benign Document / Media
    return {
        "filename": raw_name,
        "defanged_name": defanged,
        "extension": f".{primary_ext}" if primary_ext else "",
        "detected_extensions": detected_extensions,
        "risk_score": 0,
        "risk_level": "SAFE",
        "threat_type": "SAFE",
        "details": f"Standard file format (.{primary_ext}). No known double-extension or executable trap patterns detected.",
        "remediation": "Standard security precautions apply."
    }


def extract_attachment_mentions_from_body(body_text: str) -> list[str]:
    """Extracts filenames referenced as attachments in email body text."""
    if not body_text:
        return []
    matches = ATTACHMENT_MENTION_RE.findall(body_text)
    results = []
    for m in matches:
        candidate = m.strip(" '\",:;")
        if candidate and "." in candidate and candidate not in results:
            results.append(candidate)
    return results[:10]


def analyze_attachments(filenames: list[str], email_body: str = "") -> dict[str, Any]:
    """Audits a collection of attachment filenames against threat heuristics.
    
    If no filenames are explicitly supplied, inspects body text for referenced attachments.
    """
    candidates = [f for f in filenames if isinstance(f, str) and f.strip()]
    if not candidates and email_body:
        candidates = extract_attachment_mentions_from_body(email_body)

    results = []
    threat_count = 0
    max_risk = 0

    for name in candidates[:50]:  # Cap to 50 attachments
        analysis = analyze_attachment_filename(name, email_body)
        results.append(analysis)
        if analysis["risk_score"] >= 50:
            threat_count += 1
        if analysis["risk_score"] > max_risk:
            max_risk = analysis["risk_score"]

    has_dangerous = threat_count > 0 or max_risk >= 50

    return {
        "total_attachments": len(results),
        "threat_count": threat_count,
        "max_attachment_risk": max_risk,
        "has_dangerous_attachment": has_dangerous,
        "attachments": results
    }
