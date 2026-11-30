"""Server-side Email text threat analysis engine."""

import html
import re
from app.services.attachment_analyzer import analyze_attachments

BRANDS = [
    {"name": "PayPal", "domains": ["paypal.com", "paypal.me"], "terms": ["paypal", "pay pal"]},
    {"name": "Netflix", "domains": ["netflix.com"], "terms": ["netflix"]},
    {"name": "Microsoft", "domains": ["microsoft.com", "office.com", "live.com", "outlook.com"], "terms": ["microsoft", "office 365", "outlook"]},
    {"name": "Apple", "domains": ["apple.com", "icloud.com"], "terms": ["apple", "icloud", "apple id"]},
    {"name": "Google", "domains": ["google.com", "gmail.com"], "terms": ["google", "gmail"]},
    {"name": "Amazon", "domains": ["amazon.com", "amazon.co.uk"], "terms": ["amazon", "prime"]},
    {"name": "Chase", "domains": ["chase.com"], "terms": ["chase bank", "chase"]},
    {"name": "DHL", "domains": ["dhl.com"], "terms": ["dhl"]},
    {"name": "FedEx", "domains": ["fedex.com"], "terms": ["fedex"]}
]

FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "hotmail.com",
    "outlook.com", "live.com", "aol.com", "icloud.com", "proton.me", "protonmail.com"
}

URGENCY_RE = re.compile(
    r"\b(?:urgent(?:ly)?|immediate(?:ly)?|action required|within\s+\d+\s+hours?|account (?:is )?(?:suspended|locked|terminated)|final warning|expires? today)\b",
    re.I
)
FINANCIAL_RE = re.compile(
    r"\b(?:unclaimed refund|refund pending|payment overdue|invoice(?:\s+#?\w+)?|wire transfer|gift card|prize(?: money)?|you(?:'|’)ve won|claim your reward|tax refund)\b",
    re.I
)
CREDENTIAL_RE = re.compile(
    r"\b(?:password|passcode|pin|one[- ]time code|2fa|multi[- ]factor|verification code|security code|(?:login\s+)?credentials|sign[ -]?in details)\b",
    re.I
)
COERCION_RE = re.compile(
    r"\b(?:legal action|police report|law enforcement|account termination|permanently deleted|arrest warrant|immediately or else|avoid prosecution)\b",
    re.I
)
AUTHORITY_EXEC_RE = re.compile(
    r"\b(?:executive (?:board|committee|office)|chief executive|c-suite|cfo|ceo|coo|director|managing partner|human resources|hr department|security operations|compliance officer|internal audit|mandatory compliance)\b",
    re.I
)
AUTHORITY_CONFIDENTIAL_RE = re.compile(
    r"\b(?:strictly confidential|keep this (?:private|between us)|do not (?:discuss|share|forward|mention)|private matter|handle immediately|handle discreetly)\b",
    re.I
)

SPF_RE = re.compile(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
RECEIVED_SPF_RE = re.compile(r"Received-SPF:\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
DKIM_RE = re.compile(r"\bdkim=(pass|fail|neutral|none|temperror|permerror)\b", re.I)
DMARC_RE = re.compile(r"\bdmarc=(pass|fail|none|temperror|permerror)\b", re.I)
DMARC_POLICY_RE = re.compile(r"\bp=(reject|quarantine|none)\b", re.I)
HEADER_FROM_RE = re.compile(r"header\.from=([\w.-]+)", re.I)
SMTP_MAILFROM_RE = re.compile(r"smtp\.mailfrom=[\w.+-]+@([\w.-]+)", re.I)
RETURN_PATH_RE = re.compile(r"Return-Path:\s*<[\w.+-]+@([\w.-]+)>", re.I)
REPLY_TO_HEADER_RE = re.compile(r"Reply-To:\s*([^<\r\n]*<[\w.+-]+@([\w.-]+)>|[\w.+-]+@([\w.-]+))", re.I)
DKIM_DOMAIN_RE = re.compile(r"(?:header\.i=@?|d=)([\w.-]+)", re.I)
ROLE_SENDER_RE = re.compile(
    r"\b(?:chief executive|ceo|cfo|coo|president|director|executive office|it helpdesk|it support|helpdesk|administrator|security team|compliance officer|human resources|hr department|payroll|accounting)\b",
    re.I
)
EMAIL_PATTERN_RE = re.compile(r"[\w.+-]+@(?:[\w-]+\.)+[a-zA-Z]{2,63}", re.I)


def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculate Levenshtein edit distance between two strings in O(M*N) time."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def compute_email_auth_and_spoofing(
    headers_text: str = "",
    sender_raw: str = "",
    reply_to: str = "",
    return_path: str = "",
    body_text: str = ""
) -> dict:
    """
    Evaluate DMARC, SPF, DKIM authentication results and detect sender domain spoofing:
    - Parses Authentication-Results, Received-SPF, and DKIM-Signature headers.
    - Flags Display-Name Email Cloaking (Embedded Email Trap).
    - Detects Brand Lookalike / Cousin Domains and typosquatting.
    - Flags Executive/Role Impersonation on public freemail domains.
    - Evaluates Reply-To / Return-Path domain alignment.
    Runs in deterministic O(1) time complexity.
    """
    raw_combined = f"{headers_text}\n{body_text}"
    display_name, email, domain = parse_sender(sender_raw)
    display_name_lower = display_name.lower()

    # 1. Header Authentication Parsing (SPF, DKIM, DMARC)
    spf_status = "NONE"
    spf_match = SPF_RE.search(raw_combined) or RECEIVED_SPF_RE.search(raw_combined)
    if spf_match:
        spf_status = spf_match.group(1).upper()

    dkim_status = "NONE"
    dkim_match = DKIM_RE.search(raw_combined)
    if dkim_match:
        dkim_status = dkim_match.group(1).upper()

    dmarc_status = "NONE"
    dmarc_match = DMARC_RE.search(raw_combined)
    if dmarc_match:
        dmarc_status = dmarc_match.group(1).upper()

    dmarc_policy = "NONE"
    policy_match = DMARC_POLICY_RE.search(raw_combined)
    if policy_match:
        dmarc_policy = policy_match.group(1).upper()

    # Domain identifier alignment
    header_from_domain = ""
    h_from_match = HEADER_FROM_RE.search(raw_combined)
    if h_from_match:
        header_from_domain = h_from_match.group(1).lower()
    elif domain:
        header_from_domain = domain.lower()

    envelope_from_domain = ""
    env_match = SMTP_MAILFROM_RE.search(raw_combined) or RETURN_PATH_RE.search(raw_combined)
    if env_match:
        envelope_from_domain = env_match.group(1).lower()
    elif return_path:
        ret_parsed = parse_sender(return_path)
        envelope_from_domain = ret_parsed[2].lower()

    dkim_domain = ""
    dkim_dom_match = DKIM_DOMAIN_RE.search(raw_combined)
    if dkim_dom_match:
        dkim_domain = dkim_dom_match.group(1).lower()

    # Alignment check
    alignment_status = "UNKNOWN"
    if header_from_domain:
        spf_aligned = bool(envelope_from_domain and (
            header_from_domain == envelope_from_domain or
            envelope_from_domain.endswith(f".{header_from_domain}") or
            header_from_domain.endswith(f".{envelope_from_domain}")
        ))
        dkim_aligned = bool(dkim_domain and (
            header_from_domain == dkim_domain or
            dkim_domain.endswith(f".{header_from_domain}") or
            header_from_domain.endswith(f".{dkim_domain}")
        ))
        if spf_aligned or dkim_aligned:
            alignment_status = "ALIGNED"
        elif envelope_from_domain or dkim_domain:
            alignment_status = "MISMATCH"

    # 2. Sender Spoofing & Lookalike Analysis
    spoof_detected = False
    spoof_type = "NONE"
    details = ""

    # A) Embedded Email Cloaking Trap (e.g. Display Name: "service@paypal.com <phisher@attacker.com>")
    embedded_match = EMAIL_PATTERN_RE.search(display_name)
    if embedded_match and domain:
        embedded_email = embedded_match.group(0).lower()
        embedded_domain = embedded_email.split("@")[-1]
        if embedded_domain != domain and not domain.endswith(f".{embedded_domain}"):
            spoof_detected = True
            spoof_type = "EMBEDDED_EMAIL_TRAP"
            details = (
                f"Display name cloaks a deceptive address '{embedded_email}' to simulate "
                f"legitimate identity, but the actual sending address uses domain '@{domain}'."
            )

    # B) Brand Lookalike / Cousin Domain Analysis
    if not spoof_detected and domain:
        for brand in BRANDS:
            brand_name_lower = brand["name"].lower()
            canonical_domains = [d.lower() for d in brand["domains"]]

            # If sender domain is already a recognized canonical domain, it's legitimate
            if any(domain == d or domain.endswith(f".{d}") for d in canonical_domains):
                continue

            # Subdomain deception trick (e.g. "paypal.com.attacker-domain.xyz")
            for c_dom in canonical_domains:
                if f"{c_dom}." in domain or f".{c_dom}." in domain:
                    spoof_detected = True
                    spoof_type = "COUSIN_DOMAIN"
                    details = (
                        f"Sender domain '@{domain}' uses deceptive multi-part subdomains containing "
                        f"'{c_dom}' to mislead recipients into trusting non-canonical infrastructure."
                    )
                    break

            if spoof_detected:
                break

            # Hyphenated/prefix/suffix lookalikes (e.g. "paypal-security-alert.com", "verify-apple-id.net")
            brand_in_domain = any(term.replace(" ", "") in domain.replace("-", "").replace(".", "") for term in brand["terms"])
            if brand_in_domain and domain not in FREE_MAIL_DOMAINS:
                spoof_detected = True
                spoof_type = "COUSIN_DOMAIN"
                details = (
                    f"Sender domain '@{domain}' incorporates brand identifier '{brand['name']}' "
                    f"in an unauthorized cousin domain outside official infrastructure ({', '.join(brand['domains'])})."
                )
                break

            # Typosquatting Levenshtein distance check on base domain name (e.g. "paypa1.com", "micros0ft.com")
            base_sender = domain.split(".")[0]
            for c_dom in canonical_domains:
                base_canon = c_dom.split(".")[0]
                dist = levenshtein_distance(base_sender, base_canon)
                if 1 <= dist <= 2 and abs(len(base_sender) - len(base_canon)) <= 1:
                    spoof_detected = True
                    spoof_type = "COUSIN_DOMAIN"
                    details = (
                        f"Sender domain '@{domain}' is a visual typosquatting lookalike (Levenshtein distance: {dist}) "
                        f"mimicking official brand domain '{c_dom}'."
                    )
                    break
            if spoof_detected:
                break

    # C) Role / Executive Impersonation on Public Free-Mail
    if not spoof_detected and domain in FREE_MAIL_DOMAINS:
        if ROLE_SENDER_RE.search(display_name_lower):
            spoof_detected = True
            spoof_type = "ROLE_IMPERSONATION"
            details = (
                f"Sender claims executive/administrative authority ('{display_name}') "
                f"while dispatching from a public free email domain '@{domain}'."
            )

    # D) Reply-To Domain Divergence Mismatch
    actual_reply_to = reply_to
    if not actual_reply_to:
        reply_match = REPLY_TO_HEADER_RE.search(raw_combined)
        if reply_match:
            actual_reply_to = reply_match.group(1)

    if not spoof_detected and actual_reply_to and domain:
        _, _, reply_domain = parse_sender(actual_reply_to)
        if reply_domain and reply_domain != domain and not domain.endswith(f".{reply_domain}"):
            has_brand_claim = any(any(t in display_name_lower for t in b["terms"]) for b in BRANDS)
            if domain not in FREE_MAIL_DOMAINS and (reply_domain in FREE_MAIL_DOMAINS or has_brand_claim):
                spoof_detected = True
                spoof_type = "REPLY_TO_MISMATCH"
                details = (
                    f"Header From domain '@{domain}' diverges from Reply-To destination '@{reply_domain}'. "
                    f"Responses will be diverted to an alternate destination."
                )

    # E) DMARC / SPF Failure Flagging
    if not spoof_detected and dmarc_status == "FAIL":
        spoof_detected = True
        spoof_type = "DMARC_FAIL"
        details = f"DMARC validation failed (policy={dmarc_policy}). Sending server is unauthorized by domain owner."

    return {
        "spf_status": spf_status,
        "dkim_status": dkim_status,
        "dmarc_status": dmarc_status,
        "dmarc_policy": dmarc_policy,
        "alignment_status": alignment_status,
        "spoof_detected": spoof_detected,
        "spoof_type": spoof_type,
        "details": details
    }


def compute_manipulation_radar(subject: str, body_text: str, sender_raw: str, threat_vectors: set[str]) -> dict:
    """
    Calculate the 4-axis Psychological Coercion & Manipulation Radar:
    1. Urgency Pressure (0-100)
    2. Authority Coercion (0-100)
    3. Financial Hook (0-100)
    4. Credential Harvest Cue (0-100)
    Runs in strict O(1) time complexity with zero database queries.
    """
    text_combined = f"{subject}\n{body_text}".lower()

    # Axis 1: Urgency Pressure
    urgency_score = 0
    if URGENCY_RE.search(subject):
        urgency_score += 45
    urgency_matches = len(URGENCY_RE.findall(body_text))
    urgency_score += min(55, urgency_matches * 25)
    if "ARTIFICIAL_URGENCY" in threat_vectors:
        urgency_score = max(urgency_score, 50)
    urgency_score = min(100, urgency_score)

    # Axis 2: Authority Coercion
    authority_score = 0
    if COERCION_RE.search(subject):
        authority_score += 40
    if COERCION_RE.search(body_text):
        authority_score += 35
    if AUTHORITY_EXEC_RE.search(text_combined):
        authority_score += 30
    if AUTHORITY_CONFIDENTIAL_RE.search(text_combined):
        authority_score += 25
    if "BEHAVIORAL_MANIPULATION" in threat_vectors or "SENDER_SPOOFING" in threat_vectors:
        authority_score = max(authority_score, 45)
    authority_score = min(100, authority_score)

    # Axis 3: Financial Hook
    financial_score = 0
    if FINANCIAL_RE.search(subject):
        financial_score += 40
    financial_matches = len(FINANCIAL_RE.findall(body_text))
    financial_score += min(60, financial_matches * 25)
    if "FINANCIAL_SCAM" in threat_vectors:
        financial_score = max(financial_score, 50)
    financial_score = min(100, financial_score)

    # Axis 4: Credential Harvest Cue
    credential_score = 0
    if CREDENTIAL_RE.search(subject):
        credential_score += 45
    credential_matches = len(CREDENTIAL_RE.findall(body_text))
    credential_score += min(55, credential_matches * 25)
    if "CREDENTIAL_HARVESTING" in threat_vectors:
        credential_score = max(credential_score, 55)
    credential_score = min(100, credential_score)

    # Dominant Tactic
    scores = {
        "URGENCY": urgency_score,
        "AUTHORITY": authority_score,
        "FINANCIAL": financial_score,
        "CREDENTIAL": credential_score
    }
    max_axis, max_val = max(scores.items(), key=lambda x: x[1])
    dominant_tactic = max_axis if max_val >= 25 else "NONE"

    # Cognitive Load Level
    if max_val >= 75:
        cognitive_load_level = "SEVERE"
    elif max_val >= 50 or (sum(scores.values()) / 4) >= 35:
        cognitive_load_level = "HIGH"
    elif max_val >= 25:
        cognitive_load_level = "MODERATE"
    else:
        cognitive_load_level = "LOW"

    # Active tactics tags
    detected_tactics = []
    if urgency_score >= 35:
        detected_tactics.append(f"Urgency Pressure ({urgency_score}%)")
    if authority_score >= 35:
        detected_tactics.append(f"Authority Coercion ({authority_score}%)")
    if financial_score >= 35:
        detected_tactics.append(f"Financial Hook ({financial_score}%)")
    if credential_score >= 35:
        detected_tactics.append(f"Credential Harvest ({credential_score}%)")

    # Informative psychological summary
    if cognitive_load_level == "SEVERE":
        radar_summary = f"Severe psychological manipulation detected ({dominant_tactic}). Uses extreme pressure or intimidation to bypass rational verification."
    elif cognitive_load_level == "HIGH":
        radar_summary = f"High social engineering cues detected ({dominant_tactic}). Multiple coercive tactics active to prompt immediate unverified action."
    elif cognitive_load_level == "MODERATE":
        radar_summary = f"Moderate cognitive pressure detected ({dominant_tactic}). Contains persuasive or urgent cues warranting sender verification."
    else:
        radar_summary = "Low psychological manipulation detected. Message lacks overt cognitive coercion or urgency cues."

    return {
        "urgency_score": urgency_score,
        "authority_score": authority_score,
        "financial_score": financial_score,
        "credential_score": credential_score,
        "dominant_tactic": dominant_tactic,
        "cognitive_load_level": cognitive_load_level,
        "detected_tactics": detected_tactics,
        "radar_summary": radar_summary
    }


def strip_html(text: str) -> str:
    """Strip HTML markup and decode entities."""
    clean = re.sub(r"<(script|style|head|title|svg|noscript)\b[^>]*>[\s\S]*?</\1\s*>", " ", text or "", flags=re.I)
    clean = re.sub(r"<[^>]*>", " ", clean)
    clean = html.unescape(clean)
    clean = re.sub(r"[ \t\f\v]+", " ", clean)
    clean = re.sub(r"\n{3,}", "\n\n", clean)
    return clean.strip()


def parse_sender(value: str) -> tuple[str, str, str]:
    """Extract display name, email, and domain from a sender field."""
    # Check if there is an angle bracket address <user@domain.com>
    angle_match = re.search(r"<([\w.+-]+@(?:[\w-]+\.)+[a-zA-Z]{2,63})>", value or "")
    if angle_match:
        email = angle_match.group(1).lower()
        domain = email.split("@")[-1]
        name = (value or "").replace(angle_match.group(0), "").replace('"', "").replace("'", "").strip()
        return name or email, email, domain

    match = re.search(r"[\w.+-]+@(?:[\w-]+\.)+[a-zA-Z]{2,63}", value or "")
    if not match:
        return (value or "").strip(), "", ""
    email = match.group(0).lower()
    domain = email.split("@")[-1]
    name = (value or "").replace(match.group(0), "").replace("<", "").replace(">", "").replace('"', "").replace("'", "").strip()
    return name or email, email, domain


def analyze_email_text(input_data: dict) -> dict:
    """Analyze email sender, subject, and text for social engineering cues."""
    raw_body = input_data.get("body") or input_data.get("text") or ""
    # Safe boundary: bound text analysis to 1,000,000 characters
    if len(raw_body) > 1_000_000:
        raw_body = raw_body[:1_000_000]

    subject = (input_data.get("subject") or "").strip()
    sender_raw = (input_data.get("sender") or "").strip()
    display_name, email, domain = parse_sender(sender_raw)
    display_name_lower = display_name.lower()
    body_text = strip_html(raw_body)

    searchable = f"{sender_raw}\n{subject}\n{body_text}".lower()

    findings = []
    threat_vectors = set()
    heuristic_risk = 0.0

    def add_evidence(rule_id: str, severity: str, evidence: str, remediation: str, vector: str, penalty: float):
        nonlocal heuristic_risk
        threat_vectors.add(vector)
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "evidence": evidence,
            "remediation": remediation,
            "threat_vector": vector
        })
        heuristic_risk += penalty

    # Brand claim detection
    claimed_brand = None
    for brand in BRANDS:
        if any(term in display_name_lower for term in brand["terms"]):
            claimed_brand = brand
            break

    if claimed_brand and domain:
        verified = any(domain == d or domain.endswith(f".{d}") for d in claimed_brand["domains"]) and domain not in FREE_MAIL_DOMAINS
        if not verified:
            penalty = 0.7 if domain in FREE_MAIL_DOMAINS else 0.55
            add_evidence(
                "RULE_EMAIL_SENDER_DOMAIN_MISMATCH",
                "CRITICAL",
                f"Sender claims to represent {claimed_brand['name']}, but the sender address does not match an official domain.",
                "Verify the sender through an official trusted channel; do not trust display name.",
                "SENDER_SPOOFING",
                penalty
            )
            if domain in FREE_MAIL_DOMAINS:
                add_evidence(
                    "RULE_EMAIL_FREE_MAIL_IMPERSONATION",
                    "CRITICAL",
                    "A trusted brand claim uses a free consumer email provider.",
                    "Verify directly on official website.",
                    "SENDER_SPOOFING",
                    0.25
                )

    # Urgency check
    if URGENCY_RE.search(subject):
        add_evidence(
            "RULE_EMAIL_SUBJECT_URGENCY",
            "HIGH",
            "Subject line contains artificial urgency or account suspension pressure.",
            "Do not allow time pressure to bypass verification.",
            "ARTIFICIAL_URGENCY",
            0.25
        )

    # Financial hooks
    if FINANCIAL_RE.search(f"{subject}\n{body_text}"):
        add_evidence(
            "RULE_EMAIL_FINANCIAL_HOOK",
            "MEDIUM",
            "Financial scam, invoice, refund, or prize language detected.",
            "Independently verify invoices and prizes before proceeding.",
            "FINANCIAL_SCAM",
            0.20
        )

    # Credential solicitation
    if CREDENTIAL_RE.search(searchable):
        add_evidence(
            "RULE_EMAIL_CREDENTIAL_REQUEST",
            "HIGH",
            "Message solicits sensitive passwords, authentication codes, or login credentials.",
            "Never provide credentials or OTPs in response to emails.",
            "CREDENTIAL_HARVESTING",
            0.30
        )

    # Coercion
    if COERCION_RE.search(searchable):
        add_evidence(
            "RULE_EMAIL_COERCIVE_LANGUAGE",
            "HIGH",
            "Threatening or coercive legal/arrest language detected.",
            "Pause and verify through standard legal/support channels.",
            "BEHAVIORAL_MANIPULATION",
            0.25
        )

    # Feature 3: DMARC, SPF, DKIM & Sender Domain Spoofing Intelligence
    raw_headers = input_data.get("raw_headers") or ""
    reply_to = input_data.get("reply_to") or ""
    return_path = input_data.get("return_path") or ""
    if not raw_headers and any(h in raw_body.lower() for h in ("authentication-results:", "received-spf:", "dkim-signature:", "reply-to:")):
        raw_headers = raw_body

    auth_info = compute_email_auth_and_spoofing(
        headers_text=raw_headers,
        sender_raw=sender_raw,
        reply_to=reply_to,
        return_path=return_path,
        body_text=body_text
    )

    if auth_info["dmarc_status"] == "FAIL":
        add_evidence(
            "RULE_DMARC_AUTHENTICATION_FAILED",
            "CRITICAL",
            f"DMARC validation failed (policy={auth_info['dmarc_policy']}). The sending server is not authorized to deliver mail for this domain.",
            "Treat this message as unauthorized spoofing. Do not click links or respond.",
            "SENDER_SPOOFING",
            0.60
        )
    elif auth_info["spf_status"] == "FAIL":
        add_evidence(
            "RULE_SPF_AUTHENTICATION_FAILED",
            "HIGH",
            "SPF validation failed: sending server IP is not designated as authorized by the sender domain SPF record.",
            "Verify sender identity directly through a known secondary channel.",
            "SENDER_SPOOFING",
            0.45
        )
    elif auth_info["dkim_status"] == "FAIL":
        add_evidence(
            "RULE_DKIM_AUTHENTICATION_FAILED",
            "HIGH",
            "DKIM signature failed cryptographic verification: email body or headers were modified in transit.",
            "Cryptographic signature is invalid.",
            "SENDER_SPOOFING",
            0.40
        )

    if auth_info["spoof_detected"]:
        st = auth_info["spoof_type"]
        if st == "EMBEDDED_EMAIL_TRAP":
            add_evidence(
                "RULE_SENDER_EMBEDDED_EMAIL_TRAP",
                "CRITICAL",
                auth_info["details"],
                "Do not trust the displayed address. The actual sending domain differs from the cloaked address in the display name.",
                "SENDER_SPOOFING",
                0.70
            )
        elif st == "COUSIN_DOMAIN":
            add_evidence(
                "RULE_SENDER_COUSIN_DOMAIN_LOOKALIKE",
                "CRITICAL",
                auth_info["details"],
                "Check sender domain characters carefully. Attackers use lookalike typosquatted domains to mimic trusted services.",
                "SENDER_SPOOFING",
                0.65
            )
        elif st == "ROLE_IMPERSONATION":
            add_evidence(
                "RULE_SENDER_ROLE_IMPERSONATION",
                "HIGH",
                auth_info["details"],
                "Executive and administrative requests should originate from official corporate email infrastructure, not public free-mail.",
                "SENDER_SPOOFING",
                0.50
            )
        elif st == "REPLY_TO_MISMATCH":
            add_evidence(
                "RULE_REPLY_TO_DOMAIN_MISMATCH",
                "HIGH",
                auth_info["details"],
                "Inspect the reply-to destination before replying. Replies will be routed to a different domain than the sender.",
                "SENDER_SPOOFING",
                0.40
            )

    # Feature 6: Suspicious Attachment File Extension & Double-Extension Trap
    attachments_input = input_data.get("attachments") or []
    attachment_summary = analyze_attachments(attachments_input, body_text)
    if attachment_summary["has_dangerous_attachment"]:
        for att in attachment_summary["attachments"]:
            if att["risk_score"] >= 50:
                tt = att["threat_type"]
                rule_id = f"RULE_ATTACHMENT_{tt}"
                severity = att["risk_level"]
                add_evidence(
                    rule_id,
                    severity,
                    att["details"],
                    att["remediation"],
                    "SUSPICIOUS_ATTACHMENT",
                    att["risk_score"] / 100.0
                )

    risk_score_float = min(1.0, round(heuristic_risk, 4))
    risk_score = round(risk_score_float * 100)

    if risk_score >= 80:
        level = "CRITICAL"
    elif risk_score >= 60:
        level = "HIGH"
    elif risk_score >= 35:
        level = "MEDIUM"
    elif risk_score >= 15:
        level = "LOW"
    else:
        level = "SAFE"

    status = (
        "IMPERSONATION_MISMATCH" if "SENDER_SPOOFING" in threat_vectors
        else "VERIFIED_DOMAIN_MATCH" if claimed_brand
        else "NONE_DETECTED"
    )

    return {
        "target_type": "EMAIL",
        "risk_level": level,
        "risk_score": risk_score,
        "riskScore": risk_score_float,
        "threat_vectors": sorted(list(threat_vectors)),
        "summary": (
            f"Detected {len(findings)} email threat indicator{'s' if len(findings) != 1 else ''}."
            if findings else "No configured email threat indicators detected."
        ),
        "recommended_action": (
            "Do not click links or share credentials. Verify the sender through a separate trusted channel."
            if risk_score >= 50 else "Standard scrutiny applies."
        ),
        "evidence": findings,
        "company_intelligence": {
            "claimed_brand": claimed_brand["name"] if claimed_brand else None,
            "status": status,
            "sender_domain": domain,
            "canonical_domains": claimed_brand["domains"] if claimed_brand else []
        },
        "manipulation_radar": compute_manipulation_radar(subject, body_text, sender_raw, threat_vectors),
        "auth_intelligence": auth_info,
        "attachments_analyzed": attachment_summary,
        "extracted_urls_count": len(input_data.get("urls") or []),
        "analysis_note": "Server-side heuristic analysis complete."
    }
