"""Test DMARC, SPF, DKIM and Sender Domain Spoofing Intelligence (Feature 3)."""

import pytest
from httpx import ASGITransport, AsyncClient
from app.main import app
from app.services.email_analyzer import compute_email_auth_and_spoofing, analyze_email_text


def test_dmarc_auth_header_parsing_pass():
    headers = (
        "Authentication-Results: mx.google.com;\n"
        "  dkim=pass header.i=@paypal.com;\n"
        "  spf=pass smtp.mailfrom=service@paypal.com;\n"
        "  dmarc=pass (p=REJECT sp=REJECT) header.from=paypal.com\n"
    )
    auth = compute_email_auth_and_spoofing(headers, "PayPal <service@paypal.com>")
    assert auth["spf_status"] == "PASS"
    assert auth["dkim_status"] == "PASS"
    assert auth["dmarc_status"] == "PASS"
    assert auth["dmarc_policy"] == "REJECT"
    assert auth["alignment_status"] == "ALIGNED"
    assert auth["spoof_detected"] is False


def test_dmarc_failure_detection():
    headers = (
        "Authentication-Results: mx.google.com;\n"
        "  dkim=fail header.i=@chase.com;\n"
        "  spf=fail smtp.mailfrom=alert@attacker.ru;\n"
        "  dmarc=fail (p=REJECT) header.from=chase.com\n"
    )
    result = analyze_email_text({
        "sender": "Chase Bank <alert@chase.com>",
        "subject": "Urgent Security Notice",
        "raw_headers": headers,
        "text": "Please confirm your security code."
    })
    auth = result["auth_intelligence"]
    assert auth["dmarc_status"] == "FAIL"
    assert auth["spf_status"] == "FAIL"
    assert auth["dkim_status"] == "FAIL"
    assert any(e["rule_id"] == "RULE_DMARC_AUTHENTICATION_FAILED" for e in result["evidence"])
    assert "SENDER_SPOOFING" in result["threat_vectors"]


def test_embedded_email_trap_cloaking():
    sender_cloaked = '"support@paypal.com" <scammer@hacker-domain.com>'
    auth = compute_email_auth_and_spoofing("", sender_cloaked)
    assert auth["spoof_detected"] is True
    assert auth["spoof_type"] == "EMBEDDED_EMAIL_TRAP"
    assert "support@paypal.com" in auth["details"]
    assert "hacker-domain.com" in auth["details"]

    result = analyze_email_text({
        "sender": sender_cloaked,
        "subject": "Account Review",
        "text": "Your account access has been limited."
    })
    assert any(e["rule_id"] == "RULE_SENDER_EMBEDDED_EMAIL_TRAP" for e in result["evidence"])
    assert "SENDER_SPOOFING" in result["threat_vectors"]
    assert result["risk_score"] >= 70


def test_cousin_domain_and_typosquatting():
    # Typosquatting
    typo_auth = compute_email_auth_and_spoofing("", "PayPal Billing <billing@paypa1.com>")
    assert typo_auth["spoof_detected"] is True
    assert typo_auth["spoof_type"] == "COUSIN_DOMAIN"

    # Hyphenated cousin domain
    lookalike_auth = compute_email_auth_and_spoofing("", "PayPal Alert <alert@paypal-security-alert.com>")
    assert lookalike_auth["spoof_detected"] is True
    assert lookalike_auth["spoof_type"] == "COUSIN_DOMAIN"

    # Subdomain trick
    subdom_auth = compute_email_auth_and_spoofing("", "Apple Support <security@apple.com.fakeauth.xyz>")
    assert subdom_auth["spoof_detected"] is True
    assert subdom_auth["spoof_type"] == "COUSIN_DOMAIN"

    result = analyze_email_text({
        "sender": "PayPal Alert <alert@paypal-security-alert.com>",
        "subject": "Action Required",
        "text": "Suspicious activity detected on your account."
    })
    assert any(e["rule_id"] == "RULE_SENDER_COUSIN_DOMAIN_LOOKALIKE" for e in result["evidence"])
    assert "SENDER_SPOOFING" in result["threat_vectors"]


def test_role_impersonation_on_freemail():
    auth = compute_email_auth_and_spoofing("", "Chief Executive Officer <ceo.internal@gmail.com>")
    assert auth["spoof_detected"] is True
    assert auth["spoof_type"] == "ROLE_IMPERSONATION"

    result = analyze_email_text({
        "sender": "Human Resources Department <hr.company@yahoo.com>",
        "subject": "Direct Deposit Update",
        "text": "Please update your payroll banking information."
    })
    assert any(e["rule_id"] == "RULE_SENDER_ROLE_IMPERSONATION" for e in result["evidence"])
    assert "SENDER_SPOOFING" in result["threat_vectors"]


def test_reply_to_divergence_mismatch():
    auth = compute_email_auth_and_spoofing(
        "",
        "Netflix Billing <billing@netflix.com>",
        reply_to="redirect.hacker@gmail.com"
    )
    assert auth["spoof_detected"] is True
    assert auth["spoof_type"] == "REPLY_TO_MISMATCH"

    result = analyze_email_text({
        "sender": "Netflix Account <billing@netflix.com>",
        "reply_to": "redirect.hacker@gmail.com",
        "subject": "Payment Declined",
        "text": "Your subscription payment was declined."
    })
    assert any(e["rule_id"] == "RULE_REPLY_TO_DOMAIN_MISMATCH" for e in result["evidence"])
    assert "SENDER_SPOOFING" in result["threat_vectors"]


@pytest.mark.asyncio
async def test_api_scan_email_returns_auth_intelligence():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        payload = {
            "sender": '"service@paypal.com" <spammer@evil.ru>',
            "subject": "Account Locked",
            "body": "Your PayPal account has been locked. Verify immediately.",
            "raw_headers": "Authentication-Results: mx.google.com; dkim=fail; spf=fail; dmarc=fail (p=REJECT)"
        }
        resp = await client.post("/api/v1/scan/email", json=payload)
        assert resp.status_code == 200
        data = resp.json()

        assert "auth_intelligence" in data
        auth = data["auth_intelligence"]
        assert auth["spf_status"] == "FAIL"
        assert auth["dkim_status"] == "FAIL"
        assert auth["dmarc_status"] == "FAIL"
        assert auth["spoof_detected"] is True
        assert auth["spoof_type"] in ("EMBEDDED_EMAIL_TRAP", "DMARC_FAIL")
        assert "SENDER_SPOOFING" in data["threat_vectors"]
        assert data["risk_score"] >= 70
