"""Tests for Feature 6: Suspicious Attachment File Extension & Double-Extension Trap."""

import pytest
from httpx import AsyncClient, ASGITransport

from app.main import app
from app.services.attachment_analyzer import (
    analyze_attachment_filename,
    analyze_attachments,
    defang_filename,
    extract_attachment_mentions_from_body
)


def test_double_extension_detection():
    """Double-extension disguised files must be flagged as critical threats."""
    double_ext_samples = [
        "Invoice_2026.pdf.exe",
        "Resume_Candidate.docx.vbs",
        "Scan_Photo.jpg.scr",
        "Bank_Statement.xlsx.js",
        "Document.pdf          .exe"
    ]
    for filename in double_ext_samples:
        result = analyze_attachment_filename(filename)
        assert result["threat_type"] == "DOUBLE_EXTENSION"
        assert result["risk_level"] == "CRITICAL"
        assert result["risk_score"] >= 90
        assert "Double-extension trap detected" in result["details"]


def test_rtlo_unicode_cloaking():
    """Right-to-Left Override (RTLO) character \\u202E must be caught and defanged."""
    # RTLO flips fdp.exe into exe.pdf in visual layout
    rtlo_filename = "Confidential_Salary\u202Efdp.exe"
    result = analyze_attachment_filename(rtlo_filename)
    assert result["threat_type"] == "RTLO_CLOAKING"
    assert result["risk_level"] == "CRITICAL"
    assert result["risk_score"] == 95
    assert "[RTLO]" in result["defanged_name"]


def test_executable_and_script_payloads():
    """Direct executable binaries and script formats must be flagged."""
    for exe in ["setup.exe", "screen.scr", "installer.msi", "batch.bat"]:
        res = analyze_attachment_filename(exe)
        assert res["threat_type"] == "EXECUTABLE_PAYLOAD"
        assert res["risk_level"] == "CRITICAL"
        assert res["risk_score"] >= 88

    for script in ["payload.vbs", "exploit.ps1", "loader.js", "agent.hta"]:
        res = analyze_attachment_filename(script)
        assert res["threat_type"] == "SCRIPT_PAYLOAD"
        assert res["risk_level"] == "CRITICAL"
        assert res["risk_score"] >= 85


def test_disk_image_and_macro_documents():
    """Disk image containers (MOTW evasion) and macro-enabled Office formats must be flagged."""
    for img in ["drive.iso", "payload.img", "virtual.vhd"]:
        res = analyze_attachment_filename(img)
        assert res["threat_type"] == "CONTAINER_DISK_IMAGE"
        assert res["risk_level"] == "HIGH"
        assert res["risk_score"] == 78

    for doc in ["Invoice.docm", "Payroll.xlsm", "Brief.pptm"]:
        res = analyze_attachment_filename(doc)
        assert res["threat_type"] == "MACRO_ENABLED"
        assert res["risk_level"] == "HIGH"
        assert res["risk_score"] == 75


def test_password_protected_archive_detection():
    """Archives paired with body password credentials indicate evasion of email gateway scanners."""
    email_body_with_pass = "Attached is the encrypted payroll archive. Use password: Secret2026! to unzip."
    res = analyze_attachment_filename("payroll.zip", email_body_with_pass)
    assert res["threat_type"] == "PASSWORD_PROTECTED_ARCHIVE"
    assert res["risk_level"] == "HIGH"
    assert res["risk_score"] == 68

    email_body_clean = "Here is the normal zip file we discussed."
    res_clean = analyze_attachment_filename("notes.zip", email_body_clean)
    assert res_clean["threat_type"] == "ARCHIVE_CONTAINER"
    assert res_clean["risk_level"] == "LOW"
    assert res_clean["risk_score"] == 25


@pytest.mark.asyncio
async def test_api_scan_email_with_suspicious_attachments():
    """POST /api/v1/scan/email must audit attachments and return attachments_analyzed."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        payload = {
            "subject": "Overdue Payment Notice",
            "body": "Please find attached your invoice.",
            "sender": "Accounting <billing@company.com>",
            "attachments": ["Invoice_March.pdf.exe", "Safe_Document.pdf"]
        }
        res = await ac.post("/api/v1/scan/email", json=payload)
        assert res.status_code == 200
        data = res.json()

        assert "attachments_analyzed" in data
        att_data = data["attachments_analyzed"]
        assert att_data["total_attachments"] == 2
        assert att_data["threat_count"] == 1
        assert att_data["has_dangerous_attachment"] is True
        assert att_data["max_attachment_risk"] >= 90

        # Assert SUSPICIOUS_ATTACHMENT in threat_vectors
        assert "SUSPICIOUS_ATTACHMENT" in data["threat_vectors"]
        assert data["risk_score"] >= 90
        assert data["risk_level"] == "CRITICAL"


@pytest.mark.asyncio
async def test_api_scan_email_with_body_mentioned_attachments():
    """If no explicit attachments list is passed, body text references must be audited as fallback."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        payload = {
            "subject": "Urgent document review",
            "body": "Hello, please download attached: Financial_Audit.docm to review.",
            "sender": "CFO <cfo@executives.com>"
        }
        res = await ac.post("/api/v1/scan/email", json=payload)
        assert res.status_code == 200
        data = res.json()

        assert "attachments_analyzed" in data
        att_data = data["attachments_analyzed"]
        assert att_data["total_attachments"] == 1
        assert att_data["has_dangerous_attachment"] is True
        assert att_data["attachments"][0]["filename"] == "Financial_Audit.docm"
        assert att_data["attachments"][0]["threat_type"] == "MACRO_ENABLED"
        assert "SUSPICIOUS_ATTACHMENT" in data["threat_vectors"]
