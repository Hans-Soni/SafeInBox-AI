"""Tests for 15-day email security digest generation and dispatch."""

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.services.digest_service import generate_digest_html
from app.schemas.digest import EmailRecordItem, UrlClickItem


def test_generate_digest_html_contains_all_fields():
    """Verify generated HTML digest includes senders, receivers, time-slabs, ML scores, and clicked URLs."""
    records = [
        EmailRecordItem(
            id="rec_1",
            sender="Security Dept <alerts@bank-verify.com>",
            receiver="target.user@company.com",
            subject="Urgent: Account Suspension Notice",
            timestamp=1730500000000,
            date_iso="2026-11-01T10:00:00Z",
            time_slab="2026-10-18 to 2026-11-02",
            composite_risk=85.0,
            risk_level="CRITICAL",
            text_threat_score=92.0,
            url_threat_score=78.0,
            threat_vectors=["ARTIFICIAL_URGENCY", "CREDENTIAL_HARVESTING"],
            clicked_urls=[
                UrlClickItem(
                    url="https://bank-verify.com/login.php",
                    defanged="hxxps://bank-verify[.]com/login.php",
                    risk_score=95.0,
                    risk_level="CRITICAL",
                    timestamp="2026-11-01 10:02:00"
                )
            ]
        ),
        EmailRecordItem(
            id="rec_2",
            sender="Alice Smith <alice@company.com>",
            receiver="target.user@company.com",
            subject="Project roadmap update",
            timestamp=1730510000000,
            date_iso="2026-11-01T12:00:00Z",
            time_slab="2026-10-18 to 2026-11-02",
            composite_risk=5.0,
            risk_level="SAFE",
            text_threat_score=2.0,
            url_threat_score=0.0,
            threat_vectors=[],
            clicked_urls=[]
        )
    ]

    html_out = generate_digest_html(
        user_email="target.user@company.com",
        user_name="Target User",
        period_start="2026-10-18",
        period_end="2026-11-02",
        records=records
    )

    # Check key components
    assert "target.user@company.com" in html_out
    assert "Target User" in html_out
    assert "2026-10-18" in html_out
    assert "2026-11-02" in html_out
    assert "alerts@bank-verify.com" in html_out
    assert "alice@company.com" in html_out
    assert "ML Score: 85/100 (CRITICAL)" in html_out
    assert "ML Score: 5/100 (SAFE)" in html_out
    assert "hxxps://bank-verify[.]com/login.php" in html_out
    assert "Risk: 95/100" in html_out
    assert "ARTIFICIAL_URGENCY" in html_out


@pytest.mark.asyncio
async def test_digest_send_and_preview_endpoints():
    """Verify POST /api/v1/digest/send and preview endpoints."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        payload = {
            "user_email": "security.audit@safeinbox.ai",
            "user_name": "Audit Test User",
            "period_start": "2026-10-18",
            "period_end": "2026-11-02",
            "records": [
                {
                    "sender": "Payroll Dept <payroll@scam-payroll.org>",
                    "receiver": "security.audit@safeinbox.ai",
                    "subject": "Direct Deposit Verification Required",
                    "timestamp": 1730505000000,
                    "date_iso": "2026-11-01T11:00:00Z",
                    "composite_risk": 78.0,
                    "risk_level": "HIGH",
                    "text_threat_score": 80.0,
                    "url_threat_score": 75.0,
                    "threat_vectors": ["FINANCIAL_SCAM"],
                    "clicked_urls": [
                        {
                            "url": "http://scam-payroll.org/verify",
                            "defanged": "hxxp://scam-payroll[.]org/verify",
                            "risk_score": 85.0,
                            "risk_level": "HIGH"
                        }
                    ]
                }
            ]
        }

        # Unauthenticated /preview and /send MUST be rejected with 401
        unauth_preview = await client.post("/api/v1/digest/preview", json=payload)
        assert unauth_preview.status_code == 401
        unauth_send = await client.post("/api/v1/digest/send", json=payload)
        assert unauth_send.status_code == 401

        # Register authenticated user first
        signup_res = await client.post("/api/v1/auth/signup", json={
            "email": "security.audit@safeinbox.ai",
            "password": "M7$xK9#vL2@qW4!",
            "full_name": "Digest Officer"
        })
        assert signup_res.status_code == 201, f"Signup failed: {signup_res.text}"
        auth_headers = {"Authorization": f"Bearer {signup_res.json()['access_token']}"}

        # Test authenticated preview
        preview_res = await client.post("/api/v1/digest/preview", json=payload, headers=auth_headers)
        assert preview_res.status_code == 200
        preview_data = preview_res.json()
        assert "html" in preview_data
        assert "security.audit@safeinbox.ai" in preview_data["html"]

        # Test authenticated send
        send_res = await client.post("/api/v1/digest/send", json=payload, headers=auth_headers)
        assert send_res.status_code == 200
        send_data = send_res.json()
        assert send_data["success"] is True
        assert send_data["recipient"] == "security.audit@safeinbox.ai"
        assert send_data["total_emails"] == 1
        assert send_data["threats_detected"] == 1
        assert send_data["total_clicks"] == 1
        assert send_data["dispatch_mode"] in ("smtp", "simulated_preview", "apps_script")

        # Test unauthenticated history retrieval (MUST be rejected with 401)
        unauth_res = await client.get("/api/v1/digest/history?user_email=security.audit@safeinbox.ai")
        assert unauth_res.status_code == 401

        # Test cross-user /send IDOR (MUST be rejected with 403)
        idor_send_payload = dict(payload, user_email="victim@safeinbox.ai")
        idor_send = await client.post("/api/v1/digest/send", json=idor_send_payload, headers=auth_headers)
        assert idor_send.status_code == 403

        # Test authenticated history retrieval
        hist_res = await client.get("/api/v1/digest/history?user_email=security.audit@safeinbox.ai", headers=auth_headers)
        assert hist_res.status_code == 200
        hist_data = hist_res.json()
        assert len(hist_data) >= 1
        assert hist_data[0]["user_email"] == "security.audit@safeinbox.ai"

        # Test cross-user IDOR access (MUST be rejected with 403)
        idor_res = await client.get("/api/v1/digest/history?user_email=victim@safeinbox.ai", headers=auth_headers)
        assert idor_res.status_code == 403


@pytest.mark.asyncio
async def test_db_driven_15day_digest_and_schedule():
    """
    Verify structured DB-driven 15-day digest compilation (email_opens, url_clicks,
    attachment_actions) and automated 15-day schedule dispatch via /dispatch-due.
    """
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select
    from app.config import settings
    from app.database import AsyncSessionLocal
    from app.models.activity import AttachmentActionLog, EmailOpenLog
    from app.models.digest import UserDigestSchedule
    from app.models.threat import UrlClickLog

    test_email = "schedule.auditor@safeinbox.ai"

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Sign up user (auto-creates UserDigestSchedule)
        signup_res = await client.post("/api/v1/auth/signup", json={
            "email": test_email,
            "password": "R9$kL2#mP7@vQ5!",
            "full_name": "Schedule Auditor"
        })
        assert signup_res.status_code == 201, f"Signup failed: {signup_res.text}"
        auth_headers = {"Authorization": f"Bearer {signup_res.json()['access_token']}"}

        # 2. Verify GET /api/v1/digest/schedule
        sched_res = await client.get("/api/v1/digest/schedule", headers=auth_headers)
        assert sched_res.status_code == 200
        sched_data = sched_res.json()
        assert sched_data["user_email"] == test_email
        assert sched_data["cadence_days"] == 15
        assert sched_data["digest_enabled"] is True

        # 3. Record email viewed, URL clicked, and attachment downloaded in DB
        await client.post("/api/v1/activity/email-open", json={
            "user_email": test_email,
            "email_hash": "e1f2a3b4c5d67890123456789012345678901234567890123456789012345678",
            "sender": "billing@cloud-invoice-alert.com",
            "subject": "Quarterly Invoice Attached",
            "risk_score": 72,
            "risk_level": "HIGH",
            "threat_vectors": ["URGENCY_COERCION"],
            "url_count": 1,
            "attachment_count": 1
        })
        await client.post("/api/v1/activity/url-click", json={
            "user_email": test_email,
            "url": "https://cloud-invoice-alert.com/pay",
            "risk_score": 80,
            "risk_level": "HIGH",
            "proceeded": False
        })
        await client.post("/api/v1/activity/attachment-click", json={
            "user_email": test_email,
            "filename": "Invoice_Q4.pdf.exe",
            "file_extension": "exe",
            "risk_score": 95,
            "risk_level": "CRITICAL",
            "threat_vectors": ["DOUBLE_EXTENSION_TRAP"],
            "action_type": "downloaded"
        })

        # 4. Make schedule due now in DB
        async with AsyncSessionLocal() as session:
            res = await session.execute(
                select(UserDigestSchedule).where(UserDigestSchedule.user_email == test_email)
            )
            sched = res.scalar_one()
            sched.next_due_at = datetime.now(timezone.utc) - timedelta(minutes=5)
            await session.commit()

        # 5. Unauthorized /dispatch-due rejected with 403
        bad_cron = await client.post("/api/v1/digest/dispatch-due", headers={"X-Cron-Secret": "wrong"})
        assert bad_cron.status_code == 403

        # 6. Trigger /dispatch-due with valid secret
        cron_secret = settings.APPS_SCRIPT_SECRET or settings.SECRET_KEY
        due_res = await client.post("/api/v1/digest/dispatch-due", headers={"X-Cron-Secret": cron_secret})
        assert due_res.status_code == 200
        due_data = due_res.json()
        assert due_data["success"] is True
        assert due_data["due_users_found"] >= 1
        assert due_data["dispatched_count"] >= 1

        # 7. Verify SecurityDigestLog recorded emails, clicks, AND attachments, and next_due_at moved +15 days
        hist_res = await client.get("/api/v1/digest/history", headers=auth_headers)
        assert hist_res.status_code == 200
        hist_items = hist_res.json()
        assert len(hist_items) >= 1
        assert hist_items[0]["total_emails"] >= 1
        assert hist_items[0]["click_count"] >= 1
        assert hist_items[0]["attachment_count"] >= 1

        sched_after = await client.get("/api/v1/digest/schedule", headers=auth_headers)
        assert sched_after.status_code == 200
        assert sched_after.json()["last_sent_at"] is not None
        next_due = datetime.fromisoformat(sched_after.json()["next_due_at"])
        if next_due.tzinfo is None:
            next_due = next_due.replace(tzinfo=timezone.utc)
        assert next_due > datetime.now(timezone.utc) + timedelta(days=14)


@pytest.mark.asyncio
async def test_digest_forwards_copy_to_optional_senior_email(monkeypatch):
    """Verify optional senior_email receives a forwarded 15-day report of emails, URLs, and attachments."""
    from app.services import digest_service

    sent_targets = []

    async def fake_send(to_email: str, subject: str, html_report: str):
        sent_targets.append((to_email, subject, html_report))
        return "apps_script", "sent", f"Mock sent to {to_email}"

    monkeypatch.setattr(digest_service, "_send_digest_email_with_fallback", fake_send)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        signup_res = await client.post("/api/v1/auth/signup", json={
            "email": "senior.fwd.analyst@safeinbox.ai",
            "password": "T8$kM3#pQ9@vW2!",
            "full_name": "Analyst One"
        })
        assert signup_res.status_code == 201, signup_res.text
        auth_headers = {"Authorization": f"Bearer {signup_res.json()['access_token']}"}

        res = await client.post("/api/v1/digest/send", headers=auth_headers, json={
            "user_email": "senior.fwd.analyst@safeinbox.ai",
            "senior_email": "senior.lead@company.com",
            "user_name": "Analyst One",
            "period_start": "2026-12-01",
            "period_end": "2026-12-16",
            "records": [{"sender": "hr@corp.com", "receiver": "senior.fwd.analyst@safeinbox.ai", "subject": "Policy", "composite_risk": 5, "risk_level": "SAFE"}],
            "url_clicks": [{"url": "https://corp.com/policy", "defanged": "hxxps://corp[.]com/policy", "risk_score": 0, "risk_level": "SAFE"}],
            "attachment_actions": [{"filename": "handbook[.]pdf", "action_type": "downloaded", "risk_score": 0, "safety_score": 100, "risk_level": "SAFE"}],
        })
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["success"] is True
        assert "senior.lead@company.com" in data["message"]
        assert len(sent_targets) == 2
        assert sent_targets[0][0] == "senior.fwd.analyst@safeinbox.ai"
        assert sent_targets[1][0] == "senior.lead@company.com"
        assert "handbook[.]pdf" in sent_targets[1][2]



