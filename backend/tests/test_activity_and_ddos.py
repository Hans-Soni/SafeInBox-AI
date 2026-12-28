"""Comprehensive test suite for Activity Tracking, Space Optimization, and DoS/DDoS Protection."""

import datetime
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.database import AsyncSessionLocal, init_db
from app.main import app
from app.models.activity import AttachmentActionLog, EmailOpenLog
from app.models.threat import UrlClickLog
from app.models.user import User, generate_user_index_id
from app.services.activity_service import compute_integrity_checksum, compress_payload, decompress_payload
from app.services.auth_service import create_access_token
from app.services.digest_service import purge_expired_15day_history


@pytest.mark.asyncio
async def test_activity_space_compression_and_integrity():
    """Verify zlib compression and HMAC-SHA256 integrity checksum utility."""
    # Test compression
    large_payload = '{"sensitive_subject":"Urgent wire transfer","sender":"ceo@company-exec.com","notes":"repeated data ' * 20 + '"}'
    compressed = compress_payload(large_payload)
    assert compressed.startswith("z:")
    assert len(compressed) < len(large_payload)

    # Test decompression
    decompressed = decompress_payload(compressed)
    assert decompressed == large_payload

    # Test uncompressed pass-through for tiny payloads
    tiny_payload = "tiny"
    assert compress_payload(tiny_payload) == tiny_payload

    # Test integrity checksum
    checksum = compute_integrity_checksum("email_open", "user@safeinbox.local", "hash123", 85)
    assert isinstance(checksum, str)
    assert len(checksum) == 64  # SHA-256 hex string


@pytest.mark.asyncio
async def test_email_open_and_attachment_tracking():
    """Verify logging email opens and attachment actions via REST API."""
    await init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Track email open
        email_data = {
            "user_email": "test_actor@safeinbox.local",
            "email_hash": "a1b2c3d4e5f67890123456789012345678901234567890123456789012345678",
            "sender": "alerts@chase-security-verify.net",
            "subject": "Security Notice: Unusual Login Detected",
            "risk_score": 75,
            "risk_level": "HIGH",
            "threat_vectors": ["brand_impersonation", "spoofed_sender"],
            "url_count": 2,
            "attachment_count": 1,
            "opened_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        res_open = await client.post("/api/v1/activity/email-open", json=email_data)
        assert res_open.status_code in (200, 201)
        open_json = res_open.json()
        assert open_json["recorded"] is True
        assert open_json["email_hash"] == email_data["email_hash"]
        assert len(open_json["integrity_hash"]) == 64

        # 2. Track attachment action
        att_data = {
            "user_email": "test_actor@safeinbox.local",
            "filename": "Payroll_Update_Q1.xlsx.exe",
            "file_extension": "exe",
            "file_hash": "b2c3d4e5f6789012345678901234567890123456789012345678901234567890",
            "risk_score": 98,
            "risk_level": "CRITICAL",
            "threat_vectors": ["executable_payload", "double_extension"],
            "action_type": "download_blocked",
            "email_context_hash": email_data["email_hash"],
            "clicked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        res_att = await client.post("/api/v1/activity/attachment-click", json=att_data)
        assert res_att.status_code in (200, 201)
        att_json = res_att.json()
        assert att_json["recorded"] is True
        assert att_json["file_hash"] == att_data["file_hash"]

        # 3. Track URL click
        url_data = {
            "user_email": "test_actor@safeinbox.local",
            "url": "http://chase-security-verify.net/login.php",
            "domain": "chase-security-verify.net",
            "risk_score": 90,
            "click_context": "email_body_link",
            "clicked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        res_url = await client.post("/api/v1/activity/url-click", json=url_data)
        assert res_url.status_code in (200, 201)
        url_json = res_url.json()
        assert url_json["recorded"] is True
        assert "chase-security-verify" in url_json["defanged_url"]


@pytest.mark.asyncio
async def test_batch_activity_sync():
    """Verify single-transaction bulk synchronization of activity queue."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        batch_payload = {
            "email_opens": [
                {
                    "user_email": "batch_user@safeinbox.local",
                    "email_hash": "c1c2c3c4c5c67890123456789012345678901234567890123456789012345678",
                    "sender": "hr@partner-vendor.com",
                    "subject": "Benefits Guide",
                    "risk_score": 10,
                    "risk_level": "SAFE",
                    "threat_vectors": [],
                    "url_count": 0,
                    "attachment_count": 1,
                    "opened_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
                }
            ],
            "url_clicks": [
                {
                    "user_email": "batch_user@safeinbox.local",
                    "url": "https://trusted-vendor.com/docs",
                    "domain": "trusted-vendor.com",
                    "risk_score": 5,
                    "click_context": "sidepanel_scan",
                    "clicked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
                }
            ],
            "attachment_actions": [
                {
                    "user_email": "batch_user@safeinbox.local",
                    "filename": "guide.pdf",
                    "file_extension": "pdf",
                    "file_hash": "d1d2d3d4d5d67890123456789012345678901234567890123456789012345678",
                    "risk_score": 5,
                    "risk_level": "SAFE",
                    "threat_vectors": [],
                    "action_type": "preview",
                    "clicked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
                }
            ]
        }
        res_batch = await client.post("/api/v1/activity/batch", json=batch_payload)
        assert res_batch.status_code in (200, 201)
        batch_json = res_batch.json()
        assert batch_json["success"] is True
        assert batch_json["emails_recorded"] == 1
        assert batch_json["urls_recorded"] == 1
        assert batch_json["attachments_recorded"] == 1
        assert batch_json["total_recorded"] == 3


@pytest.mark.asyncio
async def test_activity_summary_and_idor_protection():
    """Verify aggregated activity summary and IDOR protection on history."""
    await init_db()
    test_user_email = "activity_auditor@safeinbox.local"

    # Ensure test user exists in database
    async with AsyncSessionLocal() as session:
        existing = await session.execute(select(User).where(User.email == test_user_email))
        user = existing.scalar_one_or_none()
        if not user:
            user = User(
                email=test_user_email,
                index_id=generate_user_index_id(test_user_email),
                full_name="Activity Auditor",
                hashed_password="dummy_password_hash_12345",
                is_active=True
            )
            session.add(user)
            await session.commit()

    token = create_access_token({"sub": test_user_email, "email": test_user_email})
    auth_headers = {"Authorization": f"Bearer {token}"}

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Unauthenticated request to /summary is rejected
        res_unauth = await client.get("/api/v1/activity/summary")
        assert res_unauth.status_code == 401

        # 2. Authenticated request to /summary succeeds
        res_sum = await client.get("/api/v1/activity/summary", headers=auth_headers)
        assert res_sum.status_code == 200
        data = res_sum.json()
        assert data["user_email"] == test_user_email
        assert "total_emails_opened" in data
        assert "total_urls_clicked" in data
        assert "total_attachments_interacted" in data
        assert "high_risk_emails_count" in data

        # 3. Authenticated request to /history succeeds and enforces IDOR protection
        res_hist = await client.get("/api/v1/activity/history", headers=auth_headers)
        assert res_hist.status_code == 200
        hist_data = res_hist.json()
        assert hist_data["user_email"] == test_user_email
        assert "results" in hist_data
        assert "email_opens" in hist_data["results"] or "url_clicks" in hist_data["results"] or "attachment_actions" in hist_data["results"]


@pytest.mark.asyncio
async def test_ddos_payload_limit():
    """Verify MaxPayloadSizeMiddleware rejects requests exceeding 1 MB."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        oversized_headers = {
            "Content-Length": "1048577",  # > 1 MB
            "Content-Type": "application/json"
        }
        res = await client.post("/api/v1/activity/email-open", headers=oversized_headers, content=b"")
        assert res.status_code == 413
        assert "Payload too large" in res.json()["detail"]

        # Negative Content-Length rejected with 400
        bad_res = await client.post("/api/v1/activity/email-open", headers={"Content-Length": "-5"}, content=b"")
        assert bad_res.status_code == 400


@pytest.mark.asyncio
async def test_ddos_spoofed_xff_loopback_cannot_bypass():
    """Verify X-Forwarded-For: 127.0.0.1 cannot bypass DDoS rate limiting."""
    from app.middleware.ddos_protection import ddos_limiter

    ddos_limiter.reset()
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {"X-Forwarded-For": "127.0.0.1"}
            for _ in range(30):
                res = await client.post("/api/v1/auth/signin", json={}, headers=headers)
                assert res.status_code != 429
            # 31st request on /api/v1/auth/ MUST trigger 429 even with spoofed 127.0.0.1
            blocked = await client.post("/api/v1/auth/signin", json={}, headers=headers)
            assert blocked.status_code == 429
            assert "Retry-After" in blocked.headers
    finally:
        ddos_limiter.reset()


@pytest.mark.asyncio
async def test_15day_rolling_purge():
    """Verify 30-day retention keeps <=30d records, purges >30d records, and 15-day digest shares only last 15 days."""
    import uuid
    from app.services.digest_service import compile_user_15_day_digest_from_db

    test_email = f"test_ttl_{uuid.uuid4().hex[:8]}@example.com"
    async with AsyncSessionLocal() as session:
        # Insert an expired record (> 30 days ago)
        old_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=35)
        expired_record = EmailOpenLog(
            user_email=test_email,
            email_hash="expired_hash_12345678901234567890123456789012345678901234567890123456",
            opened_at=old_time,
            risk_score=50,
            risk_level="MEDIUM"
        )
        # Insert a 20-day-old record (within 30-day retention, outside 15-day email digest)
        mid_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=20)
        mid_record = EmailOpenLog(
            user_email=test_email,
            email_hash="mid_hash_123456789012345678901234567890123456789012345678901234567890",
            opened_at=mid_time,
            risk_score=40,
            risk_level="MEDIUM"
        )
        # Insert a recent record (< 15 days ago)
        recent_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2)
        recent_record = EmailOpenLog(
            user_email=test_email,
            email_hash="recent_hash_123456789012345678901234567890123456789012345678901234567",
            opened_at=recent_time,
            risk_score=20,
            risk_level="SAFE"
        )
        session.add(expired_record)
        session.add(mid_record)
        session.add(recent_record)
        await session.commit()

        # Run 30-day retention purge
        purged_counts = await purge_expired_15day_history(session, user_email=test_email)
        assert isinstance(purged_counts, dict)
        assert purged_counts["retention_days"] == 30
        assert purged_counts["purged_email_opens"] >= 1

        # Verify >30d was deleted, while both 20d and 2d records remain saved
        res_expired = await session.execute(
            select(EmailOpenLog).where(
                (EmailOpenLog.user_email == test_email) &
                (EmailOpenLog.email_hash == "expired_hash_12345678901234567890123456789012345678901234567890123456")
            )
        )
        assert res_expired.scalars().first() is None

        res_mid = await session.execute(
            select(EmailOpenLog).where(
                (EmailOpenLog.user_email == test_email) &
                (EmailOpenLog.email_hash == "mid_hash_123456789012345678901234567890123456789012345678901234567890")
            )
        )
        assert res_mid.scalars().first() is not None

        res_recent = await session.execute(
            select(EmailOpenLog).where(
                (EmailOpenLog.user_email == test_email) &
                (EmailOpenLog.email_hash == "recent_hash_123456789012345678901234567890123456789012345678901234567")
            )
        )
        assert res_recent.scalars().first() is not None

        # Verify 15-day email digest shares only the last 15 days (2d record included, 20d excluded)
        digest_records, _, _ = await compile_user_15_day_digest_from_db(session, test_email, days=15)
        assert len(digest_records) == 1


@pytest.mark.asyncio
async def test_endpoint_rate_limits_login_signup_logout_and_sensitive_routes():
    """Verify HTTP 429 rate limiting triggers on signup, signin OTP, logout, digest send, and feedback."""
    from app.services.auth_service import auth_limiter

    auth_limiter.reset()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Logout (/api/v1/auth/signout) rate limit: 20/60s -> 21st returns 429
            for _ in range(20):
                res = await client.post("/api/v1/auth/signout")
                assert res.status_code == 200
            res_logout_429 = await client.post("/api/v1/auth/signout")
            assert res_logout_429.status_code == 429
            assert "Retry-After" in res_logout_429.headers

            # 2. Signin OTP verify (/api/v1/auth/signin/verify-otp) per-email rate limit: 5/60s -> 6th returns 429
            for _ in range(5):
                res = await client.post("/api/v1/auth/signin/verify-otp", json={"email": "otp_rl@example.com", "otp": "123456"})
                assert res.status_code in (400, 404)
            res_otp_429 = await client.post("/api/v1/auth/signin/verify-otp", json={"email": "otp_rl@example.com", "otp": "123456"})
            assert res_otp_429.status_code == 429

            # 3. Digest send (/api/v1/digest/send) per-user rate limit: 5/300s -> 6th returns 429
            digest_signup = await client.post("/api/v1/auth/signup", json={
                "email": "digest_rl@example.com",
                "password": "RateLimit#2026!Pass",
                "full_name": "Digest RL"
            })
            assert digest_signup.status_code == 201, digest_signup.text
            digest_headers = {"Authorization": f"Bearer {digest_signup.json()['access_token']}"}
            digest_payload = {
                "user_email": "digest_rl@example.com",
                "period_start": "2026-11-23",
                "period_end": "2026-12-08",
                "records": [],
                "url_clicks": []
            }
            for _ in range(5):
                res = await client.post("/api/v1/digest/send", json=digest_payload, headers=digest_headers)
                assert res.status_code == 200
            res_digest_429 = await client.post("/api/v1/digest/send", json=digest_payload, headers=digest_headers)
            assert res_digest_429.status_code == 429

            # 4. Feedback (/api/v1/feedback) IP rate limit: 30/60s -> 31st returns 429
            from app.models.user import User
            from app.services.auth_service import hash_password
            async with AsyncSessionLocal() as session:
                if not (await session.execute(select(User).where(User.email == "fb_rl@example.com"))).scalar_one_or_none():
                    session.add(User(
                        email="fb_rl@example.com",
                        full_name="Feedback RL",
                        hashed_password=hash_password("FbRateLimit#Pass2026!"),
                        index_id="SAFE-IDX-FBRL0001",
                    ))
                    await session.commit()
            for i in range(30):
                res = await client.post("/api/v1/feedback", json={"target": f"https://example{i}.com", "target_type": "URL", "is_safe": True, "user_email": "fb_rl@example.com"})
                assert res.status_code == 201
            res_fb_429 = await client.post("/api/v1/feedback", json={"target": "https://example-over.com", "target_type": "URL", "is_safe": True, "user_email": "fb_rl@example.com"})
            assert res_fb_429.status_code == 429
    finally:
        auth_limiter.reset()


@pytest.mark.asyncio
async def test_scan_traffic_does_not_trigger_429_on_feedback():
    """Verify 35 /scan/url requests do not starve /api/v1/feedback into HTTP 429."""
    from app.middleware.ddos_protection import ddos_limiter
    from app.models.user import User
    from app.services.auth_service import hash_password, auth_limiter

    ddos_limiter.reset()
    auth_limiter.reset()
    ddos_limiter.enabled = True
    try:
        async with AsyncSessionLocal() as session:
            if not (await session.execute(select(User).where(User.email == "fb_bucket@example.com"))).scalar_one_or_none():
                session.add(User(
                    email="fb_bucket@example.com",
                    full_name="Feedback Bucket",
                    hashed_password=hash_password("FbBucket#Pass2026!"),
                    index_id="SAFE-IDX-FBBUCKET",
                ))
                await session.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            headers = {"X-Forwarded-For": "203.0.113.77"}
            for i in range(35):
                res = await client.post("/api/v1/scan/url", json={"url": f"https://example{i}.com"}, headers=headers)
                assert res.status_code == 200

            fb_res = await client.post(
                "/api/v1/feedback",
                json={"target": "https://example.com", "target_type": "URL", "is_safe": True, "user_email": "fb_bucket@example.com"},
                headers=headers,
            )
            assert fb_res.status_code == 201, fb_res.text
    finally:
        ddos_limiter.reset()
        auth_limiter.reset()

