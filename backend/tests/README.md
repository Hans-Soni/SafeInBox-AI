# 🧪 `backend/tests/` — Backend Pytest Suites (109 Tests)

Comprehensive async pytest suites (`pytest backend/tests -v`) verifying every API endpoint, security invariant, and database workflow.

## 📄 Test Files
| File | Coverage |
| :--- | :--- |
| `__init__.py` | Package marker. |
| `conftest.py` | Async DB fixtures and test environment setup. |
| `test_api.py` | Health, privacy policy, 404 page, URL/email scans, feedback, HSTS/HTTPS, and zero-leakage splits. |
| `test_auth.py` | Password hashing, signup duplicate prevention, signin, and Terms consent logging. |
| `test_auth_security.py` | 15+ security attack vectors (brute force, timing attacks, XSS, SQLi, CRLF, race conditions, password similarity/history). |
| `test_otp_ephemeral_lifecycle.py` | Ephemeral OTP purge, resend replacement, and **Google 2-minute OTP accept/expiry rejection**. |
| `test_refresh_token_rotation.py` | 15-day rotating refresh tokens, single-use enforcement, reuse family revocation, and signout. |
| `test_activity_and_ddos.py` | Activity tracking, IDOR protection, DDoS payload/XFF limits, 30-day purge, and endpoint rate limits. |
| `test_digest.py` | 15-day digest preview/send, DB-driven `/dispatch-due`, and **optional `senior_email` forwarding**. |
| `test_attachment_analyzer.py` | Double-extension, RTLO, executables, disk images, macros, and archive detection. |
| `test_dmarc_auth_spoofing.py` | DMARC/SPF/DKIM parsing, display-name traps, cousin domains, and Reply-To mismatch. |
| `test_manipulation_radar.py` | Urgency, coercion, authority, financial lure, and credential-harvest detection. |
| `test_quishing_detection.py` | Benign vs malicious QR code email scan detection. |
| `test_redirect_unroller.py` | Shortlink detection, SSRF private-IP blocking, caching, and API integration. |
| `test_community_intelligence.py` | Tier-1 Canonical Skeleton Hashing consensus. |
| `test_lsh_community_intelligence.py` | Tier-2 MinHash/LSH fuzzy phishing mutation detection. |
| `test_database_sync.py` | URL click & activity synchronization with PostgreSQL/SQLite. |
| `test_entire_system.py` | 10-part full system integration suite. |
| `test_guest_and_idor_protection.py` | Unauthenticated blocking and cross-user IDOR isolation. |
| `test_zk_encryption.py` | Zero-knowledge encrypted click recording and digest dispatch. |
| `test_neon_connection.py` | Live Neon PostgreSQL connectivity verification. |
