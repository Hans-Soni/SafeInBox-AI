# `backend/tests/` — Backend Pytest Suite

Asynchronous `pytest` suite covering API contracts, authentication hardening, database sync, and threat engines.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `__init__.py` | Marks `tests` as a Python package. |
| `conftest.py` | Pytest fixtures providing isolated temporary SQLite async DB sessions and `httpx.AsyncClient` test clients. |
| `test_activity_and_ddos.py` | Tests activity compression/sync, IDOR protection, DDoS proxy-spoof resistance, payload limits, and 15-day purge. |
| `test_api.py` | Tests health probes, `/privacy`, custom HTML/JSON 404s, URL/email scans, feedback, security headers, and HTTPS enforcement. |
| `test_attachment_analyzer.py` | Tests Feature 6 double-extension, RTLO, executable, macro, and password-archive detection. |
| `test_auth.py` | Tests user signup, duplicate prevention, signin, and Terms consent tracking. |
| `test_auth_security.py` | Tests 15 enterprise auth attack vectors (brute-force, dictionary, timing, XSS, SQLi, CRLF, race conditions, OTP, password history). |
| `test_community_intelligence.py` | Tests Tier 1 canonical skeleton hashing and Zero-PII community consensus. |
| `test_database_sync.py` | Tests isolated schema creation and database sync for digest logs and URL clicks. |
| `test_digest.py` | Tests 15-day digest HTML generation, DB-driven compilation, and schedule endpoints. |
| `test_dmarc_auth_spoofing.py` | Tests Feature 3 DMARC/SPF/DKIM, display-name cloaking, lookalike domains, and Reply-To mismatch. |
| `test_entire_system.py` | End-to-end 10-stage backend system test suite. |
| `test_guest_and_idor_protection.py` | Tests unauthenticated guest blocking and cross-user IDOR isolation. |
| `test_lsh_community_intelligence.py` | Tests Tier 2 MinHash/LSH shingling, band bucketing, and fuzzy phishing mutation detection. |
| `test_manipulation_radar.py` | Tests Feature 4 manipulation radar categories across email payloads. |
| `test_neon_connection.py` | Verifies live/configured Neon PostgreSQL connectivity and schema readiness. |
| `test_otp_ephemeral_lifecycle.py` | Tests ephemeral OTP creation, verification, and immediate DB purge. |
| `test_quishing_detection.py` | Tests Feature 2 QR-code quishing detection in email scan API. |
| `test_redirect_unroller.py` | Tests Feature 5 shortlink detection, SSRF blocking, offline parameter unrolling, and cache hits. |
| `test_refresh_token_rotation.py` | Tests single-use refresh token rotation, reuse detection, and signout revocation. |
| `test_zk_encryption.py` | Tests Zero-Knowledge AES-256-GCM encrypted click recording and digest dispatch. |
