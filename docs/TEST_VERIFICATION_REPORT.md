# SafeInbox AI — Automated Test & Verification Report

**Project:** SafeInbox AI — Intelligent Email Protection & Threat Detection  
**Extension Version:** `1.0.1` (`extension/manifest.json`)  
**Workspace Package:** `safeinbox-url-threat-engine@1.1.0` (`package.json`)  
**Verification Date:** December 5, 2026  
**Developer:** Hans Soni (`https://hans-soni.github.io/`, `safeinboxai@gmail.com`)  
**Test Environments:**
- **Frontend / Extension:** Node.js native test runner (`node --test extension/tests/*.test.js`) on Windows
- **Backend / API / DB:** Python `3.12.10`, `pytest 9.2.0` (`anyio 4.15.1`, `pytest-asyncio 1.4.1`, `asyncio mode=AUTO`)

---

## 1. Executive Summary

| Verification Suite | Command | Total Cases | Passed | Failed | Skipped | Duration | Status |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| **Extension Unit & Integration Suite** (19 files) | `npm test` | 130 | 130 | 0 | 0 | 21.17 s | **PASS** |
| **Backend API, Auth & DB Suite** (19 files) | `pytest backend/tests -v` | 105 | 105 | 0 | 0 | 23.30 s | **PASS** |
| **Synthetic Email Demo Smoke Check** | `npm run check:email-demo` | 2 | 2 | 0 | 0 | < 1 s | **PASS** |
| **Combined Automated Total** | — | **235** | **235** | **0** | **0** | **44.47 s** | **100% PASS** |

Additional verified checks:
- **Production Dependency Audit (`npm audit --omit=dev`):** `0` known vulnerabilities.
- **Store Package Build (`npm run package:extension`):** `dist/safeinbox-ai-extension-v1.0.1.zip` (`20.92 MB` / `21,938,543` bytes), passing Chrome Web Store / Brave (128 MB) and Microsoft Edge Add-ons (50 MB) limits.

---

## 2. Test Methodology & Isolation

1. **Client-Side Autonomy & Worker Verification:** Extension tests run directly against the production JavaScript modules (`urlThreatParser.js`, `emailTextAnalyzer.js`, `textParser.js`, `attachmentAnalyzer.js`, `quishingDetector.js`, `redirectUnroller.js`, `cryptoUtils.js`, `activityTracker.js`, `serviceWorker.js`, and `textMlWorker.js`) using isolated in-memory `chrome.storage` mocks and bundled ONNX Runtime Web artifacts.
2. **Backend Database & Network Isolation:** Backend `pytest` suites use isolated temporary async SQLite databases (`backend/tests/conftest.py`) and `httpx.AsyncClient` ASGI transport for deterministic execution, while `test_neon_connection.py` verifies live Neon Lakebase PostgreSQL connectivity.
3. **Zero-Leakage Dataset & Privacy Verification:** Automated assertions verify strict separation between URL and email storage partitions, deterministic train/validation/test dataset splitting with zero overlap (`assert_zero_leakage`), and Zero-PII storage rules (no raw email bodies or credentials persisted in threat/audit tables).

---

## 3. Client-Side Browser Extension Test Results (`npm test`)

**Runner:** `node --test extension/tests/*.test.js`  
**Result:** **130 passed, 0 failed, 0 skipped** in **21,171.13 ms** (21.17 s) across **19 test files**.

### 3.1 Suite Coverage Breakdown

| Test File | Domain Covered | Key Verified Behaviors |
| --- | --- | --- |
| `urlParser.test.js` | Deterministic URL Threat Engine | Clean HTTPS baseline, mixed-script IDN homographs, brand-like spellings, high-entropy/DGA domains, external redirect params, canonicalized private/local IPs, encoded injections, SQLi, inline URL credentials, `float32 [1,32]` + `int32 [1,128]` tensor generation, non-HTTP scheme rejection. |
| `emailTextAnalyzer.test.js` | Email Heuristic & Brand Engine | Claimed-brand mismatch, urgency/credential cues, canonical sender domain recognition, pasted header/URL extraction. |
| `emailScan.test.js` | Composite Email Risk Pipeline | Hyperlink/raw/www/bare-domain extraction & deduplication, malformed scheme filtering, arithmetic mean composite scoring without masking peak URL risk, local bounded feedback storage, fingerprint change on email switch. |
| `textParser.test.js` | Text Normalization & WordPiece | HTML stripping and link/IP/amount masking, sender impersonation/urgency/financial/credential cues, fixed-size WordPiece tensor generation, special token (`[PAD]`, `[UNK]`, `[CLS]`, `[SEP]`) enforcement, chunking of long messages. |
| `textMlWorker.test.js` | Local Email ONNX Worker | Off-thread ONNX inference with WordPiece tensors and combined risk fusion. |
| `onnxModelLive.test.js` | Bundled ONNX Artifact Integrity | Live execution and structural validation of `url-threat.onnx`, `email-threat.onnx`, and `email-vocab.json`. |
| `dmarcAuthSpoofing.test.js` | Feature 3: Sender Spoofing | DMARC/SPF/DKIM header parsing, DMARC failure escalation, display-name cloaking, brand cousin/typosquatting domains, executive impersonation on freemail, Reply-To divergence. |
| `manipulationRadar.test.js` | Feature 4: Manipulation Radar | Urgency/coercion, authority intimidation, financial lure, credential harvest, and benign baseline classification. |
| `quishingDetection.test.js` | Feature 2: Quishing Defense | Aspect-ratio/dimension QR candidate filtering, URL vs text normalization, blank/corrupt pixel resilience, native `BarcodeDetector` & `jsQR` fallback decoding, container DOM extraction. |
| `redirectUnroller.test.js` | Feature 5: Redirect Unroller | Shortlink domain recognition, offline parameter redirect extraction, multi-hop unrolling, circular redirect protection, benign URL pass-through. |
| `attachmentAnalyzer.test.js` | Feature 6: Attachment Security | Double-extension traps (`.pdf.exe`), direct executables/scripts, RTLO Unicode (`\u202E`) cloaking & defanging, zero-width space tampering, disk images/macros, password-protected archives, body mention fallback. |
| `authSecurity.test.js` | Enterprise Auth Hardening | Password toggle/complexity UI, malformed/injection email rejection, weak/dictionary password blocking, 5-failure client lockout, PBKDF2 high-entropy hashing with unique salts, duplicate signup prevention, OTP UI & countdown wiring. |
| `cryptoUtils.test.js` | Zero-Knowledge Encryption | AES-256-GCM key derivation & session caching, authenticated round-trip encryption/decryption, non-repeating IV uniqueness, tamper/tag rejection, wrong-key rejection, sub-0.1 ms benchmark. |
| `activityTracker.test.js` | Activity Logging & Bounds | Email open queue serialization, URL click defanging, attachment action logging, 200-item FIFO storage bound, fail-safe storage error handling. |
| `securityDigest.test.js` | 15-Day Security Digest | Side panel digest UI/modal wiring, sender/receiver/time-slab/ML-score capture, HTML report generation, mail click history unwrapping. |
| `serviceWorker.test.js` | MV3 Service Worker | URL/email relay, SHA-256 result caching, parser error non-caching, ephemeral session handoff, non-webmail rejection, Side Panel action wiring, HTTPS-only cloud enforcement. |
| `pipelineEndToEnd.test.js` | Pipeline Security & Lifecycle | Cache eviction/TTL/concurrency, ReDoS-safe SQLi regex, `escapeHtml` edge types, tab-close/navigation zero-leak purge, `javascript:` context-menu rejection, >1 MB body truncation, webmail-only click tracking. |
| `frontendIntegration.test.js` | UI & Page Integration | Side Panel auth modal, Mail URL Click History, general web link scanner prompt, Welcome tour & Threat Simulator, Terms consent logging. |
| `entireSystemEndToEnd.test.js` | Full System Verification | Sign-Up/Sign-In/Sign-Out lifecycle, UI button/tab wiring, bundled ONNX artifacts, zero-PII storage rules, 15-day digest correlation, offline queue resilience, cross-view auth sync, CIA UI polish. |

---

## 4. Synthetic Email Demo Smoke Check (`npm run check:email-demo`)

**Command:** `node tools/check-email-demo.js`  
**Result:** **PASS** (2/2 synthetic fixtures matched expected risk classifications and threat vectors).

```text
synthetic-paypal-impersonation: CRITICAL (100/100); vectors matched.
synthetic-benign-project-update: LOW (0/100); vectors matched.
```

---

## 5. Backend API, Database & Security Test Results (`pytest backend/tests -v`)

**Runner:** `.\.venv\Scripts\python.exe -m pytest backend/tests -v`  
**Result:** **105 passed, 0 failed, 0 skipped** in **23.30 s** across **19 test files**.

| Test File | Count | Scope & Verified Security Properties | Result |
| --- | ---: | --- | --- |
| `test_activity_and_ddos.py` | 7 | Activity compression/integrity, email open & attachment tracking, batch sync, activity summary IDOR protection, DDoS payload size limits, spoofed `X-Forwarded-For: 127.0.0.1` bypass defense, 15-day rolling purge. | **7 PASSED** |
| `test_api.py` | 12 | `/health` & `/api/v1/health`, `/privacy` & `/privacy-policy`, HTML/JSON 404 handling, URL/email scans & caching, injection blocking, feedback ingestion, URL/text storage separation, zero-leakage splits, security headers, HTTPS enforcement. | **12 PASSED** |
| `test_attachment_analyzer.py` | 7 | Double-extension traps, RTLO Unicode cloaking, executables/scripts, disk images & macros, password-protected archives, email scan API integration. | **7 PASSED** |
| `test_auth.py` | 5 | Scrypt password hashing, user signup & duplicate prevention, validation errors, signin flow, Terms & Conditions consent logging. | **5 PASSED** |
| `test_auth_security.py` | 15 | 15 enterprise attack vectors: brute-force/credential stuffing, password policy/dictionary attacks, user enumeration timing mitigation, stored XSS sanitization, email injection payloads, JWT `jti` revocation & `alg:none` confusion, password similarity/history reuse, PostgreSQL injection, CRLF log injection, concurrent signup race condition, zero-secret logging, log-flooding DoS, OTP lifecycle, unique `user_index_id` integrity. | **15 PASSED** |
| `test_community_intelligence.py` | 5 | Tier 1 canonical text skeleton mutation resilience, canonical URL normalization, community feedback & scan intelligence flows, in-memory cache sync. | **5 PASSED** |
| `test_database_sync.py` | 6 | Isolated SQLite schema sync for users/terms, threat URLs, scan audit logs, feedback records, security digest logs, and URL clicks. | **6 PASSED** |
| `test_digest.py` | 3 | 15-day digest HTML generation, send/preview endpoints, DB-driven compilation & `UserDigestSchedule` updates. | **3 PASSED** |
| `test_dmarc_auth_spoofing.py` | 7 | DMARC/SPF/DKIM pass parsing, DMARC failure detection, display-name cloaking, cousin/typosquatting domains, freemail role impersonation, Reply-To mismatch, API response fields. | **7 PASSED** |
| `test_entire_system.py` | 10 | 10-stage end-to-end backend system verification (signup/terms, signin/JWT/rate-limit, signout revocation, URL & email models, zero-PII feedback, 15-day digest, click/action sync, OTP, unique index ID). | **10 PASSED** |
| `test_guest_and_idor_protection.py` | 2 | Unauthenticated guest blocking across all protected endpoints; cross-user IDOR isolation (`alice` vs `bob`). | **2 PASSED** |
| `test_lsh_community_intelligence.py` | 4 | Tier 2 MinHash shingling, Jaccard similarity properties, fuzzy mutation detection bypassing Tier 1, end-to-end LSH scan flow. | **4 PASSED** |
| `test_manipulation_radar.py` | 6 | Urgency/coercion, authority intimidation, financial lure, credential harvest, benign baseline, API radar payload. | **6 PASSED** |
| `test_neon_connection.py` | 1 | Live/configured Neon Lakebase PostgreSQL connection verification. | **1 PASSED** |
| `test_otp_ephemeral_lifecycle.py` | 1 | Ephemeral 6-digit OTP creation, verification, and immediate database deletion. | **1 PASSED** |
| `test_quishing_detection.py` | 2 | Benign vs malicious QR-code quishing detection via email scan API. | **2 PASSED** |
| `test_redirect_unroller.py` | 7 | Shortener detection, SSRF private/loopback IP blocking, parameter redirect extraction, offline multi-hop unrolling, LRU cache hit, URL & email API integration. | **7 PASSED** |
| `test_refresh_token_rotation.py` | 4 | Signup/signin refresh token issuance, single-use rotation, reuse-detection family revocation, signout revocation. | **4 PASSED** |
| `test_zk_encryption.py` | 2 | Zero-Knowledge AES-256-GCM encrypted URL click recording/retrieval and encrypted digest dispatch/history. | **2 PASSED** |

---

## 6. Reproducibility

To independently reproduce every result in this report from the repository root:

```powershell
# 1. Install Node.js dependencies and run all 130 extension tests
npm install
npm test

# 2. Run synthetic email smoke check
npm run check:email-demo

# 3. Run all 105 backend tests
.\.venv\Scripts\python.exe -m pytest backend/tests -v

# 4. Audit production npm dependencies and build store archive
npm audit --omit=dev
npm run package:extension
```
