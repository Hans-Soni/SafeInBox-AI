# `extension/tests/` — Frontend & Extension Test Suites

Node.js native test runner suites (`npm test` -> `node --test extension/tests/*.test.js`).

## Files & Subfolders

| File / Subfolder | Purpose |
| --- | --- |
| `activityTracker.test.js` | Tests activity logging queue serialization, defanging, storage bounds, and fail-safe resilience. |
| `attachmentAnalyzer.test.js` | Tests Feature 6 double-extension traps, RTLO cloaking, executables, macros, and password archives. |
| `authSecurity.test.js` | Tests email/password validation, PBKDF2 hashing, brute-force lockout, duplicate signup prevention, and OTP UI wiring. |
| `cryptoUtils.test.js` | Tests Zero-Knowledge AES-256-GCM key derivation, round-trip encryption, IV uniqueness, and tamper rejection. |
| `dmarcAuthSpoofing.test.js` | Tests Feature 3 DMARC/SPF/DKIM parsing, display-name cloaking, lookalike domains, and Reply-To mismatch. |
| `emailScan.test.js` | Tests email composite risk calculation, link extraction, and heuristic/sender verification. |
| `emailTextAnalyzer.test.js` | Tests email text analysis rules and brand/impersonation detection. |
| `entireSystemEndToEnd.test.js` | End-to-end verification of auth flows, ONNX artifacts, zero-PII storage rules, 15-day digest, and UI wiring. |
| `frontendIntegration.test.js` | Tests Side Panel, Webmail banners, general link scanner, Welcome page, and Terms integration. |
| `manipulationRadar.test.js` | Tests Feature 4 manipulation radar categories (urgency, authority, financial, credentials). |
| `onnxModelLive.test.js` | Verifies bundled ONNX models and vocabulary artifacts execute live inference cleanly. |
| `pipelineEndToEnd.test.js` | Tests service worker caching, eviction, ReDoS/XSS guards, and zero-leak tab cleanup. |
| `quishingDetection.test.js` | Tests Feature 2 QR candidate filtering, `BarcodeDetector`, and `jsQR` decoding. |
| `redirectUnroller.test.js` | Tests Feature 5 shortlink detection, offline parameter unrolling, and loop protection. |
| `securityDigest.test.js` | Tests 15-day digest HTML generation, content script capture, and mail click history. |
| `serviceWorker.test.js` | Tests service worker URL/email relay, SHA-256 caching, HTTPS enforcement, and payload guards. |
| `textMlWorker.test.js` | Tests `textMlWorker.js` WordPiece tensor creation and ONNX inference integration. |
| `textParser.test.js` | Tests HTML stripping, masking, heuristic cues, and WordPiece tokenization. |
| `urlParser.test.js` | Tests `urlThreatParser.js` homographs, private IPs, redirects, SQLi, and feature tensors. |
| `fixtures/` | Synthetic email test samples used by test suites and demo checks. |
