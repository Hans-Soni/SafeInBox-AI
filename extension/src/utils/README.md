# 🧰 `extension/src/utils/` — Security Utilities, Crypto & Activity Tracking

Shared pure-JavaScript security analyzers and zero-knowledge privacy utilities used by both the Service Worker and Content Scripts.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `attachmentAnalyzer.js` | **Feature 6**: Detects double extensions (`.pdf.exe`), RTLO (`\u202E`) Unicode cloaking, zero-width space tampering, executables/scripts, ISOs, macro Office files, and password-protected archives. |
| `quishingDetector.js` | **Feature 2**: Filters candidate inline QR images in emails and decodes payloads locally using `BarcodeDetector` or `jsQR`. |
| `redirectUnroller.js` | **Feature 5**: Recognizes shortlink domains (`bit.ly`, `t.co`, `tinyurl.com`) and unrolls multi-hop open redirect parameters offline with circular-loop protection. |
| `textParser.js` | Sanitizes HTML, masks PII/links/IPs/money amounts, truncates >1 MB bodies safely, and extracts email headers. |
| `cryptoUtils.js` | **Zero-Knowledge Client-Side Crypto**: Derives AES-GCM keys via PBKDF2/HKDF and encrypts audit payloads & 15-day digests before optional cloud upload. |
| `activityTracker.js` | Tracks email opens, URL clicks, and attachment actions (with `safety_score` & `timestamp`), defangs values, retains 30-day local history, and queues offline events for batch sync. |
