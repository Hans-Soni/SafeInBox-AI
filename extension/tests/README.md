# 🧪 `extension/tests/` — Frontend Extension Test Suites (131 Tests)

Node.js built-in test runner suites (`npm test`) verifying every extension module, ONNX model, and end-to-end pipeline.

## 📄 Test Suites
| File | Coverage |
| :--- | :--- |
| `activityTracker.test.js` | Email open, URL click, attachment tracking, FIFO bounds, and offline queue resilience. |
| `attachmentAnalyzer.test.js` | Double extensions, RTLO cloaking, zero-width chars, executables, macros, ISOs, and archives. |
| `authSecurity.test.js` | Email/password validation, PBKDF2 hashing, brute-force lockout, OTP UI & controller wiring. |
| `cryptoUtils.test.js` | Zero-knowledge key derivation, AES-GCM round-trip, tamper rejection, and benchmarks. |
| `dmarcAuthSpoofing.test.js` | DMARC/SPF/DKIM parsing, display-name cloaking, cousin domains, and Reply-To mismatch. |
| `emailScan.test.js` | End-to-end Gmail/Outlook/Yahoo scanning, composite risk, and feedback bounds. |
| `emailTextAnalyzer.test.js` | Brand mismatch, urgency cues, header extraction, and canonical sender recognition. |
| `entireSystemEndToEnd.test.js` | Full system integration: auth lifecycle, ONNX artifacts, zero-PII bounds, and UI wiring. |
| `frontendIntegration.test.js` | Webmail click history, general-site opt-in prompt, Welcome page, Terms, and Side Panel. |
| `manipulationRadar.test.js` | Urgency, coercion, authority, financial lure, and credential-harvest scoring. |
| `onnxModelLive.test.js` | Live ONNX Runtime inference benchmarks and multi-chunk email stress tests. |
| `pipelineEndToEnd.test.js` | Shared parser normalization, composite risk math, ReDoS protection, and session purge. |
| `quishingDetection.test.js` | QR candidate filtering, `BarcodeDetector`/`jsQR` decoding, and DOM extraction. |
| `redirectUnroller.test.js` | Shortlink detection, offline parameter unrolling, and circular-redirect protection. |
| `securityDigest.test.js` | 15-day digest HTML generation, `recordBrowserDownload` safety scoring, and senior forwarding transfer. |
| `serviceWorker.test.js` | Caching, TTL, webmail-only handoff enforcement, HTTPS lockdown, and Side Panel behavior. |
| `textMlWorker.test.js` | WordPiece tensor creation, padding masks, and live text worker inference. |
| `textParser.test.js` | HTML cleaning, PII masking, and >1 MB body truncation. |
| `urlParser.test.js` | IDN homographs, private IP canonicalization, SQLi detection, and feature tensor shapes. |
| [`fixtures/`](./fixtures/README.md) | Synthetic email samples (`email-samples.json`). |
