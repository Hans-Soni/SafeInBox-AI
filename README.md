# SafeInbox AI — Intelligent Email Protection & Threat Detection

## Overview

**SafeInbox AI** is a privacy-first **Manifest V3 browser extension** (Google Chrome, Microsoft Edge, Brave) with an optional **FastAPI + PostgreSQL cloud backend**. It detects phishing emails, spoofed senders, malicious links, redirect traps, risky attachments, and QR-code ("quishing") scams in real time.

- **100% Autonomous Local Protection:** Core threat detection runs offline in the browser using deterministic security heuristics and locally bundled **ONNX Runtime Web** models (`url-threat.onnx` and `email-threat.onnx`). No backend, API key, or account is required.
- **Scoped Webmail Security:** Inspects only the active email body on Gmail (`mail.google.com`), Outlook (`outlook.live.com`, `outlook.office.com`), and Yahoo (`mail.yahoo.com`), rendering three synchronized banners (URLs & Redirects, Spoofing & Manipulation Radar, Attachments & QR Codes).
- **Optional Zero-Knowledge Cloud Backend:** Adds AES-256-GCM client-encrypted activity sync, automated 15-day email security digests, 15-day rolling data purge, ephemeral 6-digit OTP verification, and Zero-PII community LSH threat consensus.

---

## Complete Folder & File Guide

### 1. Browser Extension (`extension/`)

- **`extension/`** ([README](extension/README.md)) — Root Manifest V3 package.
  - `manifest.json`: Extension permissions, CSP, service worker, content scripts, and Side Panel config.
  - `sidepanel.html`: Native Side Panel UI (Summary, URL Scanner, Context, Attachments, Click History, 15-Day Digest).
  - `welcome.html`: Onboarding tour, live threat simulator, and Sign In/Sign Up modal.
  - `terms.html`: Terms & Conditions and privacy consent page.
  - `offscreen.html`: Offscreen document hosting local ONNX Web Workers.
- **`extension/icons/`** ([README](extension/icons/README.md)) — Brand and toolbar icons.
  - `icon16.png`, `icon48.png`, `icon128.png`: Extension manifest and modal icons.
  - `safeinbox_ai_icon.svg`, `safeinbox_ai_logo.svg`: Scalable vector brand artwork.
- **`extension/models/`** ([README](extension/models/README.md)) — Bundled local ML artifacts.
  - `url-threat.onnx`: Calibrated Inception Character CNN for URL phishing detection.
  - `email-threat.onnx` & `email-vocab.json`: Calibrated Multi-Scale n-gram CNN and vocabulary for email text scoring.
- **`extension/vendor/`** ([README](extension/vendor/README.md)) — Offline third-party libraries (no CDN calls).
  - `ort*.js`, `ort*.mjs`, `ort*.wasm`: ONNX Runtime Web JS and WebAssembly execution backends.
  - `jsQR.js`: Pure-JS QR code decoder fallback when `BarcodeDetector` is unavailable.
- **`extension/src/`** ([README](extension/src/README.md)) — Modular extension source code:
  - **`extension/src/background/`** ([README](extension/src/background/README.md)): `serviceWorker.js` — routes scans, caches SHA-256 results, orchestrates offscreen ML, manages context menus/alarms, and handles HTTPS cloud sync.
  - **`extension/src/content/`** ([README](extension/src/content/README.md)): `contentScript.js` & `webmailScanner.css` (webmail email inspection + 3 in-page banners), `urlLinkScanner.js` (Shadow DOM link scanner on general sites).
  - **`extension/src/email/`** ([README](extension/src/email/README.md)): `emailTextAnalyzer.js` (DMARC/SPF/DKIM spoofing, lookalikes, manipulation radar), `urlCandidateExtractor.js` (extracts/deduplicates email links and domains).
  - **`extension/src/ml/`** ([README](extension/src/ml/README.md)): `textMlWorker.js` (email ONNX worker), `textWorkerHost.js` (offscreen worker bridge).
  - **`extension/src/ml/workers/`** ([README](extension/src/ml/workers/README.md)): `urlInferenceWorker.js` (dedicated URL ONNX inference worker).
  - **`extension/src/ui/`** ([README](extension/src/ui/README.md)): `sidepanelController.js` / `sidepanel.css`, `welcomeController.js` / `welcome.css`, `termsController.js` / `terms.css` (UI state, auth/OTP, digest controls, simulator).
  - **`extension/src/url/`** ([README](extension/src/url/README.md)): `urlThreatParser.js` (offline URL lexical/structural parser, homograph/IP/redirect/SQLi checks, and ML tensor builder).
  - **`extension/src/utils/`** ([README](extension/src/utils/README.md)): `attachmentAnalyzer.js` (double-extension & RTLO traps), `quishingDetector.js` (QR decoding), `redirectUnroller.js` (offline redirect unrolling), `cryptoUtils.js` (PBKDF2 + AES-256-GCM), `textParser.js` (HTML cleaning & WordPiece), `activityTracker.js` (15-day FIFO logger).
- **`extension/tests/`** ([README](extension/tests/README.md)) — 19 Node.js test suites (`npm test`, 130 tests) covering parsers, ONNX inference, crypto, spoofing, attachments, QR, redirects, service worker, and UI wiring.
  - **`extension/tests/fixtures/`** ([README](extension/tests/fixtures/README.md)): `email-samples.json` — synthetic benign/phishing email fixtures.

---

### 2. Cloud Intelligence Backend (`backend/`)

- **`backend/`** ([README](backend/README.md)) — Optional FastAPI backend for Cloud Run & Neon PostgreSQL (with SQLite local fallback).
  - `Dockerfile` & `.dockerignore`: Unprivileged non-root container build on port `8080`.
  - `requirements.txt`, `alembic.ini`, `pytest.ini`: Python dependencies, migration config, and async test config.
- **`backend/alembic/`** ([README](backend/alembic/README.md)) — Database migration runner (`env.py`, `script.py.mako`).
  - **`backend/alembic/versions/`** ([README](backend/alembic/versions/README.md)): 14 ordered schema migrations (`08982a7c0969` to `m3h4i5j6k7l8`) for threat IOCs, users, Terms consents, OTPs, refresh tokens, ZK encryption, LSH signatures, and digest schedules.
- **`backend/app/`** ([README](backend/app/README.md)) — FastAPI core (`main.py` entrypoint/lifespan/404s, `config.py` settings, `database.py` async engine):
  - **`backend/app/middleware/`** ([README](backend/app/middleware/README.md)): `ddos_protection.py` — IP rate limiting, payload caps, HTTPS/HSTS, and CSP headers.
  - **`backend/app/models/`** ([README](backend/app/models/README.md)): `user.py`, `threat.py`, `activity.py`, `digest.py` — SQLAlchemy 2.0 ORM tables.
  - **`backend/app/routers/`** ([README](backend/app/routers/README.md)): `auth.py`, `url.py`, `email.py`, `feedback.py`, `activity.py`, `digest.py`, `health.py` — REST API endpoints, `/health`, and `/privacy`.
  - **`backend/app/schemas/`** ([README](backend/app/schemas/README.md)): `auth.py`, `url_scan.py`, `email_scan.py`, `feedback.py`, `activity.py`, `digest.py`, `community.py` — Pydantic v2 validation contracts.
  - **`backend/app/services/`** ([README](backend/app/services/README.md)): `url_analyzer.py`, `email_analyzer.py`, `attachment_analyzer.py`, `redirect_unroller.py`, `auth_service.py`, `otp_service.py`, `activity_service.py`, `digest_service.py`, `canonical_skeleton.py`, `lsh_engine.py`, `community_service.py`, `dataset_manager.py`, `log_security.py` — core security & business logic.
- **`backend/tests/`** ([README](backend/tests/README.md)) — 19 async `pytest` suites (105 tests) verifying APIs, auth attack vectors, IDOR, DDoS, ZK crypto, LSH consensus, and Neon connectivity.

---

### 3. Documentation, Tooling & CI/CD

- **`docs/`** ([README](docs/README.md)) — Architecture docs (`url-threat-engine.md`, `email-text-engine.md`, `extension-guide.md`) and GitHub Pages static site (`index.html`, `privacy.html`, `404.html`).
- **`tools/`** ([README](tools/README.md)) — Build & developer CLI scripts: `package-extension.js` (builds store `.zip`), `sync-onnx-runtime.js` (updates `vendor/`), `generate-store-assets.py` (store images), `check-email-demo.js` (fixture check), `ml_common.py` (shared training utils).
  - **`tools/ml_text/`** ([README](tools/ml_text/README.md)): Dataset builder, vocab generator, PyTorch CNN training, and ONNX export for `email-threat.onnx`.
  - **`tools/ml_url/`** ([README](tools/ml_url/README.md)): Dataset builder, feature extractor, PyTorch CNN training, evaluation, and ONNX export for `url-threat.onnx`.
- **`.github/`** ([README](.github/README.md)) & **`.github/workflows/`** ([README](.github/workflows/README.md)) — `ci.yml` (automated frontend/backend tests) and `deploy-cloud-run.yml` (Cloud Run Docker deployment).

---

## Root-Level Files

| File | Use |
| --- | --- |
| `README.md` | Master project overview and folder/file guide (this file). |
| `PRIVACY_POLICY.md` | Public Privacy Policy for Chrome Web Store and Microsoft Edge Add-ons. |
| `PROJECT_CONTEXT.md` | Current system state and dated engineering change log. |
| `AGENTS.md` | Workspace rules preserving extension autonomy and documentation integrity. |
| `package.json` / `package-lock.json` | Node.js scripts (`test`, `package:extension`, `sync:onnx-runtime`, `check:email-demo`) and dependencies. |
| `docker-compose.yml` | Local Docker stack running FastAPI + PostgreSQL 16. |
| `start_backend.bat` | Windows shortcut to start the local backend server. |
| `architecture_diagram.html` | Interactive architecture diagram of SafeInbox AI. |
| `neon.ts` | Neon project configuration helper. |
| `skills-lock.json` | Workspace skill lockfile. |
| `.gitignore` | Excludes `.venv/`, `node_modules/`, `dist/`, `.env`, and temporary local DBs. |

---

## Quick Start

1. **Load Extension:** Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, click **Load unpacked**, and select [`extension/`](extension/).
2. **Run Tests & Build Store Zip:**
   ```powershell
   npm install
   npm test
   .\.venv\Scripts\python.exe -m pytest backend/tests -v
   npm run package:extension
   ```
3. **Run Optional Backend:** `docker compose up --build` (or `uvicorn app.main:app --port 8080` inside `backend/`).

---

## Developer & Contact

- **Developer:** **Hans Soni** — [https://hans-soni.github.io/](https://hans-soni.github.io/)
- **Contact:** `safeinboxai@gmail.com`
- **Privacy Policy:** [`PRIVACY_POLICY.md`](PRIVACY_POLICY.md) · [`docs/privacy.html`](docs/privacy.html)
