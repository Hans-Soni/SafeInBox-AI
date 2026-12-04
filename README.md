# SafeInbox AI — Intelligent Email Protection & Threat Detection

## Project Overview

**SafeInbox AI** is a privacy-first **Manifest V3 browser extension** (for Google Chrome, Microsoft Edge, and Brave) paired with an optional **FastAPI + PostgreSQL cloud intelligence backend**. It protects users from phishing emails, malicious links, spoofed senders, dangerous attachments, and QR-code ("quishing") scams in real time.

- **100% Autonomous Local Protection:** All core threat detection runs directly inside the browser using deterministic security heuristics and locally bundled **ONNX Runtime Web** neural networks (`url-threat.onnx` and `email-threat.onnx`). No account, backend server, or external API call is required.
- **Scoped Webmail Security:** In Gmail (`mail.google.com`), Outlook (`outlook.live.com`, `outlook.office.com`), and Yahoo (`mail.yahoo.com`), SafeInbox AI scans only the opened email body and renders three synchronized in-page security banners (URLs & Redirects, Email Content & Spoofing/Manipulation, and Attachments & QR Codes).
- **Optional Zero-Knowledge Cloud Backend:** When connected, the FastAPI backend provides Zero-Knowledge AES-256-GCM encrypted activity logging, 15-day rolling retention & automated email security digests, ephemeral 6-digit OTP verification, and Zero-PII community threat consensus.

---

## Folder-by-Folder Explanation

### 1. Browser Extension (`extension/`)

- **`extension/`** ([README](extension/README.md))  
  Root of the installable Manifest V3 browser extension. Holds `manifest.json` (permissions, CSP, service worker, content scripts, Side Panel), UI HTML pages (`sidepanel.html`, `welcome.html`, `terms.html`, `offscreen.html`), and all runtime assets.
- **`extension/icons/`** ([README](extension/icons/README.md))  
  Contains the extension's raster PNG icons (`16px`, `48px`, `128px`) declared in `manifest.json` and vector SVG brand marks (`safeinbox_ai_icon.svg`, `safeinbox_ai_logo.svg`) used across the UI.
- **`extension/models/`** ([README](extension/models/README.md))  
  Stores the locally bundled ONNX neural network models (`url-threat.onnx` for URL phishing detection and `email-threat.onnx` for email text classification) plus `email-vocab.json` for tokenization.
- **`extension/vendor/`** ([README](extension/vendor/README.md))  
  Contains vendored third-party runtime libraries required for offline MV3 execution without remote CDNs: `onnxruntime-web` JavaScript/WebAssembly binaries and `jsQR.js` for QR code decoding.
- **`extension/src/`** ([README](extension/src/README.md))  
  Parent folder for all extension JavaScript and CSS source modules, organized by responsibility into the subfolders below:
  - **`extension/src/background/`** ([README](extension/src/background/README.md)) — Houses `serviceWorker.js`, the MV3 background controller managing SHA-256 scan caching, offscreen ONNX worker orchestration, right-click context menus, 15-day alarms, ephemeral webmail session handoffs, and HTTPS-enforced optional cloud sync.
  - **`extension/src/content/`** ([README](extension/src/content/README.md)) — Contains `contentScript.js` and `webmailScanner.css` (which inspect opened webmail messages and inject the 3 security banners) plus `urlLinkScanner.js` (Shadow DOM link inspection on general web pages).
  - **`extension/src/email/`** ([README](extension/src/email/README.md)) — Houses `emailTextAnalyzer.js` (DMARC/SPF/DKIM spoofing, lookalike domains, Reply-To mismatch, and manipulation radar) and `urlCandidateExtractor.js` (normalizes and deduplicates links and bare domains from emails).
  - **`extension/src/ml/`** ([README](extension/src/ml/README.md)) — Contains `textMlWorker.js` (local email ONNX inference worker) and `textWorkerHost.js` (offscreen host bridge coordinating worker requests).
  - **`extension/src/ml/workers/`** ([README](extension/src/ml/workers/README.md)) — Dedicated home for `urlInferenceWorker.js`, which runs calibrated local ONNX inference on URL feature and character-ID tensors.
  - **`extension/src/ui/`** ([README](extension/src/ui/README.md)) — Holds the JavaScript controllers and CSS stylesheets for `sidepanel.html`, `welcome.html`, and `terms.html` (risk gauges, scan tabs, live threat simulator, click history, 15-day digest controls, and PBKDF2/OTP auth modals).
  - **`extension/src/url/`** ([README](extension/src/url/README.md)) — Houses `urlThreatParser.js`, the deterministic offline URL analyzer that detects IDN homographs, typosquatting, high-entropy domains, private/alternate IPs, open redirects, SQLi/traversal markers, and builds 32-dim + 128-char model tensors.
  - **`extension/src/utils/`** ([README](extension/src/utils/README.md)) — Shared client-side utilities: `attachmentAnalyzer.js` (double-extension & RTLO traps), `quishingDetector.js` (QR scanning), `redirectUnroller.js` (offline shortlink/redirect unrolling), `cryptoUtils.js` (PBKDF2 + AES-256-GCM), `textParser.js` (HTML normalization & WordPiece), and `activityTracker.js` (15-day FIFO activity logger).
- **`extension/tests/`** ([README](extension/tests/README.md))  
  Contains 19 Node.js test suites (`npm test`, 130 tests) verifying URL/email parsing, ONNX inference, crypto, spoofing, attachment traps, quishing, redirect unrolling, service worker caching, and UI wiring.
  - **`extension/tests/fixtures/`** ([README](extension/tests/fixtures/README.md)) — Holds synthetic email samples (`email-samples.json`) used by automated tests and demo smoke checks.

---

### 2. Cloud Intelligence Backend (`backend/`)

- **`backend/`** ([README](backend/README.md))  
  Root of the optional asynchronous Python/FastAPI backend targeting **Google Cloud Run** and **Neon Lakebase PostgreSQL** (with automatic zero-config SQLite fallback for local development). Contains `Dockerfile`, `.dockerignore`, `requirements.txt`, `alembic.ini`, and `pytest.ini`.
- **`backend/alembic/`** ([README](backend/alembic/README.md))  
  Alembic database migration environment (`env.py`, `script.py.mako`) used to evolve PostgreSQL and SQLite schemas cleanly.
  - **`backend/alembic/versions/`** ([README](backend/alembic/versions/README.md)) — Ordered migration revisions (`08982a7c0969` through `m3h4i5j6k7l8`) covering threat tables, users, Terms consents, OTPs, rotating refresh tokens, Zero-Knowledge columns, Tier 1/Tier 2 LSH community tables, and 15-day digest schedules.
- **`backend/app/`** ([README](backend/app/README.md))  
  Core FastAPI application package containing `main.py` (app entrypoint, lifespan secret checks, custom 404 handler), `config.py` (Pydantic settings), and `database.py` (async SQLAlchemy engine/session management).
  - **`backend/app/middleware/`** ([README](backend/app/middleware/README.md)) — Security middleware (`ddos_protection.py`) enforcing sliding-window IP rate limiting, payload size caps, HTTPS/HSTS transport lockdown, and strict Content Security Policy headers.
  - **`backend/app/models/`** ([README](backend/app/models/README.md)) — SQLAlchemy 2.0 ORM models for users/auth/OTPs/tokens (`user.py`), threats/LSH signatures (`threat.py`), 15-day activity logs (`activity.py`), and security digests/schedules (`digest.py`).
  - **`backend/app/routers/`** ([README](backend/app/routers/README.md)) — FastAPI HTTP route handlers for auth, URL scans, email scans, feedback, activity sync, 15-day digests, health probes, and the public `/privacy` page.
  - **`backend/app/schemas/`** ([README](backend/app/schemas/README.md)) — Pydantic v2 request and response validation schemas for every API endpoint.
  - **`backend/app/services/`** ([README](backend/app/services/README.md)) — Decoupled business and security services: URL/email/attachment analyzers, SSRF-safe redirect unroller, auth & password-novelty service, OTP delivery/purge, Zero-PII Tier 1 skeleton & Tier 2 LSH community consensus, 15-day digest compiler/mailer, and log sanitization.
- **`backend/tests/`** ([README](backend/tests/README.md))  
  Comprehensive asynchronous `pytest` suite (19 test files, 105 tests) covering API contracts, 15 enterprise auth attack vectors, IDOR/guest protection, DDoS bypass resistance, ZK encryption, LSH consensus, and Neon connectivity.

---

### 3. Documentation, Tooling & CI/CD

- **`docs/`** ([README](docs/README.md))  
  Stores technical architecture documentation (`url-threat-engine.md`, `email-text-engine.md`, `extension-guide.md`) and the static GitHub Pages website (`index.html`, `privacy.html`, `404.html`).
- **`tools/`** ([README](tools/README.md))  
  Developer CLI scripts for syncing ONNX Runtime Web assets (`sync-onnx-runtime.js`), packaging the store `.zip` (`package-extension.js`), generating store promotional images/screenshots (`generate-store-assets.py`), running demo checks (`check-email-demo.js`), and shared ML training helpers (`ml_common.py`).
  - **`tools/ml_text/`** ([README](tools/ml_text/README.md)) — Dataset consolidation, vocabulary builder, PyTorch Multi-Scale n-gram CNN training, calibration, and ONNX export pipeline for `email-threat.onnx`.
  - **`tools/ml_url/`** ([README](tools/ml_url/README.md)) — Dataset consolidation, feature extraction, PyTorch Inception Character CNN training, evaluation, and ONNX export pipeline for `url-threat.onnx`.
- **`.github/`** ([README](.github/README.md))  
  GitHub repository automation configuration.
  - **`.github/workflows/`** ([README](.github/workflows/README.md)) — GitHub Actions CI/CD pipelines (`ci.yml` for automated frontend/backend testing and `deploy-cloud-run.yml` for containerized Google Cloud Run deployment).

---

## Root-Level Files

| File | Purpose |
| --- | --- |
| `README.md` | Master project overview and folder-by-folder documentation (this file). |
| `PRIVACY_POLICY.md` | Public Privacy Policy document for Chrome Web Store and Microsoft Edge Add-ons. |
| `PROJECT_CONTEXT.md` | Current project state and dated engineering change log. |
| `AGENTS.md` | Project rules preserving extension autonomy and documentation integrity. |
| `package.json` / `package-lock.json` | Node.js scripts (`test`, `package:extension`, `sync:onnx-runtime`, `check:email-demo`) and dependencies. |
| `docker-compose.yml` | Local Docker stack (FastAPI backend + PostgreSQL 16). |
| `start_backend.bat` | Windows shortcut script to start the local FastAPI backend. |
| `architecture_diagram.html` | Interactive architecture diagram for SafeInbox AI. |
| `neon.ts` | Neon project configuration helper. |
| `skills-lock.json` | Workspace skill lockfile. |
| `.gitignore` | Excludes `.venv/`, `node_modules/`, `dist/`, `.env`, and local SQLite/cache files. |

---

## Quick Start

### Load the Extension Locally (Chrome / Edge / Brave)
1. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select [`extension/`](extension/).
3. Click the **SafeInbox AI** toolbar icon to open the Side Panel.

### Run Tests & Build Store Package
```powershell
npm install
npm test
.\.venv\Scripts\python.exe -m pytest backend/tests -v
npm run package:extension
```

---

## Developer & Contact

- **Developer:** **Hans Soni** — [https://hans-soni.github.io/](https://hans-soni.github.io/)
- **Contact:** `safeinboxai@gmail.com`
- **Privacy Policy:** [`PRIVACY_POLICY.md`](PRIVACY_POLICY.md) · [`docs/privacy.html`](docs/privacy.html)
