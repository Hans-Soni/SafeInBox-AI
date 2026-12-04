# SafeInbox AI — Intelligent Email Protection & Threat Detection

Manifest V3 browser extension (Chrome, Microsoft Edge, Brave) and optional asynchronous FastAPI cloud intelligence backend for real-time phishing, URL, attachment, and QR-code ("quishing") threat detection.

> **100% Autonomous Extension:** The browser extension runs completely offline using local heuristics and bundled ONNX Runtime Web models (`extension/models/url-threat.onnx` and `extension/models/email-threat.onnx`). No backend, ML server, or account is required for core protection.

---

## Key Capabilities

- **URL Threat Engine (`extension/src/url/urlThreatParser.js` + `url-threat.onnx`):** Detects IDN homographs, typosquatting, high-entropy DGA domains, private/alternate IPv4 encodings, open redirects, SQLi/traversal markers, and inline credentials without making network probes.
- **Webmail In-Page Inspection (`extension/src/content/contentScript.js`):** Scoped strictly to opened email bodies in Gmail (`mail.google.com`), Outlook (`outlook.live.com`, `outlook.office.com`), and Yahoo (`mail.yahoo.com`) with 3 synchronized banners:
  1. **URL Security & Redirect Unroller** (shortlink unrolling & hop tracking)
  2. **Email Content, Spoofing & Manipulation Radar** (DMARC/SPF/DKIM, display-name cloaking, lookalike domains, Reply-To divergence, urgency/authority/financial/credential cues)
  3. **Attachments & Quishing Defense** (double-extension traps, RTLO Unicode cloaking, executables/scripts, disk images, macros, password archives, and QR code decoding via `BarcodeDetector` / `jsQR`)
- **Native Side Panel & Welcome Tour (`extension/sidepanel.html`, `extension/welcome.html`):** Summary, URL Scanner, Context Scanning, Attachment Scanning, Mail Click History, Live Threat Simulator, and optional 15-Day Security Digest controls.
- **Optional Cloud Backend (`backend/`):** FastAPI + Neon Lakebase PostgreSQL (with SQLite local fallback) featuring Zero-Knowledge AES-256-GCM activity encryption, 15-day rolling data retention, ephemeral 6-digit OTP verification, single-use rotating refresh tokens, and Tier 1 Canonical Skeleton + Tier 2 LSH Zero-PII community threat consensus.

---

## Master Directory & Folder Index

### Root-Level Files

| File | Purpose |
| --- | --- |
| `README.md` | Master project guide and complete folder index (this file). |
| `AGENTS.md` | Workspace agent rules (preserve extension autonomy, update `PROJECT_CONTEXT.md`). |
| `PROJECT_CONTEXT.md` | Living architecture state and dated engineering change log. |
| `PRIVACY_POLICY.md` | Public Privacy Policy document for store compliance. |
| `package.json` / `package-lock.json` | Node.js project scripts (`test`, `package:extension`, `sync:onnx-runtime`, `check:email-demo`) and dependencies. |
| `docker-compose.yml` | Local container stack (FastAPI backend + PostgreSQL 16 bound to loopback). |
| `start_backend.bat` | Windows convenience script to launch the local FastAPI backend. |
| `architecture_diagram.html` | Interactive visual architecture diagram of SafeInbox AI. |
| `neon.ts` | Neon project configuration helper. |
| `skills-lock.json` | Lockfile for workspace skills. |
| `.gitignore` | Git ignore rules (excludes `.venv/`, `node_modules/`, `dist/`, `.env`, local DBs). |

### All Project Folders (Each Contains Its Own `README.md`)

| Folder | Description | Documentation |
| --- | --- | --- |
| `extension/` | Manifest V3 browser extension root (`manifest.json`, HTML pages, icons, models, source, tests, vendor) | [`extension/README.md`](extension/README.md) |
| `extension/icons/` | PNG & SVG brand and toolbar icons | [`extension/icons/README.md`](extension/icons/README.md) |
| `extension/models/` | Bundled ONNX models (`url-threat.onnx`, `email-threat.onnx`) & vocabulary (`email-vocab.json`) | [`extension/models/README.md`](extension/models/README.md) |
| `extension/src/` | Extension JavaScript and CSS source root | [`extension/src/README.md`](extension/src/README.md) |
| `extension/src/background/` | MV3 service worker (`serviceWorker.js`) | [`extension/src/background/README.md`](extension/src/background/README.md) |
| `extension/src/content/` | Webmail and page-link content scripts + banner styles | [`extension/src/content/README.md`](extension/src/content/README.md) |
| `extension/src/email/` | Email text analyzer and URL candidate extractor | [`extension/src/email/README.md`](extension/src/email/README.md) |
| `extension/src/ml/` | Off-thread ONNX Web Worker host and email text worker | [`extension/src/ml/README.md`](extension/src/ml/README.md) |
| `extension/src/ml/workers/` | Dedicated URL ONNX inference Web Worker | [`extension/src/ml/workers/README.md`](extension/src/ml/workers/README.md) |
| `extension/src/ui/` | Controllers & CSS for Side Panel, Welcome, and Terms pages | [`extension/src/ui/README.md`](extension/src/ui/README.md) |
| `extension/src/url/` | Deterministic URL threat parser & tensor builder | [`extension/src/url/README.md`](extension/src/url/README.md) |
| `extension/src/utils/` | Shared crypto, attachment, QR, redirect, text, and activity utilities | [`extension/src/utils/README.md`](extension/src/utils/README.md) |
| `extension/tests/` | Node.js test suites (130 tests) | [`extension/tests/README.md`](extension/tests/README.md) |
| `extension/tests/fixtures/` | Synthetic email fixtures for tests & smoke checks | [`extension/tests/fixtures/README.md`](extension/tests/fixtures/README.md) |
| `extension/vendor/` | Vendored `onnxruntime-web` JS/WASM binaries and `jsQR.js` | [`extension/vendor/README.md`](extension/vendor/README.md) |
| `backend/` | Optional FastAPI cloud backend, Dockerfile, and configs | [`backend/README.md`](backend/README.md) |
| `backend/alembic/` | Alembic database migration environment | [`backend/alembic/README.md`](backend/alembic/README.md) |
| `backend/alembic/versions/` | Ordered PostgreSQL/SQLite schema migration revisions | [`backend/alembic/versions/README.md`](backend/alembic/versions/README.md) |
| `backend/app/` | FastAPI application core (`main.py`, `config.py`, `database.py`) | [`backend/app/README.md`](backend/app/README.md) |
| `backend/app/middleware/` | DDoS rate-limiting, payload-size, and HTTPS/CSP middleware | [`backend/app/middleware/README.md`](backend/app/middleware/README.md) |
| `backend/app/models/` | SQLAlchemy 2.0 ORM models | [`backend/app/models/README.md`](backend/app/models/README.md) |
| `backend/app/routers/` | FastAPI HTTP route handlers (`/api/v1/*`, `/health`, `/privacy`) | [`backend/app/routers/README.md`](backend/app/routers/README.md) |
| `backend/app/schemas/` | Pydantic v2 request/response schemas | [`backend/app/schemas/README.md`](backend/app/schemas/README.md) |
| `backend/app/services/` | Threat engines, auth, OTP, LSH consensus, redirect unroller, digest services | [`backend/app/services/README.md`](backend/app/services/README.md) |
| `backend/tests/` | Asynchronous `pytest` suites (105 tests) | [`backend/tests/README.md`](backend/tests/README.md) |
| `docs/` | Technical architecture docs & GitHub Pages static site (`index.html`, `privacy.html`, `404.html`) | [`docs/README.md`](docs/README.md) |
| `tools/` | Store packaging, ONNX sync, asset generation, and ML training root | [`tools/README.md`](tools/README.md) |
| `tools/ml_text/` | Email text model dataset, vocabulary, and ONNX training scripts | [`tools/ml_text/README.md`](tools/ml_text/README.md) |
| `tools/ml_url/` | URL threat model dataset, feature extraction, and ONNX training scripts | [`tools/ml_url/README.md`](tools/ml_url/README.md) |
| `.github/` | GitHub repository configuration | [`.github/README.md`](.github/README.md) |
| `.github/workflows/` | GitHub Actions CI & Google Cloud Run deployment pipelines | [`.github/workflows/README.md`](.github/workflows/README.md) |

---

## Quick Start

### 1. Load Extension Locally (Chrome / Edge / Brave)
1. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select [`extension/`](extension/).
3. Click the **SafeInbox AI** toolbar icon to open the Side Panel.

### 2. Run Tests & Build Store Zip (Node.js 20+)
```powershell
npm install
npm test
npm run check:email-demo
npm run package:extension
```
`npm run package:extension` validates `extension/manifest.json` and builds `dist/safeinbox-ai-extension-v<version>.zip` (excluding tests, docs, and nested archives).

### 3. Run Optional Backend Locally
**With Docker Compose:**
```bash
docker compose up --build
```
**With Python Virtual Environment:**
```powershell
cd backend
..\.venv\Scripts\python.exe -m alembic upgrade head
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8080 --reload
```
**Run Backend Tests:**
```powershell
.\.venv\Scripts\python.exe -m pytest backend/tests -v
```

---

## Developer & Contact

- **Developer:** **Hans Soni** — [https://hans-soni.github.io/](https://hans-soni.github.io/)
- **Contact:** `safeinboxai@gmail.com`
- **Privacy Policy:** [`PRIVACY_POLICY.md`](PRIVACY_POLICY.md) / [`docs/privacy.html`](docs/privacy.html)
