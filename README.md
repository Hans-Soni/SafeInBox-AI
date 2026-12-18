<div align="center">

<img src="docs/assets/screenshots/promo-large-1400x560.png" alt="SafeInbox AI — Autonomous Email & URL Threat Defense" width="100%" />

# 🛡️ SafeInbox AI (`v1.0.2`)

**Local-First AI Browser Extension & Optional Cloud Threat-Intelligence Backend for Gmail, Outlook & Yahoo Mail**

[![Edge Add-ons](https://img.shields.io/badge/Microsoft%20Edge%20Add--ons-Install%20v1.0.2-0078D7?style=for-the-badge&logo=microsoftedge&logoColor=white)](https://microsoftedge.microsoft.com/addons/detail/safeinbox-ai-intelligen/mllelakmdelaiogdclohfjmlaakmegch)
[![Website & Manual](https://img.shields.io/badge/Live%20Website%20%26%20Manual-GitHub%20Pages-FFA586?style=for-the-badge&logo=githubpages&logoColor=090d16)](https://hans-soni.github.io/SafeInBox-AI/)
[![Privacy Policy](https://img.shields.io/badge/Privacy-Zero--Leak%20Policy-10b981?style=for-the-badge)](./PRIVACY_POLICY.md)

**109/109 Backend Tests Passing · 131/131 Extension Tests Passing · 100% Autonomous Offline Mode**

</div>

---

## 📌 What Is SafeInbox AI?

**SafeInbox AI** is a dual-architecture cybersecurity platform that protects users against phishing, sender spoofing, malicious links, redirect traps, dangerous attachments, and QR-code phishing (**quishing**) in real time:

1. **Autonomous Browser Extension (`extension/`, Manifest V3)** — Works **100% independently** inside Google Chrome, Microsoft Edge, and Brave using bundled **ONNX Runtime Web** neural networks (`url-threat.onnx` & `email-threat.onnx`) and deterministic security engines. Zero raw email text ever leaves your device.
2. **Optional Cloud Intelligence Backend (`backend/`, FastAPI + Neon PostgreSQL)** — Adds centralized threat caching, Tier-1 Canonical Skeleton Hashing, Tier-2 MinHash/LSH fuzzy threat consensus, ephemeral OTP & Google 2-Minute OTP authentication, 15-day email security digests (with optional senior/supervisor forwarding), and 30-day rolling retention.

---

## 📸 Visual Showcase

| 🛡️ Tri-Banner Webmail Defense | 📊 Native Side Panel Summary |
| :---: | :---: |
| <img src="docs/assets/screenshots/screenshot-1-tri-banner-1280x800.png" alt="Tri-Banner Webmail Defense" width="100%" /> | <img src="docs/assets/screenshots/screenshot-2-sidepanel-summary-1280x800.png" alt="Side Panel Summary" width="100%" /> |
| **3 synchronized in-email banners** (URLs, Text & Spoofing, Attachments & QR) scoped strictly to the active email body. | **4 modular views** inside Chrome/Edge Side Panel with calibrated ML + heuristic risk breakdown. |

| 🔗 URL & Redirect Unroller | 📎 Attachment & Quishing Inspector |
| :---: | :---: |
| <img src="docs/assets/screenshots/screenshot-3-url-redirect-1280x800.png" alt="URL Redirect Unroller" width="100%" /> | <img src="docs/assets/screenshots/screenshot-4-attachment-quishing-1280x800.png" alt="Attachment and Quishing Defense" width="100%" /> |
| Unrolls shortened links (`bit.ly`, `t.co`) and open redirects offline & SSRF-safely before you click. | Catches `.pdf.exe` double extensions, RTLO (`\u202E`) Unicode cloaking, macros, ISOs, and inline QR traps. |

<div align="center">
  <img src="docs/assets/screenshots/screenshot-5-15day-digest-1280x800.png" alt="15-Day Security Digest" width="75%" />
  <br />
  <sub><b>📧 15-Day Security Digest &amp; Optional Senior Forwarding:</b> Audits emails viewed, URLs clicked, and attachments scanned/opened/downloaded (with safety score &amp; timestamp), while retaining records for 30 days.</sub>
</div>

> **Live Interactive Tour & Demo:** Visit **[hans-soni.github.io/SafeInBox-AI](https://hans-soni.github.io/SafeInBox-AI/)** for the interactive browser setup guide and overview.

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    A["🌐 Webmail DOM<br/>(Gmail · Outlook · Yahoo)"] -->|"Scoped Message Body"| B["🧩 Content Script<br/>Tri-Banner + QR + Click Audit"]
    D["📥 Browser Downloads<br/>(chrome.downloads)"] -->|"Filename Safety Score"| C["⚙️ Service Worker<br/>(MV3 Background Hub)"]
    B <-->|"URL & Email Handoff"| C
    C <-->|"Offscreen Workers"| E["🧠 ONNX Runtime Web<br/>url-threat.onnx · email-threat.onnx"]
    C <-->|"Side Panel & Welcome UI"| F["📊 Side Panel & Auth<br/>Summary · Scanners · 15-Day Digest"]
    C -.->|"Optional HTTPS + Zero-PII"| G["☁️ FastAPI Backend<br/>Cloud Run + Neon PostgreSQL"]
    G -->|"15-Day Report + Senior CC"| H["📧 Apps Script / SMTP Relay"]
```

---

## ✨ Core Security Capabilities

| Symbol | Capability | Details |
| :---: | :--- | :--- |
| 🧠 | **Dual ONNX Neural Networks** | `url-threat.onnx` (194.2 KB, Character Inception CNN, **91.76% acc / 0.9749 AUC**) and `email-threat.onnx` (4.64 MB, Multi-Scale n-gram CNN, **96.17% acc / 0.9945 AUC**) running locally in Web Workers. |
| 🛡️ | **Scoped Tri-Banner Defense** | Inspects only the active email message body in Gmail, Outlook, and Yahoo Mail; platform navigation chrome is never touched. |
| 🕵️ | **DMARC / SPF / DKIM & Spoofing** | Parses authentication headers, Reply-To mismatches, cousin domains, and display-name cloaking. |
| 🎯 | **Manipulation Radar** | Scores urgency pressure, coercion, authority impersonation, financial lures, and credential harvesting cues. |
| 🔗 | **Redirect Chain Unroller** | Resolves shortlinks and open redirects offline (parameter extraction) and SSRF-safely on the backend (private/loopback IPs blocked). |
| 📎 | **Attachment & Download Safety** | Detects double extensions (`.pdf.exe`), RTLO (`\u202E`), zero-width chars, executables, macros, and disk images; scores all browser downloads (`safety_score` 0–100 + timestamp). |
| 📷 | **Quishing (QR Code) Defense** | Decodes inline email QR images locally via `jsQR` / `BarcodeDetector` and scans decoded URLs before mobile scanning. |
| 🔐 | **Auth, 15-Day Session & 2-Min Google OTP** | Ephemeral 6-digit OTPs across Sign-Up, Sign-In, Password Rotation (30-day age + dissimilarity check), and Passwordless Google Sign-In/Sign-Up (strict 2-minute OTP window), with 15-day session expiry. |
| 📧 | **15-Day Digest & Senior Forwarding** | Compiles emails used, URLs clicked, and attachments opened/downloaded over 15 days (with optional forwarding to a senior/supervisor email) and 30-day retention purge. |

---

## 🚀 Installation & Setup Guide

### Option 1: Install from Microsoft Edge Add-ons (Recommended for Edge Users)
1. Open **[SafeInbox AI on Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/safeinbox-ai-intelligen/mllelakmdelaiogdclohfjmlaakmegch)**.
2. Click **Get** → **Add extension**.
3. Pin the SafeInbox AI shield icon to your toolbar and open Gmail, Outlook, or Yahoo Mail.

### Option 2: Manual ZIP Install (Chrome, Edge & Brave — No Coding Needed)
1. Download **[safeinbox-ai-extension-v1.0.2.zip](https://hans-soni.github.io/SafeInBox-AI/downloads/safeinbox-ai-extension-v1.0.2.zip)** (or find it in `dist/`).
2. Extract the ZIP into a permanent folder (e.g., `Documents/SafeInbox-AI`).
3. Open your browser's Extensions page:
   - **Chrome**: `chrome://extensions`
   - **Edge**: `edge://extensions`
   - **Brave**: `brave://extensions`
4. Enable **Developer mode**, click **Load unpacked**, and select the extracted folder (containing `manifest.json`).

### Option 3: Developer Source Setup (Extension)
```bash
git clone https://github.com/Hans-Soni/SafeInBox-AI.git
cd SafeInBox-AI

# Installs Node deps & syncs ONNX Runtime WASM binaries into extension/vendor/
npm install

# Run all 131 extension unit & ONNX live tests
npm test

# Run synthetic email demo check
npm run check:email-demo

# Build store-ready ZIP in dist/safeinbox-ai-extension-v1.0.2.zip
npm run package:extension
```
Then load the `extension/` folder via **Load unpacked** in Chrome, Edge, or Brave.

### Option 4: Optional Backend Setup (FastAPI + PostgreSQL / SQLite)
> *The extension works 100% offline without the backend. Set up the backend only if you want cloud threat consensus, OTP email auth, and 15-day email digest delivery.*

```bash
# 1. Create & activate Python virtual environment
python -m venv .venv
# Windows:
.\.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

# 2. Install backend dependencies
pip install -r backend/requirements.txt

# 3. Configure environment variables (DATABASE_URL, SECRET_KEY, APPS_SCRIPT_URL, etc.)
# Copy or create .env in project root or backend/.env

# 4. Run database migrations (from backend/)
cd backend
alembic upgrade head

# 5. Start FastAPI server
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

# 6. Run all 109 backend tests
cd ..
pytest backend/tests -v
```
Or run PostgreSQL 16 + Backend together with Docker:
```bash
docker-compose up --build
```

---

## 📁 Master Project Structure & Folder Directory

Every folder in this repository has its own detailed `README.md` explaining every file inside it:

### Root-Level Files
| File | Purpose |
| :--- | :--- |
| `README.md` | Master project documentation, setup guide, visual showcase, and directory index (this file). |
| `AGENTS.md` | Project engineering rules (extension autonomy, `PROJECT_CONTEXT.md` update discipline). |
| `PROJECT_CONTEXT.md` | Living architectural state, ML model metrics, and chronological change log with test results. |
| `PRIVACY_POLICY.md` | Zero-leak privacy policy (no raw email body/PII storage, SHA-256 digests, 30-day retention). |
| `package.json` / `package-lock.json` | Node.js scripts (`test`, `check:email-demo`, `package:extension`, `postinstall`) and `onnxruntime-web` dependency. |
| `docker-compose.yml` | Local multi-container stack spinning up PostgreSQL 16 (loopback-bound) and the FastAPI backend. |
| `start_backend.bat` | Windows convenience script to launch the local FastAPI backend. |
| `architecture_diagram.html` | Interactive standalone HTML architecture visualization. |
| `.gitignore` | Excludes `.venv/`, `node_modules/`, `.env`, raw datasets, local DBs, and `dist/` (while allowing `docs/downloads/*.zip`). |
| `neon.ts` / `.neon` | Neon database helper configuration files. |

### Subfolder README Index
| Folder | Description | Folder README |
| :--- | :--- | :--- |
| **`.github/`** | GitHub repository configuration & automation workflows | [`.github/README.md`](.github/README.md) |
| **`.github/workflows/`** | CI test runner (`ci.yml`) & Cloud Run CD (`deploy-cloud-run.yml`) | [`.github/workflows/README.md`](.github/workflows/README.md) |
| **`extension/`** | Manifest V3 browser extension root (HTML pages & `manifest.json`) | [`extension/README.md`](extension/README.md) |
| **`extension/icons/`** | Extension PNG icons (16/48/128) and SVG brand logos | [`extension/icons/README.md`](extension/icons/README.md) |
| **`extension/models/`** | Bundled ONNX models (`url-threat.onnx`, `email-threat.onnx`) & vocab | [`extension/models/README.md`](extension/models/README.md) |
| **`extension/vendor/`** | Synced `onnxruntime-web` WASM/JS binaries and `jsQR.js` | [`extension/vendor/README.md`](extension/vendor/README.md) |
| **`extension/src/`** | Extension source code hub | [`extension/src/README.md`](extension/src/README.md) |
| **`extension/src/background/`** | MV3 Service Worker (scanning, caching, `chrome.downloads`, 15-day digest) | [`extension/src/background/README.md`](extension/src/background/README.md) |
| **`extension/src/content/`** | Webmail Tri-Banner DOM injector & general-site link scanner | [`extension/src/content/README.md`](extension/src/content/README.md) |
| **`extension/src/email/`** | Email body/header analyzer & URL candidate extractor | [`extension/src/email/README.md`](extension/src/email/README.md) |
| **`extension/src/ml/`** | Text ML worker host & WordPiece tokenizer worker | [`extension/src/ml/README.md`](extension/src/ml/README.md) |
| **`extension/src/ml/workers/`** | Dedicated URL ONNX inference Web Worker | [`extension/src/ml/workers/README.md`](extension/src/ml/workers/README.md) |
| **`extension/src/ui/`** | Side Panel, Welcome/Onboarding, and Terms UI controllers & CSS | [`extension/src/ui/README.md`](extension/src/ui/README.md) |
| **`extension/src/url/`** | Deterministic URL parser, IDN homograph & threat heuristics | [`extension/src/url/README.md`](extension/src/url/README.md) |
| **`extension/src/utils/`** | Attachment analyzer, Quishing QR, Redirect unroller, Crypto & Activity tracker | [`extension/src/utils/README.md`](extension/src/utils/README.md) |
| **`extension/tests/`** | 19 Node.js test suites (131 tests) covering all extension pipelines | [`extension/tests/README.md`](extension/tests/README.md) |
| **`extension/tests/fixtures/`** | Synthetic email test fixtures (`email-samples.json`) | [`extension/tests/fixtures/README.md`](extension/tests/fixtures/README.md) |
| **`backend/`** | FastAPI backend root, `Dockerfile`, `alembic.ini`, `requirements.txt` | [`backend/README.md`](backend/README.md) |
| **`backend/alembic/`** | Database schema migration environment (`env.py`, Mako template) | [`backend/alembic/README.md`](backend/alembic/README.md) |
| **`backend/alembic/versions/`** | 14 sequential Alembic PostgreSQL/SQLite migrations | [`backend/alembic/versions/README.md`](backend/alembic/versions/README.md) |
| **`backend/app/`** | FastAPI application entrypoint (`main.py`), `config.py`, `database.py` | [`backend/app/README.md`](backend/app/README.md) |
| **`backend/app/middleware/`** | Sliding-window DDoS & endpoint rate-limiting middleware | [`backend/app/middleware/README.md`](backend/app/middleware/README.md) |
| **`backend/app/models/`** | SQLAlchemy 2.0 ORM tables (users, threats, activity, digests) | [`backend/app/models/README.md`](backend/app/models/README.md) |
| **`backend/app/routers/`** | REST API route handlers (auth, scan, activity, digest, feedback, health) | [`backend/app/routers/README.md`](backend/app/README.md) |
| **`backend/app/schemas/`** | Pydantic v2 request/response validation schemas | [`backend/app/schemas/README.md`](backend/app/schemas/README.md) |
| **`backend/app/services/`** | Core threat engines, OTP, digest, LSH, and security services | [`backend/app/services/README.md`](backend/app/services/README.md) |
| **`backend/tests/`** | 20 pytest suites (109 tests) for API, auth, DB, LSH, and security | [`backend/tests/README.md`](backend/tests/README.md) |
| **`docs/`** | GitHub Pages manual website, SEO (`robots.txt`, `llms.txt`, `sitemap.xml`) & docs | [`docs/README.md`](docs/README.md) |
| **`tools/`** | Packaging, ONNX runtime sync, store asset generator & demo CLI | [`tools/README.md`](tools/README.md) |
| **`tools/ml_text/`** | PyTorch email text CNN training, vocab builder & ONNX export | [`tools/ml_text/README.md`](tools/ml_text/README.md) |
| **`tools/ml_url/`** | PyTorch URL Character CNN training, evaluation & ONNX export | [`tools/ml_url/README.md`](tools/ml_url/README.md) |

---

<div align="center">

Built & Maintained by **[Hans Soni](https://hans-soni.github.io/)** · Contact: `safeinboxai@gmail.com`

</div>
