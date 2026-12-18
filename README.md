<div align="center">

<img src="extension/icons/safeinbox_ai_logo.svg" alt="SafeInbox AI Logo" width="280" />

### **Autonomous Local-First AI Email, URL, Attachment & QR Threat Defense**

*Real-time phishing, spoofing, redirect-trap, and quishing protection for **Gmail**, **Outlook**, and **Yahoo Mail** — running 100% locally in your browser with ONNX Runtime Web.*

[![Microsoft Edge Add-ons](https://img.shields.io/badge/Microsoft%20Edge%20Add--ons-Install%20v1.0.2-0078D7?style=for-the-badge&logo=microsoftedge&logoColor=white)](https://microsoftedge.microsoft.com/addons/detail/safeinbox-ai-intelligen/mllelakmdelaiogdclohfjmlaakmegch)
[![Live Website & Manual](https://img.shields.io/badge/Live%20Website%20%26%20Manual-GitHub%20Pages-FFA586?style=for-the-badge&logo=githubpages&logoColor=090d16)](https://hans-soni.github.io/SafeInBox-AI/)
[![Download ZIP](https://img.shields.io/badge/Download%20ZIP-v1.0.2%20(20.9%20MB)-10b981?style=for-the-badge&logo=googlechrome&logoColor=white)](https://hans-soni.github.io/SafeInBox-AI/downloads/safeinbox-ai-extension-v1.0.2.zip)
[![Zero-Leak Privacy](https://img.shields.io/badge/Privacy-Zero--Leak%20Policy-38bdf8?style=for-the-badge)](./PRIVACY_POLICY.md)
[![Tests Passing](https://img.shields.io/badge/Tests-240%2F240%20Passing-22c55e?style=for-the-badge)](./docs/TEST_VERIFICATION_REPORT.md)

<br />

<img src="docs/assets/screenshots/promo-large-1400x560.png" alt="SafeInbox AI Promotional Banner" width="100%" />

</div>

---

## 🧭 Quick Navigation

[🎬 Walkthrough Demo](#-animated-walkthrough-demo) • [✨ Core Capabilities](#-core-capabilities) • [📸 Visual Showcase](#-visual-feature-showcase) • [🧠 ONNX ML Models](#-bundled-onnx-ml-models--benchmarks) • [🏗️ Architecture](#️-system-architecture) • [🚀 Installation & Setup](#-installation--setup-guide) • [📁 Master Directory](#-master-project-structure--folder-directory)

---

## 🎬 Animated Walkthrough Demo

<div align="center">
  <img src="docs/assets/screenshots/safeinbox-demo.gif" alt="SafeInbox AI End-to-End Walkthrough Demo" width="92%" />
  <br />
  <sub><i>Automated walkthrough: (1) Tri-Banner Webmail Defense → (2) Native Side Panel Summary → (3) URL &amp; Redirect Unroller → (4) Attachment &amp; Quishing Defense → (5) 15-Day Security Digest &amp; Senior Forwarding.</i></sub>
</div>

> 🌐 **Interactive Setup & Tour:** Visit **[hans-soni.github.io/SafeInBox-AI](https://hans-soni.github.io/SafeInBox-AI/)** for browser-specific unpacked setup tabs (`chrome://extensions`, `edge://extensions`, `brave://extensions`) and direct download.

---

## 💡 Problem & Solution

Traditional email security relies on remote cloud scanning, exposing sensitive inbox contents to third-party servers while leaving users vulnerable to **shortlink redirects**, **double-extension attachment traps (`.pdf.exe`)**, **Right-to-Left Override (`\u202E`) Unicode cloaking**, and **QR-code phishing (quishing)** that bypasses text filters.

**SafeInbox AI** solves this with a **dual-architecture, privacy-first design**:
1. **100% Autonomous Browser Extension (`extension/`, Manifest V3)** — Runs calibrated **ONNX Runtime Web** neural networks and deterministic analyzers directly inside browser Web Workers. Works completely offline with **zero raw email body or PII storage**.
2. **Optional Cloud Intelligence Backend (`backend/`, FastAPI + Neon PostgreSQL)** — Adds centralized threat caching, Tier-1 Canonical Skeleton Hashing, Tier-2 MinHash/LSH fuzzy threat consensus, ephemeral OTP & passwordless 2-Minute Google OTP auth, **15-day security digests (with optional senior/supervisor forwarding)**, and **30-day rolling retention**.

---

## ✨ Core Capabilities

| Symbol | Capability | What It Does |
| :---: | :--- | :--- |
| 🧠 | **Dual Local ONNX Models** | Runs `url-threat.onnx` (~0.78ms) and `email-threat.onnx` (~1.21ms) in isolated Web Workers with Temperature Scaling calibration. |
| 🛡️ | **Scoped Tri-Banner Defense** | Renders 3 synchronized banners inside **Gmail**, **Outlook**, and **Yahoo Mail** strictly scoped to the active email body (navigation chrome is never touched). |
| 🕵️ | **DMARC / SPF / DKIM & Spoofing** | Parses authentication headers, Reply-To mismatches, cousin domains, and display-name cloaking traps. |
| 🎯 | **Manipulation Radar** | Scores urgency pressure, coercion, authority impersonation, financial hooks, and credential harvesting cues. |
| 🔗 | **Redirect Chain Unroller** | Unrolls shortened links (`bit.ly`, `t.co`, `tinyurl.com`) and open redirects offline & SSRF-safely (private/loopback IPs blocked). |
| 📎 | **Attachment & Download Safety** | Catches `.pdf.exe`, RTLO (`\u202E`), zero-width chars, executables, macros, and ISOs; automatically scores every browser download (`safety_score` 0–100 + timestamp). |
| 📷 | **Quishing (QR Code) Defense** | Decodes inline email QR images locally via `BarcodeDetector` / `jsQR` and scans decoded URLs before mobile scanning. |
| 🔐 | **Enterprise Auth & 2-Min Google OTP** | Ephemeral 6-digit OTPs across Sign-Up, Sign-In, 30-day Password Rotation (dissimilarity + 5-history check), and Passwordless Google Sign-In/Sign-Up (strict 2-minute OTP window), with 15-day session expiry. |
| 📧 | **15-Day Digest & Senior Forwarding** | Compiles emails viewed, URLs clicked, and attachments scanned/opened/downloaded over 15 days (with optional forwarding to a senior/supervisor email) and 30-day retention purge. |

---

## 📸 Visual Feature Showcase

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-1-tri-banner-1280x800.png" alt="Tri-Banner Webmail Defense" width="100%" />
      <br />
      <b>🛡️ 1. Tri-Banner Webmail Defense</b>
      <p>Injects URL Security, Email Text &amp; Spoofing, and Attachment/QR banners directly inside the opened email body.</p>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-2-sidepanel-summary-1280x800.png" alt="Side Panel Summary" width="100%" />
      <br />
      <b>📊 2. Native Side Panel Summary</b>
      <p>4 modular views (Summary, URL Scanner, Context Scanning, Attachment Scanning) with composite ML + heuristic risk breakdown.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-3-url-redirect-1280x800.png" alt="URL & Redirect Unroller" width="100%" />
      <br />
      <b>🔗 3. URL &amp; Redirect Chain Unroller</b>
      <p>Reveals multi-hop shortened URLs and intercepts flagged phishing links before navigation.</p>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-4-attachment-quishing-1280x800.png" alt="Attachment & Quishing Inspector" width="100%" />
      <br />
      <b>📎 4. Attachment &amp; Quishing Defense</b>
      <p>Inspects risky file extensions, RTLO spoofing, and inline QR codes locally without uploading files.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-5-15day-digest-1280x800.png" alt="15-Day Security Digest" width="100%" />
      <br />
      <b>📧 5. 15-Day Security Digest &amp; Senior CC</b>
      <p>Audits emails, clicked URLs, and downloaded attachments (safety score + timestamp) with optional senior forwarding.</p>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/promo-small-440x280.png" alt="SafeInbox AI Store Tile" width="85%" />
      <br />
      <b>🔒 6. Zero-Leak Privacy Architecture</b>
      <p>100% usable offline without an account; optional cloud sync uses irreversible SHA-256 digests and zero-knowledge AES-GCM.</p>
    </td>
  </tr>
</table>

---

## 🧠 Bundled ONNX ML Models & Benchmarks

| Model File | Architecture | Training Corpus | Holdout Metrics | Calibration & Latency |
| :--- | :--- | :--- | :--- | :--- |
| **`extension/models/url-threat.onnx`** (`194.2 KB`) | Inception Multi-Scale Character CNN (`k=2,3,5,7`) + SE Attention + Dual Pooling (`192-dim`) | `master_urls.bin` (**2,067,567 URLs** across 4 corpora) | **91.76%** Acc · **81.67%** Prec · **89.53%** Rec · **85.42%** F1 · **0.9749** ROC-AUC | Focal Loss (`γ=2.0`) · Temp Scaling `T=1.0586` · **~0.78 ms** |
| **`extension/models/email-threat.onnx`** (`4.64 MB`) + `email-vocab.json` (`343 KB`) | Multi-Scale n-gram CNN (`k=2,3,4,5`) + SE Attention (`256 ch`) + Adaptive Concat Pooling (`512-dim`) | `master_emails.bin` (**101,359 emails** across 5 corpora) | **96.17%** Acc · **96.08%** Prec · **95.99%** Rec · **96.03%** F1 · **0.9945** ROC-AUC | Focal Loss (`γ=2.0`) · Temp Scaling `T=1.0656` · **~1.21 ms** |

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

## 🚀 Installation & Setup Guide

### Option 1: Install from Microsoft Edge Add-ons (1-Click for Edge Users)
1. Open **[SafeInbox AI on Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/safeinbox-ai-intelligen/mllelakmdelaiogdclohfjmlaakmegch)**.
2. Click **Get** → **Add extension**.
3. Pin the SafeInbox AI shield icon to your toolbar and open Gmail, Outlook, or Yahoo Mail.

### Option 2: Manual ZIP Install (Chrome, Edge & Brave — No Coding Needed)
1. Download **[safeinbox-ai-extension-v1.0.2.zip](https://hans-soni.github.io/SafeInBox-AI/downloads/safeinbox-ai-extension-v1.0.2.zip)** (or build it into `dist/`).
2. Extract the ZIP into a permanent folder (e.g., `Documents/SafeInbox-AI`).
3. Open your browser's Extensions page:
   - **Google Chrome**: `chrome://extensions`
   - **Microsoft Edge**: `edge://extensions`
   - **Brave Browser**: `brave://extensions`
4. Turn ON **Developer mode**, click **Load unpacked**, and select the extracted folder (the one containing `manifest.json`).

### Option 3: Developer Source Setup (Extension)
```bash
git clone https://github.com/Hans-Soni/SafeInBox-AI.git
cd SafeInBox-AI

# Install Node deps & sync ONNX Runtime WASM binaries into extension/vendor/
npm install

# Run all 131 extension unit & live ONNX tests
npm test

# Run synthetic email demo verification
npm run check:email-demo

# Package store-ready ZIP in dist/safeinbox-ai-extension-v1.0.2.zip
npm run package:extension
```
Then load the `extension/` folder via **Load unpacked** in Chrome, Edge, or Brave.

### Option 4: Optional Backend Setup (FastAPI + PostgreSQL / SQLite / Docker)
> *The extension works 100% autonomously without any backend. Configure the backend only for cloud threat consensus, OTP email auth, and 15-day email digest delivery.*

```bash
# 1. Create & activate Python 3.12 virtual environment
python -m venv .venv
.\.venv\Scripts\activate          # Windows
# source .venv/bin/activate       # Linux / macOS

# 2. Install backend dependencies
pip install -r backend/requirements.txt

# 3. Run database migrations (from backend/)
cd backend
alembic upgrade head

# 4. Launch FastAPI server
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

# 5. Run all 109 backend pytest suites
cd ..
pytest backend/tests -v
```
Or launch PostgreSQL 16 + FastAPI together using Docker:
```bash
docker-compose up --build
```

---

## 📁 Master Project Structure & Folder Directory

Every folder in this repository includes its own detailed `README.md` documenting every file inside it:

### Root-Level Files
| File | Purpose |
| :--- | :--- |
| `README.md` | Master project guide, visual showcase, setup instructions, and full directory index (this file). |
| `AGENTS.md` | Engineering rules (browser extension autonomy, `PROJECT_CONTEXT.md` update discipline). |
| `PROJECT_CONTEXT.md` | Living architectural state, ML model metrics, and chronological change log with test results. |
| `PRIVACY_POLICY.md` | Zero-leak privacy policy (no raw email body/PII storage, SHA-256 digests, 30-day retention). |
| `package.json` / `package-lock.json` | Node.js scripts (`test`, `check:email-demo`, `package:extension`, `postinstall`) and `onnxruntime-web` dependency. |
| `docker-compose.yml` | Local multi-container stack spinning up PostgreSQL 16 (loopback-bound) and the FastAPI backend. |
| `start_backend.bat` | Windows convenience script to launch the local FastAPI backend. |
| `architecture_diagram.html` | Interactive standalone HTML architecture visualization. |
| `.gitignore` | Excludes `.venv/`, `node_modules/`, `.env`, raw datasets, local DBs, and `dist/` (while allowing `docs/downloads/*.zip`). |
| `neon.ts` / `.neon` | Neon database helper configuration files. |

### Subfolder README Index (31 Folders)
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
| **`backend/app/routers/`** | REST API route handlers (auth, scan, activity, digest, feedback, health) | [`backend/app/routers/README.md`](backend/app/routers/README.md) |
| **`backend/app/schemas/`** | Pydantic v2 request/response validation schemas | [`backend/app/schemas/README.md`](backend/app/schemas/README.md) |
| **`backend/app/services/`** | Core threat engines, OTP, digest, LSH, and security services | [`backend/app/services/README.md`](backend/app/services/README.md) |
| **`backend/tests/`** | 20 pytest suites (109 tests) for API, auth, DB, LSH, and security | [`backend/tests/README.md`](backend/tests/README.md) |
| **`docs/`** | GitHub Pages manual website, SEO (`robots.txt`, `llms.txt`, `sitemap.xml`) & docs | [`docs/README.md`](docs/README.md) |
| **`tools/`** | Packaging, ONNX runtime sync, store asset generator & demo CLI | [`tools/README.md`](tools/README.md) |
| **`tools/ml_text/`** | PyTorch email text CNN training, vocab builder & ONNX export | [`tools/ml_text/README.md`](tools/ml_text/README.md) |
| **`tools/ml_url/`** | PyTorch URL Character CNN training, evaluation & ONNX export | [`tools/ml_url/README.md`](tools/ml_url/README.md) |

---

<div align="center">

<img src="extension/icons/safeinbox_ai_icon.svg" alt="SafeInbox AI Shield" width="40" />

**Built & Maintained by [Hans Soni](https://hans-soni.github.io/)** · Contact: `safeinboxai@gmail.com`

</div>
