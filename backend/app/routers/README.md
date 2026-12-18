# 🔌 `backend/app/routers/` — REST API Route Handlers

FastAPI routers exposing versioned endpoints under `/api/v1/*` and root utility routes.

## 📄 Files
| File | Endpoints & Purpose |
| :--- | :--- |
| `__init__.py` | Exports all routers for `main.py`. |
| `auth.py` | Sign-up/Sign-in/Password-Rotation OTPs (non-blocking `BackgroundTasks`), Passwordless **Google Auth (`/google/request-otp`, `/google/resend-otp`, `/google/verify-otp` with strict 2-min limit)**, `/refresh` (RTR), `/signout`, `/terms-consent`, and `/me`. |
| `url.py` | `POST /api/v1/scan/url` — SSRF-safe redirect unrolling, URL threat scoring, and caching. |
| `email.py` | `POST /api/v1/scan/email` — Email text scoring, DMARC/SPF/DKIM spoofing, Manipulation Radar, Attachment/Quishing audit, and Tier-1/Tier-2 community consensus. |
| `activity.py` | `POST /api/v1/activity/*` & `GET /api/v1/activity/summary` — Email open, URL click, and attachment download/open tracking with IDOR protection. |
| `digest.py` | `POST /api/v1/digest/send` (supports optional `senior_email` forwarding), `/preview`, `/dispatch-due`, `/purge` (30-day retention), `/history`, and `/schedule`. |
| `feedback.py` | `POST /api/v1/feedback` — Account-verified feedback ingestion with URL/Text dataset partitioning. |
| `health.py` | `GET /health` & `GET /` — Health check and service metadata (`v1.0.2` / `v1.0.1`). |
