# `backend/app/routers/` — FastAPI HTTP Endpoints

REST API routers mounted in `backend/app/main.py`.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `__init__.py` | Marks `routers` as a Python package. |
| `activity.py` | Endpoints for logging and querying email opens, URL clicks, attachment actions, and batch sync with strict user/IDOR enforcement. |
| `auth.py` | Signup, signin, OTP request/verify, token refresh rotation, password rotation, signout revocation, and Terms consent endpoints. |
| `digest.py` | 15-day Security Digest compilation, dispatch, history, schedule (`GET`/`PUT`), purge, and cron-secured `dispatch-due` endpoints. |
| `email.py` | Email scan endpoint combining spoofing, manipulation radar, attachment, QR, and Zero-PII community threat intelligence. |
| `feedback.py` | URL/email user feedback ingestion and bounded IOC listing endpoints. |
| `health.py` | Readiness probes (`/health`, `/api/v1/health`) and public Privacy Policy HTML pages (`/privacy`, `/privacy-policy`). |
| `url.py` | URL threat scanning, SSRF-safe redirect unrolling, and click-audit endpoints. |
