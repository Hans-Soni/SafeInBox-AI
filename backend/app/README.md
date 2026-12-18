# 🚀 `backend/app/` — FastAPI Application Core

Core application entrypoint, settings, database engine, and modular subpackages.

## 📄 Root Files & Subfolders
| File / Folder | Purpose |
| :--- | :--- |
| `__init__.py` | Package marker. |
| `config.py` | Pydantic `Settings` (`ENVIRONMENT`, `DATABASE_URL` with `asyncpg` SSL normalization, `SECRET_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_OTP_EXPIRY_SECONDS=120`, `DATA_RETENTION_DAYS=30`, `DIGEST_INTERVAL_DAYS=15`, `APPS_SCRIPT_URL`). |
| `database.py` | Async SQLAlchemy 2.0 engine, session factory (`AsyncSessionLocal`), `get_db`, and `init_db()` schema bootstrap. |
| `main.py` | FastAPI app with HTTPS/HSTS transport lockdown, CORS, DDoS middleware, custom 404/privacy pages, background `init_db()` on Cloud Run startup, and router registration. |
| [`middleware/`](./middleware/README.md) | Sliding-window DDoS & path-based rate-limiting middleware. |
| [`models/`](./models/README.md) | SQLAlchemy 2.0 ORM database models. |
| [`routers/`](./routers/README.md) | REST API endpoints for auth, scanning, activity, digests, feedback, and health. |
| [`schemas/`](./schemas/README.md) | Pydantic v2 validation schemas. |
| [`services/`](./services/README.md) | Threat intelligence, OTP, digest, LSH, and security services. |
