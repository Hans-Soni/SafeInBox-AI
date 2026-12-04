# `backend/app/` — FastAPI Application Core

Core application package containing configuration, database wiring, security middleware, SQLAlchemy models, API routers, Pydantic schemas, and business/security services.

## Files & Subfolders

| File / Subfolder | Purpose |
| --- | --- |
| `__init__.py` | Marks `app` as a Python package. |
| `config.py` | Pydantic `Settings` class managing environment variables, DB URL normalization (`asyncpg`/`aiosqlite`), HTTPS/HSTS flags, JWT lifetimes, and SMTP/Apps Script config. |
| `database.py` | Async SQLAlchemy engine/session factory (`get_db`), `init_db`, and schema compatibility helpers. |
| `main.py` | FastAPI entrypoint wiring lifespan checks (fail-closed production secret enforcement), CORS, DDoS & transport security middleware, custom HTML/JSON 404 handler, and all API routers. |
| `middleware/` | Custom ASGI/Starlette security and DDoS rate-limiting middleware. |
| `models/` | SQLAlchemy 2.0 ORM models for users, threats, activity logs, and digests. |
| `routers/` | FastAPI HTTP endpoint routers (`/api/v1/*`, `/health`, `/privacy`). |
| `schemas/` | Pydantic v2 request/response validation schemas. |
| `services/` | Core analysis, auth, OTP, Zero-Knowledge, LSH consensus, redirect unrolling, and digest services. |
