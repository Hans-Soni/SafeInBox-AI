# `backend/` — Optional FastAPI Cloud Intelligence Backend

Asynchronous Python/FastAPI backend providing optional cloud threat intelligence, Zero-Knowledge encrypted activity sync, community LSH threat consensus, OTP authentication, and automated 15-day security digests. Designed for **Google Cloud Run** + **Neon Lakebase PostgreSQL** (with automatic SQLite fallback for local testing).

## Files & Subfolders

| File / Subfolder | Purpose |
| --- | --- |
| `Dockerfile` | Multi-stage unprivileged (`appuser`) Docker build exposing TCP port `8080` with `uvicorn --proxy-headers`. |
| `.dockerignore` | Excludes `.env`, tests, caches, and markdown docs from Docker build context. |
| `alembic.ini` | Alembic database migration configuration. |
| `pytest.ini` | Pytest configuration (`asyncio_mode = auto`). |
| `requirements.txt` | Python runtime and test dependencies (FastAPI, SQLAlchemy 2.0, asyncpg, aiosqlite, Alembic, Pydantic, pytest). |
| `alembic/` | Alembic migration environment and versioned schema migration scripts. |
| `app/` | FastAPI application source code (config, database, middleware, ORM models, routers, Pydantic schemas, services). |
| `tests/` | Pytest asynchronous test suites covering API endpoints, auth security, IDOR, DDoS, ZK encryption, LSH, and digests. |
