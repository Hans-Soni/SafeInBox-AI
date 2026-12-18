# ☁️ `backend/` — FastAPI Cloud Intelligence & Security Digest Backend

Optional asynchronous Python 3.12 / FastAPI backend targeting **Google Cloud Run** and **Neon Lakebase PostgreSQL** (with zero-config SQLite support for local development/testing).

## ⚙️ Quick Start
```bash
cd backend
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

## 📄 Root Files & Subfolders
| File / Folder | Purpose |
| :--- | :--- |
| `Dockerfile` | Multi-stage unprivileged `python:3.12-slim` container exposing TCP port 8080 (`--workers 1`) for Cloud Run. |
| `.dockerignore` | Excludes local DBs, caches, and `.env` files from Docker builds. |
| `requirements.txt` | Pinned Python dependencies (`fastapi`, `uvicorn`, `sqlalchemy`, `asyncpg`, `aiosqlite`, `alembic`, `httpx`, `pydantic-settings`, `pytest`, etc.). |
| `alembic.ini` | Alembic migration configuration pointing to `backend/alembic/`. |
| `pytest.ini` | Pytest configuration (`asyncio_mode = auto`). |
| [`alembic/`](./alembic/README.md) | Database schema migration environment & 14 versioned migrations. |
| [`app/`](./app/README.md) | FastAPI application (`main.py`, `config.py`, `database.py`) and all submodules. |
| [`tests/`](./tests/README.md) | 20 pytest suites (109 tests) covering API, auth, security, LSH, and digests. |
