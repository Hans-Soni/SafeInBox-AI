# 🗄️ `backend/alembic/` — Database Migration Environment

Manages versioned PostgreSQL and SQLite schema evolution via Alembic.

## 📄 Files & Subfolders
| File / Folder | Purpose |
| :--- | :--- |
| `env.py` | Async/sync SQLAlchemy migration runner reading `DATABASE_URL` from `app.config.settings`. |
| `script.py.mako` | Template used by `alembic revision` to generate new migration scripts. |
| `README` | Standard Alembic CLI notes. |
| [`versions/`](./versions/README.md) | Sequential schema migrations (`08982a7c0969` through `m3h4i5j6k7l8`). |
