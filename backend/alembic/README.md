# `backend/alembic/` — Database Migrations

Alembic migration environment managing PostgreSQL (Neon Lakebase) and SQLite schema evolution.

## Files & Subfolders

| File / Subfolder | Purpose |
| --- | --- |
| `README` | Default Alembic template note. |
| `README.md` | Documentation of migration files in this directory. |
| `env.py` | Async/sync SQLAlchemy migration runner loading `app.config.settings` and ORM metadata. |
| `script.py.mako` | Mako template used when generating new Alembic revision scripts. |
| `versions/` | Ordered database schema migration scripts (`08982a7c0969` through `m3h4i5j6k7l8`). |
