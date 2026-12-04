# `backend/app/models/` — SQLAlchemy 2.0 ORM Models

Database table definitions for Neon Lakebase PostgreSQL and local SQLite.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `__init__.py` | Exports ORM models and `Base` metadata for Alembic and `init_db`. |
| `activity.py` | `EmailOpenLog`, `UrlClickLog`, and `AttachmentActionLog` models (15-day rolling audit tables with Zero-Knowledge encrypted fields). |
| `digest.py` | `SecurityDigestLog` and `UserDigestSchedule` models for 15-day digest history and automated dispatch scheduling. |
| `threat.py` | `ThreatURL`, `ScanAuditLog`, `FeedbackRecord`, `CommunityThreatSignal`, and `ThreatLSHSignature` models. |
| `user.py` | `User`, `TermsConsent`, `EmailOTPVerification`, and `RefreshToken` models for auth, password history, OTPs, and rotating refresh tokens. |
