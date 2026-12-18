# 🗃️ `backend/app/models/` — SQLAlchemy 2.0 ORM Models

Defines all PostgreSQL/SQLite tables with strict Zero-PII storage boundaries.

## 📄 Files
| File | Tables & Purpose |
| :--- | :--- |
| `__init__.py` | Re-exports all ORM models for Alembic auto-discovery and `init_db()`. |
| `user.py` | `User` (`index_id`, `password_changed_at`, `password_history`, lockout fields), `TermsConsent`, `EmailOTPVerification`, and `RefreshToken` (single-use RTR). |
| `threat.py` | `ThreatURL`, `ScanAuditLog`, `FeedbackRecord`, `UrlClickLog`, `CommunityThreatSignal` (Tier 1), and `ThreatLSHSignature` (Tier 2 `b0..b15` MinHash buckets). |
| `activity.py` | `EmailOpenLog` (`email_opens`) and `AttachmentActionLog` (`attachment_actions`). |
| `digest.py` | `SecurityDigestLog` (`security_digest_logs`) and `UserDigestSchedule` (`user_digest_schedules`, 15-day cadence). |
