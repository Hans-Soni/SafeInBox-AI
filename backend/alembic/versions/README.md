# `backend/alembic/versions/` — Schema Migration Revisions

Ordered Alembic migration scripts applied via `alembic upgrade head`.

## Files in This Folder

| Revision File | Purpose |
| --- | --- |
| `08982a7c0969_initial_threat_schema.py` | Initial `threat_urls`, `scan_audit_logs`, and `feedback_records` tables. |
| `a1b2c3d4e5f6_add_users_table.py` | Creates `users` table for authenticated accounts. |
| `b2c3d4e5f6a7_add_terms_consents_table.py` | Creates `terms_consents` table recording user Terms & Conditions acceptance. |
| `c3d4e5f6a7b8_add_security_digest_logs_table.py` | Creates `security_digest_logs` table for 15-day digest history. |
| `d4e5f6a7b8c9_add_url_clicks_table.py` | Creates `url_clicks` table for webmail link click audit trails. |
| `e5f6a7b8c9d0_add_password_policy_and_expiry_columns.py` | Adds password rotation (`password_changed_at`, `password_history`) columns to `users`. |
| `f6a7b8c9d0e1_add_email_otp_verifications_table.py` | Creates `email_otp_verifications` table for ephemeral 6-digit OTP verification. |
| `g7b8c9d0e1f2_add_user_index_id_tracking.py` | Adds unique `user_index_id` tracking across user and activity tables. |
| `h8c9d0e1f2a3_add_zero_knowledge_encryption_columns.py` | Adds Zero-Knowledge AES-256-GCM encrypted payload columns. |
| `i9d0e1f2a3b4_add_refresh_tokens_table.py` | Creates `refresh_tokens` table for single-use rotating refresh tokens and reuse detection. |
| `j0e1f2a3b4c5_add_community_threat_signals_table.py` | Creates `community_threat_signals` table for Tier 1 canonical skeleton threat consensus. |
| `k1f2a3b4c5d6_add_threat_lsh_signatures_table.py` | Creates `threat_lsh_signatures` table with 16 LSH band buckets (`b0..b15`) for Tier 2 fuzzy threat matching. |
| `l2g3h4i5j6k7_add_email_opens_and_attachment_actions_tables.py` | Creates `email_opens` and `attachment_actions` tables for 15-day audit tracking. |
| `m3h4i5j6k7l8_add_digest_schedules_and_activity_vectors.py` | Creates `user_digest_schedules` and adds `attachment_count` / `threat_vectors` columns. |
