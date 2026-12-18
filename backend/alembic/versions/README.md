# 📜 `backend/alembic/versions/` — Schema Migration History

14 sequential Alembic migrations synchronizing all 15 application tables in Neon PostgreSQL.

## 📄 Migration Chain
| Revision | Migration File | Purpose |
| :--- | :--- | :--- |
| 1 | `08982a7c0969_initial_threat_schema.py` | Initial `threat_urls`, `scan_audit_logs`, and `feedback_records` tables. |
| 2 | `a1b2c3d4e5f6_add_users_table.py` | Adds `users` table with unique lowercase email constraint. |
| 3 | `b2c3d4e5f6a7_add_terms_consents_table.py` | Adds `terms_consents` legal audit trail table. |
| 4 | `c3d4e5f6a7b8_add_security_digest_logs_table.py` | Adds `security_digest_logs` for 15-day digest history. |
| 5 | `d4e5f6a7b8c9_add_url_clicks_table.py` | Adds `url_clicks` webmail click audit table. |
| 6 | `e5f6a7b8c9d0_add_password_policy_and_expiry_columns.py` | Adds `password_changed_at` and `password_history` to `users`. |
| 7 | `f6a7b8c9d0e1_add_email_otp_verifications_table.py` | Adds `email_otp_verifications` ephemeral OTP table. |
| 8 | `g7b8c9d0e1f2_add_user_index_id_tracking.py` | Adds `index_id` (`SAFE-IDX-...`) tracking across user & audit tables. |
| 9 | `h8c9d0e1f2a3_add_zero_knowledge_encryption_columns.py` | Adds `is_encrypted` and `encrypted_payload` columns. |
| 10 | `i9d0e1f2a3b4_add_refresh_tokens_table.py` | Adds `refresh_tokens` table for 15-day single-use rotating tokens. |
| 11 | `j0e1f2a3b4c5_add_community_threat_signals_table.py` | Adds Tier-1 Canonical Skeleton Hashing table `community_threat_signals`. |
| 12 | `k1f2a3b4c5d6_add_threat_lsh_signatures_table.py` | Adds Tier-2 MinHash/LSH `threat_lsh_signatures` with 16 indexed band buckets (`b0..b15`). |
| 13 | `l2g3h4i5j6k7_add_email_opens_and_attachment_actions_tables.py` | Adds `email_opens` and `attachment_actions` tables. |
| 14 | `m3h4i5j6k7l8_add_digest_schedules_and_activity_vectors.py` | Adds `user_digest_schedules` and `threat_vectors` activity columns. |
