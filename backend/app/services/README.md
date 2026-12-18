# ⚙️ `backend/app/services/` — Core Security & Intelligence Services

Business logic, cryptographic helpers, threat analyzers, and email relays.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `__init__.py` | Package marker. |
| `auth_service.py` | Scrypt hashing, constant-time dummy verification, Gestalt + Levenshtein password dissimilarity, 5-password history check, JWT access tokens, single-use rotating refresh tokens, and sliding-window `enforce_rate_limit`. |
| `otp_service.py` | Cryptographic 6-digit OTP generation/hashing, pooled `httpx.AsyncClient` Apps Script relay + SMTP fallback, and immediate DB cleanup. |
| `digest_service.py` | Compiles 15-day DB + client audit reports, sends via `_send_digest_email_with_fallback` (supporting optional `senior_email` forwarding), and runs 30-day rolling DB purge. |
| `activity_service.py` | Persists and queries user email opens, URL clicks, and attachment actions. |
| `url_analyzer.py` | Server-side URL threat scoring and IOC normalization. |
| `email_analyzer.py` | Server-side email phishing, DMARC/SPF/DKIM spoofing, and Manipulation Radar engine. |
| `attachment_analyzer.py` | Server-side attachment double-extension, RTLO, executable, macro, and archive inspector. |
| `redirect_unroller.py` | SSRF-protected HTTP redirect chain unroller (blocks private/loopback IPv4/IPv6, 5-hop cap, 10m LRU cache). |
| `canonical_skeleton.py` | Tier-1 invariant template canonicalizer and SHA-256 consensus hashing. |
| `lsh_engine.py` | Tier-2 MinHash + 16-band Locality-Sensitive Hashing (LSH) for fuzzy phishing mutation detection. |
| `community_service.py` | Aggregates Tier-1 and Tier-2 zero-PII community threat signals. |
| `dataset_manager.py` | Deterministic hash-based train/val/test splitting with mathematical `assert_zero_leakage` verification. |
| `log_security.py` | CRLF/log-injection-proof structured security audit logging (`emit_security_audit_log`). |
