# `backend/app/services/` — Business, Security & Threat Analysis Services

Core backend logic cleanly decoupled from HTTP routing.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `__init__.py` | Marks `services` as a Python package. |
| `activity_service.py` | Persists and queries 15-day activity logs, enforces defanging, and executes rolling 15-day purges. |
| `attachment_analyzer.py` | Server-side Feature 6 attachment scanner (double extensions, RTLO, executables, scripts, disk images, macros, password archives). |
| `auth_service.py` | Password policy, scrypt hashing, Levenshtein/Gestalt password similarity checks, JWT creation/revocation, and rotating refresh token logic. |
| `canonical_skeleton.py` | Tier 1 Zero-PII canonical skeleton hashing for invariant phishing template matching. |
| `community_service.py` | Coordinates Tier 1 skeleton and Tier 2 LSH consensus lookups and reporting without storing PII. |
| `dataset_manager.py` | Deterministic hash-based train/val/test splitting with mathematical zero-leakage verification (`assert_zero_leakage`). |
| `digest_service.py` | Compiles DB-driven 15-day email/URL/attachment security digests, renders responsive HTML reports, dispatches via Apps Script/SMTP, and purges >15-day logs. |
| `email_analyzer.py` | Server-side email threat engine (DMARC/SPF/DKIM spoofing, lookalike domains, manipulation radar, QR & attachment checks). |
| `log_security.py` | Log-injection (CRLF/control-char) sanitization and secret-redaction helpers. |
| `lsh_engine.py` | Tier 2 MinHash & 16-band Locality-Sensitive Hashing (LSH) engine for O(1) fuzzy phishing mutation detection. |
| `otp_service.py` | Generates, hashes, emails (via Google Apps Script / SMTP), verifies, and immediately purges ephemeral 6-digit OTPs. |
| `redirect_unroller.py` | SSRF-safe shortlink & redirect-chain unroller (blocks private/loopback/link-local IPs, caps at 5 hops, 10m LRU cache). |
| `url_analyzer.py` | Server-side URL threat analyzer (homographs, DGA/entropy, private IPs, SQLi/traversal, redirect unrolling, IOC caching). |
