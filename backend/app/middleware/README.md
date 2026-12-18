# 🛡️ `backend/app/middleware/` — DDoS & Rate-Limiting Middleware

Protects all API routes against request floods and brute-force abuse.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `ddos_protection.py` | `DDoSRateLimiter` middleware enforcing per-IP sliding-window limits (Auth: 30/60s, Digest: 20/60s, Feedback: 30/60s, Activity: 300/60s), spoofed `X-Forwarded-For` hardening, and payload size guards. |
