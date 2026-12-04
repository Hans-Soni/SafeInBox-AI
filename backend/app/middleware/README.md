# `backend/app/middleware/` — Security & Rate-Limiting Middleware

## Files in This Folder

| File | Purpose |
| --- | --- |
| `ddos_protection.py` | Sliding-window IP rate limiting (`DDoSRateLimitMiddleware` with spoof-resistant rightmost `X-Forwarded-For` parsing), payload size limits (`MaxPayloadSizeMiddleware`), and HTTPS/HSTS/CSP transport hardening (`SecurityTransportMiddleware`). |
