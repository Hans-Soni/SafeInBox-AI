# `backend/app/middleware/` — Security & Rate-Limiting Middleware

Protects every incoming FastAPI HTTP request before it reaches application routers.

## Files & Their Use

| File | Use |
| --- | --- |
| `ddos_protection.py` | Implements `DDoSRateLimitMiddleware` (sliding-window IP rate limiting with spoof-resistant rightmost `X-Forwarded-For` parsing), `MaxPayloadSizeMiddleware` (rejects oversized or malformed `Content-Length` requests), and `SecurityTransportMiddleware` (enforces HTTPS/HSTS and strict CSP headers). |
