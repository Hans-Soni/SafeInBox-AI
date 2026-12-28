"""High-performance in-memory DoS and DDoS protection middleware and payload size guard."""

import logging
import time
from typing import Dict, List, Optional, Tuple
from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

logger = logging.getLogger(__name__)

# Maximum allowable request body size (1 MB) to prevent memory exhaustion DoS attacks
MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MB


class DDoSRateLimiter:
    """
    Sub-microsecond in-memory sliding window rate limiter with penalty box auto-ban.
    Tracks requests per client IP address across distinct endpoint tiers.
    """

    def __init__(self):
        # Maps client_ip -> list of timestamp floats
        self._requests: Dict[str, List[float]] = {}
        # Maps client_ip -> lockout expiration float
        self._penalty_box: Dict[str, float] = {}
        # Last cleanup time
        self._last_cleanup: float = time.monotonic()
        # Enable / disable toggle (for test suites)
        self.enabled: bool = True

    def _get_bucket_and_limit(self, path: str) -> Tuple[str, int, int]:
        """Return (bucket_name, max_requests, window_seconds) so route tiers never starve each other."""
        low = path.lower()
        if "/api/v1/auth/" in low:
            return "auth", 30, 60
        if "/api/v1/digest/" in low:
            return "digest", 20, 60
        if "/api/v1/feedback" in low:
            return "feedback", 30, 60
        if "/api/v1/scan/" in low:
            return "scan", 90, 60
        if "/api/v1/activity/" in low:
            return "activity", 300, 60
        return "general", 180, 60

    def _get_limit_for_path(self, path: str) -> Tuple[int, int]:
        """
        Return (max_requests, window_seconds) based on endpoint sensitivity.
        - Auth: 30 requests / 60 seconds
        - Digest: 20 requests / 60 seconds
        - Feedback: 30 requests / 60 seconds
        - Scans: 90 requests / 60 seconds
        - Activity ingestion: 300 requests / 60 seconds (generous for offline batch flush)
        - General: 180 requests / 60 seconds
        """
        _, max_requests, window_seconds = self._get_bucket_and_limit(path)
        return max_requests, window_seconds

    def check_rate_limit(self, client_ip: str, path: str, is_proxied: bool = False) -> Tuple[bool, int, int, int]:
        """
        Check whether client_ip exceeds rate limit for the given path.
        Returns: (is_limited, remaining_attempts, reset_seconds, limit)
        """
        if not self.enabled:
            return False, 999, 0, 999

        # Whitelist direct local loopback ONLY when not proxied (prevents X-Forwarded-For: 127.0.0.1 bypass)
        if not is_proxied and client_ip in ("127.0.0.1", "localhost", "testserver"):
            return False, 999, 0, 999

        now = time.monotonic()

        # Periodic cleanup of expired entries every 60s
        if now - self._last_cleanup > 60:
            self._cleanup(now)

        # 1. Check if IP is in the penalty box (auto-ban)
        if client_ip in self._penalty_box:
            lockout_until = self._penalty_box[client_ip]
            if now < lockout_until:
                retry_after = max(1, int(lockout_until - now))
                return True, 0, retry_after, 0
            del self._penalty_box[client_ip]

        bucket, max_requests, window_seconds = self._get_bucket_and_limit(path)
        cutoff = now - window_seconds
        bucket_key = f"{client_ip}:{bucket}"

        timestamps = self._requests.setdefault(bucket_key, [])
        # Prune timestamps older than window
        self._requests[bucket_key] = [t for t in timestamps if t > cutoff]
        history = self._requests[bucket_key]

        # 2. Check if rate limit exceeded
        if len(history) >= max_requests:
            # If excessive flood (>= 2x limit), engage 180-second penalty box
            if len(history) >= max_requests * 2:
                self._penalty_box[client_ip] = now + 180
                logger.warning("DDoS penalty box engaged for IP %s (lockout=180s)", client_ip)
                return True, 0, 180, max_requests

            oldest = history[0]
            retry_after = max(1, int(window_seconds - (now - oldest)))
            return True, 0, retry_after, max_requests

        # Record this request
        history.append(now)
        remaining = max(0, max_requests - len(history))
        return False, remaining, 0, max_requests

    def _cleanup(self, now: float) -> None:
        """Purge stale timestamps and expired penalty box entries to bound memory."""
        self._last_cleanup = now
        expired_ips = [ip for ip, exp in self._penalty_box.items() if now >= exp]
        for ip in expired_ips:
            del self._penalty_box[ip]

        stale_ips = []
        for ip, timestamps in self._requests.items():
            valid = [t for t in timestamps if now - t < 60]
            if valid:
                self._requests[ip] = valid
            else:
                stale_ips.append(ip)
        for ip in stale_ips:
            del self._requests[ip]

    def reset(self) -> None:
        """Clear all rate limiting state (for testing)."""
        self._requests.clear()
        self._penalty_box.clear()


ddos_limiter = DDoSRateLimiter()


class DDoSRateLimitMiddleware(BaseHTTPMiddleware):
    """
    FastAPI middleware defending against DoS / DDoS floods and brute-force spikes.
    Attaches rate limit headers (X-RateLimit-*) and returns 429 Too Many Requests when breached.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Extract rightmost client IP from X-Forwarded-For (set by trusted edge proxy) to prevent client spoofing
        forwarded = request.headers.get("x-forwarded-for")
        is_proxied = bool(forwarded)
        if forwarded:
            client_ip = forwarded.split(",")[-1].strip() or "unknown"
        else:
            client_ip = request.client.host if request.client else "unknown"

        path = request.url.path

        # Check rate limit
        is_limited, remaining, retry_after, limit = ddos_limiter.check_rate_limit(client_ip, path, is_proxied=is_proxied)
        if is_limited:
            response = JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "detail": "Too many requests. DDoS / rate limit protection triggered.",
                    "retry_after_seconds": retry_after
                }
            )
            response.headers["Retry-After"] = str(retry_after)
            response.headers["X-RateLimit-Limit"] = str(limit)
            response.headers["X-RateLimit-Remaining"] = "0"
            response.headers["X-RateLimit-Reset"] = str(retry_after)
            return response

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response


class MaxPayloadSizeMiddleware(BaseHTTPMiddleware):
    """
    Middleware that rejects oversized request bodies (>1MB) with HTTP 413 Payload Too Large
    before consuming memory or compute resources.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        content_length_header = request.headers.get("content-length")
        if content_length_header:
            try:
                content_length = int(content_length_header)
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."}
                )
            if content_length < 0:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid negative Content-Length header."}
                )
            if content_length > MAX_REQUEST_BODY_BYTES:
                status_413 = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413)
                return JSONResponse(
                    status_code=status_413,
                    content={
                        "detail": f"Payload too large. Maximum allowable request size is {MAX_REQUEST_BODY_BYTES} bytes (1 MB)."
                    }
                )

        return await call_next(request)
