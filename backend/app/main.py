"""Main FastAPI application entrypoint for SafeInbox AI Cloud Backend."""

from contextlib import asynccontextmanager
from typing import AsyncGenerator
from fastapi import FastAPI, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.config import settings
from app.database import init_db
from app.middleware.ddos_protection import DDoSRateLimitMiddleware, MaxPayloadSizeMiddleware
from app.routers import (
    auth_router,
    email_router,
    feedback_router,
    health_router,
    url_router,
    digest_router,
    activity_router,
)


class SecurityTransportMiddleware(BaseHTTPMiddleware):
    """Enforces HTTPS and attaches strict transport & defense-in-depth headers."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Check protocol scheme (accounting for Cloud Run / reverse-proxy X-Forwarded-Proto)
        proto = request.headers.get("x-forwarded-proto", request.url.scheme).lower()
        host = request.headers.get("host", request.url.hostname or "").split(":")[0].lower()
        is_local = host in ("localhost", "127.0.0.1", "testserver")

        # In production or when FORCE_HTTPS is true, enforce HTTPS strictly
        if settings.is_https_enforced and proto != "https" and not is_local:
            if request.method in ("GET", "HEAD"):
                secure_url = str(request.url.replace(scheme="https"))
                return RedirectResponse(url=secure_url, status_code=status.HTTP_308_PERMANENT_REDIRECT)
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "HTTPS required. Insecure plain HTTP access is blocked."}
            )

        # Validate host if restricted
        if settings.ALLOWED_HOSTS and settings.ALLOWED_HOSTS != ["*"]:
            if host not in settings.ALLOWED_HOSTS and not is_local:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Host header."}
                )

        response = await call_next(request)

        # Enforce HSTS (Strict-Transport-Security)
        hsts_value = f"max-age={settings.HSTS_MAX_AGE_SECONDS}"
        if settings.HSTS_INCLUDE_SUBDOMAINS:
            hsts_value += "; includeSubDomains"
        if settings.HSTS_PRELOAD:
            hsts_value += "; preload"
        response.headers["Strict-Transport-Security"] = hsts_value

        # Content and Framing Defenses
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        content_type = response.headers.get("content-type", "").lower()
        if content_type.startswith("text/html") or request.url.path in ("/privacy", "/privacy-policy"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none';"
            )
        else:
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none';"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["X-XSS-Protection"] = "0"
        response.headers["Permissions-Policy"] = (
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
            "magnetometer=(), microphone=(), payment=(), usb=()"
        )
        return response


async def _bg_init_db() -> None:
    """Initialize DB schema in background on production cold start so PORT 8080 binds immediately."""
    import logging
    try:
        await init_db()
    except Exception as exc:
        logging.getLogger(__name__).warning("Background init_db warning: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Startup and shutdown lifecycle handler."""
    import asyncio
    if settings.ENVIRONMENT.lower() == "production":
        if (
            not settings.SECRET_KEY
            or settings.SECRET_KEY == "safeinbox-ai-secret-key-change-in-production-2026-secure"
            or len(settings.SECRET_KEY) < 32
        ):
            raise RuntimeError("SECURITY VIOLATION: Default or weak SECRET_KEY is not permitted in production.")
        if settings.APPS_SCRIPT_SECRET == "safeinbox_secret_key":
            raise RuntimeError("SECURITY VIOLATION: Default APPS_SCRIPT_SECRET is not permitted in production.")
        asyncio.create_task(_bg_init_db())
    else:
        await init_db()
    yield


_is_prod = settings.ENVIRONMENT.lower() == "production"

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Asynchronous cloud threat intelligence backend and 15-day security audit digest for SafeInbox AI.",
    lifespan=lifespan,
    docs_url=None if _is_prod else "/docs",
    redoc_url=None if _is_prod else "/redoc",
    openapi_url=None if _is_prod else "/openapi.json",
)

# Security and HTTPS enforcement middleware
app.add_middleware(SecurityTransportMiddleware)
app.add_middleware(DDoSRateLimitMiddleware)
app.add_middleware(MaxPayloadSizeMiddleware)

# CORS configuration allowing Chrome extensions and web apps
_cors_has_wildcard = settings.CORS_ORIGINS == ["*"] or "*" in settings.CORS_ORIGINS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=not _cors_has_wildcard,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API Routers
app.include_router(health_router)
app.include_router(auth_router)
app.include_router(url_router)
app.include_router(email_router)
app.include_router(feedback_router)
app.include_router(digest_router)
app.include_router(activity_router)


@app.get("/")
async def root() -> dict[str, str]:
    """Root metadata endpoint."""
    return {
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "status": "online",
        "docs_url": "/docs"
    }


NOT_FOUND_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>404 — Page Not Found | SafeInbox AI</title>
  <style>
    body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #090d16; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; padding: 24px; box-sizing: border-box; }
    .card { max-width: 520px; width: 100%; background: #0f172a; border: 1px solid #1e293b; border-radius: 16px; padding: 36px 32px; text-align: center; box-shadow: 0 20px 45px rgba(0, 0, 0, 0.45); }
    .code { font-size: 64px; font-weight: 800; line-height: 1; color: #FFA586; margin-bottom: 10px; letter-spacing: -2px; }
    h1 { margin: 0 0 10px; font-size: 22px; color: #f8fafc; }
    p { margin: 0 0 24px; font-size: 14.5px; color: #94a3b8; line-height: 1.6; }
    .actions { display: flex; gap: 12px; justify-content: center; flex-wrap: wrap; }
    .btn { display: inline-block; padding: 10px 18px; border-radius: 8px; font-size: 13.5px; font-weight: 600; text-decoration: none; }
    .btn-primary { background: #FFA586; color: #10152F; }
    .btn-secondary { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; }
  </style>
</head>
<body>
  <main class="card">
    <div class="code">404</div>
    <h1>Page Not Found</h1>
    <p>The requested SafeInbox AI route does not exist or has been moved.</p>
    <div class="actions">
      <a class="btn btn-primary" href="/">Service Home</a>
      <a class="btn btn-secondary" href="/privacy">Privacy Policy</a>
    </div>
  </main>
</body>
</html>"""


@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException) -> Response:
    """Serve branded 404 HTML for browser requests while preserving JSON 404s for API clients."""
    if exc.status_code == status.HTTP_404_NOT_FOUND:
        accept = request.headers.get("accept", "").lower()
        is_api_path = request.url.path.startswith("/api/")
        if not is_api_path and ("text/html" in accept or "application/json" not in accept):
            return HTMLResponse(content=NOT_FOUND_HTML, status_code=status.HTTP_404_NOT_FOUND)
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=getattr(exc, "headers", None),
    )
