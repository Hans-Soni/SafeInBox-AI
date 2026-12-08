"""Health check and readiness probe router."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, status
from fastapi.responses import HTMLResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.schemas.feedback import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, status_code=status.HTTP_200_OK)
@router.get("/api/v1/health", response_model=HealthResponse, status_code=status.HTTP_200_OK)
async def health_check(db: AsyncSession = Depends(get_db)) -> HealthResponse:
    """Readiness probe for Cloud Run and container orchestrators."""
    db_status = "connected"
    try:
        await db.execute(text("SELECT 1"))
    except Exception as exc:
        db_status = f"unhealthy: {exc}"

    return HealthResponse(
        status="healthy" if db_status == "connected" else "degraded",
        version=settings.VERSION,
        environment=settings.ENVIRONMENT,
        database=db_status,
        timestamp=datetime.now(timezone.utc)
    )


PRIVACY_POLICY_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SafeInbox AI — Privacy Policy</title>
  <style>
    body { margin: 0; padding: 32px 16px; background: #090d16; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height: 1.65; }
    .wrap { max-width: 820px; margin: 0 auto; background: #0f172a; border: 1px solid #1e293b; border-radius: 14px; padding: 36px 32px; }
    h1 { margin: 0 0 6px; font-size: 26px; color: #f8fafc; }
    .meta { font-size: 13px; color: #94a3b8; margin-bottom: 24px; padding-bottom: 16px; border-bottom: 1px solid #1e293b; }
    h2 { font-size: 17px; color: #FFA586; margin: 24px 0 8px; }
    p, li { font-size: 14.5px; color: #cbd5e1; }
    ul { padding-left: 20px; }
    code { background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #38bdf8; font-size: 13px; }
    .footer { margin-top: 28px; padding-top: 16px; border-top: 1px solid #1e293b; font-size: 12.5px; color: #94a3b8; }
  </style>
</head>
<body>
  <main class="wrap">
    <h1>SafeInbox AI — Privacy Policy</h1>
    <div class="meta">Effective Date: December 3, 2026 &bull; Version 1.0.1 &bull; Architecture: Local-First &amp; Zero-Knowledge Cloud Sync</div>

    <h2>1. Overview &amp; Core Privacy Commitment</h2>
    <p>SafeInbox AI is a browser security extension designed to detect phishing links, deceptive emails, QR-code phishing (quishing), and suspicious attachment traps. All core threat detection runs locally inside your browser using bundled ONNX Runtime Web neural networks and deterministic heuristics.</p>

    <h2>2. Data Processed Locally in Your Browser</h2>
    <ul>
      <li><strong>Email &amp; URL Inspection:</strong> Email body text, sender headers, hyperlinks, QR targets, and attachment filenames are analyzed locally inside your browser. Raw email bodies are never permanently retained by SafeInbox AI servers.</li>
      <li><strong>Local Storage:</strong> Scan caches (keyed by SHA-256 digests), user-labeled Safe/Threat feedback, and ephemeral session state are stored locally in <code>chrome.storage.local</code> and <code>chrome.storage.session</code>.</li>
      <li><strong>No Remote Code Execution:</strong> All scripts, WebAssembly binaries, and ML models are bundled inside the extension package.</li>
    </ul>

    <h2>3. Optional Cloud Intelligence, Account Data &amp; Zero-Knowledge Encryption</h2>
    <ul>
      <li><strong>Authentication:</strong> If you create an account, we store your email address, salted password hash, unique User Index ID, Terms consent timestamp, and ephemeral 6-digit OTP verification codes (which are immediately purged upon verification or expiration).</li>
      <li><strong>Zero-Knowledge Activity Logs:</strong> When cloud synchronization is enabled, sensitive metadata (such as email subjects, sender addresses, URLs, and attachment filenames) is encrypted client-side using <strong>AES-256-GCM</strong> before leaving your browser.</li>
      <li><strong>Community Threat Defense:</strong> Crowd-sourced threat consensus uses irreversible SHA-256 and Locality-Sensitive Hashing (LSH) fingerprints containing zero personal identity or raw message text.</li>
    </ul>

    <h2>4. 30-Day Rolling Retention &amp; 15-Day Security Digest</h2>
    <p>Activity logs (emails viewed, URLs clicked, and attachment actions) and Security Audit Digest logs are saved for an automated <strong>30-day rolling retention period</strong>, after which records older than 30 days are permanently purged from our database. Every 15 days, your scheduled Security Digest email compiles and shares activity from the <strong>last 15 days</strong>.</p>

    <h2>5. Data Sharing &amp; Third Parties</h2>
    <p>SafeInbox AI does <strong>not</strong> sell, rent, or trade user data, browsing history, or email metadata to advertisers, data brokers, or third parties. Data is transmitted strictly over encrypted HTTPS connections only to the SafeInbox AI backend APIs and your configured email delivery relay for 15-day digests and OTP verification.</p>

    <h2>6. Your Controls &amp; Deletion</h2>
    <p>You can use local browser scanning offline, disable cloud sync, toggle or customize your 15-day digest schedule, sign out (which immediately clears local session data and cached tokens), or trigger a purge of your stored 15-day activity history at any time via the extension Side Panel or API.</p>

    <div class="footer">
      <div>SafeInbox AI Security Team &bull; Contact: <code>safeinboxai@gmail.com</code></div>
      <div style="margin-top: 12px; padding-top: 12px; border-top: 1px dashed #1e293b; display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
        <span>Built &amp; Maintained by</span>
        <a href="https://hans-soni.github.io/" target="_blank" rel="noopener noreferrer" style="display: inline-flex; align-items: center; gap: 6px; padding: 4px 12px; border-radius: 999px; background: rgba(255, 165, 134, 0.08); border: 1px solid rgba(255, 165, 134, 0.28); color: #f8fafc; text-decoration: none; font-weight: 600;">
          <span style="width: 6px; height: 6px; border-radius: 50%; background: #FFA586;"></span>
          <span>Hans Soni</span>
          <span style="color: #FFA586; font-weight: 500;">hans-soni.github.io ↗</span>
        </a>
      </div>
    </div>
  </main>
</body>
</html>"""


@router.get("/privacy", response_class=HTMLResponse, status_code=status.HTTP_200_OK)
@router.get("/privacy-policy", response_class=HTMLResponse, status_code=status.HTTP_200_OK)
async def privacy_policy() -> HTMLResponse:
    """Public Privacy Policy HTML page for Chrome Web Store and Microsoft Edge Add-ons compliance."""
    return HTMLResponse(content=PRIVACY_POLICY_HTML, status_code=status.HTTP_200_OK)

