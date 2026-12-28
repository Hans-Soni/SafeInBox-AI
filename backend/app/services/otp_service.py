"""Email OTP (One-Time Password) generation, hashing, verification, and email dispatch service."""

import asyncio
import html
import logging
import secrets
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import hashlib
import hmac
from datetime import datetime, timezone
from typing import Tuple
import httpx
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession
from app.config import settings
from app.models.user import EmailOTPVerification
from app.services.log_security import emit_security_audit_log

logger = logging.getLogger(__name__)
_apps_script_client: httpx.AsyncClient | None = None


def _get_apps_script_client() -> httpx.AsyncClient:
    """Reuse a persistent HTTP client with connection pooling for fast OTP email dispatch."""
    global _apps_script_client
    if _apps_script_client is None or _apps_script_client.is_closed:
        _apps_script_client = httpx.AsyncClient(
            follow_redirects=True,
            timeout=httpx.Timeout(8.0, connect=3.0),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
    return _apps_script_client

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def generate_otp() -> str:
    """Generate a cryptographically secure 6-digit numeric OTP code."""
    # secrets.randbelow(900000) produces [0, 899999] -> + 100000 gives exactly [100000, 999999]
    return f"{secrets.randbelow(900000) + 100000}"


def generate_otp_salt() -> str:
    """Generate a random 16-byte cryptographic salt in hex."""
    return secrets.token_hex(16)


def hash_otp(otp: str, salt: str) -> str:
    """Hash the 6-digit OTP code using HMAC-SHA256 with salt."""
    return hmac.new(
        salt.encode("utf-8"),
        otp.strip().encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def verify_otp(otp: str, salt: str, expected_hash: str) -> bool:
    """Verify an input OTP against expected hash in constant time to eliminate timing attacks."""
    try:
        computed = hash_otp(otp, salt)
        return secrets.compare_digest(computed, expected_hash)
    except Exception:
        return False


def generate_otp_email_text(
    recipient_email: str,
    recipient_name: str | None,
    otp_code: str,
    expires_minutes: int = 10,
    purpose: str = "signup"
) -> str:
    """Render a clean plain-text fallback for verification code emails."""
    display_name = (recipient_name or "SafeInbox AI User").strip()
    if purpose == "signin":
        action_line = "complete your SafeInbox AI sign-in"
    elif purpose == "change_password":
        action_line = "authorize your SafeInbox AI password update"
    else:
        action_line = "verify your email address and activate your SafeInbox AI account"

    return (
        f"SafeInbox AI - Security Verification\n"
        f"{'=' * 42}\n\n"
        f"Hello {display_name},\n\n"
        f"Use the 6-digit verification code below to {action_line} ({recipient_email}):\n\n"
        f"    VERIFICATION CODE: {otp_code}\n\n"
        f"This code expires in {expires_minutes} minutes and can only be used once.\n\n"
        f"Security Notice:\n"
        f"- Never share this code with anyone. SafeInbox AI will never ask for it.\n"
        f"- If you did not request this code, ignore this email and secure your password.\n\n"
        f"Need help? Contact the SafeInbox AI Team at safeinboxai@gmail.com\n"
    )


def generate_otp_email_html(
    recipient_email: str,
    recipient_name: str | None,
    otp_code: str,
    expires_minutes: int = 10,
    purpose: str = "signup"
) -> str:
    """Render a refined, email-client-safe verification email with 6-digit tiles."""
    display_name = html.escape(recipient_name or "SafeInbox AI User")
    safe_email = html.escape(recipient_email)
    safe_code = html.escape(str(otp_code).strip())
    contact_email = "safeinboxai@gmail.com"

    if purpose == "signin":
        page_title = "SafeInbox AI Sign-In Verification Code"
        badge_label = "SIGN-IN 2FA"
        badge_bg = "rgba(56,189,248,0.16)"
        badge_border = "rgba(56,189,248,0.45)"
        badge_color = "#7dd3fc"
        accent_color = "#0284c7"
        accent_soft = "#e0f2fe"
        tile_border = "#0ea5e9"
        header_bg = "linear-gradient(135deg,#0f172a 0%,#0c4a6e 100%)"
        heading = "Authorize Your Sign-In"
        action_label = "Account Sign-In (2FA)"
        description = (
            f"Hello <strong style=\"color:#0f172a;\">{display_name}</strong>, we received a sign-in request "
            f"for your SafeInbox AI account. Enter the 6-digit code below to continue."
        )
        notice_action = "sign in to your account"
    elif purpose == "change_password":
        page_title = "SafeInbox AI Password Update Code"
        badge_label = "PASSWORD UPDATE"
        badge_bg = "rgba(167,139,250,0.16)"
        badge_border = "rgba(167,139,250,0.45)"
        badge_color = "#ddd6fe"
        accent_color = "#7c3aed"
        accent_soft = "#ede9fe"
        tile_border = "#8b5cf6"
        header_bg = "linear-gradient(135deg,#0f172a 0%,#4c1d95 100%)"
        heading = "Authorize Password Update"
        action_label = "Password Rotation"
        description = (
            f"Hello <strong style=\"color:#0f172a;\">{display_name}</strong>, use the 6-digit verification "
            f"code below to authorize a password change on your SafeInbox AI account."
        )
        notice_action = "change your password"
    else:
        page_title = "SafeInbox AI Sign-Up Verification Code"
        badge_label = "EMAIL VERIFICATION"
        badge_bg = "rgba(52,211,153,0.16)"
        badge_border = "rgba(52,211,153,0.45)"
        badge_color = "#6ee7b7"
        accent_color = "#059669"
        accent_soft = "#d1fae5"
        tile_border = "#10b981"
        header_bg = "linear-gradient(135deg,#0f172a 0%,#064e3b 100%)"
        heading = "Verify Your Email Address"
        action_label = "New Account Registration"
        description = (
            f"Welcome <strong style=\"color:#0f172a;\">{display_name}</strong>! Thank you for joining "
            f"SafeInbox AI. Enter the 6-digit verification code below to activate your account."
        )
        notice_action = "register this account"

    digit_cells = "".join(
        f'<td style="padding:0 4px;">'
        f'<div style="width:44px;height:56px;line-height:56px;background-color:#ffffff;'
        f'border:2px solid {tile_border};border-radius:12px;'
        f'box-shadow:0 4px 10px rgba(15,23,42,0.06);'
        f'font-family:\'SFMono-Regular\',Consolas,\'Liberation Mono\',Menlo,Courier,monospace;'
        f'font-size:28px;font-weight:800;color:#0f172a;text-align:center;">{html.escape(ch)}</div>'
        f"</td>"
        for ch in safe_code
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{page_title}</title>
</head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
    <!-- Hidden Inbox Preheader -->
    <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">
        Your SafeInbox AI verification code is {safe_code}. Valid for {expires_minutes} minutes.
    </div>

    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#f1f5f9;padding:36px 16px;">
        <tr>
            <td align="center">
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background-color:#ffffff;border:1px solid #e2e8f0;border-radius:20px;overflow:hidden;box-shadow:0 18px 40px -12px rgba(15,23,42,0.14);">

                    <!-- Dark Security Hero Banner -->
                    <tr>
                        <td style="background:{header_bg};padding:26px 32px;">
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                                <tr>
                                    <td valign="middle" align="left">
                                        <table role="presentation" cellspacing="0" cellpadding="0">
                                            <tr>
                                                <td valign="middle" style="width:38px;height:38px;background-color:rgba(255,255,255,0.14);border:1.5px solid rgba(255,255,255,0.28);border-radius:10px;text-align:center;font-size:18px;font-weight:900;color:#ffffff;line-height:38px;font-family:Arial,sans-serif;">
                                                    S
                                                </td>
                                                <td valign="middle" style="padding-left:12px;">
                                                    <div style="font-size:19px;font-weight:800;color:#ffffff;letter-spacing:-0.3px;">
                                                        SafeInbox AI
                                                    </div>
                                                    <div style="font-size:11px;color:#cbd5e1;font-weight:500;margin-top:2px;">
                                                        Zero-Leak Threat Defense &amp; Identity Security
                                                    </div>
                                                </td>
                                            </tr>
                                        </table>
                                    </td>
                                    <td valign="middle" align="right">
                                        <span style="display:inline-block;padding:5px 12px;border-radius:999px;background-color:{badge_bg};border:1px solid {badge_border};color:{badge_color};font-size:10px;font-weight:700;letter-spacing:0.9px;white-space:nowrap;">
                                            {badge_label}
                                        </span>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <!-- Main Content -->
                    <tr>
                        <td style="padding:32px 32px 28px 32px;">
                            <h1 style="margin:0 0 10px 0;font-size:23px;font-weight:800;color:#0f172a;letter-spacing:-0.4px;">
                                {heading}
                            </h1>
                            <p style="margin:0 0 24px 0;font-size:15px;line-height:1.65;color:#475569;">
                                {description}
                            </p>

                            <!-- Verification Code Showcase -->
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#f8fafc;border:1px solid #e2e8f0;border-radius:16px;margin-bottom:24px;">
                                <tr>
                                    <td style="padding:26px 16px;text-align:center;">
                                        <div style="font-size:11px;font-weight:700;letter-spacing:1.6px;text-transform:uppercase;color:{accent_color};margin-bottom:16px;">
                                            One-Time Verification Code
                                        </div>

                                        <table role="presentation" cellspacing="0" cellpadding="0" align="center" style="margin:0 auto;">
                                            <tr>
                                                {digit_cells}
                                            </tr>
                                        </table>

                                        <div style="margin-top:16px;">
                                            <span style="display:inline-block;padding:6px 14px;background-color:#ffffff;border:1px solid #cbd5e1;border-radius:8px;font-size:12px;color:#475569;">
                                                Copy code: <strong style="color:#0f172a;font-family:'SFMono-Regular',Consolas,Menlo,Courier,monospace;letter-spacing:2px;font-size:13px;">{safe_code}</strong>
                                            </span>
                                        </div>

                                        <div style="margin-top:14px;">
                                            <span style="display:inline-block;padding:4px 12px;background-color:{accent_soft};border-radius:999px;font-size:12px;font-weight:600;color:{accent_color};">
                                                Expires in {expires_minutes} minutes &bull; Single-use only
                                            </span>
                                        </div>
                                    </td>
                                </tr>
                            </table>

                            <!-- Request Details (Proper 2-column table, no floats) -->
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#ffffff;border:1px solid #e2e8f0;border-radius:12px;margin-bottom:24px;">
                                <tr>
                                    <td style="padding:12px 16px;font-size:13px;color:#64748b;border-bottom:1px solid #f1f5f9;" align="left">
                                        Verification Type
                                    </td>
                                    <td style="padding:12px 16px;font-size:13px;font-weight:600;color:#0f172a;border-bottom:1px solid #f1f5f9;" align="right">
                                        {action_label}
                                    </td>
                                </tr>
                                <tr>
                                    <td style="padding:12px 16px;font-size:13px;color:#64748b;border-bottom:1px solid #f1f5f9;" align="left">
                                        Account Email
                                    </td>
                                    <td style="padding:12px 16px;font-size:13px;font-weight:600;color:{accent_color};border-bottom:1px solid #f1f5f9;" align="right">
                                        {safe_email}
                                    </td>
                                </tr>
                                <tr>
                                    <td style="padding:12px 16px;font-size:13px;color:#64748b;" align="left">
                                        Code Lifetime
                                    </td>
                                    <td style="padding:12px 16px;font-size:13px;font-weight:600;color:#b45309;" align="right">
                                        {expires_minutes} minutes (auto-purged)
                                    </td>
                                </tr>
                            </table>

                            <!-- Security Notice -->
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#fffbeb;border:1px solid #fde68a;border-left:4px solid #f59e0b;border-radius:10px;margin-bottom:24px;">
                                <tr>
                                    <td style="padding:14px 16px;">
                                        <div style="font-size:12px;font-weight:800;letter-spacing:0.6px;text-transform:uppercase;color:#92400e;margin-bottom:6px;">
                                            Security Notice
                                        </div>
                                        <ul style="margin:0;padding-left:18px;font-size:12px;color:#78350f;line-height:1.6;">
                                            <li>Never share this code with anyone. SafeInbox AI will never ask for your code.</li>
                                            <li>If you did not request to {notice_action}, ignore this email and secure your password.</li>
                                            <li>This code is permanently purged immediately upon verification or expiration.</li>
                                        </ul>
                                    </td>
                                </tr>
                            </table>

                            <!-- Contact Team Box -->
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;">
                                <tr>
                                    <td style="padding:16px;text-align:center;">
                                        <div style="font-size:12px;font-weight:700;color:#0f172a;margin-bottom:4px;">
                                            Need Help or Spotted Suspicious Activity?
                                        </div>
                                        <div style="font-size:13px;color:#475569;">
                                            Contact the SafeInbox AI Team:
                                            <a href="mailto:{contact_email}" style="color:{accent_color};font-weight:700;text-decoration:none;">{contact_email}</a>
                                        </div>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <!-- Footer -->
                    <tr>
                        <td style="background-color:#f8fafc;border-top:1px solid #e2e8f0;padding:18px 32px;text-align:center;font-size:11px;color:#64748b;line-height:1.6;">
                            <div style="font-weight:600;color:#475569;margin-bottom:2px;">
                                SafeInbox AI &bull; Intelligent Email Security &amp; Identity Verification
                            </div>
                            <div>
                                Sent to {safe_email}. Automated message &mdash; for support, email
                                <a href="mailto:{contact_email}" style="color:{accent_color};text-decoration:none;">{contact_email}</a>.
                            </div>
                        </td>
                    </tr>

                </table>
            </td>
        </tr>
    </table>
</body>
</html>"""


def send_smtp_email_sync(
    to_email: str,
    subject: str,
    html_content: str,
    text_content: str | None = None
) -> None:
    """Synchronous SMTP email sender executed in asyncio background worker."""
    if not settings.SMTP_HOST:
        raise ValueError("SMTP_HOST is not configured.")

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"{settings.SMTP_FROM_NAME} <{settings.SMTP_FROM_EMAIL}>"
    msg["To"] = to_email

    if text_content:
        msg.attach(MIMEText(text_content, "plain", "utf-8"))
    part_html = MIMEText(html_content, "html", "utf-8")
    msg.attach(part_html)

    server = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15)
    try:
        if settings.SMTP_TLS:
            server.starttls()
        if settings.SMTP_USER and settings.SMTP_PASSWORD:
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        server.sendmail(settings.SMTP_FROM_EMAIL, [to_email], msg.as_string())
    finally:
        server.quit()


async def dispatch_otp_email(
    recipient_email: str,
    recipient_name: str | None,
    otp_code: str,
    expires_minutes: int = 10,
    purpose: str = "signup"
) -> Tuple[bool, str, str]:
    """
    Format and deliver the 6-digit OTP code to the recipient.
    Supports signup, signin (2FA step-up), and password change authorization.
    Returns (success, message, delivery_mode).
    """
    html_content = generate_otp_email_html(
        recipient_email=recipient_email,
        recipient_name=recipient_name,
        otp_code=otp_code,
        expires_minutes=expires_minutes,
        purpose=purpose
    )
    text_content = generate_otp_email_text(
        recipient_email=recipient_email,
        recipient_name=recipient_name,
        otp_code=otp_code,
        expires_minutes=expires_minutes,
        purpose=purpose
    )
    if purpose == "signin":
        subject = f"SafeInbox AI Sign-In Code: {otp_code}"
    elif purpose == "change_password":
        subject = f"SafeInbox AI Password Update Code: {otp_code}"
    else:
        subject = f"SafeInbox AI Verification Code: {otp_code}"

    # Option 1: Google Apps Script Webhook Relay
    if settings.APPS_SCRIPT_URL:
        try:
            payload = {
                "to": recipient_email,
                "subject": subject,
                "html": html_content,
                "text": text_content,
                "secret": settings.APPS_SCRIPT_SECRET or "safeinbox_secret_key"
            }
            client = _get_apps_script_client()
            resp = await client.post(settings.APPS_SCRIPT_URL, json=payload)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("success"):
                    emit_security_audit_log(
                        event_type="AUTH_OTP_DISPATCHED_APPS_SCRIPT",
                        outcome="SUCCESS",
                        email=recipient_email,
                        details={"delivery_mode": "apps_script", "expires_minutes": expires_minutes},
                        severity="INFO"
                    )
                    logger.info("Successfully delivered OTP code email to %s via Google Apps Script", recipient_email)
                    return True, f"Verification code sent via email to {recipient_email}.", "apps_script"
                else:
                    raise ValueError(data.get("error", "Apps Script error response"))
            else:
                raise ValueError(f"HTTP {resp.status_code}: {resp.text}")
        except Exception as err:
            logger.error("Failed to send verification code email via Apps Script to %s: %s", recipient_email, err)
            emit_security_audit_log(
                event_type="AUTH_OTP_DISPATCH_APPS_SCRIPT_FAILED",
                outcome="ERROR",
                email=recipient_email,
                details={"error": str(err)},
                severity="WARNING"
            )
            if not settings.SMTP_HOST:
                return False, f"Failed to send email via Google Apps Script: {err}", "apps_script_error"

    # Option 2: Direct SMTP Server Delivery
    if settings.SMTP_HOST:
        try:
            await asyncio.to_thread(send_smtp_email_sync, recipient_email, subject, html_content, text_content)
            emit_security_audit_log(
                event_type="AUTH_OTP_DISPATCHED_SMTP",
                outcome="SUCCESS",
                email=recipient_email,
                details={"delivery_mode": "smtp", "expires_minutes": expires_minutes},
                severity="INFO"
            )
            return True, f"Verification code sent via email to {recipient_email}.", "smtp"
        except Exception as err:
            logger.error("Failed to send verification code email via SMTP to %s: %s", recipient_email, err)
            emit_security_audit_log(
                event_type="AUTH_OTP_DISPATCH_SMTP_FAILED",
                outcome="ERROR",
                email=recipient_email,
                details={"error": str(err)},
                severity="WARNING"
            )
            return False, f"Failed to send email via SMTP: {err}", "smtp_error"

    # Development / Simulated mode when SMTP is not configured
    emit_security_audit_log(
        event_type="AUTH_OTP_DISPATCHED_SIMULATED",
        outcome="SUCCESS",
        email=recipient_email,
        details={
            "delivery_mode": "simulated_preview",
            "expires_minutes": expires_minutes,
            "dev_notice": "SMTP_HOST not configured. Set SMTP_HOST in .env for production email delivery."
        },
        severity="INFO"
    )
    logger.info(
        "DEVELOPMENT MODE: OTP code for %s is [%s] (expires in %d min)",
        recipient_email,
        otp_code,
        expires_minutes
    )
    return True, f"Verification code generated (simulated dev delivery) for {recipient_email}.", "simulated_preview"


async def cleanup_otp_record(
    db: AsyncSession,
    email: str | None = None,
    record: EmailOTPVerification | None = None
) -> None:
    """
    Ensure zero lingering OTPs in database.
    Immediately deletes the completed OTP verification record, any record matching email,
    and purges all expired OTP records across the entire database.
    """
    try:
        now = utcnow()
        if record is not None:
            await db.delete(record)
        if email:
            await db.execute(delete(EmailOTPVerification).where(EmailOTPVerification.email == email))
        await db.execute(delete(EmailOTPVerification).where(EmailOTPVerification.expires_at < now))
        await db.commit()
    except Exception as err:
        logger.warning("Error during OTP cleanup: %s", err)
        try:
            await db.rollback()
        except Exception:
            pass


