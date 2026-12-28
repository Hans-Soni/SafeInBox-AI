"""15-Day Security & Threat Audit Digest Service."""

import asyncio
from datetime import datetime, timezone, timedelta
import html
import logging
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import List, Tuple, Optional, Dict, Any
import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.digest import SecurityDigestLog, UserDigestSchedule
from app.models.threat import ScanAuditLog, UrlClickLog
from app.models.activity import EmailOpenLog, AttachmentActionLog
from app.models.user import User, generate_user_index_id
from app.schemas.digest import AttachmentActionItem, DigestSendRequest, EmailRecordItem, UrlClickItem

logger = logging.getLogger(__name__)


def generate_digest_html(
    user_email: str,
    user_name: str,
    period_start: str,
    period_end: str,
    records: List[EmailRecordItem],
    url_clicks: Optional[List[UrlClickItem]] = None,
    user_index_id: Optional[str] = None,
    attachment_actions: Optional[List[AttachmentActionItem]] = None
) -> str:
    """
    Render a clean, high-contrast, responsive HTML email report for the 15-day period.
    Includes:
    - Summary risk statistics (Emails Viewed, URLs Clicked, Attachments Opened/Downloaded, Threats Flagged)
    - All emails viewed (senders, receivers, time-slabs, ML threat scores, threat vectors)
    - Comprehensive 15-day URL click history
    - Comprehensive 15-day attachment download / open / audit history
    - 15-day retention policy notification
    """
    total_emails = len(records)
    att_list = attachment_actions or []
    total_attachments = len(att_list)
    threats = [r for r in records if r.composite_risk >= 35 or r.risk_level in ("HIGH", "CRITICAL", "MEDIUM")]
    att_threats = [a for a in att_list if a.risk_score >= 35 or a.risk_level in ("HIGH", "CRITICAL", "MEDIUM")]
    threat_count = len(threats) + len(att_threats)
    safe_count = total_emails - threat_count

    # Aggregate URL clicks from both explicit url_clicks and individual record clicked_urls
    aggregated_clicks: List[UrlClickItem] = []
    seen_click_keys = set()

    # 1. Clicks from request.url_clicks
    if url_clicks:
        for c in url_clicks:
            key = (c.url, str(c.timestamp))
            if key not in seen_click_keys:
                seen_click_keys.add(key)
                aggregated_clicks.append(c)

    # 2. Clicks from inside individual email records
    for r in records:
        for c in r.clicked_urls:
            key = (c.url, str(c.timestamp))
            if key not in seen_click_keys:
                seen_click_keys.add(key)
                # Attach email subject/sender context if missing
                if not getattr(c, "email_subject", None):
                    c.email_subject = r.subject
                if not getattr(c, "sender", None):
                    c.sender = r.sender
                aggregated_clicks.append(c)

    total_clicks = len(aggregated_clicks)

    # Render individual email record rows
    record_cards_html = ""
    if not records:
        record_cards_html = """
        <div style="background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:24px;text-align:center;color:#94a3b8;font-size:14px;">
            No webmail scan activity recorded during this 15-day time-slab.
        </div>
        """
    else:
        for idx, rec in enumerate(records, 1):
            is_threat = rec.composite_risk >= 35 or rec.risk_level in ("HIGH", "CRITICAL", "MEDIUM")
            badge_color = "#ef4444" if rec.composite_risk >= 60 else "#f59e0b" if rec.composite_risk >= 35 else "#10b981"
            badge_bg = "#450a0a" if rec.composite_risk >= 60 else "#451a03" if rec.composite_risk >= 35 else "#064e3b"

            # Render clicked URLs inside this email
            clicks_html = ""
            if rec.clicked_urls:
                clicks_list_items = ""
                for click in rec.clicked_urls:
                    c_threat = click.risk_score >= 35 or click.risk_level in ("SUSPICIOUS", "MALICIOUS", "THREAT", "HIGH", "CRITICAL")
                    c_color = "#ef4444" if c_threat else "#10b981"
                    c_defanged = click.defanged or click.url.replace(".", "[.]").replace("http://", "hxxp://").replace("https://", "hxxps://")
                    c_time = str(click.timestamp) if click.timestamp else "Logged"
                    clicks_list_items += f"""
                    <div style="background:#090d16;border:1px solid #1e293b;border-radius:6px;padding:8px 12px;margin-top:6px;font-size:12px;display:flex;justify-content:space-between;align-items:center;">
                        <div>
                            <span style="font-family:monospace;color:#38bdf8;word-break:break-all;">{html.escape(c_defanged)}</span>
                            <span style="color:#64748b;font-size:10px;margin-left:8px;">&bull; {html.escape(c_time)}</span>
                        </div>
                        <span style="color:{c_color};font-weight:bold;margin-left:10px;white-space:nowrap;">Risk: {click.risk_score:.0f}/100</span>
                    </div>
                    """
                clicks_html = f"""
                <div style="margin-top:12px;padding-top:10px;border-top:1px dashed #334155;">
                    <div style="font-size:12px;font-weight:bold;color:#f8fafc;margin-bottom:4px;">
                        🔗 URL Clicks in this email ({len(rec.clicked_urls)}):
                    </div>
                    {clicks_list_items}
                </div>
                """
            else:
                clicks_html = """
                <div style="margin-top:10px;font-size:12px;color:#64748b;font-style:italic;">
                    No links were clicked in this email.
                </div>
                """

            vectors_badge = ""
            if rec.threat_vectors:
                vectors_badge = f"""
                <div style="margin-top:8px;">
                    <span style="font-size:11px;color:#cbd5e1;">Vectors: </span>
                    {" ".join(f'<span style="background:#1e293b;color:#fca5a5;padding:2px 6px;border-radius:4px;font-size:11px;margin-right:4px;">{html.escape(v)}</span>' for v in rec.threat_vectors)}
                </div>
                """

            record_cards_html += f"""
            <div style="background:#0f172a;border:1px solid {'#991b1b' if is_threat else '#1e293b'};border-radius:10px;padding:18px;margin-bottom:16px;">
                <div style="display:flex;justify-content:space-between;align-items:flex-start;border-bottom:1px solid #1e293b;padding-bottom:10px;margin-bottom:10px;">
                    <div>
                        <span style="font-size:15px;font-weight:bold;color:#f8fafc;">#{idx}. {html.escape(rec.subject or '(No Subject)')}</span>
                    </div>
                    <span style="background:{badge_bg};color:{badge_color};border:1px solid {badge_color};padding:3px 10px;border-radius:12px;font-size:12px;font-weight:bold;white-space:nowrap;">
                        ML Score: {rec.composite_risk:.0f}/100 ({html.escape(rec.risk_level)})
                    </span>
                </div>
                
                <table style="width:100%;font-size:13px;color:#cbd5e1;border-collapse:collapse;margin-bottom:8px;">
                    <tr>
                        <td style="padding:3px 0;width:110px;color:#94a3b8;font-weight:600;">Sender:</td>
                        <td style="padding:3px 0;color:#f1f5f9;font-weight:500;">{html.escape(rec.sender)}</td>
                    </tr>
                    <tr>
                        <td style="padding:3px 0;color:#94a3b8;font-weight:600;">Receiver:</td>
                        <td style="padding:3px 0;color:#f1f5f9;font-weight:500;">{html.escape(rec.receiver)}</td>
                    </tr>
                    <tr>
                        <td style="padding:3px 0;color:#94a3b8;font-weight:600;">Time-Slab:</td>
                        <td style="padding:3px 0;color:#94a3b8;">{html.escape(rec.time_slab or rec.date_iso or str(rec.timestamp) or 'Recorded')}</td>
                    </tr>
                    <tr>
                        <td style="padding:3px 0;color:#94a3b8;font-weight:600;">ML Breakdown:</td>
                        <td style="padding:3px 0;color:#94a3b8;">Text Threat: <strong style="color:#f8fafc;">{rec.text_threat_score:.0f}%</strong> | URL Threat: <strong style="color:#f8fafc;">{rec.url_threat_score:.0f}%</strong></td>
                    </tr>
                </table>
                
                {vectors_badge}
                {clicks_html}
            </div>
            """

    # Render dedicated 15-day URL click history section
    url_clicks_section_html = ""
    if not aggregated_clicks:
        url_clicks_section_html = """
        <div style="background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:20px;text-align:center;color:#94a3b8;font-size:13px;">
            No hyperlink clicks were performed in webmail during this 15-day audit period.
        </div>
        """
    else:
        clicks_items_html = ""
        for c_idx, click in enumerate(aggregated_clicks, 1):
            c_threat = click.risk_score >= 35 or click.risk_level in ("SUSPICIOUS", "MALICIOUS", "THREAT", "HIGH", "CRITICAL")
            c_badge_color = "#ef4444" if click.risk_score >= 60 else "#f59e0b" if click.risk_score >= 35 else "#10b981"
            c_badge_bg = "#450a0a" if click.risk_score >= 60 else "#451a03" if click.risk_score >= 35 else "#064e3b"
            c_border = "#991b1b" if c_threat else "#1e293b"
            c_defanged = click.defanged or click.url.replace(".", "[.]").replace("http://", "hxxp://").replace("https://", "hxxps://")
            c_time = str(click.timestamp) if click.timestamp else "Recorded"
            c_context = click.email_subject or click.sender or "(Webmail Link)"
            c_action_text = "✓ Proceeded" if click.proceeded else "✋ Blocked/Aborted"
            c_action_color = "#10b981" if click.proceeded else "#ef4444"

            clicks_items_html += f"""
            <div style="background:#0f172a;border:1px solid {c_border};border-radius:8px;padding:12px 16px;margin-bottom:10px;">
                <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:6px;">
                    <div>
                        <span style="font-size:11px;color:#94a3b8;font-weight:bold;margin-right:6px;">#{c_idx}</span>
                        <span style="font-family:monospace;color:#38bdf8;font-size:13px;word-break:break-all;">{html.escape(c_defanged)}</span>
                    </div>
                    <span style="background:{c_badge_bg};color:{c_badge_color};border:1px solid {c_badge_color};padding:2px 8px;border-radius:10px;font-size:11px;font-weight:bold;white-space:nowrap;margin-left:10px;">
                        {click.risk_score:.0f}/100 ({html.escape(click.risk_level)})
                    </span>
                </div>
                <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;color:#94a3b8;flex-wrap:wrap;gap:6px;">
                    <div>
                        <span style="color:#64748b;">Email Context:</span> <strong style="color:#e2e8f0;">{html.escape(c_context)}</strong>
                    </div>
                    <div>
                        <span style="color:#64748b;">Clicked At:</span> <span style="color:#cbd5e1;">{html.escape(c_time)}</span>
                        <span style="margin-left:8px;padding:2px 6px;border-radius:4px;font-size:10px;background:#1e293b;color:{c_action_color};font-weight:600;">
                            {c_action_text}
                        </span>
                    </div>
                </div>
            </div>
            """
        url_clicks_section_html = clicks_items_html

    # Render dedicated 15-day Attachment Actions (downloads, opens, previews, blocks) section
    attachments_section_html = ""
    if not att_list:
        attachments_section_html = """
        <div style="background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:20px;text-align:center;color:#94a3b8;font-size:13px;">
            No attachment downloads, opens, or interactions were recorded during this 15-day audit period.
        </div>
        """
    else:
        att_items_html = ""
        for a_idx, att in enumerate(att_list, 1):
            a_threat = att.risk_score >= 35 or att.risk_level in ("HIGH", "CRITICAL", "MEDIUM")
            a_badge_color = "#ef4444" if att.risk_score >= 60 else "#f59e0b" if att.risk_score >= 35 else "#10b981"
            a_badge_bg = "#450a0a" if att.risk_score >= 60 else "#451a03" if att.risk_score >= 35 else "#064e3b"
            a_border = "#991b1b" if a_threat else "#1e293b"
            a_time = str(att.timestamp) if att.timestamp else "Recorded"
            a_action = (att.action_type or "clicked").upper()
            a_vectors = ", ".join(att.threat_vectors) if att.threat_vectors else "None"
            a_safety = att.safety_score if getattr(att, "safety_score", None) is not None else max(0.0, min(100.0, 100.0 - att.risk_score))

            att_items_html += f"""
            <div style="background:#0f172a;border:1px solid {a_border};border-radius:8px;padding:12px 16px;margin-bottom:10px;">
                <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:6px;">
                    <div>
                        <span style="font-size:11px;color:#94a3b8;font-weight:bold;margin-right:6px;">#{a_idx}</span>
                        <span style="font-family:monospace;color:#f8fafc;font-size:13px;word-break:break-all;">📎 {html.escape(att.filename)}</span>
                        <span style="margin-left:6px;padding:2px 6px;border-radius:4px;font-size:10px;background:#1e293b;color:#FFA586;font-weight:600;">{html.escape(a_action)}</span>
                    </div>
                    <span style="background:{a_badge_bg};color:{a_badge_color};border:1px solid {a_badge_color};padding:2px 8px;border-radius:10px;font-size:11px;font-weight:bold;white-space:nowrap;margin-left:10px;">
                        Safety: {a_safety:.0f}/100 &bull; Risk: {att.risk_score:.0f}/100 ({html.escape(att.risk_level)})
                    </span>
                </div>
                <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;color:#94a3b8;flex-wrap:wrap;gap:6px;">
                    <div>
                        <span style="color:#64748b;">Vectors:</span> <span style="color:#cbd5e1;">{html.escape(a_vectors)}</span>
                    </div>
                    <div>
                        <span style="color:#64748b;">Timestamp:</span> <span style="color:#cbd5e1;">{html.escape(a_time)}</span>
                    </div>
                </div>
            </div>
            """
        attachments_section_html = att_items_html

    resolved_idx = user_index_id or generate_user_index_id(user_email)

    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>SafeInbox AI: 15-Day Security Audit Digest</title>
    </head>
    <body style="margin:0;padding:0;background:#030712;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#f8fafc;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#030712;padding:24px 0;">
            <tr>
                <td align="center">
                    <table role="presentation" width="640" cellspacing="0" cellpadding="0" style="max-width:640px;width:100%;background:#090d16;border:1px solid #1e293b;border-radius:12px;overflow:hidden;">
                        <!-- Header Banner -->
                        <tr>
                            <td style="background:linear-gradient(135deg, #0284c7 0%, #0369a1 50%, #0f172a 100%);padding:28px 24px;text-align:left;">
                                <div style="display:inline-block;background:rgba(255,255,255,0.15);padding:4px 10px;border-radius:20px;font-size:12px;font-weight:bold;color:#e0f2fe;margin-bottom:8px;">
                                    🛡️ 15-Day Security & Threat Audit
                                </div>
                                <h1 style="margin:0;font-size:22px;color:#ffffff;font-weight:800;letter-spacing:-0.5px;">
                                    SafeInbox AI Security Digest
                                </h1>
                                <p style="margin:6px 0 0 0;font-size:13px;color:#bae6fd;">
                                    Audit Window: <strong>{html.escape(period_start)}</strong> &mdash; <strong>{html.escape(period_end)}</strong>
                                </p>
                            </td>
                        </tr>

                        <!-- User Info Bar -->
                        <tr>
                            <td style="background:#0f172a;border-bottom:1px solid #1e293b;padding:12px 24px;font-size:13px;color:#94a3b8;">
                                Prepared exclusively for: <strong style="color:#f8fafc;">{html.escape(user_name)}</strong> (&lt;{html.escape(user_email)}&gt;)
                                &nbsp;&bull;&nbsp; Index ID: <strong style="color:#FFA586;font-family:monospace;">{html.escape(resolved_idx)}</strong>
                            </td>
                        </tr>

                        <!-- Summary Cards -->
                        <tr>
                            <td style="padding:24px;">
                                <table width="100%" cellspacing="0" cellpadding="0" style="margin-bottom:24px;">
                                    <tr>
                                        <td width="23%" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:14px;text-align:center;">
                                            <div style="font-size:20px;font-weight:bold;color:#f8fafc;">{total_emails}</div>
                                            <div style="font-size:11px;color:#94a3b8;margin-top:2px;">Emails Viewed</div>
                                        </td>
                                        <td width="2%"></td>
                                        <td width="23%" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:14px;text-align:center;">
                                            <div style="font-size:20px;font-weight:bold;color:#38bdf8;">{total_clicks}</div>
                                            <div style="font-size:11px;color:#94a3b8;margin-top:2px;">URLs Clicked</div>
                                        </td>
                                        <td width="2%"></td>
                                        <td width="23%" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:14px;text-align:center;">
                                            <div style="font-size:20px;font-weight:bold;color:#FFA586;">{total_attachments}</div>
                                            <div style="font-size:11px;color:#94a3b8;margin-top:2px;">Attachments</div>
                                        </td>
                                        <td width="2%"></td>
                                        <td width="25%" style="background:#0f172a;border:1px solid #991b1b;border-radius:8px;padding:14px;text-align:center;">
                                            <div style="font-size:20px;font-weight:bold;color:#ef4444;">{threat_count}</div>
                                            <div style="font-size:11px;color:#94a3b8;margin-top:2px;">Threats Flagged</div>
                                        </td>
                                    </tr>
                                </table>

                                <!-- Section 1: Email Threat Reports -->
                                <div style="font-size:16px;font-weight:bold;color:#f8fafc;margin-bottom:14px;display:flex;align-items:center;">
                                    📋 15-Day Email Security Reports (Sender, Receiver &amp; ML Threat Scores)
                                </div>
                                {record_cards_html}

                                <!-- Section 2: Comprehensive URL Click History -->
                                <div style="font-size:16px;font-weight:bold;color:#f8fafc;margin-top:24px;margin-bottom:14px;display:flex;align-items:center;">
                                    🔗 15-Day Webmail URL Click Audit Trail ({total_clicks})
                                </div>
                                {url_clicks_section_html}

                                <!-- Section 3: Attachment Downloads, Opens & Threat Audits -->
                                <div style="font-size:16px;font-weight:bold;color:#f8fafc;margin-top:24px;margin-bottom:14px;display:flex;align-items:center;">
                                    📎 15-Day Attachment Downloads &amp; Opens ({total_attachments})
                                </div>
                                {attachments_section_html}

                                <!-- Guidance Box -->
                                <div style="background:#0c192c;border:1px solid #1e3a8a;border-radius:8px;padding:16px;margin-top:24px;">
                                    <div style="font-size:13px;font-weight:bold;color:#60a5fa;margin-bottom:4px;">
                                        💡 Autonomous Security Recommendation:
                                    </div>
                                    <div style="font-size:12px;color:#93c5fd;line-height:1.5;">
                                        SafeInbox AI inspects all incoming emails and link destinations using local ONNX neural networks. If you see high ML risk scores or unrecognized sender domains above, avoid entering credentials or running file attachments.
                                    </div>
                                </div>
                            </td>
                        </tr>

                        <!-- Footer & 15-Day Retention Notice -->
                        <tr>
                            <td style="background:#030712;border-top:1px solid #1e293b;padding:20px 24px;text-align:center;font-size:11px;color:#64748b;">
                                <p style="margin:0 0 6px 0;">SafeInbox AI &bull; Autonomous Client-Side Threat Intelligence</p>
                                <p style="margin:0 0 6px 0;">This scheduled report is automatically generated every 15 days for your account. Confidential &amp; Encrypted.</p>
                                <p style="margin:0 0 6px 0;">Contact Team: <a href="mailto:safeinboxai@gmail.com" style="color:#38bdf8;text-decoration:none;">safeinboxai@gmail.com</a></p>
                                <p style="margin:6px 0 0 0;color:#94a3b8;font-size:11px;line-height:1.4;">
                                    ⏳ <strong>30-Day Retention &amp; 15-Day Digest:</strong> Scanned email audit records and URL click history are retained for 30 days, while each scheduled email digest summarizes the last 15 days.
                                </p>
                            </td>
                        </tr>
                    </table>
                </td>
            </tr>
        </table>
    </body>
    </html>
    """


def send_smtp_email(to_email: str, subject: str, html_content: str) -> None:
    """Synchronous SMTP sender executed in a separate background thread."""
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"{settings.SMTP_FROM_NAME} <{settings.SMTP_FROM_EMAIL}>"
    msg["To"] = to_email

    part_html = MIMEText(html_content, "html", "utf-8")
    msg.attach(part_html)

    if not settings.SMTP_HOST:
        raise ValueError("SMTP_HOST is not configured.")

    server = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15)
    try:
        if settings.SMTP_TLS:
            server.starttls()
        if settings.SMTP_USER and settings.SMTP_PASSWORD:
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        server.sendmail(settings.SMTP_FROM_EMAIL, [to_email], msg.as_string())
    finally:
        server.quit()


async def purge_expired_15day_history(
    db: AsyncSession,
    user_email: Optional[str] = None,
    days: int = 30
) -> Dict[str, Any]:
    """
    Enforce the 30-day retention lifecycle policy:
    Permanently delete scan audit logs, URL clicks, email opens, attachment actions,
    and past digest logs older than 30 days from Neon PostgreSQL / SQLite.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    purged_audits = 0
    purged_clicks = 0
    purged_digests = 0
    purged_email_opens = 0
    purged_attachment_actions = 0

    try:
        # 1. Purge ScanAuditLog older than cutoff (scoped to user_email when user-initiated)
        if user_email:
            clean_email = user_email.strip().lower()
            stmt_audits = delete(ScanAuditLog).where(
                (ScanAuditLog.created_at < cutoff) & (ScanAuditLog.user_email == clean_email)
            )
        else:
            stmt_audits = delete(ScanAuditLog).where(ScanAuditLog.created_at < cutoff)
        res_audits = await db.execute(stmt_audits)
        purged_audits = res_audits.rowcount if hasattr(res_audits, "rowcount") and res_audits.rowcount is not None else 0
    except Exception as e:
        logger.warning("Could not purge expired scan_audit_logs: %s", e)

    try:
        # 2. Purge UrlClickLog older than cutoff
        if user_email:
            clean_email = user_email.strip().lower()
            stmt_clicks = delete(UrlClickLog).where(
                (UrlClickLog.clicked_at < cutoff) & (UrlClickLog.user_email == clean_email)
            )
        else:
            stmt_clicks = delete(UrlClickLog).where(UrlClickLog.clicked_at < cutoff)
        res_clicks = await db.execute(stmt_clicks)
        purged_clicks = res_clicks.rowcount if hasattr(res_clicks, "rowcount") and res_clicks.rowcount is not None else 0
    except Exception as e:
        logger.warning("Could not purge expired url_clicks: %s", e)

    try:
        # 3. Purge older SecurityDigestLog older than 15 days
        if user_email:
            clean_email = user_email.strip().lower()
            stmt_digests = delete(SecurityDigestLog).where(
                (SecurityDigestLog.created_at < cutoff) & (SecurityDigestLog.user_email == clean_email)
            )
        else:
            stmt_digests = delete(SecurityDigestLog).where(SecurityDigestLog.created_at < cutoff)
        res_digests = await db.execute(stmt_digests)
        purged_digests = res_digests.rowcount if hasattr(res_digests, "rowcount") and res_digests.rowcount is not None else 0
    except Exception as e:
        logger.warning("Could not purge expired security_digest_logs: %s", e)

    try:
        # 4. Purge EmailOpenLog older than 15 days
        if user_email:
            clean_email = user_email.strip().lower()
            stmt_opens = delete(EmailOpenLog).where(
                (EmailOpenLog.opened_at < cutoff) & (EmailOpenLog.user_email == clean_email)
            )
        else:
            stmt_opens = delete(EmailOpenLog).where(EmailOpenLog.opened_at < cutoff)
        res_opens = await db.execute(stmt_opens)
        purged_email_opens = res_opens.rowcount if hasattr(res_opens, "rowcount") and res_opens.rowcount is not None else 0
    except Exception as e:
        logger.warning("Could not purge expired email_opens: %s", e)

    try:
        # 5. Purge AttachmentActionLog older than 15 days
        if user_email:
            clean_email = user_email.strip().lower()
            stmt_atts = delete(AttachmentActionLog).where(
                (AttachmentActionLog.clicked_at < cutoff) & (AttachmentActionLog.user_email == clean_email)
            )
        else:
            stmt_atts = delete(AttachmentActionLog).where(AttachmentActionLog.clicked_at < cutoff)
        res_atts = await db.execute(stmt_atts)
        purged_attachment_actions = res_atts.rowcount if hasattr(res_atts, "rowcount") and res_atts.rowcount is not None else 0
    except Exception as e:
        logger.warning("Could not purge expired attachment_actions: %s", e)

    try:
        await db.commit()
    except Exception as commit_err:
        logger.warning("Error committing database purge transaction: %s", commit_err)

    total_purged = max(purged_audits, 0) + max(purged_clicks, 0) + max(purged_digests, 0) + max(purged_email_opens, 0) + max(purged_attachment_actions, 0)
    logger.info(
        "Purged 15-day expired database records: %d audits, %d clicks, %d digests, %d email_opens, %d attachment_actions (cutoff=%s)",
        purged_audits, purged_clicks, purged_digests, purged_email_opens, purged_attachment_actions, cutoff.isoformat()
    )

    return {
        "purged_audits": max(purged_audits, 0),
        "purged_clicks": max(purged_clicks, 0),
        "purged_digests": max(purged_digests, 0),
        "purged_email_opens": max(purged_email_opens, 0),
        "purged_attachment_actions": max(purged_attachment_actions, 0),
        "total_purged": total_purged,
        "retention_days": days,
        "cutoff_iso": cutoff.isoformat()
    }


async def ensure_user_digest_schedule(
    db: AsyncSession,
    user_email: str,
    user_id: Optional[int] = None,
    user_index_id: Optional[str] = None,
    cadence_days: int = 15
) -> Optional[UserDigestSchedule]:
    """Ensure a 15-day automated digest schedule exists for the user."""
    clean_email = (user_email or "").strip().lower()
    if not clean_email:
        return None
    try:
        res = await db.execute(select(UserDigestSchedule).where(UserDigestSchedule.user_email == clean_email))
        schedule = res.scalar_one_or_none()
        if not schedule:
            now = datetime.now(timezone.utc)
            schedule = UserDigestSchedule(
                user_id=user_id,
                user_email=clean_email,
                user_index_id=user_index_id or generate_user_index_id(clean_email),
                digest_enabled=True,
                cadence_days=cadence_days,
                next_due_at=now + timedelta(days=cadence_days),
                last_status="scheduled"
            )
            db.add(schedule)
            await db.commit()
            await db.refresh(schedule)
        return schedule
    except Exception as err:
        logger.warning("Could not ensure UserDigestSchedule for %s: %s", clean_email, err)
        return None


async def compile_user_15_day_digest_from_db(
    db: AsyncSession,
    user_email: str,
    days: int = 15
) -> Tuple[List[EmailRecordItem], List[UrlClickItem], List[AttachmentActionItem]]:
    """
    Query PostgreSQL/SQLite for every email viewed (email_opens), every URL clicked (url_clicks),
    and every attachment downloaded/opened/audited (attachment_actions) within the 15-day window.
    """
    clean_email = (user_email or "").strip().lower()
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    # 1. Emails viewed
    email_records: List[EmailRecordItem] = []
    try:
        em_res = await db.execute(
            select(EmailOpenLog)
            .where((EmailOpenLog.user_email == clean_email) & (EmailOpenLog.opened_at >= cutoff))
            .order_by(EmailOpenLog.opened_at.desc())
        )
        for em in em_res.scalars().all():
            opened_iso = em.opened_at.isoformat() if em.opened_at else ""
            email_records.append(EmailRecordItem(
                id=str(em.id),
                sender=em.sender_domain or "[ENCRYPTED]",
                receiver=clean_email,
                subject=em.subject_preview or f"Email #{em.email_hash[:10]}",
                timestamp=opened_iso,
                date_iso=opened_iso,
                time_slab=opened_iso[:10] if opened_iso else "15-Day Window",
                composite_risk=float(em.risk_score or 0),
                risk_level=em.risk_level or "SAFE",
                text_threat_score=float(em.risk_score or 0),
                url_threat_score=0.0,
                threat_vectors=list(em.threat_vectors or []),
                clicked_urls=[]
            ))
    except Exception as err:
        logger.warning("Could not query email_opens for digest: %s", err)

    # 2. URLs clicked
    url_clicks: List[UrlClickItem] = []
    try:
        url_res = await db.execute(
            select(UrlClickLog)
            .where((UrlClickLog.user_email == clean_email) & (UrlClickLog.clicked_at >= cutoff))
            .order_by(UrlClickLog.clicked_at.desc())
        )
        for u in url_res.scalars().all():
            url_clicks.append(UrlClickItem(
                url=u.url,
                defanged=u.defanged_url,
                risk_score=float(u.risk_score or 0.0),
                risk_level=u.risk_level or "AUDITED",
                timestamp=u.clicked_at.isoformat() if u.clicked_at else None,
                proceeded=bool(u.proceeded),
                email_subject=u.email_subject,
                sender=u.sender,
                source=u.source
            ))
    except Exception as err:
        logger.warning("Could not query url_clicks for digest: %s", err)

    # 3. Attachments downloaded / opened / audited
    att_actions: List[AttachmentActionItem] = []
    try:
        att_res = await db.execute(
            select(AttachmentActionLog)
            .where((AttachmentActionLog.user_email == clean_email) & (AttachmentActionLog.clicked_at >= cutoff))
            .order_by(AttachmentActionLog.clicked_at.desc())
        )
        for a in att_res.scalars().all():
            att_actions.append(AttachmentActionItem(
                filename=a.filename,
                file_extension=a.file_extension or "",
                action_type=a.action_type or "clicked",
                risk_score=float(a.risk_score or 0),
                risk_level=a.risk_level or "SAFE",
                threat_vectors=list(a.threat_vectors or []),
                timestamp=a.clicked_at.isoformat() if a.clicked_at else None,
                is_encrypted=bool(a.is_encrypted)
            ))
    except Exception as err:
        logger.warning("Could not query attachment_actions for digest: %s", err)

    return email_records, url_clicks, att_actions


async def _send_digest_email_with_fallback(
    to_email: str,
    subject: str,
    html_report: str,
) -> Tuple[str, str, str]:
    """Send 15-day digest HTML via Google Apps Script with SMTP fallback."""
    dispatch_mode = "simulated_preview"
    status = "simulated"
    note = "Simulated delivery (SMTP/Apps Script not connected, preview generated)."

    if settings.APPS_SCRIPT_URL:
        try:
            payload = {
                "to": to_email,
                "subject": subject,
                "html": html_report,
                "secret": settings.APPS_SCRIPT_SECRET or "",
            }
            async with httpx.AsyncClient(follow_redirects=True, timeout=httpx.Timeout(12.0, connect=4.0)) as client:
                resp = await client.post(settings.APPS_SCRIPT_URL, json=payload)
                if resp.status_code == 200 and resp.json().get("success"):
                    logger.info("Successfully delivered 15-day digest to %s via Google Apps Script", to_email)
                    return "apps_script", "sent", f"Sent successfully via Google Apps Script to {to_email}"
                raise ValueError(f"Apps Script HTTP {resp.status_code}: {resp.text}")
        except Exception as err:
            logger.error("Failed to send Apps Script digest to %s: %s", to_email, err)
            status = "failed"
            note = "Google Apps Script dispatch failed; check server logs."

    if settings.SMTP_HOST:
        try:
            await asyncio.to_thread(send_smtp_email, to_email, subject, html_report)
            logger.info("Successfully delivered 15-day digest to %s via SMTP", to_email)
            return "smtp", "sent", f"Sent successfully via SMTP to {to_email}"
        except Exception as err:
            logger.error("Failed to send SMTP digest to %s: %s", to_email, err)
            return dispatch_mode, "failed", "SMTP dispatch failed; check server logs."

    logger.info("15-day digest for %s simulated (SMTP credentials not configured)", to_email)
    return dispatch_mode, status, note


async def dispatch_15_day_digest(
    db: AsyncSession,
    request: DigestSendRequest
) -> Tuple[bool, str, str, str, Dict[str, Any]]:
    """
    Format and deliver the 15-day security record to the specific user email,
    hydrating from PostgreSQL (every email viewed, URL clicked, and attachment
    downloaded/opened) when client lists are omitted, updates the 15-day schedule,
    and automatically purges database records older than 15 days.
    Returns (success, message, dispatch_mode, rendered_html, purge_info).
    """
    records = list(request.records or [])
    url_clicks = list(request.url_clicks or [])
    attachment_actions = list(getattr(request, "attachment_actions", None) or [])

    if not records or not url_clicks or not attachment_actions:
        db_records, db_clicks, db_atts = await compile_user_15_day_digest_from_db(db, request.user_email, days=15)
        if not records:
            records = db_records
        if not url_clicks:
            url_clicks = db_clicks
        if not attachment_actions:
            attachment_actions = db_atts

    html_report = generate_digest_html(
        user_email=request.user_email,
        user_name=request.user_name or "SafeInbox AI User",
        period_start=request.period_start,
        period_end=request.period_end,
        records=records,
        url_clicks=url_clicks,
        user_index_id=getattr(request, "user_index_id", None),
        attachment_actions=attachment_actions
    )

    total_emails = len(records)
    total_attachments = len(attachment_actions)
    threat_count = (
        sum(1 for r in records if r.composite_risk >= 35 or r.risk_level in ("HIGH", "CRITICAL", "MEDIUM"))
        + sum(1 for a in attachment_actions if a.risk_score >= 35 or a.risk_level in ("HIGH", "CRITICAL", "MEDIUM"))
    )

    # Total clicks includes url_clicks and in-email clicked_urls
    click_urls_set = set(c.url for c in url_clicks)
    for r in records:
        for c in r.clicked_urls:
            click_urls_set.add(c.url)
    click_count = max(len(click_urls_set), len(url_clicks))

    subject = f"SafeInbox AI: 15-Day Security & Threat Audit ({request.period_start} to {request.period_end})"

    dispatch_mode = "simulated_preview"
    status = "simulated"
    note = "Simulated delivery (SMTP/Apps Script not connected, preview generated)."

    senior_email = (getattr(request, "senior_email", None) or "").strip().lower()
    senior_forwarded: Optional[bool] = None

    if senior_email and senior_email != request.user_email.strip().lower():
        resolved_name = request.user_name or request.user_email
        senior_subject = f"SafeInbox AI: 15-Day Security Audit Report for {resolved_name} ({request.user_email})"
        (dispatch_mode, status, note), (_, senior_status, senior_note) = await asyncio.gather(
            _send_digest_email_with_fallback(
                to_email=request.user_email,
                subject=subject,
                html_report=html_report,
            ),
            _send_digest_email_with_fallback(
                to_email=senior_email,
                subject=senior_subject,
                html_report=html_report,
            ),
        )
        senior_forwarded = (senior_status == "sent")
        note += f" | Senior forward ({senior_email}): {senior_status} ({senior_note})"
    else:
        dispatch_mode, status, note = await _send_digest_email_with_fallback(
            to_email=request.user_email,
            subject=subject,
            html_report=html_report,
        )

    # 1. Record in database log & advance user's 15-day schedule
    resolved_idx = getattr(request, "user_index_id", None) or generate_user_index_id(request.user_email)
    try:
        log_entry = SecurityDigestLog(
            user_email=request.user_email,
            user_index_id=resolved_idx,
            period_start=request.period_start,
            period_end=request.period_end,
            total_emails=total_emails,
            threat_count=threat_count,
            click_count=click_count,
            attachment_count=total_attachments,
            dispatch_status=status,
            delivery_note=note,
            is_encrypted=bool(getattr(request, "is_encrypted", False)),
            encrypted_payload=getattr(request, "encrypted_payload", None)
        )
        db.add(log_entry)

        clean_email = request.user_email.strip().lower()
        sched_res = await db.execute(select(UserDigestSchedule).where(UserDigestSchedule.user_email == clean_email))
        sched = sched_res.scalar_one_or_none()
        now = datetime.now(timezone.utc)
        if not sched:
            sched = UserDigestSchedule(
                user_email=clean_email,
                user_index_id=resolved_idx,
                digest_enabled=True,
                cadence_days=15,
                last_sent_at=now,
                next_due_at=now + timedelta(days=15),
                last_status=status
            )
            db.add(sched)
        else:
            sched.last_sent_at = now
            sched.next_due_at = now + timedelta(days=int(sched.cadence_days or 15))
            sched.last_status = status

        await db.commit()
    except Exception as db_err:
        logger.warning("Could not persist SecurityDigestLog / UserDigestSchedule to database: %s", db_err)

    # 2. Automatically purge expired records older than 30 days from database
    purge_info = await purge_expired_15day_history(db, user_email=request.user_email, days=30)
    if purge_info.get("total_purged", 0) > 0:
        note += f" | Database: purged {purge_info['total_purged']} expired history records older than 30 days."

    purge_info["senior_forwarded"] = senior_forwarded
    overall_success = True if senior_forwarded is None else senior_forwarded
    return overall_success, note, dispatch_mode, html_report, purge_info


async def dispatch_all_due_15_day_digests(db: AsyncSession) -> Dict[str, Any]:
    """
    Find all enabled users whose 15-day digest is due (next_due_at <= now),
    compile their activity from the database, send their digest email, and advance next_due_at.
    """
    now = datetime.now(timezone.utc)
    res = await db.execute(
        select(UserDigestSchedule)
        .where((UserDigestSchedule.digest_enabled.is_(True)) & (UserDigestSchedule.next_due_at <= now))
        .order_by(UserDigestSchedule.next_due_at.asc())
    )
    due_schedules = res.scalars().all()
    dispatched = 0
    failed = 0
    details: List[Dict[str, Any]] = []

    period_end = now.strftime("%Y-%m-%d")
    period_start = (now - timedelta(days=15)).strftime("%Y-%m-%d")

    for sched in due_schedules:
        user_name = "SafeInbox AI User"
        try:
            u_res = await db.execute(select(User).where(User.email == sched.user_email))
            u = u_res.scalar_one_or_none()
            if u and u.full_name:
                user_name = u.full_name
        except Exception:
            pass

        req = DigestSendRequest(
            user_email=sched.user_email,
            user_index_id=sched.user_index_id,
            user_name=user_name,
            period_start=period_start,
            period_end=period_end,
            records=[],
            url_clicks=[],
            attachment_actions=[]
        )
        ok, note, mode, _, _ = await dispatch_15_day_digest(db, req)
        if ok and mode != "failed":
            dispatched += 1
        else:
            failed += 1
        details.append({
            "user_email": sched.user_email,
            "dispatch_mode": mode,
            "note": note
        })

    return {
        "success": True,
        "due_users_found": len(due_schedules),
        "dispatched_count": dispatched,
        "failed_count": failed,
        "details": details
    }
