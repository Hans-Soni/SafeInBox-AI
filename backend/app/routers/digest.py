"""API router for 15-day email security digest dispatch and preview."""

from datetime import datetime, timedelta, timezone
import hmac
from typing import List, Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.digest import SecurityDigestLog, UserDigestSchedule
from app.models.user import User, generate_user_index_id
from app.services.auth_service import enforce_rate_limit, get_current_user
from app.schemas.digest import (
    DigestBatchDispatchResponse,
    DigestSendRequest,
    DigestSendResponse,
    DigestHistoryItem,
    DigestPurgeResponse,
    DigestScheduleResponse,
    DigestScheduleUpdate
)
from app.services.digest_service import (
    compile_user_15_day_digest_from_db,
    dispatch_15_day_digest,
    dispatch_all_due_15_day_digests,
    ensure_user_digest_schedule,
    generate_digest_html,
    purge_expired_15day_history
)

router = APIRouter(prefix="/api/v1/digest", tags=["Security Digest"])


def _extract_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        rightmost = forwarded.split(",")[-1].strip()
        if rightmost:
            return rightmost
    return request.client.host if request.client else "unknown"


@router.post("/send", response_model=DigestSendResponse, summary="Dispatch 15-day security record to user email")
async def send_15_day_digest(
    payload: DigestSendRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Format and email the 15-day security and threat record to the authenticated user.
    Contains:
    - Senders and receivers
    - Time-slab records
    - ML threat scores and vectors
    - Complete 15-day URL click history
    - Automatically purges database records older than 30 days
    """
    target_email = current_user.email.strip().lower()
    if payload.user_email and payload.user_email.strip().lower() != target_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot dispatch or view digest for another user."
        )
    payload.user_email = target_email
    ip = _extract_client_ip(request)
    clean_email = target_email
    enforce_rate_limit(
        f"digest_send_ip:{ip}",
        max_attempts=15,
        window_seconds=300,
        lockout_seconds=300,
        detail_prefix="Too many digest dispatch requests",
    )
    enforce_rate_limit(
        f"digest_send_user:{clean_email}",
        max_attempts=5,
        window_seconds=300,
        lockout_seconds=300,
        detail_prefix="Too many digest dispatch requests for this account",
    )

    success, message, dispatch_mode, preview_html, purge_info = await dispatch_15_day_digest(db, payload)

    db_records, db_clicks, db_atts = await compile_user_15_day_digest_from_db(db, payload.user_email, days=15)
    eff_records = payload.records or db_records
    eff_clicks = payload.url_clicks or db_clicks
    eff_atts = getattr(payload, "attachment_actions", None) or db_atts

    total_threats = (
        sum(1 for r in eff_records if r.composite_risk >= 35 or r.risk_level in ("HIGH", "CRITICAL", "MEDIUM"))
        + sum(1 for a in eff_atts if a.risk_score >= 35 or a.risk_level in ("HIGH", "CRITICAL", "MEDIUM"))
    )
    click_urls_set = set(c.url for c in eff_clicks)
    for r in eff_records:
        for c in r.clicked_urls:
            click_urls_set.add(c.url)
    total_clicks = max(len(click_urls_set), len(eff_clicks))
    resolved_idx = payload.user_index_id or generate_user_index_id(payload.user_email)

    return DigestSendResponse(
        success=success,
        message=message,
        recipient=payload.user_email,
        user_index_id=resolved_idx,
        period=f"{payload.period_start} to {payload.period_end}",
        total_emails=len(eff_records),
        threats_detected=total_threats,
        total_clicks=total_clicks,
        total_attachments=len(eff_atts),
        purged_records=purge_info.get("total_purged", 0),
        dispatch_mode=dispatch_mode,
        senior_forwarded=purge_info.get("senior_forwarded"),
        senior_email=payload.senior_email,
        preview_html=preview_html
    )


@router.post("/preview", summary="Generate HTML preview of 15-day security digest")
async def preview_15_day_digest(
    payload: DigestSendRequest,
    current_user: User = Depends(get_current_user),
):
    """Generate rendered HTML preview of the 15-day audit email for the authenticated user."""
    target_email = current_user.email.strip().lower()
    if payload.user_email and payload.user_email.strip().lower() != target_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot preview digest for another user."
        )
    payload.user_email = target_email
    att_actions = getattr(payload, "attachment_actions", None) or []
    html_content = generate_digest_html(
        user_email=payload.user_email,
        user_name=payload.user_name or "SafeInbox AI User",
        period_start=payload.period_start,
        period_end=payload.period_end,
        records=payload.records,
        url_clicks=payload.url_clicks,
        user_index_id=payload.user_index_id,
        attachment_actions=att_actions
    )
    click_urls_set = set(c.url for c in payload.url_clicks)
    for r in payload.records:
        for c in r.clicked_urls:
            click_urls_set.add(c.url)
    total_clicks = max(len(click_urls_set), len(payload.url_clicks))

    return {
        "user_email": payload.user_email,
        "period": f"{payload.period_start} to {payload.period_end}",
        "total_emails": len(payload.records),
        "total_clicks": total_clicks,
        "total_attachments": len(att_actions),
        "html": html_content
    }


@router.post("/purge", response_model=DigestPurgeResponse, summary="Purge email history and URL clicks older than 30 days")
async def purge_expired_history(
    request: Request,
    user_email: Optional[str] = None,
    days: int = Query(30, ge=1, le=365),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Clear all email scan logs, URL clicks, and past digest logs older than 30 days
    from the database for the authenticated user to enforce the 30-day rolling retention limit.
    """
    target_email = current_user.email.strip().lower()
    if user_email and user_email.strip().lower() != target_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot purge history of another user."
        )
    ip = _extract_client_ip(request)
    enforce_rate_limit(
        f"digest_purge_user:{target_email}",
        max_attempts=5,
        window_seconds=300,
        lockout_seconds=300,
        detail_prefix="Too many history purge requests",
    )
    enforce_rate_limit(
        f"digest_purge_ip:{ip}",
        max_attempts=15,
        window_seconds=300,
        lockout_seconds=300,
        detail_prefix="Too many history purge requests",
    )
    result = await purge_expired_15day_history(db, user_email=target_email, days=days)
    return DigestPurgeResponse(
        success=True,
        message=f"Purged {result['total_purged']} expired records older than {days} days from database.",
        **result
    )


@router.get("/history", response_model=List[DigestHistoryItem], summary="Get past digest logs for user")
async def get_digest_history(
    user_email: Optional[str] = None,
    user_index_id: Optional[str] = None,
    limit: int = Query(20, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Retrieve historical 15-day digest dispatch logs for the authenticated user."""
    target_email = current_user.email.strip().lower()
    target_index = (current_user.index_id or "").strip().upper()

    if user_email and user_email.strip().lower() != target_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot access digest history of another user."
        )
    if user_index_id and user_index_id.strip().upper() != target_index:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot access digest history of another user index."
        )

    filters = [SecurityDigestLog.user_email == target_email]
    if target_index:
        filters.append(SecurityDigestLog.user_index_id == target_index)

    stmt = select(SecurityDigestLog).where(or_(*filters)).order_by(SecurityDigestLog.created_at.desc()).limit(limit)
    result = await db.execute(stmt)
    logs = result.scalars().all()

    return [
        DigestHistoryItem(
            id=log.id,
            user_email=log.user_email,
            user_index_id=log.user_index_id,
            period_start=log.period_start,
            period_end=log.period_end,
            total_emails=log.total_emails,
            threat_count=log.threat_count,
            click_count=log.click_count,
            attachment_count=getattr(log, "attachment_count", 0) or 0,
            dispatch_status=log.dispatch_status,
            is_encrypted=log.is_encrypted or False,
            encrypted_payload=log.encrypted_payload,
            created_at=log.created_at.isoformat()
        )
        for log in logs
    ]


@router.get("/schedule", response_model=DigestScheduleResponse, summary="Get 15-day automated digest schedule")
async def get_digest_schedule(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Retrieve the authenticated user's 15-day automated email digest schedule."""
    sched = await ensure_user_digest_schedule(
        db,
        user_email=current_user.email,
        user_id=current_user.id,
        user_index_id=current_user.index_id
    )
    if not sched:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Could not load digest schedule.")
    return DigestScheduleResponse(
        user_email=sched.user_email,
        user_index_id=sched.user_index_id,
        digest_enabled=bool(sched.digest_enabled),
        cadence_days=int(sched.cadence_days or 15),
        last_sent_at=sched.last_sent_at.isoformat() if sched.last_sent_at else None,
        next_due_at=sched.next_due_at.isoformat(),
        last_status=sched.last_status
    )


@router.put("/schedule", response_model=DigestScheduleResponse, summary="Update 15-day automated digest schedule")
async def update_digest_schedule(
    payload: DigestScheduleUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Enable/disable or adjust the cadence of the automated 15-day digest email."""
    sched = await ensure_user_digest_schedule(
        db,
        user_email=current_user.email,
        user_id=current_user.id,
        user_index_id=current_user.index_id
    )
    if not sched:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Could not load digest schedule.")

    if payload.digest_enabled is not None:
        sched.digest_enabled = payload.digest_enabled
    if payload.cadence_days is not None:
        sched.cadence_days = payload.cadence_days
        base = sched.last_sent_at or datetime.now(timezone.utc)
        sched.next_due_at = base + timedelta(days=payload.cadence_days)

    await db.commit()
    await db.refresh(sched)

    return DigestScheduleResponse(
        user_email=sched.user_email,
        user_index_id=sched.user_index_id,
        digest_enabled=bool(sched.digest_enabled),
        cadence_days=int(sched.cadence_days or 15),
        last_sent_at=sched.last_sent_at.isoformat() if sched.last_sent_at else None,
        next_due_at=sched.next_due_at.isoformat(),
        last_status=sched.last_status
    )


@router.post("/dispatch-due", response_model=DigestBatchDispatchResponse, summary="Dispatch all due 15-day digest emails")
async def trigger_due_digests(
    x_cron_secret: Optional[str] = Header(None, alias="X-Cron-Secret"),
    db: AsyncSession = Depends(get_db)
):
    """
    Internal/scheduler endpoint (for Cloud Scheduler or cron) to automatically email
    all users whose 15-day digest schedule is due (next_due_at <= now).
    """
    expected_secrets = [s for s in (settings.APPS_SCRIPT_SECRET,) if s]
    is_valid = bool(x_cron_secret) and any(
        hmac.compare_digest(x_cron_secret, secret) for secret in expected_secrets
    )
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Invalid or missing X-Cron-Secret."
        )
    result = await dispatch_all_due_15_day_digests(db)
    return DigestBatchDispatchResponse(**result)
