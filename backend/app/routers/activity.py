"""API router for recording and synchronizing user email opens, URL clicks, and attachment interactions."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.activity import EmailOpenLog, AttachmentActionLog
from app.models.threat import UrlClickLog
from app.models.user import User, generate_user_index_id
from app.services.auth_service import get_current_user, get_optional_user
from app.services.activity_service import (
    record_email_open,
    record_attachment_action,
    record_activity_batch,
    get_user_activity_summary,
)
from app.schemas.activity import (
    EmailOpenCreate,
    EmailOpenResponse,
    AttachmentActionCreate,
    AttachmentActionResponse,
    ActivityBatchCreate,
    ActivityBatchResponse,
    ActivitySummaryResponse,
)
from app.schemas.url_scan import UrlClickCreate, UrlClickResponse
from app.routers.url import record_click

router = APIRouter(prefix="/api/v1/activity", tags=["User Activity & Audit Logging"])


@router.post("/email-open", response_model=EmailOpenResponse, status_code=status.HTTP_201_CREATED)
async def log_email_open(
    payload: EmailOpenCreate,
    current_user: Optional[User] = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db)
) -> EmailOpenResponse:
    """Record an opened email event in the persistent database with ZK encryption and compact metrics."""
    if current_user is not None:
        payload.user_email = current_user.email
        payload.user_index_id = current_user.index_id
    else:
        payload.user_email = "anonymous@safeinbox.local"
        payload.user_index_id = generate_user_index_id("anonymous@safeinbox.local")
    entry = await record_email_open(db=db, payload=payload)
    return EmailOpenResponse(
        id=entry.id,
        user_email=entry.user_email,
        user_index_id=entry.user_index_id,
        email_hash=entry.email_hash,
        sender_domain=entry.sender_domain,
        risk_score=entry.risk_score,
        risk_level=entry.risk_level,
        url_count=entry.url_count,
        attachment_count=entry.attachment_count,
        is_encrypted=entry.is_encrypted,
        encrypted_payload=entry.encrypted_payload,
        integrity_hash=entry.integrity_hash,
        opened_at=entry.opened_at,
        recorded=True
    )


@router.post("/attachment-click", response_model=AttachmentActionResponse, status_code=status.HTTP_201_CREATED)
async def log_attachment_action(
    payload: AttachmentActionCreate,
    current_user: Optional[User] = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db)
) -> AttachmentActionResponse:
    """Record user interaction with an email attachment (click, preview, download, or block)."""
    if current_user is not None:
        payload.user_email = current_user.email
        payload.user_index_id = current_user.index_id
    else:
        payload.user_email = "anonymous@safeinbox.local"
        payload.user_index_id = generate_user_index_id("anonymous@safeinbox.local")
    entry = await record_attachment_action(db=db, payload=payload)
    return AttachmentActionResponse(
        id=entry.id,
        user_email=entry.user_email,
        user_index_id=entry.user_index_id,
        filename=entry.filename,
        file_extension=entry.file_extension,
        file_hash=entry.file_hash,
        risk_score=entry.risk_score,
        risk_level=entry.risk_level,
        threat_vectors=entry.threat_vectors,
        action_type=entry.action_type,
        is_encrypted=entry.is_encrypted,
        encrypted_payload=entry.encrypted_payload,
        integrity_hash=entry.integrity_hash,
        clicked_at=entry.clicked_at,
        recorded=True
    )


@router.post("/url-click", response_model=UrlClickResponse, status_code=status.HTTP_201_CREATED)
async def log_url_click(
    payload: UrlClickCreate,
    current_user: Optional[User] = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db)
) -> UrlClickResponse:
    """Record a user click on an email hyperlink (mirrors /api/v1/scan/click for unified activity logging)."""
    if current_user is not None:
        payload.user_email = current_user.email
        payload.user_index_id = current_user.index_id
    else:
        payload.user_email = "anonymous@safeinbox.local"
        payload.user_index_id = generate_user_index_id("anonymous@safeinbox.local")
    return await record_click(payload=payload, current_user=current_user, db=db)


@router.post("/batch", response_model=ActivityBatchResponse, status_code=status.HTTP_201_CREATED)
async def sync_activity_batch(
    payload: ActivityBatchCreate,
    db: AsyncSession = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_user)
) -> ActivityBatchResponse:
    """
    High-performance batch endpoint for synchronizing offline and queued events.
    Records email opens, URL clicks, and attachment interactions in a single atomic database transaction.
    """
    user_email = current_user.email if current_user else None
    return await record_activity_batch(db=db, batch=payload, current_user_email=user_email)


@router.get("/summary", response_model=ActivitySummaryResponse)
async def get_activity_summary(
    days: int = Query(15, ge=1, le=90),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
) -> ActivitySummaryResponse:
    """Retrieve 15-day aggregate activity metrics for the authenticated user (emails opened, links clicked, attachments)."""
    return await get_user_activity_summary(db=db, user_email=current_user.email, days=days)


@router.get("/history")
async def get_activity_history(
    event_type: Optional[str] = Query(None, description="Filter: 'email', 'url', 'attachment'"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieve paginated user activity history for the authenticated user.
    Enforces strict IDOR protection: users can only inspect their own activity logs.
    """
    target_email = current_user.email.strip().lower()
    results = {}

    if not event_type or event_type.lower() == "email":
        stmt_emails = (
            select(EmailOpenLog)
            .where(EmailOpenLog.user_email == target_email)
            .order_by(EmailOpenLog.opened_at.desc())
            .offset(offset)
            .limit(limit)
        )
        em_res = await db.execute(stmt_emails)
        results["email_opens"] = [
            {
                "id": e.id,
                "email_hash": e.email_hash,
                "sender_domain": e.sender_domain,
                "subject_preview": e.subject_preview,
                "risk_score": e.risk_score,
                "risk_level": e.risk_level,
                "url_count": e.url_count,
                "attachment_count": e.attachment_count,
                "is_encrypted": e.is_encrypted,
                "encrypted_payload": e.encrypted_payload,
                "opened_at": e.opened_at.isoformat() if e.opened_at else None
            }
            for e in em_res.scalars().all()
        ]

    if not event_type or event_type.lower() == "url":
        stmt_urls = (
            select(UrlClickLog)
            .where(UrlClickLog.user_email == target_email)
            .order_by(UrlClickLog.clicked_at.desc())
            .offset(offset)
            .limit(limit)
        )
        url_res = await db.execute(stmt_urls)
        results["url_clicks"] = [
            {
                "id": u.id,
                "url": u.url,
                "defanged_url": u.defanged_url,
                "risk_score": u.risk_score,
                "risk_level": u.risk_level,
                "proceeded": u.proceeded,
                "is_encrypted": u.is_encrypted,
                "encrypted_payload": u.encrypted_payload,
                "clicked_at": u.clicked_at.isoformat() if u.clicked_at else None
            }
            for u in url_res.scalars().all()
        ]

    if not event_type or event_type.lower() == "attachment":
        stmt_atts = (
            select(AttachmentActionLog)
            .where(AttachmentActionLog.user_email == target_email)
            .order_by(AttachmentActionLog.clicked_at.desc())
            .offset(offset)
            .limit(limit)
        )
        att_res = await db.execute(stmt_atts)
        results["attachment_actions"] = [
            {
                "id": a.id,
                "filename": a.filename,
                "file_extension": a.file_extension,
                "risk_score": a.risk_score,
                "risk_level": a.risk_level,
                "threat_vectors": a.threat_vectors,
                "action_type": a.action_type,
                "is_encrypted": a.is_encrypted,
                "encrypted_payload": a.encrypted_payload,
                "clicked_at": a.clicked_at.isoformat() if a.clicked_at else None
            }
            for a in att_res.scalars().all()
        ]

    return {
        "user_email": target_email,
        "user_index_id": current_user.index_id or generate_user_index_id(target_email),
        "limit": limit,
        "offset": offset,
        "results": results
    }
