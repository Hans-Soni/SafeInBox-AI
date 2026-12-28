"""URL threat analysis and audit log router."""

import hashlib
import time
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.threat import ThreatURL, ScanAuditLog, UrlClickLog
from app.models.user import User, generate_user_index_id
from app.services.auth_service import get_current_user, get_optional_user
from app.services.community_service import get_community_intel
from app.schemas.url_scan import (
    URLScanRequest,
    URLScanResponse,
    UrlClickCreate,
    UrlClickResponse,
    ScanAuditCreate,
    ScanAuditResponse,
)
from app.services.url_analyzer import analyze_url
from app.services.redirect_unroller import unroll_redirect_chain

router = APIRouter(prefix="/api/v1/scan", tags=["URL Scanner & Audits"])


def sha256_hash(text: str) -> str:
    """Compute hex SHA-256 digest."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def defang_url(url: str) -> str:
    """Defang URL for safe persistence and display."""
    return url.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")


@router.post("/url", response_model=URLScanResponse, status_code=status.HTTP_200_OK)
async def scan_url(
    payload: URLScanRequest,
    db: AsyncSession = Depends(get_db)
) -> URLScanResponse:
    """Analyze a single URL for phishing, homographs, redirects, and injection markers."""
    t0 = time.perf_counter()

    try:
        result = analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc)
        ) from exc

    # Feature 5: Shortlink & Redirect Chain Unroller
    unroll_res = await unroll_redirect_chain(payload.url)
    if unroll_res.get("is_redirect") and unroll_res.get("final_url") != payload.url:
        try:
            final_res = analyze_url(unroll_res["final_url"])
            if final_res["riskScore"] > result["riskScore"]:
                result["riskScore"] = final_res["riskScore"]
                result["riskLevel"] = final_res["riskLevel"]
                result["attackTypes"] = sorted(list(set(result["attackTypes"] + final_res["attackTypes"] + ["EVASIVE_REDIRECT_CHAIN"])))
            result["findings"].insert(0, {
                "signal": "redirectChain",
                "attackType": "EVASIVE_REDIRECT_CHAIN",
                "title": "Redirect chain / shortlink unrolled",
                "detail": f"Initial link traverses {unroll_res['hop_count']} redirect hops to '{final_res['canonicalUrl']}'.",
                "penalty": 0.40
            })
        except Exception:
            pass

    if unroll_res.get("is_shortlink") and not any(f.get("signal") == "shortlink" for f in result["findings"]):
        result["findings"].append({
            "signal": "shortlink",
            "attackType": "EVASIVE_URL_SHORTENER",
            "title": "URL uses shortening service",
            "detail": "Domain masks real landing destination to bypass inspection.",
            "penalty": 0.20
        })

    if unroll_res.get("is_ssrf_blocked"):
        result["riskScore"] = 1.0
        result["riskLevel"] = "CRITICAL"
        if "SSRF_BLOCKED" not in result["attackTypes"]:
            result["attackTypes"].append("SSRF_BLOCKED")
        result["findings"].insert(0, {
            "signal": "internalIp",
            "attackType": "SSRF_ATTEMPT",
            "title": "SSRF target blocked",
            "detail": "Redirect chain targeted private network or cloud metadata address.",
            "penalty": 1.0
        })

    url_hash = sha256_hash(result["canonicalUrl"])

    # Query anonymous aggregate community crowd consensus in O(1) time
    community_intel = await get_community_intel(db, target=payload.url, target_type="URL")

    # Check cache in DB
    cached_stmt = select(ThreatURL).where(ThreatURL.url_hash == url_hash)
    db_result = await db.execute(cached_stmt)
    cached_entry = db_result.scalars().first()

    if cached_entry:
        elapsed = (time.perf_counter() - t0) * 1000
        return URLScanResponse(
            inputUrl=result["inputUrl"],
            canonicalUrl=cached_entry.canonical_url,
            hostname=cached_entry.hostname,
            unicodeHostname=result["unicodeHostname"],
            matchedBrand=result["matchedBrand"],
            riskScore=cached_entry.risk_score,
            riskLevel=cached_entry.risk_level,
            attackTypes=cached_entry.attack_types,
            findings=cached_entry.findings,
            cached=True,
            community_intel=community_intel,
            redirect_chain=unroll_res.get("hops", [result["inputUrl"]]),
            final_url=unroll_res.get("final_url", result["inputUrl"]),
            is_shortlink=unroll_res.get("is_shortlink", False),
            latency_ms=round(elapsed, 2)
        )

    # Save to database cache
    new_entry = ThreatURL(
        url_hash=url_hash,
        canonical_url=result["canonicalUrl"][:4096],
        hostname=result["hostname"][:255],
        risk_score=result["riskScore"],
        risk_level=result["riskLevel"],
        attack_types=result["attackTypes"],
        findings=result["findings"]
    )
    db.add(new_entry)

    # Record privacy-preserving audit log
    audit_entry = ScanAuditLog(
        scan_type="URL",
        content_hash=url_hash,
        risk_score=int(result["riskScore"] * 100),
        risk_level=result["riskLevel"],
        threat_vectors=result["attackTypes"]
    )
    db.add(audit_entry)

    await db.commit()

    elapsed = (time.perf_counter() - t0) * 1000
    return URLScanResponse(
        inputUrl=result["inputUrl"],
        canonicalUrl=result["canonicalUrl"],
        hostname=result["hostname"],
        unicodeHostname=result["unicodeHostname"],
        matchedBrand=result["matchedBrand"],
        riskScore=result["riskScore"],
        riskLevel=result["riskLevel"],
        attackTypes=result["attackTypes"],
        findings=result["findings"],
        cached=False,
        community_intel=community_intel,
        redirect_chain=unroll_res.get("hops", [result["inputUrl"]]),
        final_url=unroll_res.get("final_url", result["inputUrl"]),
        is_shortlink=unroll_res.get("is_shortlink", False),
        latency_ms=round(elapsed, 2)
    )


@router.post("/click", response_model=UrlClickResponse, status_code=status.HTTP_201_CREATED)
async def record_click(
    payload: UrlClickCreate,
    current_user: User | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db)
) -> UrlClickResponse:
    """Record a user click on an email hyperlink in the persistent database with user index ID tracking."""
    bound_email = current_user.email.strip().lower() if current_user is not None else "anonymous@safeinbox.local"
    resolved_index_id = (
        current_user.index_id if current_user is not None and current_user.index_id
        else generate_user_index_id(bound_email)
    )
    url_hash = sha256_hash(payload.url)
    defanged = payload.defanged_url or defang_url(payload.url)

    click_entry = UrlClickLog(
        user_email=bound_email,
        user_index_id=resolved_index_id,
        url=payload.url[:4096],
        defanged_url=defanged[:4096],
        url_hash=url_hash,
        email_subject=(payload.email_subject or "")[:255] if payload.email_subject else None,
        sender=(payload.sender or "")[:255] if payload.sender else None,
        risk_score=float(payload.risk_score),
        risk_level=str(payload.risk_level),
        proceeded=bool(payload.proceeded),
        source=(payload.source or "email_body_link")[:64],
        is_encrypted=bool(payload.is_encrypted),
        encrypted_payload=payload.encrypted_payload,
    )
    db.add(click_entry)
    await db.commit()
    await db.refresh(click_entry)

    return UrlClickResponse(
        id=click_entry.id,
        url=click_entry.url,
        defanged_url=click_entry.defanged_url,
        risk_score=click_entry.risk_score,
        risk_level=click_entry.risk_level,
        proceeded=click_entry.proceeded,
        user_email=click_entry.user_email,
        user_index_id=click_entry.user_index_id,
        is_encrypted=click_entry.is_encrypted,
        encrypted_payload=click_entry.encrypted_payload,
        recorded=True
    )


@router.get("/clicks", response_model=list[UrlClickResponse])
async def get_clicks(
    user_email: str | None = None,
    user_index_id: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
) -> list[UrlClickResponse]:
    """Retrieve recent recorded click events from the persistent database for the authenticated user."""
    target_email = current_user.email.strip().lower()
    target_index = (current_user.index_id or "").strip().upper()

    if user_email and user_email.strip().lower() != target_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot access click logs of another user."
        )
    if user_index_id and user_index_id.strip().upper() != target_index:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot access click logs of another user index."
        )

    filters = [UrlClickLog.user_email == target_email]
    if target_index:
        filters.append(UrlClickLog.user_index_id == target_index)

    stmt = select(UrlClickLog).where(or_(*filters)).order_by(UrlClickLog.clicked_at.desc()).limit(min(limit, 500))
    result = await db.execute(stmt)
    entries = result.scalars().all()
    return [
        UrlClickResponse(
            id=entry.id,
            url=entry.url,
            defanged_url=entry.defanged_url,
            risk_score=entry.risk_score,
            risk_level=entry.risk_level,
            proceeded=entry.proceeded,
            user_email=entry.user_email,
            user_index_id=entry.user_index_id,
            is_encrypted=entry.is_encrypted,
            encrypted_payload=entry.encrypted_payload,
            recorded=True
        )
        for entry in entries
    ]


@router.post("/audit", response_model=ScanAuditResponse, status_code=status.HTTP_201_CREATED)
async def record_audit(
    payload: ScanAuditCreate,
    current_user: User | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db)
) -> ScanAuditResponse:
    """Record a zero-PII scan audit log in the persistent database with optional user index ID."""
    bound_email = current_user.email.strip().lower() if current_user is not None else "anonymous@safeinbox.local"
    resolved_index_id = (
        current_user.index_id if current_user is not None and current_user.index_id
        else generate_user_index_id(bound_email)
    )
    audit_entry = ScanAuditLog(
        user_email=bound_email,
        user_index_id=resolved_index_id,
        scan_type=payload.scan_type.upper()[:16],
        content_hash=payload.content_hash[:64],
        risk_score=int(payload.risk_score),
        risk_level=str(payload.risk_level)[:32],
        threat_vectors=payload.threat_vectors
    )
    db.add(audit_entry)
    await db.commit()
    await db.refresh(audit_entry)

    return ScanAuditResponse(
        id=audit_entry.id,
        scan_type=audit_entry.scan_type,
        content_hash=audit_entry.content_hash,
        risk_score=audit_entry.risk_score,
        risk_level=audit_entry.risk_level,
        user_email=audit_entry.user_email,
        user_index_id=audit_entry.user_index_id,
        recorded=True
    )


@router.get("/audits", response_model=list[ScanAuditResponse])
async def get_audits(
    scan_type: str | None = None,
    user_email: str | None = None,
    user_index_id: str | None = None,
    limit: int = 100,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
) -> list[ScanAuditResponse]:
    """Retrieve recent scan audit logs from the persistent database for the authenticated user."""
    target_email = current_user.email.strip().lower()
    target_index = (current_user.index_id or "").strip().upper()

    if user_email and user_email.strip().lower() != target_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot access audit logs of another user."
        )
    if user_index_id and user_index_id.strip().upper() != target_index:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot access audit logs of another user index."
        )

    filters = [ScanAuditLog.user_email == target_email]
    if target_index:
        filters.append(ScanAuditLog.user_index_id == target_index)

    stmt = select(ScanAuditLog).where(or_(*filters))
    if scan_type:
        stmt = stmt.where(ScanAuditLog.scan_type == scan_type.upper())
    stmt = stmt.order_by(ScanAuditLog.created_at.desc()).limit(min(limit, 500))
    result = await db.execute(stmt)
    entries = result.scalars().all()
    return [
        ScanAuditResponse(
            id=entry.id,
            scan_type=entry.scan_type,
            content_hash=entry.content_hash,
            risk_score=entry.risk_score,
            risk_level=entry.risk_level,
            user_email=entry.user_email,
            user_index_id=entry.user_index_id,
            recorded=True
        )
        for entry in entries
    ]
