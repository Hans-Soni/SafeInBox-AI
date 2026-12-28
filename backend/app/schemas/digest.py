"""Pydantic schemas for 15-day security and threat audit digest."""

import re
from typing import List, Optional, Any
from pydantic import BaseModel, Field, field_validator

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


class UrlClickItem(BaseModel):
    """Audited URL click item from within an email or webmail session."""
    url: str
    defanged: Optional[str] = None
    risk_score: float = 0.0
    risk_level: str = "AUDITED"
    timestamp: Optional[Any] = None
    proceeded: bool = True
    email_subject: Optional[str] = None
    sender: Optional[str] = None
    source: Optional[str] = None


class EmailRecordItem(BaseModel):
    """Individual email security audit entry."""
    id: Optional[str] = None
    sender: str = Field(..., description="Sender display name or email address")
    receiver: str = Field(..., description="Receiver email address")
    subject: str = Field(..., description="Email subject line")
    timestamp: Optional[Any] = None
    date_iso: Optional[str] = None
    time_slab: Optional[str] = None
    composite_risk: float = Field(..., ge=0, le=100)
    risk_level: str = Field(..., description="SAFE, LOW, MEDIUM, HIGH, or CRITICAL")
    text_threat_score: Optional[float] = 0.0
    url_threat_score: Optional[float] = 0.0
    threat_vectors: List[str] = Field(default_factory=list)
    clicked_urls: List[UrlClickItem] = Field(default_factory=list)


class AttachmentActionItem(BaseModel):
    """Audited attachment download, open, preview, or block event."""
    filename: str
    file_extension: str = ""
    action_type: str = "clicked"  # "downloaded", "opened", "clicked", "previewed", "blocked"
    risk_score: float = 0.0
    safety_score: Optional[float] = None
    risk_level: str = "SAFE"
    threat_vectors: List[str] = Field(default_factory=list)
    timestamp: Optional[Any] = None
    is_encrypted: bool = False


class DigestSendRequest(BaseModel):
    """Payload to dispatch 15-day security record to specific user email."""
    user_email: str = Field(..., max_length=320, description="Target user email address")
    senior_email: Optional[str] = Field(default=None, max_length=320, description="Optional senior/supervisor email to forward the 15-day report to")
    user_index_id: Optional[str] = Field(default=None, max_length=64, description="Unique index ID for user/email tracking")
    user_name: Optional[str] = Field(default="SafeInbox AI User", max_length=120)
    period_start: str = Field(..., max_length=32, description="Start of 15-day time-slab window")
    period_end: str = Field(..., max_length=32, description="End of 15-day time-slab window")
    records: List[EmailRecordItem] = Field(default_factory=list, max_length=500, description="All email threat reports in 15 days")
    url_clicks: List[UrlClickItem] = Field(default_factory=list, max_length=500, description="All webmail URL clicks in 15 days")
    attachment_actions: List[AttachmentActionItem] = Field(default_factory=list, max_length=500, description="All attachment downloads/opens in 15 days")
    is_encrypted: bool = False
    encrypted_payload: Optional[str] = Field(default=None, max_length=500_000)

    @field_validator("user_name", "period_start", "period_end")
    @classmethod
    def strip_header_crlf(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return value.replace("\r", "").replace("\n", "").strip()

    @field_validator("user_email")
    @classmethod
    def validate_email_format(cls, value: str) -> str:
        clean = value.strip().lower()
        if not EMAIL_REGEX.match(clean):
            raise ValueError("Invalid email format.")
        return clean

    @field_validator("senior_email")
    @classmethod
    def validate_senior_email_format(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        clean = value.strip().lower()
        if not clean:
            return None
        if not EMAIL_REGEX.match(clean):
            raise ValueError("Invalid senior email format.")
        return clean


class DigestSendResponse(BaseModel):
    """Response returned upon digest dispatch."""
    success: bool
    message: str
    recipient: str
    user_index_id: Optional[str] = None
    period: str
    total_emails: int
    threats_detected: int
    total_clicks: int
    total_attachments: int = 0
    purged_records: int = 0
    dispatch_mode: str  # "apps_script", "smtp", or "simulated_preview"
    senior_forwarded: Optional[bool] = None
    senior_email: Optional[str] = None
    preview_html: Optional[str] = None


class DigestPurgeResponse(BaseModel):
    """Response returned upon 15-day history database purge."""
    success: bool
    message: str
    purged_audits: int
    purged_clicks: int
    purged_digests: int
    purged_email_opens: int = 0
    purged_attachment_actions: int = 0
    total_purged: int
    retention_days: int
    cutoff_iso: str


class DigestHistoryItem(BaseModel):
    """Historical digest log record."""
    id: int
    user_email: str
    user_index_id: Optional[str] = None
    period_start: str
    period_end: str
    total_emails: int
    threat_count: int
    click_count: int
    attachment_count: int = 0
    dispatch_status: str
    is_encrypted: bool = False
    encrypted_payload: Optional[str] = None
    created_at: str


class DigestScheduleResponse(BaseModel):
    """Per-user 15-day automated digest schedule status."""
    user_email: str
    user_index_id: Optional[str] = None
    digest_enabled: bool
    cadence_days: int
    last_sent_at: Optional[str] = None
    next_due_at: str
    last_status: str


class DigestScheduleUpdate(BaseModel):
    """Update preferences for automated 15-day digest emails."""
    digest_enabled: Optional[bool] = None
    cadence_days: Optional[int] = Field(default=None, ge=1, le=90)


class DigestBatchDispatchResponse(BaseModel):
    """Summary of scheduled 15-day digest dispatches."""
    success: bool
    due_users_found: int
    dispatched_count: int
    failed_count: int
    details: List[dict[str, Any]] = Field(default_factory=list)
