"""Pydantic schemas for user activity event recording, batch synchronization, and summaries."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class EmailOpenCreate(BaseModel):
    """Payload for logging an email opened event."""
    user_email: Optional[str] = Field("anonymous@safeinbox.local", max_length=255, description="Authenticated user email")
    user_index_id: Optional[str] = Field(None, max_length=64, description="User index identifier")
    email_hash: str = Field(..., max_length=64, description="SHA-256 hash of email fingerprint")
    sender: Optional[str] = Field(None, description="Raw sender address")
    sender_domain: Optional[str] = Field(None, max_length=128, description="Defanged sender domain or [ENCRYPTED]")
    subject: Optional[str] = Field(None, description="Raw subject line")
    subject_preview: Optional[str] = Field(None, max_length=128, description="Sanitized subject or [ENCRYPTED]")
    risk_score: int = Field(0, ge=0, le=100, description="Risk score 0..100")
    risk_level: str = Field("SAFE", max_length=16, description="Risk category")
    threat_vectors: List[str] = Field(default_factory=list, description="Flagged threat tags")
    url_count: int = Field(0, ge=0, description="Number of extracted URLs")
    attachment_count: int = Field(0, ge=0, description="Number of attached files")
    is_encrypted: bool = Field(False, description="Whether payload is ZK client-encrypted")
    encrypted_payload: Optional[str] = Field(None, description="Base64 AES-256-GCM ciphertext")
    opened_at: Optional[datetime] = Field(None, description="Client event timestamp")


class EmailOpenResponse(BaseModel):
    """Response returned upon logging an email open event."""
    id: int
    user_email: str
    user_index_id: Optional[str] = None
    email_hash: str
    sender_domain: Optional[str] = None
    risk_score: int
    risk_level: str
    url_count: int
    attachment_count: int
    is_encrypted: bool
    encrypted_payload: Optional[str] = None
    integrity_hash: Optional[str] = None
    opened_at: datetime
    recorded: bool = True


class AttachmentActionCreate(BaseModel):
    """Payload for logging an attachment interaction event (click, preview, block, download)."""
    user_email: Optional[str] = Field("anonymous@safeinbox.local", max_length=255, description="Authenticated user email")
    user_index_id: Optional[str] = Field(None, max_length=64, description="User index identifier")
    filename: str = Field(..., max_length=255, description="Defanged filename or [ENCRYPTED]")
    file_extension: Optional[str] = Field("", max_length=32, description="File extension or double-extension")
    file_hash: Optional[str] = Field(None, max_length=64, description="SHA-256 digest of file metadata")
    file_size_bytes: Optional[int] = Field(None, ge=0, description="Size in bytes")
    risk_score: int = Field(0, ge=0, le=100, description="Risk score 0..100")
    risk_level: str = Field("SAFE", max_length=16, description="Risk classification")
    threat_vectors: List[str] = Field(default_factory=list, description="Flagged threat tags")
    action_type: str = Field("clicked", max_length=32, description="Action: clicked, previewed, blocked, downloaded")
    email_context_hash: Optional[str] = Field(None, max_length=64, description="Associated email open hash")
    is_encrypted: bool = Field(False, description="Whether payload is ZK client-encrypted")
    encrypted_payload: Optional[str] = Field(None, description="Base64 AES-256-GCM ciphertext")
    clicked_at: Optional[datetime] = Field(None, description="Client event timestamp")


class AttachmentActionResponse(BaseModel):
    """Response returned upon logging an attachment interaction event."""
    id: int
    user_email: str
    user_index_id: Optional[str] = None
    filename: str
    file_extension: str
    file_hash: Optional[str] = None
    risk_score: int
    risk_level: str
    threat_vectors: List[str]
    action_type: str
    is_encrypted: bool
    encrypted_payload: Optional[str] = None
    integrity_hash: Optional[str] = None
    clicked_at: datetime
    recorded: bool = True


class ActivityBatchCreate(BaseModel):
    """
    High-efficiency batch ingestion schema for synchronizing offline and real-time events in a single round-trip.
    Supports email opens, URL clicks, and attachment interactions.
    """
    email_opens: List[EmailOpenCreate] = Field(default_factory=list, max_length=100)
    url_clicks: List[Dict[str, Any]] = Field(default_factory=list, max_length=100)
    attachment_actions: List[AttachmentActionCreate] = Field(default_factory=list, max_length=100)


class ActivityBatchResponse(BaseModel):
    """Response returned upon batch activity synchronization."""
    success: bool = True
    emails_recorded: int
    urls_recorded: int
    attachments_recorded: int
    total_recorded: int
    user_email: Optional[str] = None


class ActivitySummaryResponse(BaseModel):
    """Compact summary metrics for the authenticated user across a 15-day rolling window."""
    user_email: str
    user_index_id: Optional[str] = None
    period_days: int = 15
    total_emails_opened: int = 0
    total_urls_clicked: int = 0
    total_attachments_interacted: int = 0
    high_risk_emails_count: int = 0
    high_risk_urls_count: int = 0
    high_risk_attachments_count: int = 0
    last_activity_at: Optional[datetime] = None
