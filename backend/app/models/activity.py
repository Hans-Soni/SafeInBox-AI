"""Database models for recording opened emails and clicked attachments with ZK encryption and compact storage."""

from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Index,
    Integer,
    JSON,
    SmallInteger,
    String,
    Text
)

from app.database import Base


def utcnow() -> datetime:
    """Return current UTC timestamp with timezone."""
    return datetime.now(timezone.utc)


class EmailOpenLog(Base):
    """
    Compact, privacy-preserving audit log for user email open events.
    Prioritizes confidentiality (Zero-PII / ZK-encryption), data integrity (SHA-256 HMAC),
    and minimal storage footprint (SmallInteger metrics, 15-day rolling retention).
    """

    __tablename__ = "email_opens"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String(255), index=True, nullable=False)
    user_index_id = Column(String(64), index=True, nullable=True)
    email_hash = Column(String(64), index=True, nullable=False)  # SHA-256 of canonical sender+subject+timestamp
    sender_domain = Column(String(128), nullable=True)  # Defanged domain e.g. "google[.]com" or "[ENCRYPTED]"
    subject_preview = Column(String(128), nullable=True)  # Sanitized truncated snippet or "[ENCRYPTED]"
    risk_score = Column(SmallInteger, default=0, nullable=False)  # 2 bytes, range 0..100
    risk_level = Column(String(16), default="SAFE", nullable=False)
    threat_vectors = Column(JSON, default=list, nullable=False)  # Flagged threat tags for 15-day digest
    url_count = Column(SmallInteger, default=0, nullable=False)  # 2 bytes
    attachment_count = Column(SmallInteger, default=0, nullable=False)  # 2 bytes
    is_encrypted = Column(Boolean, default=False, nullable=False)
    encrypted_payload = Column(Text, nullable=True)  # Compressed Base64 AES-256-GCM ciphertext
    integrity_hash = Column(String(64), nullable=True)  # Cryptographic tamper-proofing checksum
    opened_at = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    __table_args__ = (
        Index("ix_email_opens_user_opened", "user_email", "opened_at"),
        Index("ix_email_opens_hash_user", "email_hash", "user_email"),
    )


class AttachmentActionLog(Base):
    """
    Audit log for user attachment interactions (clicks, previews, downloads, blocks).
    Tracks double-extension traps, RTLO cloaking, scripts, and quarantine decisions
    with client-side zero-knowledge encryption and space-optimized data types.
    """

    __tablename__ = "attachment_actions"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String(255), index=True, nullable=False)
    user_index_id = Column(String(64), index=True, nullable=True)
    filename = Column(String(255), nullable=False)  # Defanged filename or "[ENCRYPTED]"
    file_extension = Column(String(32), nullable=False)  # e.g. ".pdf.exe", ".vbs", ".docm"
    file_hash = Column(String(64), index=True, nullable=True)  # SHA-256 of metadata/content
    file_size_bytes = Column(BigInteger, nullable=True)  # File size in bytes if known
    risk_score = Column(SmallInteger, default=0, nullable=False)  # 2 bytes, 0..100
    risk_level = Column(String(16), default="SAFE", nullable=False)
    threat_vectors = Column(JSON, default=list, nullable=False)  # e.g. ["DOUBLE_EXTENSION_TRAP"]
    action_type = Column(String(32), default="clicked", nullable=False)  # "clicked", "previewed", "blocked", "downloaded"
    email_context_hash = Column(String(64), index=True, nullable=True)  # Links to associated email open
    is_encrypted = Column(Boolean, default=False, nullable=False)
    encrypted_payload = Column(Text, nullable=True)  # Compressed Base64 AES-256-GCM ciphertext
    integrity_hash = Column(String(64), nullable=True)  # Cryptographic tamper-proofing checksum
    clicked_at = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    __table_args__ = (
        Index("ix_att_actions_user_clicked", "user_email", "clicked_at"),
        Index("ix_att_actions_hash_user", "file_hash", "user_email"),
    )
