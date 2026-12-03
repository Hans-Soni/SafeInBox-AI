"""Database models for 15-day security digest dispatch logs and automated schedules."""

from datetime import datetime, timedelta, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text
)

from app.database import Base


def utcnow() -> datetime:
    """Return current UTC timestamp with timezone."""
    return datetime.now(timezone.utc)


def default_next_digest_due() -> datetime:
    """Return UTC timestamp 15 days from now."""
    return utcnow() + timedelta(days=15)


class SecurityDigestLog(Base):
    """Audit log of 15-day security records dispatched to users."""

    __tablename__ = "security_digest_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String(255), index=True, nullable=False)
    user_index_id = Column(String(64), index=True, nullable=True)
    period_start = Column(String(64), nullable=False)
    period_end = Column(String(64), nullable=False)
    total_emails = Column(Integer, default=0, nullable=False)
    threat_count = Column(Integer, default=0, nullable=False)
    click_count = Column(Integer, default=0, nullable=False)
    attachment_count = Column(Integer, default=0, nullable=False)
    dispatch_status = Column(String(32), default="sent", nullable=False)  # "sent", "simulated", "failed"
    delivery_note = Column(Text, nullable=True)
    is_encrypted = Column(Boolean, default=False, nullable=False)
    encrypted_payload = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class UserDigestSchedule(Base):
    """
    Per-user 15-day automated digest schedule state.
    Enables O(log N) lookup of users whose 15-day email report is due.
    """

    __tablename__ = "user_digest_schedules"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    user_email = Column(String(255), unique=True, index=True, nullable=False)
    user_index_id = Column(String(64), index=True, nullable=True)
    digest_enabled = Column(Boolean, default=True, nullable=False)
    cadence_days = Column(SmallInteger, default=15, nullable=False)
    last_sent_at = Column(DateTime(timezone=True), nullable=True)
    next_due_at = Column(DateTime(timezone=True), default=default_next_digest_due, index=True, nullable=False)
    last_status = Column(String(32), default="scheduled", nullable=False)  # "scheduled", "sent", "simulated", "failed"
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    __table_args__ = (
        Index("ix_digest_schedules_enabled_due", "digest_enabled", "next_due_at"),
    )

