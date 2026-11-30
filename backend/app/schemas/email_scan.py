"""Pydantic schemas for Email threat scanning."""

from typing import Any
from pydantic import BaseModel, Field

from app.schemas.community import CommunityIntelResponse


class EmailEvidence(BaseModel):
    """Specific evidence item in email threat analysis."""
    rule_id: str
    severity: str
    evidence: str
    remediation: str
    threat_vector: str


class CompanyIntelligence(BaseModel):
    """Brand and domain intelligence result."""
    claimed_brand: str | None = None
    status: str
    sender_domain: str
    canonical_domains: list[str] = []


class ManipulationRadar(BaseModel):
    """Psychological Coercion & Manipulation Radar across 4 behavioral axes."""
    urgency_score: int = Field(ge=0, le=100)
    authority_score: int = Field(ge=0, le=100)
    financial_score: int = Field(ge=0, le=100)
    credential_score: int = Field(ge=0, le=100)
    dominant_tactic: str
    cognitive_load_level: str
    detected_tactics: list[str] = []
    radar_summary: str = ""


class EmailAuthStatus(BaseModel):
    """SPF, DKIM, DMARC, and domain alignment intelligence (Feature 3)."""
    spf_status: str = "NONE"
    dkim_status: str = "NONE"
    dmarc_status: str = "NONE"
    dmarc_policy: str = "NONE"
    alignment_status: str = "UNKNOWN"
    spoof_detected: bool = False
    spoof_type: str = "NONE"
    details: str = ""


class EmailAttachmentInfo(BaseModel):
    """Detailed audit of an individual attachment filename (Feature 6)."""
    filename: str
    defanged_name: str
    extension: str
    detected_extensions: list[str] = []
    risk_score: int
    risk_level: str
    threat_type: str
    details: str
    remediation: str


class EmailAttachmentSummary(BaseModel):
    """Aggregated attachment threat summary (Feature 6)."""
    total_attachments: int = 0
    threat_count: int = 0
    max_attachment_risk: int = 0
    has_dangerous_attachment: bool = False
    attachments: list[EmailAttachmentInfo] = []


class EmailScanRequest(BaseModel):
    """Email threat scan request payload."""
    sender: str = Field(default="", max_length=512)
    receiver: str = Field(default="", max_length=512)
    cc: str = Field(default="", max_length=512)
    bcc: str = Field(default="", max_length=512)
    subject: str = Field(default="", max_length=1024)
    text: str = Field(default="", max_length=1_000_000)
    body: str = Field(default="", max_length=1_000_000)
    urls: list[str] | None = Field(default_factory=list, max_length=100)
    qr_codes: list[str] | None = Field(default_factory=list, max_length=20)
    attachments: list[str] | None = Field(default_factory=list, max_length=50)
    raw_headers: str | None = Field(default=None, max_length=65_536)
    reply_to: str | None = Field(default=None, max_length=512)
    return_path: str | None = Field(default=None, max_length=512)


class EmailScanResponse(BaseModel):
    """Email threat scan response matching extension threat engine contract."""
    target_type: str = "EMAIL"
    risk_level: str
    risk_score: int
    riskScore: float
    threat_vectors: list[str]
    summary: str
    recommended_action: str
    evidence: list[dict[str, Any]]
    company_intelligence: CompanyIntelligence
    extracted_urls_count: int
    urls_analyzed: list[dict[str, Any]] = []
    qr_codes_analyzed: list[dict[str, Any]] = []
    attachments_analyzed: EmailAttachmentSummary | None = None
    analysis_note: str = ""
    community_intel: CommunityIntelResponse | None = None
    manipulation_radar: ManipulationRadar | None = None
    auth_intelligence: EmailAuthStatus | None = None
    latency_ms: float

