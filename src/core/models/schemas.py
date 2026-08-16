from enum import Enum
from datetime import datetime
from pydantic import BaseModel, Field


class AlertStatus(str, Enum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    ESCALATED = "escalated"


class AlertSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Alert(BaseModel):
    id: str
    timestamp: datetime
    severity: AlertSeverity
    source_ip: str | None = None
    dest_ip: str | None = None
    rule_name: str
    status: AlertStatus = AlertStatus.NEW
    raw_event: dict = Field(default_factory=dict)
    agent_id: str | None = None
    description: str | None = None

    class Config:
        use_enum_values = True


class AlertFilters(BaseModel):
    severity: AlertSeverity | None = None
    status: AlertStatus | None = None
    time_range_start: datetime | None = None
    time_range_end: datetime | None = None
    source_ip: str | None = None
    rule_name: str | None = None


class AlertListResponse(BaseModel):
    alerts: list[Alert]
    total: int
    page: int
    page_size: int


class AlertDetailResponse(Alert):
    enrichment: dict | None = None
    related_alerts: list[str] = Field(default_factory=list)


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    comment: str | None = None


class CaseStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CLOSED = "closed"
    ESCALATED = "escalated"


class Case(BaseModel):
    id: str
    title: str
    description: str
    severity: AlertSeverity
    status: CaseStatus = CaseStatus.OPEN
    assigned_to: str | None = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    related_alerts: list[str] = Field(default_factory=list)


class CaseCreate(BaseModel):
    title: str
    description: str
    severity: AlertSeverity
    related_alerts: list[str] = Field(default_factory=list)


class CaseResponse(Case):
    notes: list[dict] = Field(default_factory=list)


class CaseNote(BaseModel):
    case_id: str
    content: str
    author: str | None = None
    created_at: datetime = Field(default_factory=datetime.utcnow)


class IOCType(str, Enum):
    IP = "ip"
    HASH = "hash"
    DOMAIN = "domain"
    URL = "url"


class EnrichmentRequest(BaseModel):
    ioc_type: IOCType
    ioc_value: str


class EnrichmentResponse(BaseModel):
    ioc_type: IOCType
    ioc_value: str
    virustotal: dict | None = None
    abuseipdb: dict | None = None
    greynoise: dict | None = None
    verdict: str | None = None
    cached: bool = False
    enriched_at: datetime = Field(default_factory=datetime.utcnow)


class HealthResponse(BaseModel):
    status: str
    services: dict[str, str]
    timestamp: datetime = Field(default_factory=datetime.utcnow)
