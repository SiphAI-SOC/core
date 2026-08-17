
from enum import Enum
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field, model_validator
# model validator is used especially for the fields that are not directly supported by pydantic like datetime, enums, etc.

# --- Enums ---

class AlertStatus(str, Enum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    ESCALATED = "escalated"
    OPEN = "open" 

class alertSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class caseStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CLOSED = "closed"
    ESCALATED = "escalated"

class IOCType(str, Enum):
    IP = "ip"
    HASH = "hash"
    DOMAIN = "domain"
    URL = "url"

# --- Alert Models ---
class Alert(BaseModel):
    id: str = Field(..., alias="_id")
    timestamp: datetime = Field(..., alias="@timestamp")

    # nested fields received from elasticsearch
    severity: Optional[alertSeverity] = None
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    rule_name: Optional[str] = None
    status: Optional[AlertStatus] = None
    host_name: Optional[str] = None
    message: Optional[str] = None
    raw_event: dict = Field(default_factory=dict)

    # Parses nested fields from the raw event data into top-level fields for easier access.
    @model_validator(mode="before")
    @classmethod
    def parse_nested_fields(cls, data):
        if not isinstance(data, dict):
            return data
        
        return {
            **data,
            "severity": data.get("kibana.alert.severity", "").replace("alertSeverity.", "").lower(),
            "status": data.get("kibana.alert.workflow_status"),
            "rule_name": data.get("kibana.alert.rule.name"),
            "source_ip": data.get("source.address"),
            "dest_ip": data.get("destination.ip"),
            "host_name": data.get("host.name"),
            "message": data.get("message"),
            "raw_event": data,
        }

    class Config:
        populate_by_name = True

class AlertFilters(BaseModel):
    kql_query: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    time_range_start: Optional[str] = None
    time_range_end: Optional[str] = None
    page: int = 1
    page_size: int = 50

class AlertListResponse(BaseModel):
    alerts: List[Alert]
    total: int
    page: int
    page_size: int

class AlertDetailResponse(Alert):
    enrichment: Optional[dict] = None
    related_alerts: List[str] = []

class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    comment: Optional[str] = None

# TODO: CaseStatus enum
# TODO: Case modeli
# TODO: CaseCreate modeli
# TODO: CaseResponse modeli
# TODO: CaseNote modeli

# TODO: IOCType enum (ip, hash, domain, url)
# TODO: EnrichmentRequest modeli
# TODO: EnrichmentResponse modeli
# TODO: HealthResponse modeli
