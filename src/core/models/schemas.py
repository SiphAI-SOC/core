from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, model_validator

from pydantic import BaseModel, Field, model_validator


# Enums
class AlertLifecycleStatus(str, Enum):
    ACTIVE = "active"
    RECOVERED = "recovered"


class AlertWorkflowStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in-progress"
    CLOSED = "closed"


class AlertSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_TO_ES: dict[AlertSeverity, int] = {
    AlertSeverity.LOW: 0,
    AlertSeverity.MEDIUM: 10,
    AlertSeverity.HIGH: 20,
    AlertSeverity.CRITICAL: 30,
}
ES_TO_SEVERITY: dict[int, AlertSeverity] = {v: k for k, v in SEVERITY_TO_ES.items()}


class AlertCloseReason(str, Enum):
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"
    TRUE_POSITIVE = "true_positive"
    BENIGN_POSITIVE = "benign_positive"
    AUTOMATED_CLOSURE = "automated_closure"
    OTHER = "other"


class CaseStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in-progress"
    CLOSED = "closed"


# ES integer <-> enum bridge (at module level, after the enum definition)
CASE_STATUS_TO_ES: dict[CaseStatus, int] = {
    CaseStatus.OPEN: 0,
    CaseStatus.IN_PROGRESS: 10,
    CaseStatus.CLOSED: 20,
}
ES_TO_CASE_STATUS: dict[int, CaseStatus] = {v: k for k, v in CASE_STATUS_TO_ES.items()}


# Alert Model
class Alert(BaseModel):
    model_config = {"populate_by_name": True}

    # Core
    id: str
    title: str | None = None
    reason: str | None = None

    # Status
    lifecycle_status: AlertLifecycleStatus | None = None
    workflow_status: AlertWorkflowStatus | None = None
    workflow_reason: str | None = None
    workflow_tags: list[str] | None = None
    workflow_assignee_ids: list[str] | None = None
    workflow_user: str | None = None
    workflow_status_updated_at: datetime | None = None

    # Severity & Risk
    severity: AlertSeverity | None = None
    risk_score: float | None = None

    # Time
    start: datetime | None = None
    end: datetime | None = None
    last_detected: datetime | None = None
    intended_timestamp: datetime | None = None
    original_time: datetime | None = None
    duration_us: int | None = None

    # Rule
    rule_uuid: str | None = None
    rule_name: str | None = None
    rule_category: str | None = None
    rule_type: str | None = None
    rule_description: str | None = None
    rule_tags: list[str] | None = None
    rule_author: str | list[str] | None = None
    rule_created_at: datetime | None = None
    rule_updated_at: datetime | None = None
    rule_revision: int | None = None

    # Network (ECS nested fields)
    source_ip: str | None = None
    dest_ip: str | None = None

    # Host
    host_name: str | None = None
    host_criticality: str | None = None

    # User
    user_name: str | None = None
    user_criticality: str | None = None

    # Case & Relations
    case_ids: list[str] | None = None
    attack_ids: list[str] | None = None

    # MITRE ATT&CK
    attack_tactic: str | None = None
    attack_technique: str | None = None

    # URL
    url: str | None = None

    # Original Event
    original_event_kind: str | None = None
    original_event_category: str | list[str] | None = None
    original_event_type: str | list[str] | None = None
    original_event_module: str | list[str] | None = None
    original_event_action: str | None = None
    original_event_provider: str | None = None

    # Raw
    raw_event: dict[str, Any] | None = None

    @model_validator(mode="before")
    @classmethod
    def parse_es_fields(cls, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict):
            return data

        def get(data: dict[str, Any], key: str, default: Any = None) -> Any:
            return data.get(key, default)

        return {
            "id": data.get("kibana.alert.uuid"),
            "title": data.get("kibana.alert.title"),
            "reason": data.get("kibana.alert.reason"),
            # Status
            "lifecycle_status": data.get("kibana.alert.status"),
            "workflow_status": data.get("kibana.alert.workflow_status"),
            "workflow_reason": data.get("kibana.alert.workflow_reason"),
            "workflow_tags": data.get("kibana.alert.workflow_tags"),
            "workflow_assignee_ids": data.get("kibana.alert.workflow_assignee_ids"),
            "workflow_user": data.get("kibana.alert.workflow_user"),
            "workflow_status_updated_at": data.get("kibana.alert.workflow_status_updated_at"),
            # Severity & Risk
            "severity": data.get("kibana.alert.severity"),
            "risk_score": data.get("kibana.alert.risk_score"),
            # Time
            "start": data.get("kibana.alert.start"),
            "end": data.get("kibana.alert.end"),
            "last_detected": data.get("kibana.alert.last_detected"),
            "intended_timestamp": data.get("kibana.alert.intended_timestamp"),
            "original_time": data.get("kibana.alert.original_time"),
            "duration_us": data.get("kibana.alert.duration.us"),
            # Rule
            "rule_uuid": data.get("kibana.alert.rule.uuid"),
            "rule_name": data.get("kibana.alert.rule.name"),
            "rule_category": data.get("kibana.alert.rule.category"),
            "rule_type": data.get("kibana.alert.rule.type"),
            "rule_description": data.get("kibana.alert.rule.description"),
            "rule_tags": data.get("kibana.alert.rule.tags"),
            "rule_author": data.get("kibana.alert.rule.author"),
            "rule_created_at": data.get("kibana.alert.rule.created_at"),
            "rule_updated_at": data.get("kibana.alert.rule.updated_at"),
            "rule_revision": data.get("kibana.alert.rule.revision"),
            # Network - ECS nested objects
            "source_ip": data.get("source", {}).get("address"),
            "dest_ip": data.get("destination", {}).get("address"),
            # Host
            "host_name": data.get("host", {}).get("name") or data.get("host", {}).get("hostname"),
            "host_criticality": data.get("kibana.alert.host.criticality_level"),
            # User
            "user_name": data.get("user", {}).get("name"),
            "user_criticality": data.get("kibana.alert.user.criticality_level"),
            # Case & Relations
            "case_ids": data.get("kibana.alert.case_ids"),
            "attack_ids": data.get("kibana.alert.attack_ids"),
            # MITRE ATT&CK - threat is a list
            "attack_tactic": (data.get("kibana.alert.rule.threat") or [{}])[0].get("tactic", {}).get("name"),
            "attack_technique": (data.get("kibana.alert.rule.threat") or [{}])[0].get("technique", [{}])[0].get("name"),
            # URL
            "url": data.get("kibana.alert.url"),
            # Original Event - ECS flattened fields
            "original_event_kind": data.get("kibana.alert.original_event.kind"),
            "original_event_category": data.get("kibana.alert.original_event.category"),
            "original_event_type": data.get("kibana.alert.original_event.type"),
            "original_event_module": data.get("kibana.alert.original_event.module"),
            "original_event_action": data.get("kibana.alert.original_event.action"),
            "original_event_provider": data.get("kibana.alert.original_event.provider"),
            # Raw
            "raw_event": data,
        }


class AlertFilters(BaseModel):
    kql_query: str | None = Field(default=None, alias="kql_query")
    severity: AlertSeverity | None = None
    status: AlertWorkflowStatus | None = None
    time_range: str = "now-24h"
    page: int = 1
    page_size: int = 20


class AlertListResponse(BaseModel):
    alerts: list[Alert]
    total: int
    page: int
    page_size: int


class AlertDetailResponse(BaseModel):
    alert: Alert
    enrichment: dict[str, Any] | None = None


class AlertStatusUpdate(BaseModel):
    status: AlertWorkflowStatus
    comment: str | None = None


class AlertTagsUpdate(BaseModel):
    tags: list[str]


# Case Models
class Case(BaseModel):
    id: str = Field(alias="id")
    title: str
    description: str | None = None
    severity: AlertSeverity | None = None
    status: CaseStatus | None = None
    related_alerts: list[str] | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    owner: str | None = None
    created_by: dict[str, Any] | None = None
    total_comments: int = 0
    in_progress_at: datetime | None = None
    time_to_acknowledge: int | None = None  # duration in nanoseconds
    time_to_resolve: int | None = None  # duration in nanoseconds

    @model_validator(mode="before")
    @classmethod
    def parse_es_case(cls, data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data, dict) or "cases" not in data:
            return data  # Leave unchanged if not in ES format (e.g., an API request)

        body = data["cases"]
        return {
            "id": data.get("id") or data.get("_id"),  # create→"id", list→"_id"
            "title": body.get("title"),
            "description": body.get("description"),
            "severity": ES_TO_SEVERITY.get(body.get("severity")),  # int → enum
            "status": ES_TO_CASE_STATUS.get(body.get("status")),  # int → enum
            "related_alerts": [r["id"] for r in data.get("references", []) if r.get("type") == "alert"],
            "owner": body.get("owner"),
            "created_by": body.get("created_by"),
            "created_at": body.get("created_at"),
            "updated_at": body.get("updated_at"),
            "total_comments": body.get("total_comments", 0),
            "in_progress_at": body.get("in_progress_at"),
            "time_to_acknowledge": body.get("time_to_acknowledge"),
            "time_to_resolve": body.get("time_to_resolve"),
        }


class CaseCreate(BaseModel):
    title: str
    description: str | None = None
    severity: AlertSeverity | None = None
    alert_ids: list[str] | None = None
    author: str  # required — no silent attribution


class CaseNote(BaseModel):
    author: str
    content: str
    created_at: datetime | None = None


class CaseResponse(BaseModel):
    case: Case
    notes: list[CaseNote] | None = None


# Enrichment Models
class IOCType(str, Enum):
    IP = "ip"
    HASH = "hash"
    DOMAIN = "domain"
    URL = "url"


class EnrichmentRequest(BaseModel):
    ioc_type: IOCType
    ioc_value: str


class BatchEnrichmentRequest(BaseModel):
    iocs: list[EnrichmentRequest]


# Health
class HealthResponse(BaseModel):
    status: str
    version: str | None = None
    cluster_name: str | None = None
    cluster_status: str | None = None
    number_of_nodes: int | None = None


# === Aggregation Enums ===
class AggregationStrategy(str, Enum):
    DEDUP = "dedup"
    ATTRIBUTE = "attribute"
    TIME_WINDOW = "time_window"
    CORRELATION = "correlation"


class AggregationGroupStatus(str, Enum):
    PENDING = "pending"
    ANALYZED = "analyzed"
    ESCALATED = "escalated"
    DISMISSED = "dismissed"


# === Aggregation Models ===
class AggregationGroup(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    strategy: AggregationStrategy
    match_criteria: dict[str, Any]
    alert_ids: list[str] = Field(default_factory=list)
    alert_count: int = 0
    severity: AlertSeverity | None = None
    status: AggregationGroupStatus = AggregationGroupStatus.PENDING
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    first_alert_at: datetime | None = None
    last_alert_at: datetime | None = None


class AggregationReport(BaseModel):
    groups: list[AggregationGroup]
    total_groups: int
    total_alerts: int
    by_strategy: dict[str, int]
    by_severity: dict[str, int]


class AggregationConfig(BaseModel):
    dedup_window_seconds: int = 300
    time_window_seconds: int = 900
    correlation_window_seconds: int = 3600
    max_alerts_per_group: int = 100
    enabled: bool = True
