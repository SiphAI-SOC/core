"""Unit tests for siphai_core/core/models/schemas.py (aggregation branch).

Pure-logic / pydantic model tests — no external dependencies, no mocks.
Covers ES <-> model parsing, enum bridges, request/response models and the
Aggregation models introduced by the aggregation feature.
"""


import pytest
from pydantic import ValidationError

from siphai_core.core.models.schemas import (
    CASE_STATUS_TO_ES,
    ES_TO_CASE_STATUS,
    ES_TO_SEVERITY,
    SEVERITY_TO_ES,
    AggregationConfig,
    AggregationGroup,
    AggregationGroupStatus,
    AggregationReport,
    AggregationStrategy,
    Alert,
    AlertFilters,
    AlertListResponse,
    AlertSeverity,
    AlertStatusUpdate,
    AlertTagsUpdate,
    AlertWorkflowStatus,
    Case,
    CaseCreate,
    CaseStatus,
    EnrichmentRequest,
    HealthResponse,
    IOCType,
)

# --- Enum / ES bridges --------------------------------------------------------


def test_severity_es_bridge_roundtrip():
    assert SEVERITY_TO_ES[AlertSeverity.LOW] == 0
    assert SEVERITY_TO_ES[AlertSeverity.CRITICAL] == 30
    assert ES_TO_SEVERITY[0] == AlertSeverity.LOW
    assert ES_TO_SEVERITY[30] == AlertSeverity.CRITICAL


def test_case_status_es_bridge():
    assert CASE_STATUS_TO_ES[CaseStatus.OPEN] == 0
    assert CASE_STATUS_TO_ES[CaseStatus.CLOSED] == 20
    assert ES_TO_CASE_STATUS[10] == CaseStatus.IN_PROGRESS


# --- Alert.parse_es_fields ----------------------------------------------------


def test_alert_parses_es_document():
    es_doc = {
        "kibana.alert.uuid": "alert-1",
        "kibana.alert.title": "SSH brute force",
        "kibana.alert.workflow_status": "open",
        "kibana.alert.severity": "high",
        "kibana.alert.rule.name": "SSH Brute Force",
        "source": {"address": "1.1.1.1"},
        "destination": {"address": "10.0.0.5"},
        "host": {"name": "es-node"},
        "kibana.alert.rule.threat": [
            {"tactic": {"name": "Initial Access"}, "technique": [{"name": "T1566"}]}
        ],
    }
    alert = Alert.model_validate(es_doc)

    assert alert.id == "alert-1"
    assert alert.workflow_status == AlertWorkflowStatus.OPEN
    assert alert.severity == AlertSeverity.HIGH
    assert alert.source_ip == "1.1.1.1"
    assert alert.dest_ip == "10.0.0.5"
    assert alert.host_name == "es-node"
    assert alert.attack_tactic == "Initial Access"
    assert alert.attack_technique == "T1566"
    assert alert.raw_event == es_doc


def test_alert_passes_through_non_dict():
    assert Alert.parse_es_fields(123) == 123
    assert Alert.parse_es_fields(None) is None


def test_alert_missing_required_id_raises():
    with pytest.raises(ValidationError):
        Alert.model_validate({"kibana.alert.title": "no id"})


def test_alert_handles_missing_optional_fields():
    alert = Alert.model_validate({"kibana.alert.uuid": "x"})
    assert alert.title is None
    assert alert.severity is None


# --- Alert filters / responses ------------------------------------------------


def test_alert_filters_defaults():
    f = AlertFilters.model_validate({})
    assert f.time_range == "now-24h"
    assert f.page == 1


def test_alert_list_response():
    doc = {"kibana.alert.uuid": "a1"}
    resp = AlertListResponse.model_validate({"alerts": [doc], "total": 1, "page": 1, "page_size": 20})
    assert resp.alerts[0].id == "a1"


def test_alert_status_and_tags_update():
    s = AlertStatusUpdate.model_validate({"status": "in-progress", "comment": "look"})
    assert s.status == AlertWorkflowStatus.IN_PROGRESS
    assert AlertTagsUpdate.model_validate({"tags": ["a"]}).tags == ["a"]


# --- Case.parse_es_case -------------------------------------------------------


def test_case_parses_es_document():
    es_doc = {
        "_id": "cases:123",
        "cases": {"title": "Phishing case", "severity": 20, "status": 10},
        "references": [{"id": "alert-1", "type": "alert"}, {"id": "url-1", "type": "url"}],
    }
    case = Case.model_validate(es_doc)
    assert case.id == "cases:123"
    assert case.severity == AlertSeverity.HIGH  # 20 -> enum
    assert case.status == CaseStatus.IN_PROGRESS  # 10 -> enum
    assert case.related_alerts == ["alert-1"]


def test_case_passthrough_for_api_request():
    case = Case.model_validate({"id": "c1", "title": "t"})
    assert case.id == "c1"
    assert case.title == "t"


def test_case_create_requires_author():
    CaseCreate.model_validate({"title": "t", "author": "zehra"})
    with pytest.raises(ValidationError):
        CaseCreate.model_validate({"title": "t"})


# --- Enrichment / Health ------------------------------------------------------


def test_enrichment_request_uses_ioc_type_enum():
    assert EnrichmentRequest.model_validate({"ioc_type": "ip", "ioc_value": "8.8.8.8"}).ioc_type == IOCType.IP


def test_health_response():
    h = HealthResponse.model_validate({"status": "yellow", "version": "9.5.0"})
    assert h.cluster_status is None  # optional field stays None


# --- Aggregation models (introduced by this branch) ---------------------------


def test_aggregation_strategy_enum():
    assert AggregationStrategy("dedup") == AggregationStrategy.DEDUP
    assert AggregationStrategy("time_window") == AggregationStrategy.TIME_WINDOW


def test_aggregation_group_status_enum():
    assert AggregationGroupStatus("pending") == AggregationGroupStatus.PENDING


def test_aggregation_group_defaults():
    g = AggregationGroup(name="g", strategy=AggregationStrategy.DEDUP, match_criteria={"k": "v"})
    assert g.alert_count == 0
    assert g.status == AggregationGroupStatus.PENDING
    assert g.alert_ids == []
    assert g.id  # generated
    assert g.severity is None


def test_aggregation_group_severity_coerces_enum():
    g = AggregationGroup(
        name="g",
        strategy=AggregationStrategy.ATTRIBUTE,
        match_criteria={},
        severity="high",
    )
    assert g.severity == AlertSeverity.HIGH


def test_aggregation_group_invalid_strategy_raises():
    with pytest.raises(ValidationError):
        AggregationGroup(name="g", strategy="nope", match_criteria={})


def test_aggregation_config_defaults():
    c = AggregationConfig()
    assert c.time_window_seconds == 900
    assert c.dedup_window_seconds == 300
    assert c.max_alerts_per_group == 100
    assert c.enabled is True


def test_aggregation_report():
    report = AggregationReport.model_validate(
        {
            "groups": [
                {"name": "g", "strategy": "dedup", "match_criteria": {}}
            ],
            "total_groups": 1,
            "total_alerts": 2,
            "by_strategy": {"dedup": 1},
            "by_severity": {"high": 1},
        }
    )
    assert report.total_groups == 1
    assert report.groups[0].strategy == AggregationStrategy.DEDUP
