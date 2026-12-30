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
    AggregationStrategy,
    Alert,
    AlertSeverity,
    AlertWorkflowStatus,
    Case,
    CaseCreate,
    CaseStatus,
    EnrichmentRequest,
    IOCType,
    normalize_alert_status,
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


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("open", "open"),
        ("acknowledged", "acknowledged"),
        ("in-progress", "in-progress"),
        ("closed", "closed"),
        ("OPEN", "open"),
        ("  In-Progress ", "in-progress"),
        ("new", "open"),
        ("in_progress", "in-progress"),
        ("resolved", "closed"),
        ("false_positive", "closed"),
        ("FALSE_POSITIVE", "closed"),
        ("bogus", None),
        ("", None),
    ],
)
def test_normalize_alert_status(raw, expected):
    assert normalize_alert_status(raw) == expected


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
        "kibana.alert.rule.threat": [{"tactic": {"name": "Initial Access"}, "technique": [{"name": "T1566"}]}],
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


# --- Enrichment ---------------------------------------------------------------


def test_enrichment_request_uses_ioc_type_enum():
    assert EnrichmentRequest.model_validate({"ioc_type": "ip", "ioc_value": "8.8.8.8"}).ioc_type == IOCType.IP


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
