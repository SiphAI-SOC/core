"""Unit tests for src/core/models/schemas.py.

Pure-logic / pydantic model tests — no external dependencies, no mocks.
Covers ES <-> model parsing, enum bridges and request/response models.
"""

from datetime import datetime

import pytest
from pydantic import ValidationError

from src.core.models.schemas import (
    CASE_STATUS_TO_ES,
    ES_TO_CASE_STATUS,
    ES_TO_SEVERITY,
    SEVERITY_TO_ES,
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
        "kibana.alert.rule.category": "Custom Query Rule",
        "source": {"address": "1.1.1.1"},
        "destination": {"address": "10.0.0.5"},
        "host": {"name": "es-node"},
        "kibana.alert.rule.threat": [
            {"tactic": {"name": "Initial Access"}, "technique": [{"name": "T1566"}]}
        ],
    }
    alert = Alert.model_validate(es_doc)

    assert alert.id == "alert-1"
    assert alert.title == "SSH brute force"
    assert alert.workflow_status == AlertWorkflowStatus.OPEN
    assert alert.severity == AlertSeverity.HIGH
    assert alert.rule_name == "SSH Brute Force"
    assert alert.source_ip == "1.1.1.1"
    assert alert.dest_ip == "10.0.0.5"
    assert alert.host_name == "es-node"
    assert alert.attack_tactic == "Initial Access"
    assert alert.attack_technique == "T1566"
    assert alert.raw_event == es_doc


def test_alert_passes_through_non_dict():
    # model_validator(mode="before") returns the value untouched for non-dicts
    assert Alert.parse_es_fields(123) == 123
    assert Alert.parse_es_fields(None) is None


def test_alert_missing_required_id_raises():
    with pytest.raises(ValidationError):
        Alert.model_validate({"kibana.alert.title": "no id"})


def test_alert_handles_missing_optional_fields():
    alert = Alert.model_validate({"kibana.alert.uuid": "x"})
    assert alert.title is None
    assert alert.severity is None
    assert alert.raw_event == {"kibana.alert.uuid": "x"}


# --- Alert filters / responses ------------------------------------------------


def test_alert_filters_defaults():
    f = AlertFilters.model_validate({})
    assert f.time_range == "now-24h"
    assert f.page == 1
    assert f.page_size == 20


def test_alert_filters_with_values():
    f = AlertFilters.model_validate({"severity": "high", "status": "open", "page": 3})
    assert f.severity == AlertSeverity.HIGH
    assert f.status == AlertWorkflowStatus.OPEN


def test_alert_list_response():
    doc = {"kibana.alert.uuid": "a1"}
    resp = AlertListResponse.model_validate({"alerts": [doc], "total": 1, "page": 1, "page_size": 20})
    assert resp.total == 1
    assert resp.alerts[0].id == "a1"


def test_alert_status_and_tags_update():
    s = AlertStatusUpdate.model_validate({"status": "in-progress", "comment": "look"})
    assert s.status == AlertWorkflowStatus.IN_PROGRESS
    t = AlertTagsUpdate.model_validate({"tags": ["a", "b"]})
    assert t.tags == ["a", "b"]


# --- Case.parse_es_case -------------------------------------------------------


def test_case_parses_es_document():
    es_doc = {
        "_id": "cases:123",
        "cases": {
            "title": "Phishing case",
            "severity": 20,
            "status": 10,
            "total_comments": 2,
            "in_progress_at": "2026-08-30T10:00:00Z",
        },
        "references": [
            {"id": "alert-1", "type": "alert"},
            {"id": "url-1", "type": "url"},  # ignored (not alert)
        ],
    }
    case = Case.model_validate(es_doc)

    assert case.id == "cases:123"
    assert case.title == "Phishing case"
    assert case.severity == AlertSeverity.HIGH  # 20 -> enum
    assert case.status == CaseStatus.IN_PROGRESS  # 10 -> enum
    assert case.total_comments == 2
    assert case.related_alerts == ["alert-1"]
    assert case.in_progress_at == datetime.fromisoformat("2026-08-30T10:00:00Z")


def test_case_passthrough_for_non_es_or_api_request():
    # API request format (no "cases" key) is left unchanged; only id+title required.
    case = Case.model_validate({"id": "c1", "title": "t"})
    assert case.id == "c1"
    assert case.title == "t"


def test_case_create_requires_author():
    CaseCreate.model_validate({"title": "t", "author": "zehra"})
    with pytest.raises(ValidationError):
        CaseCreate.model_validate({"title": "t"})


# --- Misc request/response models ---------------------------------------------


def test_enrichment_request_uses_ioc_type_enum():
    req = EnrichmentRequest.model_validate({"ioc_type": "ip", "ioc_value": "8.8.8.8"})
    assert req.ioc_type == IOCType.IP


def test_health_response():
    h = HealthResponse.model_validate(
        {"status": "yellow", "version": "9.5.0", "cluster_status": "yellow", "number_of_nodes": 1}
    )
    assert h.cluster_status == "yellow"
