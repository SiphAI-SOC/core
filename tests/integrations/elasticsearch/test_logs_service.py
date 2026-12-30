"""Unit tests for SIEMLogService (mock-based, no Elasticsearch required)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from elasticsearch.exceptions import NotFoundError

from siphai_core.integrations.elasticsearch import (
    SIEMLogService,
    parse_time_range,
    validate_index_pattern,
)


@pytest.fixture
def es_service() -> MagicMock:
    service = MagicMock()
    service.client = MagicMock()
    service.client.search = AsyncMock(
        return_value={
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_id": "doc-1",
                        "_index": "logs-system.auth-default",
                        "_source": {
                            "@timestamp": "2026-12-30T10:00:00Z",
                            "source.ip": "10.0.0.5",
                            "user.name": "alice",
                            "message": "Accepted password",
                        },
                    }
                ],
            }
        }
    )
    service.client.get = AsyncMock()
    return service


@pytest.fixture
def log_service(es_service: MagicMock) -> SIEMLogService:
    return SIEMLogService(es_service=es_service)


class TestParseTimeRange:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("15m", {"gte": "now-15m", "lte": "now"}),
            ("1h", {"gte": "now-1h", "lte": "now"}),
            ("24h", {"gte": "now-24h", "lte": "now"}),
            ("7d", {"gte": "now-7d", "lte": "now"}),
            ("30d", {"gte": "now-30d", "lte": "now"}),
            ("now-1h", {"gte": "now-1h", "lte": "now"}),
            ("2026-12-01T00:00:00Z", {"gte": "2026-12-01T00:00:00Z", "lte": "now"}),
            (None, None),
            ("", None),
            ("   ", None),
            ("not-a-time", None),
        ],
    )
    def test_parse_time_range(self, value: str | None, expected: dict[str, str] | None) -> None:
        assert parse_time_range(value) == expected


class TestValidateIndexPattern:
    @pytest.mark.parametrize(
        "index",
        [
            ".alerts-*",
            ".internal.alerts-security.alerts-default-*",
            "logs-*",
            ".ds-logs-system.auth-*",
            "filebeat-*",
            "winlogbeat-*",
            "packetbeat-*",
            "auditbeat-*",
            "metricbeat-*",
            "wazuh-alerts-*",
            "siphai-*",
            ".alerts-*,logs-*",
        ],
    )
    def test_allowed_indices(self, index: str) -> None:
        assert validate_index_pattern(index) is not None

    @pytest.mark.parametrize(
        "index",
        [
            ".kibana",
            ".kibana_*",
            ".security-7",
            "*",
            "_all",
            "logs-*, .kibana*",
            "logs-../secret",
            "",
        ],
    )
    def test_disallowed_indices(self, index: str) -> None:
        assert validate_index_pattern(index) is None


class TestQueryLogs:
    async def test_applies_query_time_range_fields_and_limit_cap(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        result = await log_service.query_logs(
            query="source.ip:10.0.0.5",
            index="logs-*",
            time_range="1h",
            fields=["@timestamp", "source.ip"],
            limit=5000,
        )

        assert result["source"] == "query_logs"
        assert result["count"] == 1
        assert result["total"] == 1
        assert result["logs"][0]["_id"] == "doc-1"

        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == "logs-*"
        assert kwargs["size"] == 500
        assert kwargs["source"] == ["@timestamp", "source.ip"]
        assert kwargs["query"]["bool"]["must"] == [{"query_string": {"query": "source.ip:10.0.0.5"}}]
        assert kwargs["query"]["bool"]["filter"] == [{"range": {"@timestamp": {"gte": "now-1h", "lte": "now"}}}]

    async def test_rejects_disallowed_index(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        result = await log_service.query_logs(query="*", index=".kibana*")
        assert result["source"] == "query_logs"
        assert "Disallowed index" in result["error"]
        es_service.client.search.assert_not_called()

    async def test_returns_error_dict_on_es_exception(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        es_service.client.search.side_effect = RuntimeError("connection reset")
        result = await log_service.query_logs(query="*", index="logs-*")
        assert result == {"source": "query_logs", "error": "connection reset"}

    async def test_returns_error_when_disconnected(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        es_service.client = None
        result = await log_service.query_logs(query="*")
        assert result["source"] == "query_logs"
        assert "not connected" in result["error"]


class TestAggregateLogs:
    async def test_count_aggregation(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        es_service.client.search.return_value = {
            "hits": {"total": {"value": 10}, "hits": []},
            "aggregations": {
                "grouped": {
                    "buckets": [
                        {"key": "10.0.0.1", "doc_count": 7},
                        {"key": "10.0.0.2", "doc_count": 3},
                    ]
                }
            },
        }
        result = await log_service.aggregate_logs(
            query="*",
            group_by="source.ip",
            index="logs-*",
            metric="count",
            time_range="24h",
            size=10,
        )
        assert result["source"] == "aggregate_logs"
        assert result["total_matched"] == 10
        assert result["buckets"] == [
            {"key": "10.0.0.1", "doc_count": 7},
            {"key": "10.0.0.2", "doc_count": 3},
        ]
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["size"] == 0
        assert kwargs["aggs"] == {"grouped": {"terms": {"field": "source.ip", "size": 10}}}
        assert kwargs["query"]["bool"]["filter"] == [{"range": {"@timestamp": {"gte": "now-24h", "lte": "now"}}}]

    async def test_cardinality_metric_with_field(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        es_service.client.search.return_value = {
            "hits": {"total": {"value": 5}, "hits": []},
            "aggregations": {
                "grouped": {
                    "buckets": [
                        {"key": "alice", "doc_count": 5, "metric_value": {"value": 3}},
                    ]
                }
            },
        }
        result = await log_service.aggregate_logs(
            query="event.category:authentication",
            group_by="user.name",
            metric="cardinality:source.ip",
        )
        assert result["buckets"] == [{"key": "alice", "doc_count": 5, "value": 3}]
        agg = es_service.client.search.call_args.kwargs["aggs"]["grouped"]
        assert agg["aggs"] == {"metric_value": {"cardinality": {"field": "source.ip"}}}

    async def test_rejects_unsupported_metric(self, log_service: SIEMLogService) -> None:
        result = await log_service.aggregate_logs(query="*", group_by="host.name", metric="median:bytes")
        assert result["source"] == "aggregate_logs"
        assert "Unsupported metric" in result["error"]

    async def test_rejects_metric_without_field(self, log_service: SIEMLogService) -> None:
        result = await log_service.aggregate_logs(query="*", group_by="host.name", metric="avg")
        assert result["source"] == "aggregate_logs"
        assert "requires a field" in result["error"]


class TestEntityTimeline:
    @pytest.mark.parametrize(
        ("entity_type", "expected_field"),
        [
            ("ip", "source.ip"),
            ("user", "user.name"),
            ("host", "host.name"),
            ("domain", "dns.question.name"),
            ("hash", "file.hash.sha256"),
            ("process", "process.name"),
        ],
    )
    async def test_ecs_field_mapping_and_ascending_sort(
        self,
        log_service: SIEMLogService,
        es_service: MagicMock,
        entity_type: str,
        expected_field: str,
    ) -> None:
        result = await log_service.get_entity_timeline(
            entity_type=entity_type,
            entity_value="test-val",
            start_time="2026-12-01T00:00:00Z",
            end_time="2026-12-02T00:00:00Z",
        )
        assert result["source"] == "get_entity_timeline"
        assert expected_field in result["fields_searched"]
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == ".alerts-*,logs-*"
        assert kwargs["sort"] == [{"@timestamp": {"order": "asc", "unmapped_type": "date"}}]
        assert kwargs["query"]["bool"]["filter"] == [
            {"range": {"@timestamp": {"gte": "2026-12-01T00:00:00Z", "lte": "2026-12-02T00:00:00Z"}}}
        ]

    async def test_rejects_unknown_entity_type(self, log_service: SIEMLogService) -> None:
        result = await log_service.get_entity_timeline(entity_type="banana", entity_value="x")
        assert result["source"] == "get_entity_timeline"
        assert "Unsupported entity_type" in result["error"]

    async def test_rejects_disallowed_indices(self, log_service: SIEMLogService) -> None:
        result = await log_service.get_entity_timeline(
            entity_type="ip",
            entity_value="1.2.3.4",
            indices=[".security-7"],
        )
        assert result["source"] == "get_entity_timeline"
        assert "Disallowed index" in result["error"]


class TestDedicatedSearches:
    async def test_search_authentication_logs(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        result = await log_service.search_authentication_logs(
            username="alice",
            source_ip="10.0.0.5",
            status="failure",
            time_range="6h",
        )
        assert result["source"] == "search_authentication_logs"
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == "logs-system.auth-*,logs-*,winlogbeat-*"
        filters = kwargs["query"]["bool"]["filter"]
        assert {"term": {"event.outcome": "failure"}} in filters
        assert {"range": {"@timestamp": {"gte": "now-6h", "lte": "now"}}} in filters

    async def test_search_dns_logs(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        result = await log_service.search_dns_logs(host_or_domain="evil.example", time_range="12h")
        assert result["source"] == "search_dns_logs"
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == "logs-*"
        assert {"range": {"@timestamp": {"gte": "now-12h", "lte": "now"}}} in kwargs["query"]["bool"]["filter"]

    async def test_search_proxy_web_logs(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        result = await log_service.search_proxy_web_logs(
            user_or_ip="alice",
            domain_or_url="example.com",
            time_range="24h",
        )
        assert result["source"] == "search_proxy_web_logs"
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == "logs-*"
        assert {"range": {"@timestamp": {"gte": "now-24h", "lte": "now"}}} in kwargs["query"]["bool"]["filter"]

    async def test_search_firewall_logs(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        result = await log_service.search_firewall_logs(
            src_ip="10.0.0.5",
            dst_ip="8.8.8.8",
            port=443,
            action="denied",
            time_range="1h",
        )
        assert result["source"] == "search_firewall_logs"
        filters = es_service.client.search.call_args.kwargs["query"]["bool"]["filter"]
        assert {"term": {"source.ip": "10.0.0.5"}} in filters
        assert {"term": {"destination.ip": "8.8.8.8"}} in filters
        assert {"term": {"event.action": "denied"}} in filters
        assert {"range": {"@timestamp": {"gte": "now-1h", "lte": "now"}}} in filters

    async def test_search_past_incidents_applies_days_window(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        result = await log_service.search_past_incidents(rule_id_or_ioc="rule-123", days=14, limit=25)
        assert result["source"] == "search_past_incidents"
        assert result["days"] == 14
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == ".alerts-*"
        assert kwargs["size"] == 25
        assert {"range": {"@timestamp": {"gte": "now-14d", "lte": "now"}}} in kwargs["query"]["bool"]["filter"]


class TestRuleInspectionAndTesting:
    async def test_get_rule_definition_found_on_alert_prefix(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        es_service.client.get.return_value = {"_source": {"alert": {"name": "SSH Brute Force"}}}
        result = await log_service.get_rule_definition("abc-123")
        assert result["source"] == "get_rule_definition"
        assert result["document_id"] == "alert:abc-123"
        assert result["definition"]["alert"]["name"] == "SSH Brute Force"

    async def test_get_rule_definition_fallback_to_rule_prefix(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        es_service.client.get.side_effect = [
            NotFoundError("not_found", None, None),
            {"_source": {"rule": {"name": "Port Scan"}}},
        ]
        result = await log_service.get_rule_definition("xyz-999")
        assert result["document_id"] == "rule:xyz-999"
        assert result["definition"]["rule"]["name"] == "Port Scan"

    async def test_get_rule_definition_not_found(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        es_service.client.get.side_effect = NotFoundError("not_found", None, None)
        result = await log_service.get_rule_definition("missing")
        assert result["source"] == "get_rule_definition"
        assert result["not_found"] is True
        assert "error" in result

    async def test_get_rule_definition_es_error(self, log_service: SIEMLogService, es_service: MagicMock) -> None:
        es_service.client.get.side_effect = RuntimeError("forbidden")
        result = await log_service.get_rule_definition("secret")
        assert result == {"source": "get_rule_definition", "error": "forbidden"}

    async def test_test_detection_rule_runs_against_raw_logs(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        result = await log_service.test_detection_rule(
            rule_query="event.action:ssh_login",
            time_range="6h",
            index="logs-*",
            limit=20,
        )
        assert result["source"] == "test_detection_rule"
        assert result["index"] == "logs-*"
        assert result["total_matches"] == 1
        assert len(result["matches"]) == 1
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == "logs-*"
        assert kwargs["size"] == 20
        assert kwargs["query"]["bool"]["filter"] == [{"range": {"@timestamp": {"gte": "now-6h", "lte": "now"}}}]

    async def test_test_detection_rule_wraps_error_source(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        es_service.client.search.side_effect = RuntimeError("boom")
        result = await log_service.test_detection_rule(rule_query="a:b")
        assert result == {"source": "test_detection_rule", "error": "boom"}


class TestAlertContextInvestigation:
    async def test_search_ioc_history_queries_alerts_index(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        result = await log_service.search_ioc_history("1.2.3.4", time_range="14d", limit=25)
        assert result["source"] == "search_ioc_history"
        assert result["ioc_value"] == "1.2.3.4"
        assert result["time_range"] == "14d"
        assert result["total"] == 1
        assert len(result["alerts"]) == 1
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == ".alerts-*"
        assert kwargs["size"] == 25
        should = kwargs["query"]["bool"]["filter"][0]["bool"]["should"]
        assert {"term": {"source.ip": "1.2.3.4"}} in should
        assert {"term": {"file.hash.sha256": "1.2.3.4"}} in should
        assert {"term": {"url.original": "1.2.3.4"}} in should
        assert {"query_string": {"query": '"1.2.3.4"'}} in should

    async def test_search_ioc_history_clamps_limit_and_handles_error(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        es_service.client.search.side_effect = RuntimeError("es fail")
        result = await log_service.search_ioc_history("evil.com", limit=9999)
        assert result == {"source": "search_ioc_history", "error": "es fail"}
        assert es_service.client.search.call_args.kwargs["size"] == 500

    async def test_get_host_events_matches_host_fields(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        result = await log_service.get_host_events("web-01", time_range="3d", limit=40)
        assert result["source"] == "get_host_events"
        assert result["host_id"] == "web-01"
        assert result["total"] == 1
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == "logs-*,.alerts-*"
        assert kwargs["size"] == 40
        should = kwargs["query"]["bool"]["filter"][0]["bool"]["should"]
        assert {"term": {"host.name": "web-01"}} in should
        assert {"term": {"host.hostname": "web-01"}} in should
        assert {"term": {"host.id": "web-01"}} in should
        assert {"term": {"agent.name": "web-01"}} in should

    async def test_get_user_activity_matches_user_fields(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        result = await log_service.get_user_activity("alice", time_range="7d", limit=30)
        assert result["source"] == "get_user_activity"
        assert result["user_name"] == "alice"
        assert result["total"] == 1
        kwargs = es_service.client.search.call_args.kwargs
        assert kwargs["index"] == "logs-*,.alerts-*"
        assert kwargs["size"] == 30
        should = kwargs["query"]["bool"]["filter"][0]["bool"]["should"]
        assert {"term": {"user.name": "alice"}} in should
        assert {"term": {"user.email": "alice"}} in should
        assert {"term": {"winlog.event_data.TargetUserName": "alice"}} in should

    async def test_get_alert_event_chain_fetches_alert_and_surrounding_events(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        es_service.client.search.side_effect = [
            {
                "hits": {
                    "total": {"value": 1},
                    "hits": [
                        {
                            "_id": "alert-42",
                            "_source": {
                                "@timestamp": "2026-12-30T10:00:00Z",
                                "host": {"name": "web-01"},
                                "user.name": "alice",
                                "source": {"ip": "10.0.0.5"},
                            },
                        }
                    ],
                }
            },
            {
                "hits": {
                    "total": {"value": 2},
                    "hits": [
                        {"_id": "e1", "_source": {"@timestamp": "2026-12-30T09:50:00Z", "event.category": "process"}},
                        {"_id": "e2", "_source": {"@timestamp": "2026-12-30T10:05:00Z", "event.category": "network"}},
                    ],
                }
            },
        ]

        result = await log_service.get_alert_event_chain("alert-42", window_minutes=15, limit=50)

        assert result["source"] == "get_alert_event_chain"
        assert result["alert_id"] == "alert-42"
        assert result["window_minutes"] == 15
        assert result["entities"] == {"host.name": "web-01", "user.name": "alice", "source.ip": "10.0.0.5"}
        assert result["total"] == 2
        assert len(result["events"]) == 2
        second_kwargs = es_service.client.search.call_args_list[1].kwargs
        assert second_kwargs["index"] == "logs-*"
        assert second_kwargs["size"] == 50
        filters = second_kwargs["query"]["bool"]["filter"]
        assert {"terms": {"event.category": ["process", "network", "authentication"]}} in filters
        assert {"range": {"@timestamp": {"gte": "2026-12-30T09:45:00+00:00", "lte": "2026-12-30T10:15:00+00:00"}}} in filters

    async def test_get_alert_event_chain_not_found(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        es_service.client.search.return_value = {"hits": {"total": {"value": 0}, "hits": []}}
        result = await log_service.get_alert_event_chain("missing")
        assert result["source"] == "get_alert_event_chain"
        assert result["not_found"] is True

    async def test_get_alert_event_chain_disconnected(
        self, log_service: SIEMLogService, es_service: MagicMock
    ) -> None:
        es_service.client = None
        result = await log_service.get_alert_event_chain("alert-1")
        assert result == {"source": "get_alert_event_chain", "error": "Elasticsearch client is not connected"}
