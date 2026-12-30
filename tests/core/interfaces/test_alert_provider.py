from collections.abc import AsyncIterator
from unittest.mock import AsyncMock, MagicMock

import pytest

from siphai_core.core.config.settings import get_settings
from siphai_core.core.interfaces.alert_provider import (
    ALERTS_INDEX,
    SUPPRESSIONS_INDEX,
    ElasticsearchAlertProvider,
)
from siphai_core.integrations.elasticsearch.service import ElasticsearchService


def make_search_response(hits: list[dict], total: int) -> dict:
    return {"hits": {"hits": hits, "total": {"value": total}}}


@pytest.fixture
def es_service():
    service = MagicMock()
    service.client = MagicMock()
    service.client.search = AsyncMock()
    return service


@pytest.fixture
def provider(es_service):
    return ElasticsearchAlertProvider(es_service)


class TestSearchAlerts:
    async def test_no_filters_uses_match_all(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        result = await provider.search_alerts()

        _, kwargs = es_service.client.search.call_args
        assert kwargs["index"] == ALERTS_INDEX
        assert kwargs["query"] == {"match_all": {}}
        assert kwargs["from_"] == 0
        assert kwargs["size"] == 50
        assert result == {"alerts": [], "total": 0, "page": 1, "page_size": 50}

    async def test_severity_status_time_range_build_filter_terms(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.search_alerts(
            severity="critical",
            status="open",
            time_range_start="now-24h",
            time_range_end="now",
        )

        _, kwargs = es_service.client.search.call_args
        query = kwargs["query"]
        filters = query["bool"]["filter"]
        assert {"term": {"kibana.alert.severity": "critical"}} in filters
        assert {"term": {"kibana.alert.workflow_status": "open"}} in filters
        assert {"range": {"@timestamp": {"gte": "now-24h", "lte": "now"}}} in filters
        assert "must" not in query["bool"]

    async def test_kql_query_added_as_must_clause(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.search_alerts(kql_query="host.name: contabo-elastic")

        _, kwargs = es_service.client.search.call_args
        query = kwargs["query"]
        assert query["bool"]["filter"] == []
        assert query["bool"]["must"] == [{"query_string": {"query": "host.name: contabo-elastic"}}]

    async def test_kql_combined_with_filters(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.search_alerts(kql_query="host.name: x", severity="high", status="open")

        _, kwargs = es_service.client.search.call_args
        bool_query = kwargs["query"]["bool"]
        assert {"term": {"kibana.alert.severity": "high"}} in bool_query["filter"]
        assert {"term": {"kibana.alert.workflow_status": "open"}} in bool_query["filter"]
        assert bool_query["must"] == [{"query_string": {"query": "host.name: x"}}]

    async def test_pagination_computes_from_offset(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.search_alerts(page=3, page_size=20)

        _, kwargs = es_service.client.search.call_args
        assert kwargs["from_"] == 40
        assert kwargs["size"] == 20

    async def test_hits_merged_with_id_and_total_returned(self, provider, es_service):
        hits = [
            {"_id": "alert-1", "_source": {"kibana.alert.severity": "high"}},
            {"_id": "alert-2", "_source": {"kibana.alert.severity": "low"}},
        ]
        es_service.client.search.return_value = make_search_response(hits, 2)

        result = await provider.search_alerts()

        assert result["alerts"] == [
            {"_id": "alert-1", "kibana.alert.severity": "high"},
            {"_id": "alert-2", "kibana.alert.severity": "low"},
        ]
        assert result["total"] == 2

    async def test_assignee_filter_matches_assignee_ids_or_tag(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.search_alerts(assignee="alice")

        _, kwargs = es_service.client.search.call_args
        filters = kwargs["query"]["bool"]["filter"]
        assert {
            "bool": {
                "should": [
                    {"term": {"kibana.alert.workflow_assignee_ids": "alice"}},
                    {"term": {"kibana.alert.workflow_tags": "assignee:alice"}},
                ],
                "minimum_should_match": 1,
            }
        } in filters


class TestGetAlertById:
    async def test_found_returns_merged_source_with_id(self, provider, es_service):
        es_service.client.search.return_value = make_search_response(
            [{"_id": "alert-123", "_source": {"kibana.alert.severity": "critical"}}], 1
        )

        result = await provider.get_alert_by_id("alert-123")

        assert result == {"_id": "alert-123", "kibana.alert.severity": "critical"}

    async def test_not_found_returns_none(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        result = await provider.get_alert_by_id("missing-id")

        assert result is None

    async def test_queries_by_ids_not_wildcard_get(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.get_alert_by_id("alert-123")

        _, kwargs = es_service.client.search.call_args
        assert kwargs["index"] == ALERTS_INDEX
        assert kwargs["query"] == {"ids": {"values": ["alert-123"]}}
        assert kwargs["size"] == 1


class TestGetAlertStatistics:
    async def test_returns_aggregated_statistics(self, provider, es_service):
        es_service.client.search.return_value = {
            "hits": {"total": {"value": 42}, "hits": []},
            "aggregations": {
                "by_rule": {"buckets": [{"key": "SSH Brute Force", "doc_count": 30}]},
                "by_severity": {"buckets": [{"key": "high", "doc_count": 20}]},
                "top_source_ips": {"buckets": [{"key": "1.2.3.4", "doc_count": 15}]},
                "repeated_hosts": {"buckets": [{"key": "web-01", "doc_count": 10}]},
                "repeated_users": {"buckets": [{"key": "root", "doc_count": 5}]},
            },
        }

        result = await provider.get_alert_statistics(time_range="7d")

        assert result == {
            "time_range": "7d",
            "total": 42,
            "by_rule": [{"key": "SSH Brute Force", "doc_count": 30}],
            "by_severity": [{"key": "high", "doc_count": 20}],
            "top_source_ips": [{"key": "1.2.3.4", "doc_count": 15}],
            "repeated_hosts": [{"key": "web-01", "doc_count": 10}],
            "repeated_users": [{"key": "root", "doc_count": 5}],
        }
        _, kwargs = es_service.client.search.call_args
        assert kwargs["index"] == ALERTS_INDEX
        assert kwargs["query"] == {"range": {"@timestamp": {"gte": "now-7d", "lte": "now"}}}
        assert kwargs["size"] == 0
        assert kwargs["aggs"]["repeated_hosts"]["terms"]["min_doc_count"] == 2
        assert kwargs["aggs"]["repeated_users"]["terms"]["min_doc_count"] == 2

    async def test_returns_error_dict_when_disconnected(self, provider, es_service):
        es_service.client = None

        result = await provider.get_alert_statistics()

        assert result == {"source": "alert_statistics", "error": "Elasticsearch client is not connected"}

    async def test_returns_error_dict_on_es_failure(self, provider, es_service):
        es_service.client.search.side_effect = RuntimeError("es down")

        result = await provider.get_alert_statistics()

        assert result == {"source": "alert_statistics", "error": "es down"}


class TestBulkUpdateAlertStatus:
    async def test_updates_with_partial_failure(self, provider, es_service):
        es_service.update_alert_status = AsyncMock(side_effect=[True, False, RuntimeError("boom")])

        result = await provider.bulk_update_alert_status(
            ["a1", "a2", "a3"],
            status="resolved",
            comment="batch triage",
        )

        assert result == {
            "status": "closed",
            "updated": ["a1"],
            "failed": ["a2", "a3"],
            "total": 3,
        }
        assert es_service.update_alert_status.await_count == 3
        es_service.update_alert_status.assert_any_await("a1", "closed", "batch triage")

    async def test_invalid_status_returns_error_dict(self, provider, es_service):
        es_service.update_alert_status = AsyncMock()

        result = await provider.bulk_update_alert_status(["a1", "a2"], status="bogus")

        assert result == {
            "source": "bulk_update_alert_status",
            "error": "Invalid alert status: bogus",
            "updated": [],
            "failed": ["a1", "a2"],
        }
        es_service.update_alert_status.assert_not_awaited()


class TestSuppressAlert:
    async def test_suppress_alert_matching_alert_id_tags_alert(self, provider, es_service):
        es_service.case_client = MagicMock()
        es_service.case_client.index = AsyncMock()
        es_service.client.search.return_value = make_search_response(
            [{"_id": "alert-7", "_source": {"kibana.alert.severity": "low"}}],
            1,
        )
        es_service.add_alert_tags = AsyncMock(return_value=True)

        result = await provider.suppress_alert(
            alert_id_or_rule="alert-7",
            duration_minutes=60,
            reason="scheduled maintenance",
            author="analyst-1",
        )

        assert result["target"] == "alert-7"
        assert result["duration_minutes"] == 60
        assert result["reason"] == "scheduled maintenance"
        assert result["author"] == "analyst-1"
        assert result["status"] == "active"
        assert result["tagged_alert"] is True
        idx_kwargs = es_service.case_client.index.call_args.kwargs
        assert idx_kwargs["index"] == SUPPRESSIONS_INDEX
        assert idx_kwargs["document"]["target"] == "alert-7"
        assert idx_kwargs["document"]["status"] == "active"
        es_service.add_alert_tags.assert_awaited_once_with(
            "alert-7",
            [f"suppressed:until:{result['expires_at']}"],
        )

    async def test_suppress_alert_rule_name_does_not_tag(self, provider, es_service):
        es_service.case_client = MagicMock()
        es_service.case_client.index = AsyncMock()
        es_service.client.search.return_value = make_search_response([], 0)
        es_service.add_alert_tags = AsyncMock()

        result = await provider.suppress_alert(
            alert_id_or_rule="rule-ssh-bruteforce",
            duration_minutes=120,
            reason="known scanner",
            author="analyst-2",
        )

        assert result["status"] == "active"
        assert result["tagged_alert"] is False
        es_service.add_alert_tags.assert_not_awaited()

    async def test_suppress_alert_rejects_non_positive_duration(self, provider):
        result = await provider.suppress_alert("alert-1", 0, "bad", "analyst-1")
        assert result == {"source": "suppress_alert", "error": "duration_minutes must be positive"}

    async def test_suppress_alert_returns_error_on_es_failure(self, provider, es_service):
        es_service.case_client = MagicMock()
        es_service.case_client.index = AsyncMock(side_effect=RuntimeError("forbidden"))

        result = await provider.suppress_alert("alert-1", 30, "test", "analyst-1")

        assert result == {"source": "suppress_alert", "error": "forbidden"}


@pytest.fixture
async def real_provider() -> AsyncIterator[ElasticsearchAlertProvider]:
    es = ElasticsearchService(get_settings())
    await es.connect()
    try:
        yield ElasticsearchAlertProvider(es)
    finally:
        await es.close()


@pytest.mark.integration
class TestSearchAlertsIntegration:
    async def test_returns_real_alerts_shape(self, real_provider: ElasticsearchAlertProvider) -> None:
        result = await real_provider.search_alerts(time_range_start="now-30d", page_size=5)

        assert isinstance(result["total"], int)
        assert isinstance(result["alerts"], list)
        assert result["page"] == 1
        assert result["page_size"] == 5
        for alert in result["alerts"]:
            assert "_id" in alert


@pytest.mark.integration
class TestGetAlertByIdIntegration:
    async def test_found_matches_search_result(self, real_provider: ElasticsearchAlertProvider) -> None:
        search_result = await real_provider.search_alerts(time_range_start="now-30d", page_size=1)
        if not search_result["alerts"]:
            pytest.skip("no alerts in the last 30d on the connected cluster")

        alert_id = search_result["alerts"][0]["_id"]
        alert = await real_provider.get_alert_by_id(alert_id)

        assert alert is not None
        assert alert["_id"] == alert_id

    async def test_not_found_returns_none(self, real_provider: ElasticsearchAlertProvider) -> None:
        alert = await real_provider.get_alert_by_id("definitely-not-a-real-alert-id")

        assert alert is None
