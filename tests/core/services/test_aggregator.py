"""Unit tests for AggregatorService (mock-based, no ES)."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from siphai_core.core.models.schemas import (
    AggregationConfig,
    AggregationGroup,
    AggregationGroupStatus,
    AggregationStrategy,
    AlertSeverity,
)
from siphai_core.core.services.aggregator import AGGREGATION_INDEX, AggregatorPoller, AggregatorService


@pytest.fixture
def config():
    return AggregationConfig(
        dedup_window_seconds=300,
        time_window_seconds=900,
        correlation_window_seconds=3600,
        max_alerts_per_group=100,
        enabled=True,
    )


@pytest.fixture
def es_service():
    service = MagicMock()
    service.client = MagicMock()
    service.client.index = AsyncMock(return_value={"_id": "test-id"})
    service.client.get = AsyncMock()
    service.client.update = AsyncMock()
    service.client.search = AsyncMock(return_value={"hits": {"hits": [], "total": {"value": 0}}})
    service.client.indices = MagicMock()
    service.client.indices.exists = AsyncMock(return_value=True)
    service.client.indices.create = AsyncMock()
    service.case_client = service.client
    service.settings.elasticsearch_case_username = "test-user"
    service.settings.elasticsearch_case_password = "test-pass"
    return service


@pytest.fixture
def aggregator(es_service, config):
    return AggregatorService(es=es_service, config=config)


def make_alert(
    alert_id: str = "alert-1",
    source_ip: str | None = "10.0.0.1",
    rule_name: str | None = "Brute Force",
    fingerprint: str | None = "fp-abc-123",
    severity: str | None = "high",
    timestamp: str = "2026-08-26T16:05:00Z",
) -> dict:
    alert: dict = {"_id": alert_id}
    if source_ip:
        alert["source.ip"] = source_ip
    if rule_name:
        alert["kibana.alert.rule.name"] = rule_name
    if fingerprint:
        alert["kibana.alert.rule.execution.uuid"] = fingerprint
    if severity:
        alert["kibana.alert.severity"] = severity
    if timestamp:
        alert["@timestamp"] = timestamp
    return alert


# === _build_match_key tests ===


class TestBuildMatchKey:
    def test_dedup_with_fingerprint(self, aggregator):
        alert = {"kibana.alert.rule.execution.uuid": "abc-123"}
        key = aggregator._build_match_key(alert, AggregationStrategy.DEDUP)
        assert key == "dedup:abc-123"

    def test_dedup_without_fingerprint(self, aggregator):
        alert = {"some_field": "value"}
        key = aggregator._build_match_key(alert, AggregationStrategy.DEDUP)
        assert key is None

    def test_attribute_with_ip_and_rule(self, aggregator):
        alert = {"source.ip": "192.168.1.1", "kibana.alert.rule.name": "Port Scan"}
        key = aggregator._build_match_key(alert, AggregationStrategy.ATTRIBUTE)
        assert key == "attribute:192.168.1.1:Port Scan"

    def test_attribute_with_ip_only(self, aggregator):
        alert = {"source.ip": "10.0.0.1"}
        key = aggregator._build_match_key(alert, AggregationStrategy.ATTRIBUTE)
        assert key == "attribute:10.0.0.1"

    def test_attribute_with_rule_only(self, aggregator):
        alert = {"kibana.alert.rule.name": "Malware Detected"}
        key = aggregator._build_match_key(alert, AggregationStrategy.ATTRIBUTE)
        assert key == "attribute:Malware Detected"

    def test_attribute_no_match(self, aggregator):
        alert = {"unrelated_field": "value"}
        key = aggregator._build_match_key(alert, AggregationStrategy.ATTRIBUTE)
        assert key is None

    def test_time_window_with_timestamp(self, aggregator):
        alert = {"@timestamp": "2026-08-26T16:05:00Z"}
        key = aggregator._build_match_key(alert, AggregationStrategy.TIME_WINDOW)
        assert key is not None
        assert key.startswith("time_window:")

    def test_time_window_same_bucket(self, aggregator):
        """Aynı bucket'taki iki alert aynı key'i üretmeli."""
        alert1 = {"@timestamp": "2026-08-26T16:05:00Z"}
        alert2 = {"@timestamp": "2026-08-26T16:14:00Z"}
        key1 = aggregator._build_match_key(alert1, AggregationStrategy.TIME_WINDOW)
        key2 = aggregator._build_match_key(alert2, AggregationStrategy.TIME_WINDOW)
        assert key1 == key2

    def test_time_window_different_bucket(self, aggregator):
        """Farklı bucket'lardaki alert'ler farklı key üretmeli."""
        alert1 = {"@timestamp": "2026-08-26T16:05:00Z"}
        alert2 = {"@timestamp": "2026-08-26T16:20:00Z"}
        key1 = aggregator._build_match_key(alert1, AggregationStrategy.TIME_WINDOW)
        key2 = aggregator._build_match_key(alert2, AggregationStrategy.TIME_WINDOW)
        assert key1 != key2

    def test_time_window_no_timestamp(self, aggregator):
        alert = {"some_field": "value"}
        key = aggregator._build_match_key(alert, AggregationStrategy.TIME_WINDOW)
        assert key is None

    def test_correlation_by_host(self, aggregator):
        alert = {"host.name": "web-01", "user.name": "alice", "source.ip": "10.0.0.1"}
        assert aggregator._build_match_key(alert, AggregationStrategy.CORRELATION) == "correlation:host:web-01"

    def test_correlation_by_user(self, aggregator):
        alert = {"user.name": "alice", "source.ip": "10.0.0.1"}
        assert aggregator._build_match_key(alert, AggregationStrategy.CORRELATION) == "correlation:user:alice"

    def test_correlation_by_source_ip(self, aggregator):
        alert = make_alert()
        assert aggregator._build_match_key(alert, AggregationStrategy.CORRELATION) == "correlation:source:10.0.0.1"

    def test_correlation_by_mitre_tactic_flat_and_nested(self, aggregator):
        flat = {"threat.tactic.name": "Lateral Movement"}
        nested = {"kibana.alert.rule.threat": [{"tactic": {"name": "Credential Access"}}]}
        assert aggregator._build_match_key(flat, AggregationStrategy.CORRELATION) == "correlation:tactic:Lateral Movement"
        assert (
            aggregator._build_match_key(nested, AggregationStrategy.CORRELATION)
            == "correlation:tactic:Credential Access"
        )

    def test_correlation_no_match(self, aggregator):
        alert = {"unrelated_field": "value"}
        assert aggregator._build_match_key(alert, AggregationStrategy.CORRELATION) is None


# === _group_name tests ===


class TestGroupName:
    def test_dedup_name(self, aggregator):
        alert = {"kibana.alert.rule.execution.uuid": "long-uuid-here"}
        name = aggregator._group_name(AggregationStrategy.DEDUP, alert)
        assert "Duplicate" in name
        assert "long-uuid" in name

    def test_attribute_name(self, aggregator):
        alert = {"source.ip": "10.0.0.1", "kibana.alert.rule.name": "Port Scan"}
        name = aggregator._group_name(AggregationStrategy.ATTRIBUTE, alert)
        assert "Port Scan" in name
        assert "10.0.0.1" in name

    def test_attribute_name_fallback(self, aggregator):
        alert = {}
        name = aggregator._group_name(AggregationStrategy.ATTRIBUTE, alert)
        assert "Unknown Rule" in name

    def test_time_window_name(self, aggregator):
        alert = {"@timestamp": "2026-08-26T16:05:00Z"}
        name = aggregator._group_name(AggregationStrategy.TIME_WINDOW, alert)
        assert "Window" in name
        assert "2026" in name

    def test_correlation_name(self, aggregator):
        alert = {"host.name": "web-01"}
        name = aggregator._group_name(AggregationStrategy.CORRELATION, alert)
        assert name == "Correlation: host:web-01"


# === _alert_severity tests ===


class TestAlertSeverity:
    def test_severity_from_kibana(self, aggregator):
        alert = {"kibana.alert.severity": "critical"}
        assert aggregator._alert_severity(alert) == "critical"

    def test_severity_from_event(self, aggregator):
        alert = {"event.severity": "medium"}
        assert aggregator._alert_severity(alert) == "medium"

    def test_severity_zero_int_is_low_not_dropped(self, aggregator):
        """ES'te 'low' integer 0'dır; 0 falsy diye event.severity'ye düşmemeli."""
        alert = {"kibana.alert.severity": 0, "event.severity": 7}
        assert aggregator._alert_severity(alert) == AlertSeverity.LOW

    def test_severity_none(self, aggregator):
        alert = {}
        assert aggregator._alert_severity(alert) is None


# === _create_group tests ===


class TestCreateGroup:
    def test_create_group(self, aggregator):
        alert = make_alert()
        group = aggregator._create_group(
            name="Test Group",
            strategy=AggregationStrategy.DEDUP,
            match_criteria={"match_key": "dedup:fp-abc-123"},
            alert=alert,
        )
        assert isinstance(group, AggregationGroup)
        assert group.name == "Test Group"
        assert group.strategy == AggregationStrategy.DEDUP
        assert group.match_criteria == {"match_key": "dedup:fp-abc-123"}
        assert group.alert_ids == ["alert-1"]
        assert group.alert_count == 1
        assert group.severity == "high"
        assert group.status == AggregationGroupStatus.PENDING

    def test_create_group_no_alert_id(self, aggregator):
        alert = {"kibana.alert.severity": "low"}
        group = aggregator._create_group(
            name="No ID Group",
            strategy=AggregationStrategy.TIME_WINDOW,
            match_criteria={"match_key": "time_window:2026"},
            alert=alert,
        )
        assert group.alert_count == 1
        assert len(group.alert_ids) == 1


# === process_alert tests ===


class TestProcessAlert:
    @pytest.mark.asyncio
    async def test_creates_four_groups(self, aggregator):
        alert = make_alert()
        groups = await aggregator.process_alert(alert)
        assert len(groups) == 4
        strategies = {g.strategy for g in groups}
        assert AggregationStrategy.DEDUP in strategies
        assert AggregationStrategy.ATTRIBUTE in strategies
        assert AggregationStrategy.TIME_WINDOW in strategies
        assert AggregationStrategy.CORRELATION in strategies

    @pytest.mark.asyncio
    async def test_creates_only_dedup_if_minimal_fields(self, aggregator):
        alert = {"_id": "alert-min", "kibana.alert.rule.execution.uuid": "fp-1"}
        groups = await aggregator.process_alert(alert)
        assert len(groups) == 1
        assert groups[0].strategy == AggregationStrategy.DEDUP

    @pytest.mark.asyncio
    async def test_creates_only_time_window_if_no_ip_no_fingerprint(self, aggregator):
        alert = {"_id": "alert-tw", "@timestamp": "2026-08-26T16:00:00Z"}
        groups = await aggregator.process_alert(alert)
        assert len(groups) == 1
        assert groups[0].strategy == AggregationStrategy.TIME_WINDOW

    @pytest.mark.asyncio
    async def test_no_groups_if_no_timestamp(self, aggregator):
        alert = {"_id": "alert-empty"}
        groups = await aggregator.process_alert(alert)
        assert len(groups) == 0

    @pytest.mark.asyncio
    async def test_attribute_and_correlation_when_source_ip_present(self, aggregator):
        alert = {"_id": "alert-ip-only", "source.ip": "1.2.3.4"}
        groups = await aggregator.process_alert(alert)
        assert len(groups) == 2
        strategies = {g.strategy for g in groups}
        assert strategies == {AggregationStrategy.ATTRIBUTE, AggregationStrategy.CORRELATION}

    @pytest.mark.asyncio
    async def test_groups_have_correct_alert_ids(self, aggregator):
        alert = make_alert(alert_id="special-id")
        groups = await aggregator.process_alert(alert)
        for g in groups:
            assert "special-id" in g.alert_ids

    @pytest.mark.asyncio
    async def test_groups_have_severity(self, aggregator):
        alert = make_alert(severity="critical")
        groups = await aggregator.process_alert(alert)
        for g in groups:
            assert g.severity == "critical"

    @pytest.mark.asyncio
    async def test_calls_save_group(self, aggregator):
        """process_alert her grup için _save_group çağırmalı."""
        alert = make_alert()
        with patch.object(aggregator, "_save_group", new_callable=AsyncMock) as mock_save:
            await aggregator.process_alert(alert)
            assert mock_save.call_count == 4


# === AggregatorPoller tests ===


class TestAggregatorPoller:
    def test_poller_init(self, aggregator):
        poller = AggregatorPoller(aggregator=aggregator)
        assert poller.interval == 30
        assert not poller._running

    def test_poller_init_custom_interval(self, aggregator):
        poller = AggregatorPoller(aggregator=aggregator, interval_seconds=60)
        assert poller.interval == 60

    @pytest.mark.asyncio
    async def test_poll_once_no_provider(self, aggregator):
        aggregator.alert_provider = None
        poller = AggregatorPoller(aggregator=aggregator)
        count = await poller.poll_once()
        assert count == 0

    @pytest.mark.asyncio
    async def test_poll_once_disabled_config(self, aggregator):
        """AGGREGATION_ENABLED=false işlenmiş alert sayısını 0 yapmalı."""
        aggregator.config.enabled = False
        aggregator.alert_provider = AsyncMock()
        poller = AggregatorPoller(aggregator=aggregator)
        count = await poller.poll_once()
        assert count == 0
        aggregator.alert_provider.search_alerts.assert_not_called()

    @pytest.mark.asyncio
    async def test_poll_once_with_alerts(self, aggregator):
        mock_provider = AsyncMock()
        mock_provider.search_alerts = AsyncMock(
            return_value={
                "alerts": [make_alert("a1"), make_alert("a2")],
                "total": 2,
            }
        )
        aggregator.alert_provider = mock_provider
        with patch.object(aggregator, "process_alert", new_callable=AsyncMock):
            poller = AggregatorPoller(aggregator=aggregator)
            count = await poller.poll_once()
            assert count == 2
            mock_provider.search_alerts.assert_called_once()


# === _find_open_group window/cap tests ===


class TestFindOpenGroup:
    @pytest.mark.asyncio
    async def test_query_bounds_window_and_capacity(self, aggregator):
        """Açık grup araması pencere (last_alert_at) ve kapasite (alert_count) filtresi içermeli."""
        await aggregator._find_open_group("dedup:fp-abc-123", AggregationStrategy.DEDUP)
        query = aggregator.es.case_client.search.call_args.kwargs["query"]
        filters = query["bool"]["filter"]
        assert any("last_alert_at" in f.get("range", {}) for f in filters)
        assert any("alert_count" in f.get("range", {}) for f in filters)

    @pytest.mark.asyncio
    async def test_dedup_window_uses_dedup_config(self, aggregator):
        """DEDUP stratejisinin penceresi dedup_window_seconds olmalı (correlation değil)."""
        await aggregator._find_open_group("dedup:fp-abc-123", AggregationStrategy.DEDUP)
        filters = aggregator.es.case_client.search.call_args.kwargs["query"]["bool"]["filter"]
        gte = next(f["range"]["last_alert_at"]["gte"] for f in filters if "last_alert_at" in f.get("range", {}))
        cutoff = datetime.now(UTC) - timedelta(seconds=aggregator.config.dedup_window_seconds)
        # Aynı saniye içinde üretilmiş olmalı (esnek karşılaştırma).
        assert abs(datetime.fromisoformat(gte) - cutoff) < timedelta(seconds=5)


# === Index constant tests ===


class TestIndex:
    def test_index_name(self):
        assert AGGREGATION_INDEX == "siphai-aggregation-groups"


# === escalate_to_case tests ===


class TestEscalateToCase:
    @pytest.mark.asyncio
    async def test_escalate_to_case_success(self, aggregator):
        group_doc = {
            "_id": "grp-1",
            "_seq_no": 3,
            "_primary_term": 1,
            "_source": {
                "id": "grp-1",
                "name": "SSH Brute Force — 1.2.3.4",
                "strategy": "attribute",
                "match_criteria": {"match_key": "attribute:1.2.3.4:SSH Brute Force"},
                "alert_ids": ["a1", "a2"],
                "alert_count": 2,
                "severity": "high",
                "status": "pending",
                "created_at": datetime.now(UTC).isoformat(),
                "updated_at": datetime.now(UTC).isoformat(),
            },
        }
        aggregator.es.case_client.get.return_value = group_doc
        case_provider = AsyncMock()
        case_provider.create_case.return_value = {"id": "case-99", "title": "SSH Brute Force — 1.2.3.4"}

        result = await aggregator.escalate_to_case("grp-1", case_provider, author="analyst-1")

        assert result == {
            "group_id": "grp-1",
            "case": {"id": "case-99", "title": "SSH Brute Force — 1.2.3.4"},
            "status": "escalated",
        }
        case_provider.create_case.assert_awaited_once()
        _, call_kwargs = case_provider.create_case.call_args
        assert call_kwargs["severity"] == 20  # high -> 20
        assert call_kwargs["alert_ids"] == ["a1", "a2"]
        assert call_kwargs["author"] == "analyst-1"
        update_kwargs = aggregator.es.case_client.update.call_args.kwargs
        assert update_kwargs["doc"]["status"] == "escalated"
        assert update_kwargs["if_seq_no"] == 3
        assert update_kwargs["if_primary_term"] == 1

    @pytest.mark.asyncio
    async def test_escalate_to_case_not_found(self, aggregator):
        from elasticsearch.exceptions import NotFoundError

        aggregator.es.case_client.get.side_effect = NotFoundError("not_found", MagicMock(), {})
        case_provider = AsyncMock()

        result = await aggregator.escalate_to_case("missing", case_provider, author="analyst-1")

        assert result == {"source": "escalate_to_case", "error": "not_found"}
        case_provider.create_case.assert_not_called()

    @pytest.mark.asyncio
    async def test_escalate_to_case_does_not_update_on_create_error(self, aggregator):
        group_doc = {
            "_id": "grp-2",
            "_seq_no": 1,
            "_primary_term": 1,
            "_source": {
                "id": "grp-2",
                "name": "Window group",
                "strategy": "time_window",
                "match_criteria": {"match_key": "time_window:x"},
                "alert_ids": ["a1"],
                "alert_count": 1,
                "severity": None,
                "status": "pending",
                "created_at": datetime.now(UTC).isoformat(),
                "updated_at": datetime.now(UTC).isoformat(),
            },
        }
        aggregator.es.case_client.get.return_value = group_doc
        case_provider = AsyncMock()
        case_provider.create_case.return_value = {"source": "case_provider", "error": "forbidden"}

        result = await aggregator.escalate_to_case("grp-2", case_provider, author="analyst-1")

        assert result == {"source": "escalate_to_case", "error": "forbidden"}
        aggregator.es.case_client.update.assert_not_called()
