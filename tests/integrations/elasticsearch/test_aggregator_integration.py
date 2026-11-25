"""Integration tests for AggregatorService against the live Elasticsearch cluster.

Bu testler gerçek cluster'a yazar (named user: siphai-case-writer). Çalışmak için:
  - ELASTICSEARCH_CASE_USERNAME/PASSWORD .env'de tanımlı olmalı
  - siphai-aggregation-groups index'i restricted olarak rol yetkisine sahip olmalı

Canlı veriye dokunmaması için her test run öncesi index temizlenir.
"""

import pytest

from siphai_core.core.config.settings import get_settings
from siphai_core.core.models.schemas import AggregationConfig, AggregationGroupStatus, AggregationStrategy
from siphai_core.core.services.aggregator import AGGREGATION_INDEX, AggregatorService
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not get_settings().elasticsearch_case_username or not get_settings().elasticsearch_case_password,
        reason="Case credentials (.env) tanımlı değil — canlı cluster testi atlanır",
    ),
]


@pytest.fixture
async def es_service() -> ElasticsearchService:
    svc = ElasticsearchService(settings=get_settings())
    await svc.connect()
    yield svc
    await svc.close()


@pytest.fixture
def aggregator(es_service) -> AggregatorService:
    return AggregatorService(
        es=es_service,
        config=AggregationConfig(
            dedup_window_seconds=300,
            time_window_seconds=900,
            correlation_window_seconds=3600,
            max_alerts_per_group=100,
            enabled=True,
        ),
    )


@pytest.fixture
async def clean_index(es_service):
    """Test başında ve sonunda index'i temizle."""
    client = es_service.case_client
    if await client.indices.exists(index=AGGREGATION_INDEX):
        # test-perm ile karışmasın diye tüm dokümanları sil
        await client.delete_by_query(index=AGGREGATION_INDEX, query={"match_all": {}}, conflicts="proceed")
        await client.indices.refresh(index=AGGREGATION_INDEX)
    yield
    # cleanup: tüm dokümanları sil
    await client.delete_by_query(index=AGGREGATION_INDEX, query={"match_all": {}}, conflicts="proceed")
    await client.indices.refresh(index=AGGREGATION_INDEX)


def make_alert(
    alert_id: str,
    source_ip: str = "10.0.0.1",
    rule_name: str = "Brute Force",
    fingerprint: str = "fp-xyz",
    severity: str = "high",
    timestamp: str = "2026-08-26T16:05:00Z",
) -> dict:
    return {
        "_id": alert_id,
        "source.ip": source_ip,
        "kibana.alert.rule.name": rule_name,
        "kibana.alert.rule.execution.uuid": fingerprint,
        "kibana.alert.severity": severity,
        "@timestamp": timestamp,
    }


class TestEnsureIndex:
    @pytest.mark.asyncio
    async def test_index_created(self, aggregator, clean_index):
        await aggregator._ensure_index()
        client = aggregator._client
        exists = await client.indices.exists(index=AGGREGATION_INDEX)
        assert exists == True


class TestCreateAndSaveGroup:
    @pytest.mark.asyncio
    async def test_create_and_save_roundtrip(self, aggregator, clean_index):
        group = aggregator._create_group(
            name="Brute Force — 10.0.0.1",
            strategy=AggregationStrategy.ATTRIBUTE,
            match_criteria={"match_key": "attribute:10.0.0.1:Brute Force"},
            alert=make_alert("alert-1"),
        )
        await aggregator._save_group(group)

        fetched = await aggregator.get_group(group.id)
        assert fetched is not None
        assert fetched.name == "Brute Force — 10.0.0.1"
        assert fetched.strategy == AggregationStrategy.ATTRIBUTE
        assert fetched.alert_ids == ["alert-1"]
        assert fetched.alert_count == 1
        assert fetched.severity == "high"
        assert fetched.status == AggregationGroupStatus.PENDING


class TestProcessAlert:
    @pytest.mark.asyncio
    async def test_creates_three_groups_in_es(self, aggregator, clean_index):
        groups = await aggregator.process_alert(make_alert("alert-1"))
        assert len(groups) == 3

        # Her grup ES'e yazılmış olmalı
        for g in groups:
            fetched = await aggregator.get_group(g.id)
            assert fetched is not None
            assert "alert-1" in fetched.alert_ids

    @pytest.mark.asyncio
    async def test_twice_same_attribute_joins_same_group(self, aggregator, clean_index):
        """Aynı attribute'a sahip iki alert aynı ATTRIBUTE grubuna eklenmeli."""
        await aggregator.process_alert(make_alert("alert-1"))
        groups2 = await aggregator.process_alert(make_alert("alert-2"))

        # alert-2 için attribute grubu zaten var olmalı
        attr_group = next(g for g in groups2 if g.strategy == AggregationStrategy.ATTRIBUTE)
        assert "alert-2" in attr_group.alert_ids

        # toplam attribute grubu sayısı 1 olmalı (iki alert aynı grupta)
        result = await aggregator.list_groups(strategy=AggregationStrategy.ATTRIBUTE)
        assert result["total"] == 1
        assert result["groups"][0].alert_count == 2

    @pytest.mark.asyncio
    async def test_twice_same_dedup_joins_same_group(self, aggregator, clean_index):
        """Aynı fingerprint'a sahip iki alert aynı DEDUP grubuna eklenmeli."""
        await aggregator.process_alert(make_alert("alert-1", fingerprint="same-fp"))
        await aggregator.process_alert(make_alert("alert-2", fingerprint="same-fp"))

        result = await aggregator.list_groups(strategy=AggregationStrategy.DEDUP)
        assert result["total"] == 1
        assert result["groups"][0].alert_count == 2


class TestDismissGroup:
    @pytest.mark.asyncio
    async def test_dismiss_group(self, aggregator, clean_index):
        groups = await aggregator.process_alert(make_alert("alert-1"))
        group_id = groups[0].id

        ok = await aggregator.dismiss_group(group_id)
        assert ok is True

        fetched = await aggregator.get_group(group_id)
        assert fetched.status == AggregationGroupStatus.DISMISSED

    @pytest.mark.asyncio
    async def test_dismiss_missing_group_returns_false(self, aggregator, clean_index):
        ok = await aggregator.dismiss_group("nonexistent-id")
        assert ok is False

    @pytest.mark.asyncio
    async def test_dismissed_group_not_found_by_open_search(self, aggregator, clean_index):
        """DISSMISSED grup _find_open_group'da bulunmamalı."""
        groups = await aggregator.process_alert(make_alert("alert-1", fingerprint="fp-dismiss"))
        attr_group = next(g for g in groups if g.strategy == AggregationStrategy.ATTRIBUTE)
        await aggregator.dismiss_group(attr_group.id)

        # yeni alert, aynı attribute ile yeni PENDING grup oluşturmalı
        groups2 = await aggregator.process_alert(make_alert("alert-2"))
        new_attr = next(g for g in groups2 if g.strategy == AggregationStrategy.ATTRIBUTE)
        assert new_attr.id != attr_group.id
        assert new_attr.status == AggregationGroupStatus.PENDING


class TestListGroups:
    @pytest.mark.asyncio
    async def test_list_with_status_filter(self, aggregator, clean_index):
        await aggregator.process_alert(make_alert("alert-1"))
        result = await aggregator.list_groups()
        assert result["total"] == 3

        pending = await aggregator.list_groups(status=AggregationGroupStatus.PENDING)
        assert pending["total"] == 3

        dismissed = await aggregator.list_groups(status=AggregationGroupStatus.DISMISSED)
        assert dismissed["total"] == 0

    @pytest.mark.asyncio
    async def test_list_with_strategy_filter(self, aggregator, clean_index):
        await aggregator.process_alert(make_alert("alert-1"))
        dedup = await aggregator.list_groups(strategy=AggregationStrategy.DEDUP)
        assert dedup["total"] == 1
        attr = await aggregator.list_groups(strategy=AggregationStrategy.ATTRIBUTE)
        assert attr["total"] == 1
        tw = await aggregator.list_groups(strategy=AggregationStrategy.TIME_WINDOW)
        assert tw["total"] == 1
