import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from siphai_core.core.config.settings import get_settings
from siphai_core.core.interfaces.alert_provider import ElasticsearchAlertProvider
from siphai_core.integrations.elasticsearch.service import TAGS_FIELD, ElasticsearchService

TEST_ALERTS_INDEX = ".alerts-itest-22"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.getenv("RUN_LIVE_TESTS") != "1", reason="Live ES required — RUN_LIVE_TESTS=1"),
]


@pytest.fixture
async def es_service() -> ElasticsearchService:
    svc = ElasticsearchService(settings=get_settings())
    await svc.connect()
    yield svc
    await svc.close()


@pytest.fixture
async def seeded_alert(es_service):
    client = es_service.client
    if not await client.indices.exists(index=TEST_ALERTS_INDEX):
        await client.indices.create(
            index=TEST_ALERTS_INDEX,
            mappings={
                "properties": {
                    "kibana.alert.severity": {"type": "keyword"},
                    "kibana.alert.workflow_status": {"type": "keyword"},
                }
            },
        )
    marker = f"issue22-{uuid4().hex[:8]}"
    resp = await client.index(
        index=TEST_ALERTS_INDEX,
        document={
            "@timestamp": datetime.now(UTC).isoformat(),
            "kibana.alert.severity": "high",
            "kibana.alert.workflow_status": "new",
            "itest_marker": marker,
        },
        refresh="wait_for",
    )
    alert_id = resp["_id"]
    yield alert_id, marker
    await client.indices.delete(index=TEST_ALERTS_INDEX, ignore=[400, 404])


@pytest.mark.asyncio
async def test_alert_flow(seeded_alert, es_service):
    alert_id, marker = seeded_alert
    provider = ElasticsearchAlertProvider(es_service)

    # search by marker + status new
    result = await provider.search_alerts(kql_query=f"itest_marker:{marker}", status="new")
    assert any(a["_id"] == alert_id for a in result["alerts"])
    assert result["total"] >= 1

    # get by id
    alert = await provider.get_alert_by_id(alert_id)
    assert alert is not None
    assert alert["kibana.alert.workflow_status"] == "new"

    # get fields
    fields = await provider.get_alert_fields(alert_id)
    assert fields is not None

    # update status
    assert await provider.update_alert_status(alert_id, "in_progress") is True

    # still listed under in_progress
    result2 = await provider.search_alerts(kql_query=f"itest_marker:{marker}", status="in_progress")
    assert any(a["_id"] == alert_id for a in result2["alerts"])

    # add tags
    assert await provider.add_alert_tags(alert_id, ["itest-22"]) is True

    # tag present
    alert_after = await provider.get_alert_by_id(alert_id)
    assert alert_after is not None
    tags = alert_after.get(TAGS_FIELD) or []
    assert "itest-22" in tags


@pytest.mark.asyncio
async def test_update_alert_status_not_found(es_service):
    provider = ElasticsearchAlertProvider(es_service)
    assert await provider.update_alert_status("00000000-0000-0000-0000-000000000000", "in_progress") is False


@pytest.mark.asyncio
async def test_teardown_cleans_index(es_service):
    client = es_service.client
    await client.index(index=TEST_ALERTS_INDEX, document={"x": 1}, refresh="wait_for")
    await client.indices.delete(index=TEST_ALERTS_INDEX, ignore=[400, 404])
    exists = await client.indices.exists(index=TEST_ALERTS_INDEX)
    assert not exists
