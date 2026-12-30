import os
from uuid import uuid4

import pytest

from siphai_core.core.config.settings import get_settings
from siphai_core.core.interfaces.case_provider import ElasticsearchCaseProvider
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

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


@pytest.mark.asyncio
async def test_case_flow(es_service):
    provider = ElasticsearchCaseProvider(es_service)
    marker = uuid4().hex[:8]
    title = f"itest {marker}"

    result = await provider.create_case(
        title=title, description="issue-22 integration test", severity=2, author="itest"
    )
    if "error" in result:
        pytest.fail(str(result))
    case_id = result.get("id") or result.get("case_id")
    assert case_id

    try:
        # get_case → title eşleşir
        case = await provider.get_case(case_id)
        assert case is not None
        assert (case.get("cases") or {}).get("title") == title

        # update status → True
        assert await provider.update_case_status(case_id, 10) is True

        # add comment → True
        assert await provider.add_comment(case_id, "itest comment", "itest") is True

        # list_cases → case listede
        listed = await provider.list_cases()
        assert any(c.get("_id") == case_id or c.get("id") == case_id for c in listed["cases"])
    finally:
        client = es_service.case_client
        case_index = await provider._resolve_case_index()
        await client.delete(index=case_index, id=case_id, ignore=[404])
        await client.delete_by_query(
            index=".cases-attachments",
            query={"term": {"case.id": case_id}},
            ignore_unavailable=True,
            refresh=True,
        )

    # teardown sonrası get_case → None
    assert await provider.get_case(case_id) is None
