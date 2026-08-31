"""Unit tests for src/core/interfaces/case_provider.py.

The Elasticsearch client is mocked (AsyncMock); no real cluster is needed.
Settings is built with `_env_file=None` (see TESTING.md fixture guidance).
"""

from unittest.mock import AsyncMock, MagicMock

import pytest
from elasticsearch import NotFoundError

from src.core.config.settings import Settings
from src.core.interfaces.case_provider import CASE_INDEX, ElasticsearchCaseProvider


@pytest.fixture
def es_service():
    es = MagicMock()
    es.client = AsyncMock()
    es._build_client = MagicMock(return_value=AsyncMock())
    es.settings = Settings(
        _env_file=None,
        elasticsearch_case_api_key=None,
        elasticsearch_profile_uid=None,
    )
    return es


@pytest.fixture
def provider(es_service: MagicMock):
    p = ElasticsearchCaseProvider(es_service)
    p._client = AsyncMock()  # force a mock case-write client
    return p


# --- client property ----------------------------------------------------------


def test_client_uses_main_client_when_no_case_api_key(es_service: MagicMock):
    p = ElasticsearchCaseProvider(es_service)
    assert p.client is es_service.client


def test_client_builds_separate_when_case_api_key(es_service: MagicMock):
    es_service.settings.elasticsearch_case_api_key = "case-key"
    p = ElasticsearchCaseProvider(es_service)
    p._client = None
    built = AsyncMock()
    es_service._build_client = MagicMock(return_value=built)
    assert p.client is built
    es_service._build_client.assert_called_once_with("case-key")


async def test_close_closes_separate_client(provider: ElasticsearchCaseProvider):
    client = provider._client  # separate from the main es.client
    await provider.close()
    client.close.assert_awaited_once()
    assert provider._client is None


# --- create_case --------------------------------------------------------------


async def test_create_case_requires_author(provider: ElasticsearchCaseProvider):
    with pytest.raises(ValueError):
        await provider.create_case(title="t", description="d", severity=10)


async def test_create_case_success(provider: ElasticsearchCaseProvider):
    provider.client.index = AsyncMock(return_value={"_id": "cases:abc"})
    res = await provider.create_case(
        title="t", description="d", severity=10, alert_ids=["a1"], author="zehra"
    )

    provider.client.index.assert_awaited_once()
    _, kwargs = provider.client.index.call_args
    assert kwargs["refresh"] == "wait_for"
    assert kwargs["index"] == CASE_INDEX
    assert kwargs["id"].startswith("cases:")
    assert kwargs["document"]["cases"]["title"] == "t"
    assert kwargs["document"]["cases"]["status"] == 0  # open
    assert kwargs["document"]["cases"]["created_by"]["username"] == "zehra"
    assert kwargs["document"]["references"] == [{"id": "a1", "type": "alert", "name": ""}]
    assert res["id"] == "cases:abc"


async def test_create_case_adds_profile_uid_when_set(es_service, provider):
    es_service.settings.elasticsearch_profile_uid = "uid-1"
    provider.client.index = AsyncMock(return_value={"_id": "cases:x"})
    await provider.create_case(title="t", description="d", severity=10, author="zehra")
    _, kwargs = provider.client.index.call_args
    assert kwargs["document"]["cases"]["created_by"]["profile_uid"] == "uid-1"


# --- get_case -----------------------------------------------------------------


async def test_get_case_success(provider: ElasticsearchCaseProvider):
    provider.client.get = AsyncMock(return_value={"_id": "c1", "_source": {"title": "t"}})
    res = await provider.get_case("c1")
    assert res == {"id": "c1", "title": "t"}


async def test_get_case_not_found_returns_none(provider: ElasticsearchCaseProvider):
    provider.client.get = AsyncMock(side_effect=NotFoundError("x", meta={}, body={}))
    assert await provider.get_case("missing") is None


# --- update_case_status -------------------------------------------------------


async def test_update_case_status_not_found(provider: ElasticsearchCaseProvider):
    provider.client.get = AsyncMock(side_effect=NotFoundError("x", meta={}, body={}))
    assert await provider.update_case_status("c1", 10) is False


async def test_update_case_status_sets_in_progress_at(provider: ElasticsearchCaseProvider):
    provider.client.get = AsyncMock(return_value={"_source": {"cases": {"status": 0}}})
    provider.client.update = AsyncMock(return_value={})
    assert await provider.update_case_status("c1", 10) is True

    provider.client.update.assert_awaited_once()
    _, kwargs = provider.client.update.call_args
    assert kwargs["refresh"] == "wait_for"
    assert kwargs["doc"]["cases"]["status"] == 10
    assert kwargs["doc"]["cases"]["in_progress_at"] is not None


async def test_update_case_status_keeps_existing_in_progress_at(provider: ElasticsearchCaseProvider):
    # Re-opening should NOT overwrite an existing in_progress_at.
    provider.client.get = AsyncMock(
        return_value={"_source": {"cases": {"status": 10, "in_progress_at": "2026-01-01T00:00:00Z"}}}
    )
    provider.client.update = AsyncMock(return_value={})
    await provider.update_case_status("c1", 10)
    _, kwargs = provider.client.update.call_args
    assert kwargs["doc"]["cases"]["in_progress_at"] == "2026-01-01T00:00:00Z"


async def test_update_case_status_does_not_set_in_progress_at_on_close(provider: ElasticsearchCaseProvider):
    provider.client.get = AsyncMock(return_value={"_source": {"cases": {"status": 10}}})
    provider.client.update = AsyncMock(return_value={})
    await provider.update_case_status("c1", 20)
    _, kwargs = provider.client.update.call_args
    assert "in_progress_at" not in kwargs["doc"]["cases"]


# --- add_comment --------------------------------------------------------------


async def test_add_comment_success(provider: ElasticsearchCaseProvider):
    provider.client.index = AsyncMock(return_value={})
    provider.client.update = AsyncMock(return_value={})
    assert await provider.add_comment("c1", "nice", "zehra") is True

    provider.client.index.assert_awaited_once()
    provider.client.update.assert_awaited_once()
    _, kwargs = provider.client.update.call_args
    assert kwargs["refresh"] == "wait_for"
    assert "script" in kwargs  # counter increment via painless script


# --- list_cases ---------------------------------------------------------------


async def test_list_cases_with_filters_and_pagination(provider: ElasticsearchCaseProvider):
    provider.client.search = AsyncMock(
        return_value={
            "hits": {
                "hits": [{"_id": "c1", "_source": {"cases": {"title": "t"}}}],
                "total": {"value": 5},
            }
        }
    )
    res = await provider.list_cases(status=10, severity=20, page=2, page_size=10)

    provider.client.search.assert_awaited_once()
    _, kwargs = provider.client.search.call_args
    assert kwargs["from_"] == 10  # (2-1)*10
    assert kwargs["size"] == 10
    assert kwargs["index"] == CASE_INDEX
    assert any(f == {"term": {"cases.status": 10}} for f in kwargs["query"]["bool"]["filter"])
    assert res["total"] == 5
    assert res["page"] == 2
    assert res["cases"][0]["_id"] == "c1"


async def test_list_cases_no_filters_still_filters_case_type(provider: ElasticsearchCaseProvider):
    provider.client.search = AsyncMock(return_value={"hits": {"hits": [], "total": {"value": 0}}})
    await provider.list_cases()
    _, kwargs = provider.client.search.call_args
    # Always filters on type==cases; no status/severity filters added.
    filters = kwargs["query"]["bool"]["filter"]
    assert {"term": {"type": "cases"}} in filters
    assert all("cases.status" not in f.get("term", {}) and "cases.severity" not in f.get("term", {}) for f in filters)
