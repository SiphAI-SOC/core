"""Unit tests for src/integrations/elasticsearch/service.py.

The Elasticsearch client is mocked (AsyncMock); no real cluster is needed.
Settings is built with `_env_file=None` so the developer's local .env does not
interfere (see TESTING.md fixture guidance).
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from elasticsearch import AsyncElasticsearch, NotFoundError

from src.core.config.settings import Settings
from src.integrations.elasticsearch.service import ElasticsearchService


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,
        elasticsearch_host="http://localhost:9200",
        elasticsearch_username="elastic",
        elasticsearch_password="changeme",
    )


@pytest.fixture
def es(settings) -> ElasticsearchService:
    return ElasticsearchService(settings)


# --- _build_client ------------------------------------------------------------


def test_build_client_uses_basic_auth_fallback(es: ElasticsearchService):
    client = es._build_client()
    assert isinstance(client, AsyncElasticsearch)


@patch("src.integrations.elasticsearch.service.AsyncElasticsearch")
def test_build_client_api_key_arg_takes_precedence(mock_client_cls: MagicMock):
    es = ElasticsearchService(Settings(_env_file=None, elasticsearch_host="h"))
    es._build_client(api_key="explicit-key")
    _, kwargs = mock_client_cls.call_args
    assert kwargs["api_key"] == "explicit-key"


@patch("src.integrations.elasticsearch.service.AsyncElasticsearch")
def test_build_client_falls_back_to_settings_api_key(mock_client_cls: MagicMock):
    es = ElasticsearchService(
        Settings(_env_file=None, elasticsearch_host="h", elasticsearch_api_key="settings-key")
    )
    es._build_client()
    _, kwargs = mock_client_cls.call_args
    assert kwargs["api_key"] == "settings-key"


@patch("src.integrations.elasticsearch.service.AsyncElasticsearch")
def test_build_client_normalizes_empty_api_key(mock_client_cls: MagicMock):
    es = ElasticsearchService(
        Settings(_env_file=None, elasticsearch_host="h", elasticsearch_api_key="", elasticsearch_username="u")
    )
    es._build_client()
    _, kwargs = mock_client_cls.call_args
    assert "api_key" not in kwargs
    assert kwargs["basic_auth"] == ("u", "changeme")


# --- connect / close / health_check ------------------------------------------


async def test_connect_success(es: ElasticsearchService):
    es.client = None
    with patch.object(es, "_build_client") as mb:
        mb.return_value = AsyncMock()
        mb.return_value.info = AsyncMock(return_value={"version": {"number": "9.5.0"}})
        es_client = mb.return_value
        await es.connect()

    es_client.info.assert_awaited_once()
    assert es.client is es_client


async def test_connect_failure_raises(es: ElasticsearchService):
    async def boom():
        raise ConnectionError("down")

    with patch.object(es, "_build_client") as mb:
        mb.return_value = AsyncMock()
        mb.return_value.info = AsyncMock(side_effect=boom)
        with pytest.raises(ConnectionError):
            await es.connect()
    assert es.client is not None  # client still built


async def test_close(es: ElasticsearchService):
    client = AsyncMock()
    es.client = client
    await es.close()
    client.close.assert_awaited_once()
    assert es.client is None


async def test_close_noop_when_no_client(es: ElasticsearchService):
    es.client = None
    await es.close()  # must not raise


async def test_health_check_disconnected(es: ElasticsearchService):
    es.client = None
    assert await es.health_check() == {"status": "disconnected"}


async def test_health_check_connected(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.cluster.health = AsyncMock(return_value={"status": "yellow", "number_of_nodes": 1, "active_shards": 1})
    result = await es.health_check()
    assert result == {"status": "yellow", "number_of_nodes": 1, "active_shards": 1}


async def test_health_check_error(es: ElasticsearchService):
    es.client = AsyncMock()

    async def boom():
        raise ConnectionError("x")

    es.client.cluster.health = AsyncMock(side_effect=boom)
    result = await es.health_check()
    assert result["status"] == "error"
    assert "x" in result["error"]


# --- _resolve_concrete_index --------------------------------------------------


async def test_resolve_concrete_index_returns_index(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-7.1-2026"}]}})
    assert await es._resolve_concrete_index("a1") == ".alerts-7.1-2026"
    es.client.search.assert_awaited()  # called with ids query


async def test_resolve_concrete_index_not_found(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": []}})
    assert await es._resolve_concrete_index("nope") is None


async def test_resolve_concrete_index_error(es: ElasticsearchService):
    es.client = AsyncMock()

    async def boom():
        raise ConnectionError("x")

    es.client.search = AsyncMock(side_effect=boom)
    assert await es._resolve_concrete_index("a1") is None


# --- get_alert_fields ---------------------------------------------------------


async def test_get_alert_fields_returns_source_with_id(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(
        return_value={"hits": {"hits": [{"_source": {"title": "t"}, "_id": "a1"}]}}
    )
    result = await es.get_alert_fields("a1")
    assert result == {"title": "t", "_id": "a1"}


async def test_get_alert_fields_missing_returns_none(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": []}})
    assert await es.get_alert_fields("a1") is None


async def test_get_alert_fields_error_returns_none(es: ElasticsearchService):
    es.client = AsyncMock()

    async def boom():
        raise ConnectionError("x")

    es.client.search = AsyncMock(side_effect=boom)
    assert await es.get_alert_fields("a1") is None


# --- update_alert_status ------------------------------------------------------


async def test_update_alert_status_invalid_status(es: ElasticsearchService):
    es.client = AsyncMock()
    assert await es.update_alert_status("a1", "bogus") is False
    es.client.update.assert_not_called()


async def test_update_alert_status_success(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})
    es.client.update = AsyncMock(return_value={})
    assert await es.update_alert_status("a1", "resolved", comment="ok") is True
    es.client.update.assert_awaited_once()
    _, kwargs = es.client.update.call_args
    assert kwargs["refresh"] == "wait_for"
    assert kwargs["index"] == ".alerts-x"


async def test_update_alert_status_not_found(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": []}})
    assert await es.update_alert_status("a1", "resolved") is False


async def test_update_alert_status_not_found_error(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})


    es.client.update = AsyncMock(side_effect=NotFoundError("missing", meta={}, body={}))
    assert await es.update_alert_status("a1", "resolved") is False


async def test_update_alert_status_generic_error(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})
    es.client.update = AsyncMock(side_effect=RuntimeError("boom"))
    assert await es.update_alert_status("a1", "resolved") is False


# --- add_alert_tags -----------------------------------------------------------


async def test_add_alert_tags_empty_is_noop(es: ElasticsearchService):
    es.client = AsyncMock()
    assert await es.add_alert_tags("a1", []) is True
    es.client.update.assert_not_called()


async def test_add_alert_tags_success(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})
    es.client.update = AsyncMock(return_value={})
    assert await es.add_alert_tags("a1", ["l1", "l2"]) is True
    es.client.update.assert_awaited_once()
    _, kwargs = es.client.update.call_args
    assert kwargs["refresh"] == "wait_for"
    assert "script" in kwargs


async def test_add_alert_tags_not_found(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": []}})
    assert await es.add_alert_tags("a1", ["x"]) is False


async def test_add_alert_tags_generic_error(es: ElasticsearchService):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})
    es.client.update = AsyncMock(side_effect=RuntimeError("boom"))
    assert await es.add_alert_tags("a1", ["x"]) is False
