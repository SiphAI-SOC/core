"""Unit tests for siphai_core/integrations/elasticsearch/service.py (case-api branch).

The Elasticsearch client is mocked (AsyncMock); no real cluster is needed.
Settings is built with `_env_file=None` so the developer's local .env does not
interfere (see TESTING.md fixture guidance).
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from elasticsearch import AsyncElasticsearch, NotFoundError
from elasticsearch.exceptions import ConflictError

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.elasticsearch.service import (
    MAX_TAG_UPDATE_RETRIES,
    TAGS_FIELD,
    ElasticsearchService,
)


class _DummyMeta:
    status = 409


def _conflict_error() -> ConflictError:
    return ConflictError("version conflict", _DummyMeta(), {"error": {"reason": "version conflict"}})


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,  # isolate from the developer's .env (see TESTING.md)
        elasticsearch_host="http://localhost:9200",
        elasticsearch_username="elastic",
        elasticsearch_password="changeme",
    )


@pytest.fixture
def es(settings) -> ElasticsearchService:
    return ElasticsearchService(settings)


# --- _build_client ------------------------------------------------------------


def test_build_client_uses_basic_auth_fallback(es):
    assert isinstance(es._build_client(), AsyncElasticsearch)


@patch("siphai_core.integrations.elasticsearch.service.AsyncElasticsearch")
def test_build_client_api_key_takes_precedence(mock_client_cls: MagicMock):
    es = ElasticsearchService(Settings(_env_file=None, elasticsearch_host="h"))
    es._build_client(api_key="explicit-key")
    _, kwargs = mock_client_cls.call_args
    assert kwargs["api_key"] == "explicit-key"


@patch("siphai_core.integrations.elasticsearch.service.AsyncElasticsearch")
def test_build_client_explicit_basic_auth_wins(mock_client_cls: MagicMock):
    es = ElasticsearchService(Settings(_env_file=None, elasticsearch_host="h"))
    es._build_client(api_key="k", basic_auth=("u", "p"))
    _, kwargs = mock_client_cls.call_args
    assert kwargs["basic_auth"] == ("u", "p")  # basic_auth beats api_key
    assert "api_key" not in kwargs


@patch("siphai_core.integrations.elasticsearch.service.AsyncElasticsearch")
def test_build_client_falls_back_to_settings_api_key(mock_client_cls: MagicMock):
    es = ElasticsearchService(Settings(_env_file=None, elasticsearch_host="h", elasticsearch_api_key="settings-key"))
    es._build_client()
    _, kwargs = mock_client_cls.call_args
    assert kwargs["api_key"] == "settings-key"


@patch("siphai_core.integrations.elasticsearch.service.AsyncElasticsearch")
def test_build_client_normalizes_empty_api_key(mock_client_cls: MagicMock):
    es = ElasticsearchService(
        Settings(_env_file=None, elasticsearch_host="h", elasticsearch_api_key="", elasticsearch_username="u")
    )
    es._build_client()
    _, kwargs = mock_client_cls.call_args
    assert "api_key" not in kwargs
    assert kwargs["basic_auth"] == ("u", "changeme")


# --- case_client property -----------------------------------------------------


def test_case_client_returns_main_when_no_creds(es):
    assert es.case_client is es.client


@patch("siphai_core.integrations.elasticsearch.service.structlog")
def test_case_client_warns_on_fallback_without_creds(mock_log: MagicMock, es):
    # First access logs a warning once; the main client is still returned.
    assert es.case_client is es.client
    mock_log.get_logger().warning.assert_called_once()
    assert mock_log.get_logger().warning.call_args.args[0] == "case_client_fallback_to_main_client"
    # Second access does not spam the log again, and still returns the main client.
    assert es.case_client is es.client
    assert mock_log.get_logger().warning.call_count == 1


@pytest.mark.asyncio
async def test_add_alert_tags_empty_tags_noop(es):
    es._resolve_concrete_index = AsyncMock(return_value=".ds-alerts-2026.09.01")
    es.client = AsyncMock()

    result = await es.add_alert_tags("alert-1", [])

    assert result is True
    es._resolve_concrete_index.assert_not_called()
    es.client.get.assert_not_called()
    es.client.index.assert_not_called()


@pytest.mark.asyncio
async def test_add_alert_tags_duplicate_noop(es):
    es._resolve_concrete_index = AsyncMock(return_value=".ds-alerts-2026.09.01")
    es.client = AsyncMock()
    es.client.get.return_value = {
        "_source": {TAGS_FIELD: ["existing"]},
        "_seq_no": 5,
        "_primary_term": 1,
    }

    result = await es.add_alert_tags("alert-1", ["existing"])

    assert result is True
    es.client.index.assert_not_called()


@pytest.mark.asyncio
async def test_add_alert_tags_success_writes_flat_key_with_occ(es):
    es._resolve_concrete_index = AsyncMock(return_value=".ds-alerts-2026.09.01")
    es.client = AsyncMock()
    es.client.get.return_value = {
        "_source": {"kibana.alert.severity": "high", TAGS_FIELD: ["existing"]},
        "_seq_no": 5,
        "_primary_term": 1,
    }

    result = await es.add_alert_tags("alert-1", ["new-tag"])

    assert result is True
    _, kwargs = es.client.index.call_args
    assert kwargs["index"] == ".ds-alerts-2026.09.01"
    assert kwargs["id"] == "alert-1"
    assert kwargs["if_seq_no"] == 5
    assert kwargs["if_primary_term"] == 1
    assert kwargs["refresh"] == "wait_for"
    assert kwargs["document"][TAGS_FIELD] == ["existing", "new-tag"]
    # flat anahtar gösterimi bozulmayacak: nested obje tanımı yok
    assert "kibana" not in kwargs["document"]


@pytest.mark.asyncio
async def test_add_alert_tags_conflict_retries_then_succeeds(es):
    es._resolve_concrete_index = AsyncMock(return_value=".ds-alerts-2026.09.01")
    es.client = AsyncMock()

    # Her client.get çağrısı fresh mutable bir dict döndürür (aynı nesneyi tekrar kullanma!).
    def fresh_get_response():
        return {
            "_source": {"kibana.alert.severity": "high", TAGS_FIELD: ["existing"]},
            "_seq_no": 1,
            "_primary_term": 1,
        }

    es.client.get.side_effect = [
        fresh_get_response(),  # ilk oku
        fresh_get_response(),  # retry'da oku (fresh mutable dict)
    ]
    es.client.index.side_effect = [
        _conflict_error(),
        {"result": "updated"},  # ikinci deneme başarılı
    ]

    result = await es.add_alert_tags("alert-1", ["new-tag"])

    assert result is True
    assert es.client.get.await_count == 2
    assert es.client.index.await_count == 2


@pytest.mark.asyncio
async def test_add_alert_tags_max_retries_exhausted(es):
    es._resolve_concrete_index = AsyncMock(return_value=".ds-alerts-2026.09.01")
    es.client = AsyncMock()

    # her okuma fresh dict; her index çağrısı ConflictError fırlatır
    def fresh_get_response():
        return {
            "_source": {"kibana.alert.severity": "high", TAGS_FIELD: ["existing"]},
            "_seq_no": 1,
            "_primary_term": 1,
        }

    es.client.get.side_effect = [fresh_get_response() for _ in range(MAX_TAG_UPDATE_RETRIES)]
    es.client.index.side_effect = [_conflict_error()] * MAX_TAG_UPDATE_RETRIES

    result = await es.add_alert_tags("alert-1", ["new-tag"])

    assert result is False
    assert es.client.get.await_count == MAX_TAG_UPDATE_RETRIES
    assert es.client.index.await_count == MAX_TAG_UPDATE_RETRIES


@patch("siphai_core.integrations.elasticsearch.service.ElasticsearchService._build_client")
def test_case_client_builds_separate_when_creds(mock_build: MagicMock, es):
    es.settings.elasticsearch_case_username = "case-writer"
    es.settings.elasticsearch_case_password = "secret"
    separate = AsyncMock()
    mock_build.return_value = separate
    assert es.case_client is separate
    mock_build.assert_called_once_with(basic_auth=("case-writer", "secret"))


# --- connect / close / health_check ------------------------------------------


async def test_connect_success(es):
    es.client = None
    built = AsyncMock()
    built.info = AsyncMock(return_value={"version": {"number": "9.5.0"}})
    with patch.object(es, "_build_client", return_value=built):
        await es.connect()
    built.info.assert_awaited_once()
    assert es.client is built


async def test_connect_failure_raises(es):
    async def boom():
        raise ConnectionError("down")

    built = AsyncMock()
    built.info = AsyncMock(side_effect=boom)
    with patch.object(es, "_build_client", return_value=built), pytest.raises(ConnectionError):
        await es.connect()


async def test_close(es):
    client = AsyncMock()
    es.client = client
    await es.close()
    client.close.assert_awaited_once()
    assert es.client is None


async def test_close_noop_when_no_client(es):
    es.client = None
    await es.close()  # must not raise


async def test_health_check_disconnected(es):
    es.client = None
    assert await es.health_check() == {"status": "disconnected"}


async def test_health_check_connected(es):
    es.client = AsyncMock()
    es.client.cluster.health = AsyncMock(return_value={"status": "yellow", "number_of_nodes": 1, "active_shards": 1})
    assert await es.health_check() == {"status": "yellow", "number_of_nodes": 1, "active_shards": 1}


async def test_health_check_error(es):
    es.client = AsyncMock()

    async def boom():
        raise ConnectionError("x")

    es.client.cluster.health = AsyncMock(side_effect=boom)
    result = await es.health_check()
    assert result["status"] == "error"
    assert "x" in result["error"]


# --- _resolve_concrete_index --------------------------------------------------


async def test_resolve_concrete_index_returns_index(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-7.1-2026"}]}})
    assert await es._resolve_concrete_index("a1") == ".alerts-7.1-2026"


async def test_resolve_concrete_index_not_found(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": []}})
    assert await es._resolve_concrete_index("nope") is None


async def test_resolve_concrete_index_error(es):
    es.client = AsyncMock()

    async def boom():
        raise ConnectionError("x")

    es.client.search = AsyncMock(side_effect=boom)
    assert await es._resolve_concrete_index("a1") is None


# --- get_alert_fields ---------------------------------------------------------


async def test_get_alert_fields_returns_source_with_id(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_source": {"title": "t"}, "_id": "a1"}]}})
    assert await es.get_alert_fields("a1") == {"title": "t", "_id": "a1"}


async def test_get_alert_fields_missing_returns_none(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": []}})
    assert await es.get_alert_fields("a1") is None


async def test_get_alert_fields_error_returns_none(es):
    es.client = AsyncMock()

    async def boom():
        raise ConnectionError("x")

    es.client.search = AsyncMock(side_effect=boom)
    assert await es.get_alert_fields("a1") is None


# --- update_alert_status ------------------------------------------------------


async def test_update_alert_status_invalid_status(es):
    es.client = AsyncMock()
    assert await es.update_alert_status("a1", "bogus") is False
    es.client.update.assert_not_called()


async def test_update_alert_status_success(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})
    es.client.update = AsyncMock(return_value={})
    assert await es.update_alert_status("a1", "resolved", comment="ok") is True
    es.client.update.assert_awaited_once()
    _, kwargs = es.client.update.call_args
    assert kwargs["refresh"] == "wait_for"
    assert kwargs["index"] == ".alerts-x"
    assert kwargs["doc"]["kibana.alert.workflow_status"] == "closed"


@pytest.mark.parametrize(
    ("input_status", "expected_written"),
    [
        ("open", "open"),
        ("acknowledged", "acknowledged"),
        ("in-progress", "in-progress"),
        ("closed", "closed"),
        ("new", "open"),
        ("in_progress", "in-progress"),
        ("resolved", "closed"),
        ("false_positive", "closed"),
    ],
)
async def test_update_alert_status_normalizes_aliases(es, input_status, expected_written):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})
    es.client.update = AsyncMock(return_value={})
    assert await es.update_alert_status("a1", input_status) is True
    _, kwargs = es.client.update.call_args
    assert kwargs["doc"]["kibana.alert.workflow_status"] == expected_written


async def test_update_alert_status_not_found(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": []}})
    assert await es.update_alert_status("a1", "resolved") is False


async def test_update_alert_status_not_found_error(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})
    es.client.update = AsyncMock(side_effect=NotFoundError("missing", meta={}, body={}))
    assert await es.update_alert_status("a1", "resolved") is False


async def test_update_alert_status_generic_error(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": [{"_index": ".alerts-x"}]}})
    es.client.update = AsyncMock(side_effect=RuntimeError("boom"))
    assert await es.update_alert_status("a1", "resolved") is False


# --- add_alert_tags -----------------------------------------------------------


async def test_add_alert_tags_empty_is_noop(es):
    es.client = AsyncMock()
    assert await es.add_alert_tags("a1", []) is True
    es.client.update.assert_not_called()


async def test_add_alert_tags_not_found(es):
    es.client = AsyncMock()
    es.client.search = AsyncMock(return_value={"hits": {"hits": []}})
    assert await es.add_alert_tags("a1", ["x"]) is False


# --- get_system_health --------------------------------------------------------


async def test_get_system_health_disconnected(es):
    result = await es.get_system_health()
    assert result["status"] == "disconnected"
    assert result["version"] is None
    assert result["number_of_nodes"] == 0
    assert result["active_shards"] == 0
    assert result["alerts_index_docs"] == 0
    assert result["alerts_index_size_bytes"] == 0
    assert result["alerts_last_1h"] == 0
    assert "timestamp" in result


async def test_get_system_health_connected_full(es):
    es.client = AsyncMock()
    es.client.cluster.health = AsyncMock(return_value={"status": "green", "number_of_nodes": 3, "active_shards": 42})
    es.client.info = AsyncMock(return_value={"version": {"number": "9.1.0"}})
    es.client.indices.stats = AsyncMock(
        return_value={"_all": {"total": {"docs": {"count": 1200}, "store": {"size_in_bytes": 65536}}}}
    )
    es.client.count = AsyncMock(return_value={"count": 17})

    result = await es.get_system_health()

    assert result["status"] == "green"
    assert result["version"] == "9.1.0"
    assert result["number_of_nodes"] == 3
    assert result["active_shards"] == 42
    assert result["alerts_index_docs"] == 1200
    assert result["alerts_index_size_bytes"] == 65536
    assert result["alerts_last_1h"] == 17
    assert "timestamp" in result
    es.client.indices.stats.assert_awaited_once_with(index=".alerts-*", metric="docs,store")
    es.client.count.assert_awaited_once_with(
        index=".alerts-*",
        query={"range": {"@timestamp": {"gte": "now-1h"}}},
    )


async def test_get_system_health_partial_failures_return_zeros(es):
    es.client = AsyncMock()
    es.client.cluster.health = AsyncMock(return_value={"status": "yellow", "number_of_nodes": 1, "active_shards": 5})
    es.client.info = AsyncMock(side_effect=RuntimeError("no info"))
    es.client.indices.stats = AsyncMock(side_effect=RuntimeError("no stats"))
    es.client.count = AsyncMock(side_effect=RuntimeError("no count"))

    result = await es.get_system_health()

    assert result["status"] == "yellow"
    assert result["version"] is None
    assert result["alerts_index_docs"] == 0
    assert result["alerts_index_size_bytes"] == 0
    assert result["alerts_last_1h"] == 0
