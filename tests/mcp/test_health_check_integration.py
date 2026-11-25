import os

import pytest
import structlog
from dotenv import dotenv_values

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.elasticsearch.service import ElasticsearchService
from siphai_core.mcp.tools.health_check import _health_payload

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.getenv("RUN_LIVE_TESTS") != "1", reason="Live ES required — RUN_LIVE_TESTS=1"),
]


def live_settings() -> Settings:
    v = dotenv_values(".env")
    log = structlog.get_logger()

    def get_or_default(key: str, default: str) -> str:
        val = v.get(key)
        if not val:
            log.warning("live_settings_default_used", key=key, default=default)
            return default
        return val

    return Settings(
        _env_file=None,  # type: ignore[call-arg]  # _env_file: pydantic-settings magic (mypy unaware)
        debug=False,
        log_format="json",
        elasticsearch_host=get_or_default("ELASTICSEARCH_HOST", "http://localhost:9200"),
        elasticsearch_username=get_or_default("ELASTICSEARCH_USERNAME", "elastic"),
        elasticsearch_password=get_or_default("ELASTICSEARCH_PASSWORD", "changeme"),
        elasticsearch_ca_certs=v.get("ELASTICSEARCH_CA_CERTS") or None,
    )


@pytest.mark.asyncio
async def test_health_payload() -> None:
    es = ElasticsearchService(settings=live_settings())  # type: ignore[no-untyped-call]  # main's __init__ is untyped
    await es.connect()
    try:
        payload = await _health_payload(es)
        assert payload["status"] in {"green", "yellow", "red"}
        assert payload["version"]
        assert "timestamp" in payload
    finally:
        await es.close()
