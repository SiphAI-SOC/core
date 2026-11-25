"""Integration tests: setup_logging + live Elasticsearch connection.

These connect to a real cluster (host/credentials from .env), so they are
marked with pytest.mark.integration and guarded by RUN_LIVE_TESTS=1 — skipped
in cluster-less environments / CI (excludable via '-m "not integration"').

Goal: verify that once setup_logging() is installed, the logs produced by the
existing ElasticsearchService code emit in a single (JSON) schema, and that
sensitive fields are masked (censor) even in a live session.
"""

import json
import os

import pytest
import structlog
from dotenv import dotenv_values

from siphai_core.core.config.settings import Settings
from siphai_core.core.logging_config import setup_logging
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.getenv("RUN_LIVE_TESTS") != "1", reason="Live ES required — RUN_LIVE_TESTS=1"),
]


def live_settings() -> Settings:
    """Build Settings from the connection vars in .env without depending on the
    ELASTICSEARCH_CASE_* fields (they belong to #29 and are not in this branch's
    model yet)."""
    v = dotenv_values(".env")
    return Settings(  # type: ignore[call-arg]  # _env_file: pydantic-settings magic (mypy unaware)
        _env_file=None,
        debug=False,
        log_format="json",
        elasticsearch_host=v.get("ELASTICSEARCH_HOST") or "http://localhost:9200",
        elasticsearch_username=v.get("ELASTICSEARCH_USERNAME") or "elastic",
        elasticsearch_password=v.get("ELASTICSEARCH_PASSWORD") or "changeme",
        elasticsearch_ca_certs=v.get("ELASTICSEARCH_CA_CERTS") or None,
    )


async def test_logging_integrated_with_live_es(capsys: pytest.CaptureFixture[str]) -> None:
    settings = live_settings()
    setup_logging(settings)

    es = ElasticsearchService(settings=settings)  # type: ignore[no-untyped-call]  # main's __init__ is untyped
    await es.connect()
    await es.health_check()
    await es.close()

    out = capsys.readouterr().out
    records = [json.loads(line) for line in out.strip().splitlines() if line.strip()]

    events = [r["event"] for r in records]
    assert "Elasticsearch connected" in events
    connected = next(r for r in records if r["event"] == "Elasticsearch connected")
    assert connected["level"] == "info"
    assert "version" in connected
    assert "timestamp" in connected


async def test_censor_masks_credentials_in_live_session(capsys: pytest.CaptureFixture[str]) -> None:
    settings = live_settings()
    setup_logging(settings)

    es = ElasticsearchService(settings=settings)  # type: ignore[no-untyped-call]  # main's __init__ is untyped
    await es.connect()
    structlog.get_logger().info(
        "demo_with_creds",
        host=settings.elasticsearch_host,
        password=settings.elasticsearch_password,
        api_key="sk-secret",
    )
    await es.close()

    records = [json.loads(line) for line in capsys.readouterr().out.strip().splitlines() if line.strip()]
    demo = next(r for r in records if r["event"] == "demo_with_creds")
    assert demo["password"] == "***"
    assert demo["api_key"] == "***"
    assert demo["host"] == settings.elasticsearch_host
