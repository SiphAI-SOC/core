"""Integration test: setup_logging + live Elasticsearch connection.

This test connects to a real cluster (host/credentials from .env), so it is
marked with pytest.mark.integration and guarded by RUN_LIVE_TESTS=1 — it is
skipped in cluster-less environments / CI (excludable via '-m "not integration"'
and skipif RUN_LIVE_TESTS!=1).

Goal: verify that once setup_logging() is installed, the logs produced by the
existing ElasticsearchService code emit in a single (JSON) schema and that the
connection flow is logged correctly.
"""

import json
import os

import pytest

from src.core.config.settings import Settings
from src.core.logging_config import setup_logging
from src.integrations.elasticsearch.service import ElasticsearchService

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.getenv("RUN_LIVE_TESTS") != "1", reason="Live ES required — RUN_LIVE_TESTS=1"),
]


async def test_logging_integrated_with_live_es(capsys: pytest.CaptureFixture[str]) -> None:
    # Reads connection info from .env; override debug/log_format to force JSON.
    settings = Settings(debug=False, log_format="json")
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
