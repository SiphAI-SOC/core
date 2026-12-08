# siphai-core

`siphai-core` is a Python library for SOC alert triage: Elasticsearch-backed alert/case access, IOC enrichment (VirusTotal, AbuseIPDB, GreyNoise), Redis caching/rate limiting, and alert aggregation.

It is a **library**, not an application. There is no bundled server, MCP endpoint, or bot. Import the services you need into your own app.

## Install

```bash
uv add siphai-core
# or
pip install siphai-core
```

## Usage

```python
from siphai_core.core.config import get_settings, Settings
from siphai_core.core.logging_config import setup_logging
from siphai_core.core.services.aggregator import AggregatorService
from siphai_core.integrations.elasticsearch import ElasticsearchService
from siphai_core.integrations.external.enrichment import EnrichmentService
from siphai_core.integrations.telegram import TelegramService
```

Configure via environment variables (see `.env.example`): `ELASTICSEARCH_*`, `REDIS_URL`, `VIRUSTOTAL_API_KEY`, etc.

## Package layout

```
src/siphai_core/
├── core/          # config, models, interfaces, services (aggregator)
├── integrations/  # elasticsearch, external (enrichment), telegram, slack, wazuh
├── agent/         # agent scaffolding (optional, unused by default)
└── utils/
```

## Development

```bash
uv sync
uv run pytest tests/ -v
uv run ruff check .
uv run mypy src/
```

## Conventions

- Services never raise; on error return `{"source": ..., "error": ...}`.
- Logging via inline `structlog.get_logger()`.
- Async tests use `pytest-asyncio` (`asyncio_mode = "auto"`).