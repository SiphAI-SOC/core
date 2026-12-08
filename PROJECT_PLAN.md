# siphai-core — Module Overview

`siphai-core` is a **Python library** (not an application). It provides reusable building blocks for SOC alert triage:

- Core: settings, logging, Pydantic models, provider interfaces, aggregator service.
- Integrations: Elasticsearch alert/case access, external IOC enrichment (VirusTotal, AbuseIPDB, GreyNoise), Redis cache/rate limiting, Telegram notifications.
- Optional scaffolding: agent/ (unused by default).

There is no bundled server, REST API, MCP server, Docker setup, or bot. Consumers import the services they need and wire them into their own application.

## Development

```bash
uv sync
uv run pytest tests/ -v
uv run ruff check .
uv run mypy src/
```

## Configuration

Environment variables listed in `.env.example`. Load via `get_settings()`.