# siphai-core — Agent Notes

## Test Rules
- Tests use **pytest** under `tests/`. Mock with `httpx.MockTransport`; async via `pytest-asyncio` (`asyncio_mode = "auto"` in pyproject).
- Test command: `uv run pytest tests/ -v`

## Project Conventions
- Services never raise; on error return `{"source": ..., "error": ...}` dict.
- Logging: inline `structlog.get_logger()` calls.
- Lint/type check: `uv run ruff check .` and `uv run mypy <file>`.

## Repository Shape
This is a **library** package (`siphai-core`), src layout under `src/siphai_core/`. There is no app entrypoint, server, or MCP code (moved to a separate repo). Import services from subpackages.