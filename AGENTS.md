# CLAUDE.md

This file provides guidance to Claude Code when working with code in this repository.

This is a **Python library** package (`siphai-core`, src layout). There is no application entrypoint, server, or MCP code here (MCP moved to a separate repo). Import services from `siphai_core.*` subpackages.

## MCP Servers (required)

This project is indexed for both **codebase-memory** and **serena** MCPs. Use them for code exploration before falling back to grep/glob:

- **codebase-memory**: `search_graph`, `trace_path`, `get_code_snippet`, `get_architecture`, `detect_changes`. Project name: `Users-ferdem-Projects-core`. Re-run `index_repository` if the graph is stale.
- **serena**: `find_symbol`, `find_referencing_symbols`, `get_symbols_overview`, `search_for_pattern`. Project: `core` (`.serena/project.yml`).

Prefer these over raw `Grep`/`Glob` for structural queries; use grep only for literals/configs.

## Test Rules

- Tests written with **pytest** under `tests/`. Mock with `httpx.MockTransport`, async with `pytest-asyncio` (`asyncio_mode = "auto"` in pyproject).
- Test command: `uv run pytest tests/ -v`

## Project Conventions

- Services never raise; on error return `{"source": ..., "error": ...}` dict.
- Logging: inline `structlog.get_logger()` calls.
- Lint/type check: `uv run ruff check .` and `uv run mypy <file>`.
