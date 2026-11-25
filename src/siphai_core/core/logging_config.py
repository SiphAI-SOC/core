"""Centralized structlog logging configuration."""

import logging
from collections.abc import MutableMapping
from typing import Any

import structlog

from siphai_core.core.config.settings import Settings

# Event dict keys whose values may contain credentials; masked before rendering.
_CENSOR_MARKERS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "credential",
)


def _censor_sensitive(
    logger: Any, method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """Mask sensitive values (password/api_key/token/secret/...) with '***'.

    Cheap insurance now that all logs are centralized — a stray credential in a
    log field never reaches the output. Runs before the renderer.
    """
    for key in list(event_dict):
        if any(marker in key.lower() for marker in _CENSOR_MARKERS):
            event_dict[key] = "***"
    return event_dict


def _base_processors() -> list[structlog.types.Processor]:
    """Shared processor pipeline applied to every log record."""
    return [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]


def _renderer(settings: Settings) -> structlog.types.Processor:
    """Renderer selection: JSON in prod, human-readable console in dev.

    Controlled by Settings.log_format ("json"/"console"); falls back to
    settings.debug when unset. LOG_FORMAT is also mapped from .env.
    An unsupported log_format raises ValueError instead of silently falling
    back to JSON (config typos must not be silent).
    """
    fmt = (settings.log_format or "").lower()
    if fmt and fmt not in ("json", "console"):
        raise ValueError(f"invalid log_format: {settings.log_format!r} (expected 'json' | 'console' | None)")
    if fmt == "console" or (not fmt and settings.debug):
        return structlog.dev.ConsoleRenderer()
    return structlog.processors.JSONRenderer()


def setup_logging(settings: Settings) -> None:
    """Configure structlog globally; call once at startup, before any logging."""
    # Normalize case + reject invalid levels loudly. `logging.getLevelName`
    # would return a "Level X" string for an unknown name, which silently breaks
    # filtering; validate against the real level-name mapping instead.
    level_name = settings.log_level.strip().upper()
    level_map = logging.getLevelNamesMapping()  # Python 3.11+
    if level_name not in level_map:
        raise ValueError(
            f"invalid log_level: {settings.log_level!r} "
            "(expected DEBUG/INFO/WARNING/ERROR/CRITICAL)"
        )
    structlog.configure(
        processors=[*_base_processors(), _censor_sensitive, _renderer(settings)],
        wrapper_class=structlog.make_filtering_bound_logger(level_map[level_name]),
        # Default logger factory (PrintLoggerFactory) writes one line per record
        # to stdout, producing JSON Lines.
        cache_logger_on_first_use=True,
    )
