"""Unit tests for siphai_core/core/logging_config.py.

Validates renderer selection, level filtering, contextvars and consistent JSON output.
Does not touch cluster/external APIs — purely unit tests.
"""

import json
import sys
from collections.abc import Generator
from typing import Any

import pytest
import structlog
from structlog.dev import ConsoleRenderer
from structlog.processors import JSONRenderer

from siphai_core.core.config.settings import Settings
from siphai_core.core.logging_config import _censor_sensitive, _renderer, setup_logging


@pytest.fixture(autouse=True)
def reset_structlog() -> Generator[None, None, None]:
    """Reset structlog global config before/after each test; clear context."""
    structlog.reset_defaults()
    structlog.contextvars.clear_contextvars()
    yield
    structlog.reset_defaults()
    structlog.contextvars.clear_contextvars()


def settings(**overrides: Any) -> Settings:
    data: dict[str, Any] = {"log_level": "INFO", "debug": False}
    data.update(overrides)
    return Settings(_env_file=None, **data)  # type: ignore[call-arg]  # _env_file: pydantic-settings magic (mypy unaware)


def captured(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    """Parse stderr JSON lines printed by capsys into a list of dicts."""
    out = capsys.readouterr().err
    return [json.loads(line) for line in out.strip().splitlines() if line.strip()]


# --- Renderer selection ---------------------------------------------------------


def test_renderer_defaults_to_json() -> None:
    assert isinstance(_renderer(settings()), JSONRenderer)


def test_renderer_console_when_debug() -> None:
    assert isinstance(_renderer(settings(debug=True)), ConsoleRenderer)


def test_renderer_respects_log_format_setting() -> None:
    assert isinstance(_renderer(settings(log_format="json", debug=True)), JSONRenderer)
    assert isinstance(_renderer(settings(log_format="console", debug=False)), ConsoleRenderer)


def test_renderer_respects_log_format_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_FORMAT", "json")
    assert isinstance(_renderer(settings(debug=True)), JSONRenderer)
    monkeypatch.setenv("LOG_FORMAT", "console")
    assert isinstance(_renderer(settings(debug=False)), ConsoleRenderer)


# --- Consistent JSON output --------------------------------------------------


def test_structured_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(debug=False))
    structlog.get_logger().info("hello", foo="bar")

    record = captured(capsys)[0]
    assert record["event"] == "hello"
    assert record["foo"] == "bar"
    assert record["level"] == "info"
    assert "timestamp" in record


def test_console_output_when_debug(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(debug=True))
    structlog.get_logger().info("hello")

    captured_io = capsys.readouterr()
    assert captured_io.out == ""
    out = captured_io.err
    # ConsoleRenderer produces colored/human-readable output; not a JSON line.
    assert "hello" in out
    assert not out.strip().startswith("{")


# --- Level filtering (make_filtering_bound_logger) ---------------------------


def test_debug_suppressed_at_info(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(log_level="INFO", debug=False))
    structlog.get_logger().debug("hidden")
    structlog.get_logger().info("shown")

    events = [r["event"] for r in captured(capsys)]
    assert events == ["shown"]


def test_debug_emitted_at_debug(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(log_level="DEBUG", debug=False))
    structlog.get_logger().debug("visible")

    assert [r["event"] for r in captured(capsys)] == ["visible"]


# --- contextvars context propagation ---------------------------------------------


def test_contextvars_propagate_bind(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(debug=False))
    structlog.contextvars.bind_contextvars(request_id="abc")
    structlog.get_logger().info("x")

    assert captured(capsys)[0]["request_id"] == "abc"


def test_error_level_logs(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(debug=False))
    structlog.get_logger().error("boom", alert_id="a1")

    record = captured(capsys)[0]
    assert record["event"] == "boom"
    assert record["alert_id"] == "a1"
    assert record["level"] == "error"


# --- Configuration validation (invalid inputs must not be silent) -------------


def test_setup_logging_rejects_unknown_log_level() -> None:
    with pytest.raises(ValueError, match="invalid log_level"):
        setup_logging(settings(log_level="BOGUS"))


def test_setup_logging_normalizes_alias_and_case(capsys: pytest.CaptureFixture[str]) -> None:
    # "warn" (lowercase alias) -> WARNING; must not raise, must filter below WARNING.
    setup_logging(settings(log_level="warn"))
    structlog.get_logger().info("hidden")  # info < warning -> suppressed
    assert captured(capsys) == []


def test_renderer_rejects_unknown_log_format() -> None:
    with pytest.raises(ValueError, match="invalid log_format"):
        _renderer(settings(log_format="jsonn"))


# --- Sensitive-value censorship -----------------------------------------------


def test_censor_masks_sensitive_keys() -> None:
    event = {"event": "x", "password": "hunter2", "api_key": "abc", "token": "t", "secret": "s", "safe": "ok"}
    out = _censor_sensitive(None, "info", event)
    assert out["password"] == "***"
    assert out["api_key"] == "***"
    assert out["token"] == "***"
    assert out["secret"] == "***"
    assert out["safe"] == "ok"


def test_censor_runs_in_pipeline(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(debug=False))
    structlog.get_logger().info("connect", password="hunter2", host="es")
    record = captured(capsys)[0]
    print(f"censored log: {record}")  # pytest -s ile görünür
    assert record["password"] == "***"
    assert record["host"] == "es"


# --- Stream selection -----------------------------------------------------------


def test_default_stream_is_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings())
    structlog.get_logger().info("to_stderr")

    captured_io = capsys.readouterr()
    assert captured_io.out == ""
    assert json.loads(captured_io.err.strip())["event"] == "to_stderr"


def test_log_stream_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(log_stream="stdout"))
    structlog.get_logger().info("to_stdout")

    captured_io = capsys.readouterr()
    assert captured_io.err == ""
    assert json.loads(captured_io.out.strip())["event"] == "to_stdout"


def test_explicit_stream_overrides_setting(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging(settings(log_stream="stderr"), stream=sys.stdout)
    structlog.get_logger().info("explicit_stdout")

    captured_io = capsys.readouterr()
    assert captured_io.err == ""
    assert json.loads(captured_io.out.strip())["event"] == "explicit_stdout"


def test_setup_logging_rejects_invalid_log_stream() -> None:
    with pytest.raises(ValueError, match="invalid log_stream"):
        setup_logging(settings(log_stream="file"))
