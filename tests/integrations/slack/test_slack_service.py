"""Unit tests for SlackService webhook integration."""

from __future__ import annotations

import json
from typing import Any

import httpx

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.slack import SlackService


def _make_slack(handler: Any, webhook_url: str = "https://hooks.slack.test/services/T/B/X") -> SlackService:
    settings = Settings(slack_webhook_url=webhook_url)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return SlackService(settings=settings, client=client)


async def test_slack_unconfigured() -> None:
    svc = _make_slack(lambda r: httpx.Response(200), webhook_url="")
    assert await svc.send_alert({"severity": "high", "rule_name": "R1"}) is False
    assert await svc.send_case_notification({"title": "C1"}) is False
    res = await svc.send_message("#soc", "high", "summary")
    assert res["sent"] is False
    assert res["error"] == "webhook_not_configured"


async def test_slack_send_alert_case_and_message() -> None:
    payloads: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payloads.append(json.loads(request.content.decode()))
        return httpx.Response(200, text="ok")

    svc = _make_slack(handler)
    assert await svc.send_alert(
        {"severity": "critical", "rule_name": "LSASS Dump", "host_name": "win-01", "source_ip": "10.0.0.5"}
    )
    assert await svc.send_case_notification(
        {"severity": "high", "title": "Incident 42", "status": "open", "case_id": "cases:42"}
    )
    res = await svc.send_message("#soc-alerts", "medium", "Suspicious login")
    assert res == {"source": "slack", "sent": True, "channel": "#soc-alerts", "severity": "medium"}
    assert len(payloads) == 3
    assert "LSASS Dump" in payloads[0]["text"]
    assert "Incident 42" in payloads[1]["text"]
    assert payloads[2]["channel"] == "#soc-alerts"


async def test_slack_handles_http_errors_and_timeout() -> None:
    svc_500 = _make_slack(lambda r: httpx.Response(500))
    assert await svc_500.send_alert({"rule_name": "Test"}) is False
    res_500 = await svc_500.send_message("#soc", "low", "hi")
    assert res_500["error"] == "http_5xx"

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    svc_to = _make_slack(timeout_handler)
    res_to = await svc_to.send_message("#soc", "low", "hi")
    assert res_to["error"] == "timeout"
