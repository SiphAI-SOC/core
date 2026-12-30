"""Webhook-based Slack NotificationProvider implementation."""

from __future__ import annotations

from typing import Any, ClassVar

import httpx
import structlog

from siphai_core.core.config.settings import Settings
from siphai_core.core.interfaces.notification_provider import NotificationProvider
from siphai_core.integrations.external import status_error


class SlackService(NotificationProvider):
    """Send alert, case, and ad-hoc SOC notifications via a Slack incoming webhook."""

    SEVERITY_EMOJI: ClassVar[dict[str, str]] = {
        "low": ":large_green_circle:",
        "medium": ":large_yellow_circle:",
        "high": ":large_orange_circle:",
        "critical": ":red_circle:",
    }

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.webhook_url = settings.slack_webhook_url.strip()
        self.enabled = bool(self.webhook_url)
        self.client = client if client is not None else httpx.AsyncClient(timeout=15)
        self._owns_client = client is None

    async def close(self) -> None:
        if self._owns_client:
            await self.client.aclose()

    async def _post_payload(self, payload: dict[str, Any]) -> tuple[bool, str | None]:
        if not self.enabled:
            return False, "webhook_not_configured"
        log = structlog.get_logger().bind(source="slack")
        try:
            response = await self.client.post(self.webhook_url, json=payload)
            response.raise_for_status()
            return True, None
        except httpx.HTTPStatusError as e:
            err = status_error(e.response.status_code)
            log.warning("Slack webhook HTTP error", status=e.response.status_code, error=err)
            return False, err
        except httpx.TimeoutException:
            log.warning("Slack webhook request timed out")
            return False, "timeout"
        except httpx.RequestError as e:
            log.warning("Slack webhook network error", error=str(e))
            return False, "network"

    async def send_alert(self, alert: dict[str, Any]) -> bool:
        severity = str(alert.get("severity", "unknown")).lower()
        emoji = self.SEVERITY_EMOJI.get(severity, ":white_circle:")
        rule_name = alert.get("rule_name", "N/A")
        host_name = alert.get("host_name", "N/A")
        source_ip = alert.get("source_ip", "N/A")
        alert_id = alert.get("alert_id", "N/A")
        message = alert.get("message", "")
        text = (
            f"{emoji} *ALERT* [{severity.upper()}] — {rule_name}\n"
            f"Host: `{host_name}` | Source IP: `{source_ip}` | ID: `{alert_id}`\n"
            f"{message}"
        ).strip()
        ok, _ = await self._post_payload({"text": text})
        return ok

    async def send_case_notification(self, case: dict[str, Any]) -> bool:
        severity = str(case.get("severity", "unknown")).lower()
        emoji = self.SEVERITY_EMOJI.get(severity, ":white_circle:")
        title = case.get("title", "N/A")
        status = case.get("status", "N/A")
        case_id = case.get("case_id", "N/A")
        description = case.get("description", "")
        text = (
            f"{emoji} *CASE* [{severity.upper()}] — {title}\n"
            f"Status: `{status}` | ID: `{case_id}`\n"
            f"{description}"
        ).strip()
        ok, _ = await self._post_payload({"text": text})
        return ok

    async def send_message(self, channel: str, severity: str, summary: str) -> dict[str, Any]:
        """Send a formatted message to a Slack channel via webhook."""
        sev = severity.strip().lower()
        emoji = self.SEVERITY_EMOJI.get(sev, ":white_circle:")
        payload: dict[str, Any] = {
            "channel": channel,
            "text": f"{emoji} [{sev.upper()}] {summary}",
        }
        ok, error = await self._post_payload(payload)
        if not ok:
            return {"source": "slack", "sent": False, "channel": channel, "error": error}
        return {"source": "slack", "sent": True, "channel": channel, "severity": sev}
