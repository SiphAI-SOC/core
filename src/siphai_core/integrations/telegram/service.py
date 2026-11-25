from typing import Any, ClassVar

import structlog
from telegram import Bot
from telegram.error import TelegramError
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from siphai_core.core.config.settings import Settings
from siphai_core.core.interfaces.notification_provider import NotificationProvider


class TelegramService(NotificationProvider):
    MAX_MESSAGE_LENGTH: ClassVar[int] = 4096
    SEVERITY_EMOJI: ClassVar[dict[str, str]] = {
        "low": "🟢",
        "medium": "🟡",
        "high": "🟠",
        "critical": "🔴",
    }

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.bot = Bot(token=settings.telegram_bot_token)
        self.chat_id = settings.telegram_chat_id
        self.logger = structlog.get_logger()
        self.logger.info("Telegram bot initialized", chat_id=self.chat_id)

    async def send_alert(self, alert: dict[str, Any]) -> bool:
        message = self._truncate_message(self._format_alert_message(alert))
        try:
            return await self._send_message(message)
        except TelegramError as e:
            self.logger.error("Telegram alert failed", error=str(e))
            return False

    async def send_case_notification(self, case: dict[str, Any]) -> bool:
        message = self._truncate_message(self._format_case_message(case))
        try:
            return await self._send_message(message)
        except TelegramError as e:
            self.logger.error("Telegram case notification failed", error=str(e))
            return False

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type(TelegramError),
        reraise=True,
    )
    async def _send_message(self, message: str) -> bool:
        await self.bot.send_message(
            chat_id=self.chat_id,
            text=message,
        )
        self.logger.info("Telegram message sent successfully")
        return True

    def _truncate_message(self, message: str) -> str:
        if len(message) > self.MAX_MESSAGE_LENGTH:
            return message[: self.MAX_MESSAGE_LENGTH - 3] + "..."
        return message

    def _format_alert_message(self, alert: dict[str, Any]) -> str:
        severity = alert.get("severity", "unknown")
        emoji = self.SEVERITY_EMOJI.get(severity, "⚪")

        rule_name = alert.get("rule_name", "N/A")
        source_ip = alert.get("source_ip", "N/A")
        dest_ip = alert.get("dest_ip", "N/A")
        host_name = alert.get("host_name", "N/A")
        timestamp = alert.get("timestamp", "N/A")
        alert_id = alert.get("alert_id", "N/A")
        message = alert.get("message", "N/A")

        return (
            f"🚨 ALERT 🚨\n"
            f"─────────────────\n"
            f"Rule: {rule_name}\n"
            f"Severity: {emoji} {severity}\n"
            f"Source: {source_ip}\n"
            f"Destination: {dest_ip}\n"
            f"Host: {host_name}\n"
            f"Time: {timestamp}\n"
            f"ID: {alert_id}\n"
            f"─────────────────\n"
            f"{message}"
        )

    def _format_case_message(self, case: dict[str, Any]) -> str:
        severity = case.get("severity", "unknown")
        emoji = self.SEVERITY_EMOJI.get(severity, "⚪")

        title = case.get("title", "N/A")
        description = case.get("description", "N/A")
        status = case.get("status", "N/A")
        alert_count = case.get("alert_count", 0)
        created_at = case.get("created_at", "N/A")
        case_id = case.get("case_id", "N/A")

        return (
            f"📋 CASE 📋\n"
            f"─────────────────\n"
            f"Title: {title}\n"
            f"Severity: {emoji} {severity}\n"
            f"Status: {status}\n"
            f"Alerts: {alert_count}\n"
            f"Created: {created_at}\n"
            f"ID: {case_id}\n"
            f"─────────────────\n"
            f"{description}"
        )
