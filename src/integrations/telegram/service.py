import structlog
from telegram import Bot
from telegram.error import TelegramError
from src.core.config.settings import Settings

logger = structlog.get_logger()


class TelegramService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.bot = Bot(token=settings.telegram_bot_token)
        self.chat_id = settings.telegram_chat_id

    async def send_alert(self, alert: dict) -> bool:
        message = self._format_alert_message(alert)
        return await self._send_message(message)

    async def send_case_notification(self, case: dict) -> bool:
        message = self._format_case_message(case)
        return await self._send_message(message)

    async def _send_message(self, message: str) -> bool:
        try:
            await self.bot.send_message(
                chat_id=self.chat_id,
                text=message,
                parse_mode="Markdown",
                disable_web_page_preview=True,
            )
            return True
        except TelegramError as e:
            logger.error("Failed to send Telegram message", error=str(e))
            return False

    def _format_alert_message(self, alert: dict) -> str:
        severity = alert.get("event", {}).get("severity", "UNKNOWN")
        severity_emoji = {
            "low": "🟢",
            "medium": "🟡",
            "high": "🟠",
            "critical": "🔴",
        }.get(severity.lower(), "⚪")

        rule_name = alert.get("rule", {}).get("name", "N/A")
        source_ip = alert.get("source", {}).get("ip", "N/A")
        dest_ip = alert.get("destination", {}).get("ip", "N/A")
        timestamp = alert.get("@timestamp", "N/A")
        alert_id = alert.get("_id", "N/A")
        host_name = alert.get("host", {}).get("name", "N/A")
        message = alert.get("message", "N/A")

        return (
            f"{severity_emoji} *{severity.upper()} ALERT*\n\n"
            f"*Rule:* {rule_name}\n"
            f"*ID:* `{alert_id}`\n"
            f"*Time:* {timestamp}\n\n"
            f"*Source:* `{source_ip}`\n"
            f"*Destination:* `{dest_ip}`\n"
            f"*Host:* {host_name}\n\n"
            f"*Message:*\n{message}\n\n"
            f"⚡ _Use /status {alert_id} new|resolved|false\_positive_"
        )

    def _format_case_message(self, case: dict) -> str:
        severity = case.get("case", {}).get("severity", "UNKNOWN")
        severity_emoji = {
            "low": "🟢",
            "medium": "🟡",
            "high": "🟠",
            "critical": "🔴",
        }.get(severity.lower(), "⚪")

        title = case.get("case", {}).get("title", "N/A")
        description = case.get("case", {}).get("description", "N/A")
        status = case.get("case", {}).get("status", "N/A")
        case_id = case.get("_id", "N/A")
        alert_count = len(case.get("case", {}).get("related_alerts", []))

        return (
            f"📁 *CASE CREATED*\n\n"
            f"{severity_emoji} *{title}*\n"
            f"*ID:* `{case_id}`\n"
            f"*Status:* {status}\n"
            f"*Severity:* {severity.upper()}\n"
            f"*Related Alerts:* {alert_count}\n\n"
            f"*Description:*\n{description}"
        )
