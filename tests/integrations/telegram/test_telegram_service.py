from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from telegram.error import TelegramError

from src.core.config.settings import Settings
from src.integrations.telegram.service import TelegramService


@pytest.fixture
def mock_settings() -> Settings:
    return Settings()


@pytest.fixture
def service(mock_settings: Settings) -> TelegramService:
    with patch("src.integrations.telegram.service.Bot") as mock_bot_cls:
        mock_bot = MagicMock()
        mock_bot_cls.return_value = mock_bot
        svc = TelegramService(mock_settings)
        svc.bot = mock_bot
        return svc


@pytest.fixture
def real_service() -> TelegramService:
    return TelegramService(Settings())


def _sample_alert(**overrides: Any) -> dict[str, Any]:
    alert: dict[str, Any] = {
        "rule_name": "Brute Force Detected",
        "severity": "high",
        "source_ip": "10.0.0.5",
        "dest_ip": "10.0.0.1",
        "host_name": "dc-01",
        "timestamp": "2025-01-15T10:30:00Z",
        "alert_id": "alert-001",
        "message": "50 failed login attempts in 2 minutes",
    }
    alert.update(overrides)
    return alert


def _sample_case(**overrides: Any) -> dict[str, Any]:
    case: dict[str, Any] = {
        "title": "Brute Force Investigation",
        "severity": "high",
        "status": "open",
        "alert_count": 3,
        "created_at": "2025-01-15T10:35:00Z",
        "case_id": "case-001",
        "description": "Multiple brute force alerts from same source",
    }
    case.update(overrides)
    return case


# --- Initialization ---


class TestTelegramServiceInit:
    def test_init_sets_attributes(self, mock_settings: Settings) -> None:
        with patch("src.integrations.telegram.service.Bot") as mock_bot_cls:
            svc = TelegramService(mock_settings)
            assert svc.chat_id == mock_settings.telegram_chat_id
            assert svc.settings is mock_settings
            mock_bot_cls.assert_called_once_with(token=mock_settings.telegram_bot_token)


# --- send_alert ---


class TestSendAlert:
    @pytest.mark.asyncio
    async def test_success(self, service: TelegramService) -> None:
        with patch.object(service.bot, "send_message", new_callable=AsyncMock):
            result = await service.send_alert(_sample_alert())
            assert result is True
            service.bot.send_message.assert_called_once()
            call_kwargs = service.bot.send_message.call_args[1]
            assert call_kwargs["chat_id"] == service.chat_id

    @pytest.mark.asyncio
    async def test_failure_raises(self, service: TelegramService) -> None:
        with (
            patch.object(service.bot, "send_message", new_callable=AsyncMock, side_effect=TelegramError("forbidden")),
            pytest.raises(TelegramError),
        ):
            await service.send_alert(_sample_alert())

    @pytest.mark.asyncio
    async def test_send_alert_message_contains_key_fields(self, service: TelegramService) -> None:
        with patch.object(service.bot, "send_message", new_callable=AsyncMock):
            await service.send_alert(_sample_alert())
            text: str = service.bot.send_message.call_args[1]["text"]
            assert "Brute Force Detected" in text
            assert "high" in text
            assert "10.0.0.5" in text
            assert "10.0.0.1" in text
            assert "dc-01" in text
            assert "alert-001" in text


# --- send_case_notification ---


class TestSendCaseNotification:
    @pytest.mark.asyncio
    async def test_success(self, service: TelegramService) -> None:
        with patch.object(service.bot, "send_message", new_callable=AsyncMock):
            result = await service.send_case_notification(_sample_case())
            assert result is True
            service.bot.send_message.assert_called_once()

    @pytest.mark.asyncio
    async def test_failure_raises(self, service: TelegramService) -> None:
        with (
            patch.object(service.bot, "send_message", new_callable=AsyncMock, side_effect=TelegramError("forbidden")),
            pytest.raises(TelegramError),
        ):
            await service.send_case_notification(_sample_case())

    @pytest.mark.asyncio
    async def test_send_case_message_contains_key_fields(self, service: TelegramService) -> None:
        with patch.object(service.bot, "send_message", new_callable=AsyncMock):
            await service.send_case_notification(_sample_case())
            text: str = service.bot.send_message.call_args[1]["text"]
            assert "Brute Force Investigation" in text
            assert "open" in text
            assert "case-001" in text


# --- _send_message retry behavior ---


class TestSendMessageRetry:
    @pytest.mark.asyncio
    async def test_retries_on_telegram_error(self, service: TelegramService) -> None:
        with patch.object(
            service.bot,
            "send_message",
            new_callable=AsyncMock,
            side_effect=[TelegramError("timed out"), TelegramError("timed out"), None],
        ):
            result = await service._send_message("retry test")
            assert result is True
            assert service.bot.send_message.call_count == 3

    @pytest.mark.asyncio
    async def test_raises_after_all_retries_exhausted(self, service: TelegramService) -> None:
        mock_send = AsyncMock(side_effect=TelegramError("down"))
        with (
            patch.object(service.bot, "send_message", mock_send),
            pytest.raises(TelegramError, match="down"),
        ):
            await service._send_message("fail test")
        assert mock_send.call_count == 3


# --- _send_message truncation ---


class TestSendMessageTruncation:
    @pytest.mark.asyncio
    async def test_truncates_long_message(self, service: TelegramService) -> None:
        with patch.object(service.bot, "send_message", new_callable=AsyncMock):
            await service._send_message("A" * 5000)
            text: str = service.bot.send_message.call_args[1]["text"]
            assert len(text) == 4096
            assert text.endswith("...")

    @pytest.mark.asyncio
    async def test_short_message_not_truncated(self, service: TelegramService) -> None:
        with patch.object(service.bot, "send_message", new_callable=AsyncMock):
            await service._send_message("hello")
            text: str = service.bot.send_message.call_args[1]["text"]
            assert text == "hello"


# --- _format_alert_message ---


class TestFormatAlertMessage:
    def test_all_fields_present(self, service: TelegramService) -> None:
        msg = service._format_alert_message(_sample_alert())
        assert "Rule: Brute Force Detected" in msg
        assert "Severity:" in msg
        assert "🟠" in msg
        assert "Source: 10.0.0.5" in msg
        assert "Destination: 10.0.0.1" in msg
        assert "Host: dc-01" in msg
        assert "Time: 2025-01-15T10:30:00Z" in msg
        assert "ID: alert-001" in msg
        assert "50 failed login attempts in 2 minutes" in msg

    def test_missing_fields_use_defaults(self, service: TelegramService) -> None:
        msg = service._format_alert_message({})
        assert "Rule: N/A" in msg
        assert "Severity: ⚪ unknown" in msg
        assert "Source: N/A" in msg
        assert "Destination: N/A" in msg
        assert "Host: N/A" in msg
        assert "ID: N/A" in msg

    def test_no_markdown_formatting(self, service: TelegramService) -> None:
        msg = service._format_alert_message(_sample_alert())
        assert "**" not in msg
        assert "__" not in msg


# --- _format_case_message ---


class TestFormatCaseMessage:
    def test_all_fields_present(self, service: TelegramService) -> None:
        msg = service._format_case_message(_sample_case())
        assert "Title: Brute Force Investigation" in msg
        assert "Status: open" in msg
        assert "Alerts: 3" in msg
        assert "Created: 2025-01-15T10:35:00Z" in msg
        assert "ID: case-001" in msg
        assert "Multiple brute force alerts from same source" in msg

    def test_missing_fields_use_defaults(self, service: TelegramService) -> None:
        msg = service._format_case_message({})
        assert "Title: N/A" in msg
        assert "Severity: ⚪ unknown" in msg
        assert "Status: N/A" in msg
        assert "Alerts: 0" in msg
        assert "ID: N/A" in msg


# --- Severity emoji mapping ---


class TestSeverityEmoji:
    @pytest.mark.parametrize(
        "severity,emoji",
        [
            ("low", "🟢"),
            ("medium", "🟡"),
            ("high", "🟠"),
            ("critical", "🔴"),
        ],
    )
    def test_known_severity_emoji(self, service: TelegramService, severity: str, emoji: str) -> None:
        msg = service._format_alert_message(_sample_alert(severity=severity))
        assert emoji in msg

    def test_unknown_severity_uses_white_circle(self, service: TelegramService) -> None:
        msg = service._format_alert_message(_sample_alert(severity="unknown"))
        assert "⚪" in msg
        assert "unknown" in msg


# --- Integration tests (real Telegram messages) ---


@pytest.mark.integration
class TestSendAlertIntegration:
    @pytest.mark.asyncio
    async def test_send_alert_real(self, real_service: TelegramService) -> None:
        result = await real_service.send_alert(_sample_alert())
        assert result is True

    @pytest.mark.asyncio
    async def test_send_alert_critical_severity(self, real_service: TelegramService) -> None:
        result = await real_service.send_alert(_sample_alert(severity="critical", alert_id="alert-int-001"))
        assert result is True

    @pytest.mark.asyncio
    async def test_send_alert_missing_fields(self, real_service: TelegramService) -> None:
        result = await real_service.send_alert({})
        assert result is True


@pytest.mark.integration
class TestSendCaseNotificationIntegration:
    @pytest.mark.asyncio
    async def test_send_case_real(self, real_service: TelegramService) -> None:
        result = await real_service.send_case_notification(_sample_case())
        assert result is True

    @pytest.mark.asyncio
    async def test_send_case_critical_severity(self, real_service: TelegramService) -> None:
        result = await real_service.send_case_notification(
            _sample_case(severity="critical", case_id="case-int-001")
        )
        assert result is True

    @pytest.mark.asyncio
    async def test_send_case_missing_fields(self, real_service: TelegramService) -> None:
        result = await real_service.send_case_notification({})
        assert result is True


@pytest.mark.integration
class TestSendMessageIntegration:
    @pytest.mark.asyncio
    async def test_send_long_message_real(self, real_service: TelegramService) -> None:
        result = await real_service._send_message("A" * 5000)
        assert result is True
