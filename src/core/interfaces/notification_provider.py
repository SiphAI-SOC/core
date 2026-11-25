"""Notification provider interface: Telegram, Slack, etc."""

from abc import ABC, abstractmethod
from typing import Any


class NotificationProvider(ABC):
    @abstractmethod
    async def send_alert(self, alert: dict[str, Any]) -> bool:
        """Send an alert notification and return True on success."""
        ...

    @abstractmethod
    async def send_case_notification(self, case: dict[str, Any]) -> bool:
        """Send a case notification and return True on success."""
        ...
