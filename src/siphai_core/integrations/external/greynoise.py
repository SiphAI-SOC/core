"""GreyNoise API client (community endpoint)."""

from __future__ import annotations

from typing import Any

import httpx
import structlog

from siphai_core.core.config.settings import Settings


def _status_error(status_code: int) -> str:
    """HTTP durum kodunu hata türüne çevirir."""
    if status_code == 429:
        return "rate_limited"
    if status_code >= 500:
        return "http_5xx"
    return "http_4xx"


class GreyNoiseService:
    BASE_URL = "https://api.greynoise.io"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        # Key yoksa header gönderme: community endpoint kimliksiz günde 10 sorguya izin verir.
        headers = {"key": settings.greynoise_api_key} if settings.greynoise_api_key else {}
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers=headers,
            timeout=30,
        )

    async def enrich_ip(self, ip: str) -> dict[str, Any]:
        """IP background-noise sorgusu. 404 hata değil: hiç gözlemlenmemiş IP'dir."""
        log = structlog.get_logger().bind(source="greynoise", ip=ip)
        try:
            response = await self.client.get(f"/v3/community/{ip}")
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            status = e.response.status_code
            if status == 404:
                # Hiç gözlemlenmemiş IP: nötr sonuç, verdict hesabını etkilemez.
                log.info("GreyNoise: IP never observed")
                return {"classification": "unknown", "noise": False, "riot": False}
            error = _status_error(status)
            log.warning("GreyNoise HTTP error", status=status, error=error)
            return {"source": "greynoise", "error": error}
        except httpx.TimeoutException:
            log.warning("GreyNoise request timed out")
            return {"source": "greynoise", "error": "timeout"}
        except httpx.RequestError as e:
            log.warning("GreyNoise network error", error=str(e))
            return {"source": "greynoise", "error": "network"}

        try:
            data = response.json()
            classification = data["classification"]
        except (KeyError, TypeError, ValueError):
            log.warning("GreyNoise unexpected response shape")
            return {"source": "greynoise", "error": "parse_error"}

        # Not: Community API yalnızca routable IPv4 kabul eder (geçersizse 400 döner).
        result: dict[str, Any] = {
            "classification": classification,
            "noise": data.get("noise", False),
            "riot": data.get("riot", False),
            "name": data.get("name"),
            "last_seen": data.get("last_seen"),
        }
        log.debug("GreyNoise enrichment ok", classification=classification)
        return result

    async def close(self) -> None:
        await self.client.aclose()
