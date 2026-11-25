"""VirusTotal API client (v3)."""

from __future__ import annotations

import base64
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


def url_id(url: str) -> str:
    """VT v3 URL kimliği: urlsafe base64, '=' padding'siz."""
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


class VirusTotalService:
    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.enabled = bool(settings.virustotal_api_key)
        # Boş key'le header gönderilmez; enabled=False iken ağ çağrısı hiç yapılmaz.
        headers = {"x-apikey": settings.virustotal_api_key} if self.enabled else {}
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers=headers,
            timeout=30,
        )

    async def _request(self, path: str, fields: tuple[str, ...]) -> dict[str, Any]:
        """GET isteği atar; başarıda istenen alanları, hatada error dict'ini döndürür."""
        if not self.enabled:
            return {"source": "virustotal", "error": "api_key_not_configured"}
        log = structlog.get_logger().bind(source="virustotal", path=path)
        try:
            response = await self.client.get(path)
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            error = _status_error(e.response.status_code)
            log.warning("VirusTotal HTTP error", status=e.response.status_code, error=error)
            return {"source": "virustotal", "error": error}
        except httpx.TimeoutException:
            log.warning("VirusTotal request timed out")
            return {"source": "virustotal", "error": "timeout"}
        except httpx.RequestError as e:
            log.warning("VirusTotal network error", error=str(e))
            return {"source": "virustotal", "error": "network"}

        try:
            attributes = response.json()["data"]["attributes"]
        except (KeyError, TypeError, ValueError):
            log.warning("VirusTotal unexpected response shape")
            return {"source": "virustotal", "error": "parse_error"}

        result: dict[str, Any] = {field: attributes.get(field) for field in fields}
        log.debug("VirusTotal enrichment ok")
        return result

    async def enrich_ip(self, ip: str) -> dict[str, Any]:
        return await self._request(
            f"/ip_addresses/{ip}",
            ("last_analysis_stats", "reputation", "country", "tags"),
        )

    async def enrich_domain(self, domain: str) -> dict[str, Any]:
        return await self._request(
            f"/domains/{domain}",
            ("last_analysis_stats", "reputation", "categories", "registrar", "creation_date"),
        )

    async def enrich_hash(self, file_hash: str) -> dict[str, Any]:
        return await self._request(
            f"/files/{file_hash}",
            (
                "last_analysis_stats",
                "reputation",
                "type_description",
                "size",
                "md5",
                "sha1",
                "sha256",
                # Docs: suggested_threat_label içerir (ör. "trojan.agent/generic").
                "popular_threat_classification",
            ),
        )

    async def enrich_url(self, url: str) -> dict[str, Any]:
        return await self._request(
            f"/urls/{url_id(url)}",
            ("last_analysis_stats", "threat_names"),
        )

    async def close(self) -> None:
        await self.client.aclose()
