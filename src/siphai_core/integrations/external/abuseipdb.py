"""AbuseIPDB API client (v2 /check endpoint)."""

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


class AbuseIPDBService:
    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.enabled = bool(settings.abuseipdb_api_key)
        # Boş key'le Key header'ı gönderilmez; enabled=False iken ağ çağrısı hiç yapılmaz.
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.enabled:
            headers["Key"] = settings.abuseipdb_api_key
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers=headers,
            timeout=30,
        )

    async def enrich_ip(self, ip: str, max_age_days: int = 90) -> dict[str, Any]:
        """IP itibar sorgusu. Başarıda extract edilmiş alanlar, hatada error dict'i döner."""
        if not self.enabled:
            return {"source": "abuseipdb", "error": "api_key_not_configured"}
        log = structlog.get_logger().bind(source="abuseipdb", ip=ip)
        try:
            response = await self.client.get(
                "/check",
                params={"ipAddress": ip, "maxAgeInDays": max_age_days},
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            error = _status_error(e.response.status_code)
            if e.response.status_code == 429:
                # Docs: günlük kotada Retry-After ve X-RateLimit-* header'ları döner.
                log.warning(
                    "AbuseIPDB daily rate limit exceeded",
                    error=error,
                    retry_after=e.response.headers.get("Retry-After"),
                    limit_reset=e.response.headers.get("X-RateLimit-Reset"),
                )
                return {"source": "abuseipdb", "error": error}
            log.warning("AbuseIPDB HTTP error", status=e.response.status_code, error=error)
            return {"source": "abuseipdb", "error": error}
        except httpx.TimeoutException:
            log.warning("AbuseIPDB request timed out")
            return {"source": "abuseipdb", "error": "timeout"}
        except httpx.RequestError as e:
            log.warning("AbuseIPDB network error", error=str(e))
            return {"source": "abuseipdb", "error": "network"}

        try:
            data = response.json()["data"]
        except (KeyError, TypeError, ValueError):
            log.warning("AbuseIPDB unexpected response shape")
            return {"source": "abuseipdb", "error": "parse_error"}

        result: dict[str, Any] = {
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode"),
            "hostnames": data.get("hostnames", []),
            "usage_type": data.get("usageType"),
            "isp": data.get("isp"),
            # Docs'taki ek alanlar (non-verbose response'da da mevcut):
            "is_whitelisted": data.get("isWhitelisted"),  # None olabilir: whitelist lookup yapılmamışsa
            "is_tor": data.get("isTor"),
            "domain": data.get("domain"),
            "num_distinct_users": data.get("numDistinctUsers"),
            "last_reported_at": data.get("lastReportedAt"),
        }
        log.debug(
            "AbuseIPDB enrichment ok",
            score=result["abuse_confidence_score"],
            reports=result["total_reports"],
        )
        return result

    async def close(self) -> None:
        await self.client.aclose()
