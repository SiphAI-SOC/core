"""Enrichment orkestratörü: cache + rate limit + paralel API çağrıları + verdict."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from typing import Any

import redis.asyncio as redis
import structlog

from src.core.config.settings import Settings
from src.integrations.external.abuseipdb import AbuseIPDBService
from src.integrations.external.cache import RedisCache
from src.integrations.external.greynoise import GreyNoiseService
from src.integrations.external.rate_limiter import RateLimiter
from src.integrations.external.virustotal import VirusTotalService


class EnrichmentService:
    """IOC başına dış API'leri çağırıp sonuçları birleştiren servis.

    Akış (docs/ENRICHMENT_PIPELINE.md):
    cache kontrolü → rate limit kapısı → paralel API çağrıları → verdict → cache'e yaz.
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.cache = RedisCache(settings)
        self.rate_limiter = RateLimiter(settings.greynoise_api_key)
        self.vt = VirusTotalService(settings)
        self.abuseipdb = AbuseIPDBService(settings)
        self.greynoise = GreyNoiseService(settings)

    async def connect(self) -> None:
        """Redis'e bağlanır. Redis yoksa uyarır ve cache'siz devam eder."""
        try:
            await self.cache.connect()
        except redis.RedisError as e:
            structlog.get_logger().warning("Redis unavailable, enrichment continues without cache", error=str(e))
            self.cache.client = None

    async def close(self) -> None:
        await self.cache.close()
        await self.vt.close()
        await self.abuseipdb.close()
        await self.greynoise.close()

    # ------------------------------------------------------------------ #
    # Tek IOC enrich metotları
    # ------------------------------------------------------------------ #

    async def enrich_ip(self, ip: str) -> dict[str, Any]:
        return await self._enrich("ip", ip, lambda: self._enrich_ip_sources(ip))

    async def enrich_domain(self, domain: str) -> dict[str, Any]:
        return await self._enrich("domain", domain, lambda: self._safe_vt_domain(domain))

    async def enrich_hash(self, file_hash: str) -> dict[str, Any]:
        return await self._enrich("hash", file_hash, lambda: self._safe_vt_hash(file_hash))

    async def enrich_url(self, url: str) -> dict[str, Any]:
        return await self._enrich("url", url, lambda: self._safe_vt_url(url))

    async def _enrich(
        self,
        ioc_type: str,
        ioc_value: str,
        fetch_sources: Callable[[], Coroutine[Any, Any, tuple[dict[str, Any], ...] | dict[str, Any]]],
    ) -> dict[str, Any]:
        """Ortak pipeline: cache → paralel kaynaklar → verdict → cache'e yaz."""
        log = structlog.get_logger().bind(service="enrichment", ioc_type=ioc_type)
        key = self.cache.enrichment_key(ioc_type, ioc_value)

        cached = await self.cache.get(key)
        if cached is not None:
            log.debug("Enrichment cache hit", ioc_value=ioc_value)
            return {**cached, "cached": True}

        # Kaynak çağrıları yalnızca cache miss'te oluşturulur (cache hit'te coroutine israfı olmaz).
        fetched = await fetch_sources()
        # Tek kaynaklı tiplerde (domain/hash/url) diğer kaynaklar yoktur.
        vt_raw, abuseipdb_raw, greynoise_raw = fetched if isinstance(fetched, tuple) else (fetched, None, None)

        vt = self._as_data(vt_raw)
        abuseipdb = self._as_data(abuseipdb_raw)
        greynoise = self._as_data(greynoise_raw)

        result: dict[str, Any] = {
            "ioc_type": ioc_type,
            "ioc_value": ioc_value,
            "virustotal": vt_raw,
            "abuseipdb": abuseipdb_raw,
            "greynoise": greynoise_raw,
            "verdict": self._calculate_verdict(vt, abuseipdb, greynoise),
            "cached": False,
            "enriched_at": datetime.now(UTC).isoformat(),
        }
        await self.cache.set(key, result)
        log.info("Enrichment completed", ioc_value=ioc_value, verdict=result["verdict"])
        return result

    async def _enrich_ip_sources(self, ip: str) -> tuple[dict[str, Any], ...]:
        """IP için üç kaynağı paralel çağırır."""
        vt_raw, abuseipdb_raw, greynoise_raw = await asyncio.gather(
            self._safe_vt_ip(ip),
            self._safe_abuseipdb_ip(ip),
            self._safe_greynoise_ip(ip),
        )
        # asyncio.gather liste döner; yukarıda açtığımız için burada gerçek tuple oluşur.
        return (vt_raw, abuseipdb_raw, greynoise_raw)

    @staticmethod
    def _as_data(source_result: dict[str, Any] | None) -> dict[str, Any] | None:
        """Hata dict'ini None'a çevirir; verdict yalnızca başarılı sonuçları kullanır."""
        if source_result is None:
            return None
        if "error" in source_result and "source" in source_result:
            return None
        return source_result

    async def batch_enrich(self, iocs: list[dict[str, str]]) -> list[dict[str, Any]]:
        """IOC listesini paralel enrich eder. Desteklenmeyen tip hata dict'i döner."""
        dispatch = {
            "ip": self.enrich_ip,
            "domain": self.enrich_domain,
            "hash": self.enrich_hash,
            "url": self.enrich_url,
        }
        tasks = []
        for ioc in iocs:
            handler = dispatch.get(ioc.get("ioc_type", ""))
            if handler is None:
                tasks.append(self._unsupported(ioc.get("ioc_type", ""), ioc.get("ioc_value", "")))
            else:
                tasks.append(handler(ioc.get("ioc_value", "")))
        return list(await asyncio.gather(*tasks))

    @staticmethod
    async def _unsupported(ioc_type: str, ioc_value: str) -> dict[str, Any]:
        return {"ioc_type": ioc_type, "ioc_value": ioc_value, "error": "unsupported_ioc_type"}

    # ------------------------------------------------------------------ #
    # Rate limit kapılı güvenli çağrılar
    # ------------------------------------------------------------------ #

    async def _safe_vt_ip(self, ip: str) -> dict[str, Any]:
        if not await self.rate_limiter.acquire_vt():
            return {"source": "virustotal", "error": "rate_limited"}
        return await self.vt.enrich_ip(ip)

    async def _safe_vt_domain(self, domain: str) -> dict[str, Any]:
        if not await self.rate_limiter.acquire_vt():
            return {"source": "virustotal", "error": "rate_limited"}
        return await self.vt.enrich_domain(domain)

    async def _safe_vt_hash(self, file_hash: str) -> dict[str, Any]:
        if not await self.rate_limiter.acquire_vt():
            return {"source": "virustotal", "error": "rate_limited"}
        return await self.vt.enrich_hash(file_hash)

    async def _safe_vt_url(self, url: str) -> dict[str, Any]:
        if not await self.rate_limiter.acquire_vt():
            return {"source": "virustotal", "error": "rate_limited"}
        return await self.vt.enrich_url(url)

    async def _safe_abuseipdb_ip(self, ip: str) -> dict[str, Any]:
        if not await self.rate_limiter.acquire_abuseipdb():
            return {"source": "abuseipdb", "error": "rate_limited"}
        return await self.abuseipdb.enrich_ip(ip)

    async def _safe_greynoise_ip(self, ip: str) -> dict[str, Any]:
        if not await self.rate_limiter.acquire_greynoise():
            return {"source": "greynoise", "error": "rate_limited"}
        return await self.greynoise.enrich_ip(ip)

    # ------------------------------------------------------------------ #
    # Verdict hesabı
    # ------------------------------------------------------------------ #

    def _calculate_verdict(
        self,
        vt: dict[str, Any] | None = None,
        abuseipdb: dict[str, Any] | None = None,
        greynoise: dict[str, Any] | None = None,
    ) -> str:
        """ENRICHMENT_PIPELINE.md'deki tabloya göre malicious/suspicious/benign/unknown."""
        malicious_count = 0
        saw_any = False

        stats = vt.get("last_analysis_stats") if isinstance(vt, dict) else None
        if isinstance(stats, dict):
            saw_any = True
            malicious_count += int(stats.get("malicious") or 0)
            malicious_count += int(stats.get("suspicious") or 0)

        score = abuseipdb.get("abuse_confidence_score") if isinstance(abuseipdb, dict) else None
        if score is not None:
            saw_any = True
            if score > 50:
                malicious_count += 1

        classification = greynoise.get("classification") if isinstance(greynoise, dict) else None
        if classification is not None:
            saw_any = True
            if classification == "malicious":
                malicious_count += 1
            elif classification == "benign":
                malicious_count -= 1

        if not saw_any:
            return "unknown"
        if malicious_count >= 2:
            return "malicious"
        if malicious_count == 1:
            return "suspicious"
        return "benign"
