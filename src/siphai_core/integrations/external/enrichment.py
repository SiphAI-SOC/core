"""Enrichment orkestratörü: cache + rate limit + paralel API çağrıları + verdict."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from typing import Any

import redis.asyncio as redis
import structlog

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.external.abuseipdb import AbuseIPDBService
from siphai_core.integrations.external.cache import RedisCache
from siphai_core.integrations.external.greynoise import GreyNoiseService
from siphai_core.integrations.external.rate_limiter import RateLimiter
from siphai_core.integrations.external.virustotal import VirusTotalService

_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.\-]*[a-zA-Z0-9])?$")


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _valid_hash(value: str) -> bool:
    return bool(_HASH_RE.fullmatch(value))


def _valid_domain(value: str) -> bool:
    return len(value) <= 253 and bool(_DOMAIN_RE.fullmatch(value))


def _valid_url(value: str) -> bool:
    return value.startswith(("http://", "https://")) and " " not in value


_ALERT_IOC_FIELDS: tuple[tuple[str, str], ...] = (
    ("ip", "source.ip"),
    ("ip", "source.address"),
    ("ip", "destination.ip"),
    ("ip", "destination.address"),
    ("ip", "client.ip"),
    ("ip", "server.ip"),
    ("domain", "dns.question.name"),
    ("domain", "destination.domain"),
    ("url", "url.original"),
    ("url", "url.full"),
    ("hash", "file.hash.md5"),
    ("hash", "file.hash.sha1"),
    ("hash", "file.hash.sha256"),
    ("hash", "process.hash.sha256"),
)


def _lookup_ecs_field(data: dict[str, Any], dotted_key: str) -> list[Any]:
    """Read a dotted ECS field from flat or nested dict representation."""
    values: list[Any] = []
    if dotted_key in data:
        values.append(data[dotted_key])

    cur: Any = data
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            cur = None
            break
    if cur is not None:
        values.append(cur)

    flattened: list[Any] = []
    for val in values:
        if isinstance(val, list):
            flattened.extend(val)
        else:
            flattened.append(val)
    return flattened


def extract_alert_iocs(alert: dict[str, Any]) -> list[dict[str, str]]:
    """Extract unique IOCs from common flat or nested ECS alert fields.

    Returns a list of ``{"ioc_type": ..., "ioc_value": ...}`` dicts preserving
    discovery order. Malformed values are skipped.
    """
    validators: dict[str, Callable[[str], bool]] = {
        "ip": _valid_ip,
        "domain": _valid_domain,
        "url": _valid_url,
        "hash": _valid_hash,
    }
    seen: set[tuple[str, str]] = set()
    iocs: list[dict[str, str]] = []

    for ioc_type, field in _ALERT_IOC_FIELDS:
        validator = validators[ioc_type]
        for raw in _lookup_ecs_field(alert, field):
            if not isinstance(raw, str):
                continue
            value = raw.strip()
            if not value or not validator(value):
                continue
            key = (ioc_type, value)
            if key in seen:
                continue
            seen.add(key)
            iocs.append({"ioc_type": ioc_type, "ioc_value": value})

    return iocs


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
        """Redis'e bağlanır. Redis yoksa (ağ hatası veya geçersiz URL) degraded modda devam eder."""
        try:
            await self.cache.connect()
        except (redis.RedisError, ValueError) as e:
            self.cache.degraded = True
            structlog.get_logger().error(
                "Redis unavailable, enrichment continues in degraded mode (no cache)",
                error=str(e),
            )
            self.cache.client = None

    async def close(self) -> None:
        await asyncio.gather(
            self.cache.close(),
            self.vt.close(),
            self.abuseipdb.close(),
            self.greynoise.close(),
            return_exceptions=True,
        )

    # ------------------------------------------------------------------ #
    # Tek IOC enrich metotları
    # ------------------------------------------------------------------ #

    def _ioc_error(self, ioc_type: str, ioc_value: str) -> dict[str, Any] | None:
        """IOC değeri pathlib koruması geçemezse error dict'i üretir (invalid_ioc)."""
        if ioc_type == "ip" and not _valid_ip(ioc_value):
            return {"ioc_type": ioc_type, "ioc_value": ioc_value, "source": "enrichment", "error": "invalid_ioc"}
        if ioc_type == "domain" and not _valid_domain(ioc_value):
            return {"ioc_type": ioc_type, "ioc_value": ioc_value, "source": "enrichment", "error": "invalid_ioc"}
        if ioc_type == "hash" and not _valid_hash(ioc_value):
            return {"ioc_type": ioc_type, "ioc_value": ioc_value, "source": "enrichment", "error": "invalid_ioc"}
        return None

    async def enrich_ip(self, ip: str) -> dict[str, Any]:
        if (err := self._ioc_error("ip", ip)) is not None:
            return err
        return await self._enrich("ip", ip, lambda: self._enrich_ip_sources(ip))

    async def enrich_domain(self, domain: str) -> dict[str, Any]:
        if (err := self._ioc_error("domain", domain)) is not None:
            return err
        return await self._enrich("domain", domain, lambda: self._safe_vt_domain(domain))

    async def enrich_hash(self, file_hash: str) -> dict[str, Any]:
        if (err := self._ioc_error("hash", file_hash)) is not None:
            return err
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
            return {**cached, "cached": True, "degraded": self.cache.degraded}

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
            "risk_score": None,
            "verdict": self._calculate_verdict(vt, abuseipdb, greynoise),
            "cached": False,
            "enriched_at": datetime.now(UTC).isoformat(),
        }
        risk = self._risk_score(vt, abuseipdb, greynoise)
        if risk is not None:
            result["risk_score"] = round(risk, 2)
        # Yalnızca tamamen başarılı sonuçlar cache'lenir; hata/limit içeren sonuçlar
        # cache'e yazılmaz ki üst katman yeniden deneyebilsin ve hatalı veri servis edilmesin.
        if not self._any_source_error(vt_raw, abuseipdb_raw, greynoise_raw):
            await self.cache.set(key, result)
        else:
            log.debug("Enrichment result not cached (source error)", ioc_value=ioc_value)
        # Hit ve miss yolları aynı degraded kaynağını kullanır (self.cache.degraded).
        degraded = self.cache.degraded
        result["degraded"] = degraded
        if degraded:
            log.warning("Enrichment completed in degraded mode (cache unavailable)", ioc_value=ioc_value)
        log.info("Enrichment completed", ioc_value=ioc_value, verdict=result["verdict"])
        return result

    @staticmethod
    def _any_source_error(*source_results: dict[str, Any] | None) -> bool:
        """Kaynaklardan herhangi biri error dict'i ise True (None normal, hata değil)."""
        for raw in source_results:
            if raw is not None and "error" in raw and "source" in raw:
                return True
        return False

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
        """IOC listesini gönderim sırasıyla (deterministik) işler.

        Akış: geçersiz IoT → cache hit → kota kapısı → handler.
        Kota Doluysa cache'te hazır sonuç olan IOC dahi skipped_quota ile
        atlanmaz — cache hit API çağrısı gerektirmez.
        Unsupported tip aynı sırada unsupported_ioc_type ile işaretlenir.
        Sonuç listesi girdi ile birebir aynı sıra ve uzunluktadır.
        """
        dispatch = {
            "ip": self.enrich_ip,
            "domain": self.enrich_domain,
            "hash": self.enrich_hash,
            "url": self.enrich_url,
        }
        results: list[dict[str, Any]] = []
        for ioc in iocs:
            ioc_type = ioc.get("ioc_type", "")
            ioc_value = ioc.get("ioc_value", "")
            handler = dispatch.get(ioc_type)
            if handler is None:
                results.append({"ioc_type": ioc_type, "ioc_value": ioc_value, "error": "unsupported_ioc_type"})
                continue
            invalid = self._ioc_error(ioc_type, ioc_value)
            if invalid is not None:
                results.append(invalid)
                continue
            key = self.cache.enrichment_key(ioc_type, ioc_value)
            cached = await self.cache.get(key)
            if cached is not None:
                results.append({**cached, "cached": True, "degraded": self.cache.degraded})
                continue
            depleted = self._quota_gate(ioc_type)
            if depleted is not None:
                results.append(
                    {"ioc_type": ioc_type, "ioc_value": ioc_value, "source": depleted, "error": "skipped_quota"}
                )
                continue
            results.append(await handler(ioc_value))
        return results

    def _quota_gate(self, ioc_type: str) -> str | None:
        """IOC'nin ihtiyaç duyduğu kaynaklardan tükenmiş olanın adını döner; hepsi açıksa None."""
        if not self.rate_limiter.has_capacity_vt():
            return "virustotal"
        if ioc_type == "ip":
            if not self.rate_limiter.has_capacity_abuseipdb():
                return "abuseipdb"
            if not self.rate_limiter.has_capacity_greynoise():
                return "greynoise"
        return None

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
    # Verdict hesabı (docs/ENRICHMENT_PIPELINE.md tablosu)
    #
    # Model: her kaynak 0-100 normalize alt skor üretir; ağırlıklı ortalamadan
    # risk skoru çıkar. Ağırlıklar Settings'ten gelir (başlangıçta eşit).
    #   VT        = (malicious+suspicious motor / toplam oy) × 100
    #   AbuseIPDB = abuse_confidence_score (zaten 0-100)
    #   GreyNoise = malicious → 100, benign → 0; unknown 404/nötr sinyal eklentisi
    # Bu yaklaşım eski "ham motor toplama" modelinin aksine tek bir kaynağın
    # tek başına sonucu belirlemesini engeller.
    # ------------------------------------------------------------------ #

    VERDICT_MALICIOUS_THRESHOLD = 70
    VERDICT_SUSPICIOUS_THRESHOLD = 30

    @staticmethod
    def _vt_subscore(vt: dict[str, Any]) -> float | None:
        stats = vt.get("last_analysis_stats") if isinstance(vt, dict) else None
        if not isinstance(stats, dict):
            return None
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        total = sum(int(stats.get(k) or 0) for k in ("malicious", "suspicious", "harmless", "undetected", "timeout"))
        if total <= 0:
            return None
        return ((malicious + suspicious) / total) * 100

    @staticmethod
    def _abuseipdb_subscore(abuseipdb: dict[str, Any]) -> float | None:
        score = abuseipdb.get("abuse_confidence_score") if isinstance(abuseipdb, dict) else None
        if not isinstance(score, (int, float)):
            return None
        return float(score)

    @staticmethod
    def _greynoise_subscore(greynoise: dict[str, Any]) -> float | None:
        classification = greynoise.get("classification") if isinstance(greynoise, dict) else None
        if classification == "malicious":
            return 100.0
        if classification == "benign":
            return 0.0
        # "unknown"/"neutral" sinyal eklentisi yapmaz (kanıt yok).
        return None

    def _risk_score(
        self,
        vt: dict[str, Any] | None = None,
        abuseipdb: dict[str, Any] | None = None,
        greynoise: dict[str, Any] | None = None,
    ) -> float | None:
        """Ağırlıklı ortalama risk skoru (0-100). Hiç kaynak puan üretmezse None."""
        weighted_sum = 0.0
        total_weight = 0.0

        vt_score = self._vt_subscore(vt) if isinstance(vt, dict) else None
        if vt_score is not None:
            w = self.settings.verdict_weight_virustotal
            weighted_sum += vt_score * w
            total_weight += w

        aipdb_score = self._abuseipdb_subscore(abuseipdb) if isinstance(abuseipdb, dict) else None
        if aipdb_score is not None:
            w = self.settings.verdict_weight_abuseipdb
            weighted_sum += aipdb_score * w
            total_weight += w

        gn_score = self._greynoise_subscore(greynoise) if isinstance(greynoise, dict) else None
        if gn_score is not None:
            w = self.settings.verdict_weight_greynoise
            weighted_sum += gn_score * w
            total_weight += w

        if total_weight == 0:
            return None
        return weighted_sum / total_weight

    def _calculate_verdict(
        self,
        vt: dict[str, Any] | None = None,
        abuseipdb: dict[str, Any] | None = None,
        greynoise: dict[str, Any] | None = None,
    ) -> str:
        """Normalize risk skorundan malicious/suspicious/benign/unknown üretir."""
        risk = self._risk_score(vt, abuseipdb, greynoise)
        if risk is None:
            return "unknown"
        if risk >= self.VERDICT_MALICIOUS_THRESHOLD:
            return "malicious"
        if risk >= self.VERDICT_SUSPICIOUS_THRESHOLD:
            return "suspicious"
        return "benign"
