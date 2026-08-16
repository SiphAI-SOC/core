import asyncio
import structlog
from datetime import datetime
from src.core.config.settings import Settings
from src.integrations.external.virustotal import VirusTotalService
from src.integrations.external.abuseipdb import AbuseIPDBService
from src.integrations.external.greynoise import GreyNoiseService
from src.integrations.external.cache import RedisCache
from src.integrations.external.rate_limiter import RateLimiter

logger = structlog.get_logger()


class EnrichmentService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.cache = RedisCache(settings)
        self.rate_limiter = RateLimiter(settings)
        self.vt = VirusTotalService(settings)
        self.abuseipdb = AbuseIPDBService(settings)
        self.greynoise = GreyNoiseService(settings)

    async def connect(self) -> None:
        await self.cache.connect()
        logger.info("Enrichment services initialized")

    async def close(self) -> None:
        await self.cache.close()
        await self.vt.close()
        await self.abuseipdb.close()
        await self.greynoise.close()

    async def enrich_ip(self, ip: str) -> dict:
        cache_key = self.cache.enrichment_key("ip", ip)
        cached = await self.cache.get(cache_key)
        if cached:
            logger.info("Cache hit", ioc_type="ip", ioc_value=ip)
            cached["cached"] = True
            return cached

        results = await asyncio.gather(
            self._safe_vt_ip(ip),
            self._safe_abuseipdb_ip(ip),
            self._safe_greynoise_ip(ip),
            return_exceptions=True,
        )

        vt_result, abuseipdb_result, greynoise_result = results

        verdict = self._calculate_verdict(
            vt=vt_result,
            abuseipdb=abuseipdb_result,
            greynoise=greynoise_result,
        )

        enrichment = {
            "ioc_type": "ip",
            "ioc_value": ip,
            "virustotal": vt_result,
            "abuseipdb": abuseipdb_result,
            "greynoise": greynoise_result,
            "verdict": verdict,
            "cached": False,
            "enriched_at": datetime.utcnow().isoformat(),
        }

        await self.cache.set(cache_key, enrichment)
        return enrichment

    async def enrich_domain(self, domain: str) -> dict:
        cache_key = self.cache.enrichment_key("domain", domain)
        cached = await self.cache.get(cache_key)
        if cached:
            logger.info("Cache hit", ioc_type="domain", ioc_value=domain)
            cached["cached"] = True
            return cached

        vt_result = await self._safe_vt_domain(domain)

        verdict = self._calculate_verdict(vt=vt_result)

        enrichment = {
            "ioc_type": "domain",
            "ioc_value": domain,
            "virustotal": vt_result,
            "abuseipdb": None,
            "greynoise": None,
            "verdict": verdict,
            "cached": False,
            "enriched_at": datetime.utcnow().isoformat(),
        }

        await self.cache.set(cache_key, enrichment)
        return enrichment

    async def enrich_hash(self, file_hash: str) -> dict:
        cache_key = self.cache.enrichment_key("hash", file_hash)
        cached = await self.cache.get(cache_key)
        if cached:
            logger.info("Cache hit", ioc_type="hash", ioc_value=file_hash)
            cached["cached"] = True
            return cached

        vt_result = await self._safe_vt_hash(file_hash)

        verdict = self._calculate_verdict(vt=vt_result)

        enrichment = {
            "ioc_type": "hash",
            "ioc_value": file_hash,
            "virustotal": vt_result,
            "abuseipdb": None,
            "greynoise": None,
            "verdict": verdict,
            "cached": False,
            "enriched_at": datetime.utcnow().isoformat(),
        }

        await self.cache.set(cache_key, enrichment)
        return enrichment

    async def enrich_url(self, url: str) -> dict:
        cache_key = self.cache.enrichment_key("url", url)
        cached = await self.cache.get(cache_key)
        if cached:
            logger.info("Cache hit", ioc_type="url", ioc_value=url)
            cached["cached"] = True
            return cached

        vt_result = await self._safe_vt_url(url)

        verdict = self._calculate_verdict(vt=vt_result)

        enrichment = {
            "ioc_type": "url",
            "ioc_value": url,
            "virustotal": vt_result,
            "abuseipdb": None,
            "greynoise": None,
            "verdict": verdict,
            "cached": False,
            "enriched_at": datetime.utcnow().isoformat(),
        }

        await self.cache.set(cache_key, enrichment)
        return enrichment

    async def batch_enrich(self, iocs: list[dict]) -> list[dict]:
        tasks = []
        for ioc in iocs:
            ioc_type = ioc.get("ioc_type")
            ioc_value = ioc.get("ioc_value")
            if ioc_type == "ip":
                tasks.append(self.enrich_ip(ioc_value))
            elif ioc_type == "domain":
                tasks.append(self.enrich_domain(ioc_value))
            elif ioc_type == "hash":
                tasks.append(self.enrich_hash(ioc_value))
            elif ioc_type == "url":
                tasks.append(self.enrich_url(ioc_value))

        return await asyncio.gather(*tasks, return_exceptions=True)

    async def _safe_vt_ip(self, ip: str) -> dict | None:
        if not await self.rate_limiter.acquire_vt():
            return {"source": "virustotal", "error": "rate_limited"}
        try:
            return await self.vt.enrich_ip(ip)
        except Exception as e:
            logger.error("VT IP enrichment failed", ip=ip, error=str(e))
            return {"source": "virustotal", "error": str(e)}

    async def _safe_vt_domain(self, domain: str) -> dict | None:
        if not await self.rate_limiter.acquire_vt():
            return {"source": "virustotal", "error": "rate_limited"}
        try:
            return await self.vt.enrich_domain(domain)
        except Exception as e:
            logger.error("VT domain enrichment failed", domain=domain, error=str(e))
            return {"source": "virustotal", "error": str(e)}

    async def _safe_vt_hash(self, file_hash: str) -> dict | None:
        if not await self.rate_limiter.acquire_vt():
            return {"source": "virustotal", "error": "rate_limited"}
        try:
            return await self.vt.enrich_hash(file_hash)
        except Exception as e:
            logger.error("VT hash enrichment failed", hash=file_hash, error=str(e))
            return {"source": "virustotal", "error": str(e)}

    async def _safe_vt_url(self, url: str) -> dict | None:
        if not await self.rate_limiter.acquire_vt():
            return {"source": "virustotal", "error": "rate_limited"}
        try:
            return await self.vt.enrich_url(url)
        except Exception as e:
            logger.error("VT URL enrichment failed", url=url, error=str(e))
            return {"source": "virustotal", "error": str(e)}

    async def _safe_abuseipdb_ip(self, ip: str) -> dict | None:
        if not await self.rate_limiter.acquire_abuseipdb():
            return {"source": "abuseipdb", "error": "rate_limited"}
        try:
            return await self.abuseipdb.enrich_ip(ip)
        except Exception as e:
            logger.error("AbuseIPDB enrichment failed", ip=ip, error=str(e))
            return {"source": "abuseipdb", "error": str(e)}

    async def _safe_greynoise_ip(self, ip: str) -> dict | None:
        if not await self.rate_limiter.acquire_greynoise():
            return {"source": "greynoise", "error": "rate_limited"}
        try:
            return await self.greynoise.enrich_ip(ip)
        except Exception as e:
            logger.error("GreyNoise enrichment failed", ip=ip, error=str(e))
            return {"source": "greynoise", "error": str(e)}

    def _calculate_verdict(
        self,
        vt: dict | None = None,
        abuseipdb: dict | None = None,
        greynoise: dict | None = None,
    ) -> str:
        malicious_count = 0
        total_checks = 0

        if vt and "error" not in vt:
            stats = vt.get("last_analysis_stats", {})
            malicious_count += sum(
                v for k, v in stats.items()
                if k in ("malicious", "suspicious") and isinstance(v, int)
            )
            total_checks += 1

        if abuseipdb and "error" not in abuseipdb:
            score = abuseipdb.get("abuse_confidence_score", 0)
            if score > 50:
                malicious_count += 1
            total_checks += 1

        if greynoise and "error" not in greynoise:
            classification = greynoise.get("classification", "unknown")
            if classification == "malicious":
                malicious_count += 1
            elif classification == "benign":
                malicious_count -= 1
            total_checks += 1

        if total_checks == 0:
            return "unknown"

        if malicious_count >= 2:
            return "malicious"
        elif malicious_count == 1:
            return "suspicious"
        else:
            return "benign"
