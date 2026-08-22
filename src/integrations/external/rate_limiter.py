"""Dış API çağrıları için aiolimiter tabanlı rate limiter."""

from __future__ import annotations

import structlog
from aiolimiter import AsyncLimiter


class RateLimiter:
    """Her dış API için ayrı token bucket. Strateji: skip on limit.

    Limit aşıldığında beklemez; acquire_* False döndürür ve çağrı atlanır.
    """

    VIRUSTOTAL_LIMIT: int = 4
    VIRUSTOTAL_WINDOW: int = 60  # saniye — 4 istek/dk
    ABUSEIPDB_LIMIT: int = 1000
    ABUSEIPDB_WINDOW: int = 86400  # saniye — 1000 istek/gün
    # Gerçek limitler (docs.greynoise.io): kimliksiz 10 sorgu/gün, business-email
    # free tier 50 sorgu/hafta. Ekip dokümanındaki "100/dk" güncel değil.
    # Anonim kotaya yakın muhafazakâr değer kullanılır; yine de upstream 429'da skip devreye girer.
    GREYNOISE_LIMIT: int = 9
    GREYNOISE_WINDOW: int = 86400  # saniye — 9 istek/gün (anonim kota 10/gün)

    def __init__(self) -> None:
        self.vt_limiter = AsyncLimiter(self.VIRUSTOTAL_LIMIT, self.VIRUSTOTAL_WINDOW)
        self.abuseipdb_limiter = AsyncLimiter(self.ABUSEIPDB_LIMIT, self.ABUSEIPDB_WINDOW)
        self.greynoise_limiter = AsyncLimiter(self.GREYNOISE_LIMIT, self.GREYNOISE_WINDOW)

    async def acquire_vt(self) -> bool:
        return await self._acquire("virustotal", self.vt_limiter)

    async def acquire_abuseipdb(self) -> bool:
        return await self._acquire("abuseipdb", self.abuseipdb_limiter)

    async def acquire_greynoise(self) -> bool:
        return await self._acquire("greynoise", self.greynoise_limiter)

    async def _acquire(self, source: str, limiter: AsyncLimiter) -> bool:
        if not limiter.has_capacity():
            structlog.get_logger().warning("Rate limit reached, skipping call", source=source)
            return False
        await limiter.acquire()
        structlog.get_logger().debug("Rate limit slot acquired", source=source)
        return True
