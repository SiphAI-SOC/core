"""Dış API çağrıları için aiolimiter tabanlı rate limiter."""

from __future__ import annotations

import asyncio

import structlog
from aiolimiter import AsyncLimiter


class RateLimiter:
    """Her dış API için ayrı token bucket. Strateji: skip on limit.

    Limit aşıldığında beklemez; acquire_* False döndürür ve çağrı atlanır.
    """
    # GreyNoise gerçek limitleri (docs.greynoise.io): kimliksiz 10 sorgu/gün,
    # business-email ücretsiz tier 50 sorgu/HAFTA (Community API + Visualizer toplamı).
    # Ekip dokümanındaki "100/dk" güncel değil. Yine de upstream 429'da skip devreye girer.
    GREYNOISE_LIMIT_ANONYMOUS: int = 9
    GREYNOISE_WINDOW_DAY: int = 86400  # saniye — anonim kota (10/gün)
    GREYNOISE_LIMIT_FREE_TIER: int = 50
    GREYNOISE_WINDOW_WEEK: int = 604800  # saniye — business-email ücretsiz tier (50/hafta)

    VIRUSTOTAL_LIMIT: int = 4
    VIRUSTOTAL_WINDOW: int = 60  # saniye — 4 istek/dk
    VIRUSTOTAL_DAILY_LIMIT: int = 500  # saniye — upstream 500/gün kotası
    VIRUSTOTAL_DAILY_WINDOW: int = 86400
    ABUSEIPDB_LIMIT: int = 1000
    ABUSEIPDB_WINDOW: int = 86400  # saniye — 1000 istek/gün

    def __init__(self, greynoise_api_key: str | None = "") -> None:
        self.vt_limiter = AsyncLimiter(self.VIRUSTOTAL_LIMIT, self.VIRUSTOTAL_WINDOW)
        self.vt_daily_limiter = AsyncLimiter(self.VIRUSTOTAL_DAILY_LIMIT, self.VIRUSTOTAL_DAILY_WINDOW)
        self.abuseipdb_limiter = AsyncLimiter(self.ABUSEIPDB_LIMIT, self.ABUSEIPDB_WINDOW)
        if greynoise_api_key:
            # Authenticated ücretsiz tier: haftalık kota.
            self.greynoise_limiter = AsyncLimiter(self.GREYNOISE_LIMIT_FREE_TIER, self.GREYNOISE_WINDOW_WEEK)
        else:
            # Anonim mod (key boş): günlük kota.
            self.greynoise_limiter = AsyncLimiter(self.GREYNOISE_LIMIT_ANONYMOUS, self.GREYNOISE_WINDOW_DAY)

        # Kaynak başına asyncio.Lock: _acquire'ı (check + consume) tek kritik bölgede toplar.
        self._locks = {
            "virustotal": asyncio.Lock(),
            "abuseipdb": asyncio.Lock(),
            "greynoise": asyncio.Lock(),
        }
        # Kaynak başına birden fazla limiter olabilir (ör. VT: dakika + günlük).
        self._limiters: dict[str, tuple[AsyncLimiter, ...]] = {
            "virustotal": (self.vt_limiter, self.vt_daily_limiter),
            "abuseipdb": (self.abuseipdb_limiter,),
            "greynoise": (self.greynoise_limiter,),
        }

    async def acquire_vt(self) -> bool:
        return await self._acquire("virustotal")

    async def acquire_abuseipdb(self) -> bool:
        return await self._acquire("abuseipdb")

    async def acquire_greynoise(self) -> bool:
        return await self._acquire("greynoise")

    # Tüketmeyen kapasite kontrolleri: batch gate'i (batch_enrich) kota doluysa
    # IOC'yi istek atmadan skipped_quota ile atar. acquire_* ile paralel olmaz;
    # batch tek event loop'ta sıralı işlenirken peek→acquire arasında başka
    # consumer giremez (cooperative asyncio), yarış yoktur.
    def has_capacity_vt(self) -> bool:
        return self.vt_limiter.has_capacity() and self.vt_daily_limiter.has_capacity()

    def has_capacity_abuseipdb(self) -> bool:
        return self.abuseipdb_limiter.has_capacity()

    def has_capacity_greynoise(self) -> bool:
        return self.greynoise_limiter.has_capacity()

    async def _acquire(self, source: str) -> bool:
        # Lock, "check-then-consume" dizilimini aynı anda yalnızca bir consumer'a açar.
        #
        # Önemli: mevcut tek event loop'lu cooperative asyncio'da kontrol ile tüketim
        # arasında await OLMADIĞI için dizilim zaten atomiktir; yarış YOKTUR
        # (test_rate_limiter py::test_concurrent_* kanıtlar). Bu lock, ileride bu
        # fonksiyona araya await girebilecek bir düzenleme yapılırsa yarışı önleyen
        # önleyici bir sigortadır; bugünkü davranışı DEĞİŞTİRMEZ.
        #
        # Dikkat: asyncio.Lock reentrant değildir — aynı source için iç içe acquire
        # deadlock yapar. Her akış kaynak başına en fazla bir kez acquire_* çağırır.
        async with self._locks[source]:
            for limiter in self._limiters[source]:
                if not limiter.has_capacity():
                    structlog.get_logger().warning("Rate limit reached, skipping call", source=source)
                    return False
            for limiter in self._limiters[source]:
                await limiter.acquire()
        structlog.get_logger().debug("Rate limit slot acquired", source=source)
        return True
