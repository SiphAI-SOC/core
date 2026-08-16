import structlog
from aiolimiter import AsyncLimiter
from src.core.config.settings import Settings

logger = structlog.get_logger()


class RateLimiter:
    VIRUSTOTAL_LIMIT = 4
    VIRUSTOTAL_WINDOW = 60

    ABUSEIPDB_LIMIT = 1000
    ABUSEIPDB_WINDOW = 86400

    GREYNOISE_LIMIT = 100
    GREYNOISE_WINDOW = 60

    def __init__(self, settings: Settings):
        self.vt_limiter = AsyncLimiter(
            max_rate=self.VIRUSTOTAL_LIMIT,
            time_period=self.VIRUSTOTAL_WINDOW,
        )
        self.abuseipdb_limiter = AsyncLimiter(
            max_rate=self.ABUSEIPDB_LIMIT,
            time_period=self.ABUSEIPDB_WINDOW,
        )
        self.greynoise_limiter = AsyncLimiter(
            max_rate=self.GREYNOISE_LIMIT,
            time_period=self.GREYNOISE_WINDOW,
        )

    async def acquire_vt(self) -> bool:
        if self.vt_limiter.has_capacity(1):
            await self.vt_limiter.acquire()
            return True
        logger.warning("VirusTotal rate limit reached")
        return False

    async def acquire_abuseipdb(self) -> bool:
        if self.abuseipdb_limiter.has_capacity(1):
            await self.abuseipdb_limiter.acquire()
            return True
        logger.warning("AbuseIPDB rate limit reached")
        return False

    async def acquire_greynoise(self) -> bool:
        if self.greynoise_limiter.has_capacity(1):
            await self.greynoise_limiter.acquire()
            return True
        logger.warning("GreyNoise rate limit reached")
        return False
