# TODO: aiolimiter.AsyncLimiter import et
# TODO: structlog import et
# TODO: Settings'i import et


class RateLimiter:
    # TODO: VIRUSTOTAL_LIMIT = 4, VIRUSTOTAL_WINDOW = 60
    # TODO: ABUSEIPDB_LIMIT = 1000, ABUSEIPDB_WINDOW = 86400
    # TODO: GREYNOISE_LIMIT = 100, GREYNOISE_WINDOW = 60

    def __init__(self, settings):
        # TODO: Her API için AsyncLimiter oluştur
        pass

    async def acquire_vt(self) -> bool:
        # TODO: vt_limiter.has_capacity() kontrol et
        # TODO: Varsa acquire(), True döndür
        # TODO: Yoksa log yaz, False döndür
        pass

    async def acquire_abuseipdb(self) -> bool:
        # TODO: abuseipdb_limiter için aynı mantık
        pass

    async def acquire_greynoise(self) -> bool:
        # TODO: greynoise_limiter için aynı mantık
        pass
