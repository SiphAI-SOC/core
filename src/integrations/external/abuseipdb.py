# TODO: httpx.AsyncClient import et
# TODO: structlog import et
# TODO: Settings'i import et


class AbuseIPDBService:
    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self, settings):
        # TODO: settings'i kaydet
        # TODO: httpx.AsyncClient oluştur (base_url, headers={"Key": ..., "Accept": "application/json"})
        pass

    async def enrich_ip(self, ip: str, max_age_days: int = 90) -> dict:
        # TODO: GET /check?ipAddress={ip}&maxAgeInDays={max_age_days}
        # TODO: response.raise_for_status()
        # TODO: data'yı çıkar (abuseConfidenceScore, totalReports, country, tags)
        # TODO: Sonucu döndür
        pass

    async def close(self):
        # TODO: client.aclose()
        pass
