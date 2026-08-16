# TODO: httpx.AsyncClient import et
# TODO: structlog import et
# TODO: Settings'i import et


class GreyNoiseService:
    BASE_URL = "https://api.greynoise.io"

    def __init__(self, settings):
        # TODO: settings'i kaydet
        # TODO: httpx.AsyncClient oluştur (base_url, headers={"key": ...})
        pass

    async def enrich_ip(self, ip: str) -> dict:
        # TODO: GET /v3/community/{ip}
        # TODO: response.raise_for_status()
        # TODO: data'yı çıkar (classification, noise, riot, tags, organization)
        # TODO: Sonucu döndür
        pass

    async def close(self):
        # TODO: client.aclose()
        pass
