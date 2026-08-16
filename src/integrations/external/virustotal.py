# TODO: httpx.AsyncClient import et
# TODO: structlog import et
# TODO: Settings'i import et


class VirusTotalService:
    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, settings):
        # TODO: settings'i kaydet
        # TODO: httpx.AsyncClient oluştur (base_url, headers={"x-apikey": ...}, timeout=30)
        pass

    async def enrich_ip(self, ip: str) -> dict:
        # TODO: GET /ip_addresses/{ip}
        # TODO: response.raise_for_status()
        # TODO: attributes'ı çıkar (reputation, last_analysis_stats, country, tags)
        # TODO: Sonucu döndür
        pass

    async def enrich_domain(self, domain: str) -> dict:
        # TODO: GET /domains/{domain}
        # TODO: attributes'ı çıkar (reputation, categories, registrar, creation_date)
        # TODO: Sonucu döndür
        pass

    async def enrich_hash(self, file_hash: str) -> dict:
        # TODO: GET /files/{file_hash}
        # TODO: attributes'ı çıkar (reputation, type_description, size, hashes, dates)
        # TODO: Sonucu döndür
        pass

    async def enrich_url(self, url: str) -> dict:
        # TODO: URL'i base64 encode et, GET /urls/{url_id}
        # TODO: attributes'ı çıkar (last_analysis_stats, threat_names)
        # TODO: Sonucu döndür
        pass

    async def close(self):
        # TODO: client.aclose()
        pass
