import httpx
import structlog
from src.core.config.settings import Settings

logger = structlog.get_logger()


class GreyNoiseService:
    BASE_URL = "https://api.greynoise.io"

    def __init__(self, settings: Settings):
        self.settings = settings
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers={"key": settings.greynoise_api_key},
            timeout=30.0,
        )

    async def enrich_ip(self, ip: str) -> dict:
        response = await self.client.get(f"/v3/community/{ip}")
        response.raise_for_status()
        data = response.json()

        return {
            "source": "greynoise",
            "ip": data.get("ip"),
            "classification": data.get("classification", "unknown"),
            "noise": data.get("noise", False),
            "riot": data.get("riot", False),
            "link": data.get("link"),
            "name": data.get("name"),
            "last_seen": data.get("last_seen"),
            "first_seen": data.get("first_seen"),
            "tags": data.get("tags", []),
            "category": data.get("category"),
            "operating_system": data.get("operating_system"),
            "organization": data.get("organization"),
            "asn": data.get("asn"),
        }

    async def close(self):
        await self.client.aclose()
