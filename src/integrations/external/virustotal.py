import httpx
import structlog
from src.core.config.settings import Settings

logger = structlog.get_logger()


class VirusTotalService:
    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, settings: Settings):
        self.settings = settings
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers={"x-apikey": settings.virustotal_api_key},
            timeout=30.0,
        )

    async def enrich_ip(self, ip: str) -> dict:
        response = await self.client.get(f"/ip_addresses/{ip}")
        response.raise_for_status()
        data = response.json()
        attrs = data.get("data", {}).get("attributes", {})

        return {
            "source": "virustotal",
            "reputation": attrs.get("reputation"),
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "country": attrs.get("country"),
            "as_owner": attrs.get("as_owner"),
            "tags": attrs.get("tags", []),
            "total_malicious": sum(
                1 for v in attrs.get("last_analysis_stats", {}).values()
                if v > 0 and isinstance(v, int)
            ),
        }

    async def enrich_domain(self, domain: str) -> dict:
        response = await self.client.get(f"/domains/{domain}")
        response.raise_for_status()
        data = response.json()
        attrs = data.get("data", {}).get("attributes", {})

        return {
            "source": "virustotal",
            "reputation": attrs.get("reputation"),
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "categories": attrs.get("categories", {}),
            "registrar": attrs.get("registrar"),
            "creation_date": attrs.get("creation_date"),
        }

    async def enrich_hash(self, file_hash: str) -> dict:
        response = await self.client.get(f"/files/{file_hash}")
        response.raise_for_status()
        data = response.json()
        attrs = data.get("data", {}).get("attributes", {})

        return {
            "source": "virustotal",
            "reputation": attrs.get("reputation"),
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "type_description": attrs.get("type_description"),
            "size": attrs.get("size"),
            "md5": attrs.get("md5"),
            "sha1": attrs.get("sha1"),
            "sha256": attrs.get("sha256"),
            "first_seen": attrs.get("first_submission_date"),
            "last_seen": attrs.get("last_analysis_date"),
        }

    async def enrich_url(self, url: str) -> dict:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        response = await self.client.get(f"/urls/{url_id}")
        response.raise_for_status()
        data = response.json()
        attrs = data.get("data", {}).get("attributes", {})

        return {
            "source": "virustotal",
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "times_submitted": attrs.get("times_submitted"),
            "last_submission_date": attrs.get("last_submission_date"),
            "threat_names": attrs.get("threat_names", []),
        }

    async def close(self):
        await self.client.aclose()
