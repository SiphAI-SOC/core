import httpx
import structlog
from src.core.config.settings import Settings

logger = structlog.get_logger()


class AbuseIPDBService:
    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self, settings: Settings):
        self.settings = settings
        self.client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            headers={
                "Key": settings.abuseipdb_api_key,
                "Accept": "application/json",
            },
            timeout=30.0,
        )

    async def enrich_ip(self, ip: str, max_age_days: int = 90) -> dict:
        response = await self.client.get(
            "/check",
            params={"ipAddress": ip, "maxAgeInDays": max_age_days},
        )
        response.raise_for_status()
        data = response.json().get("data", {})

        return {
            "source": "abuseipdb",
            "ip": data.get("ipAddress"),
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "num_distinct_users": data.get("numDistinctUsers", 0),
            "last_reported_at": data.get("lastReportedAt"),
            "is_whitelisted": data.get("isWhitelisted", False),
            "country_code": data.get("countryCode"),
            "usage_type": data.get("usageType"),
            "domain": data.get("domain"),
            "hostnames": data.get("hostnames", []),
            "recent_reports": [
                {
                    "reported_at": r.get("reportedAt"),
                    "category": r.get("category"),
                    "comment": r.get("comment"),
                }
                for r in data.get("reports", [])[:5]
            ],
        }

    async def close(self):
        await self.client.aclose()
