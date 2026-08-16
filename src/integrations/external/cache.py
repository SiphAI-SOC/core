import redis.asyncio as redis
import json
import structlog
from src.core.config.settings import Settings

logger = structlog.get_logger()


class RedisCache:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.client: redis.Redis | None = None
        self.ttl = settings.redis_cache_ttl

    async def connect(self) -> None:
        self.client = redis.from_url(
            self.settings.redis_url,
            decode_responses=True,
        )
        await self.client.ping()
        logger.info("Redis connected")

    async def close(self) -> None:
        if self.client:
            await self.client.aclose()

    async def get(self, key: str) -> dict | None:
        if not self.client:
            return None
        try:
            data = await self.client.get(key)
            if data:
                return json.loads(data)
            return None
        except Exception as e:
            logger.error("Redis get failed", key=key, error=str(e))
            return None

    async def set(self, key: str, value: dict) -> bool:
        if not self.client:
            return False
        try:
            await self.client.setex(
                key,
                self.ttl,
                json.dumps(value),
            )
            return True
        except Exception as e:
            logger.error("Redis set failed", key=key, error=str(e))
            return False

    def enrichment_key(self, ioc_type: str, ioc_value: str) -> str:
        return f"enrichment:{ioc_type}:{ioc_value.lower()}"
