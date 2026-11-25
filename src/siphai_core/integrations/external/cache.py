"""Enrichment sonuçları için Redis cache sarmalayıcısı."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

import redis.asyncio as redis
import structlog

from siphai_core.core.config.settings import Settings


def _safe_url_label(redis_url: str) -> str:
    """Redis URL'inden yalnızca host:port üretir; şifre ve path loglanmaz."""
    parts = urlparse(redis_url)
    if parts.port is not None:
        return f"{parts.hostname}:{parts.port}"
    return parts.hostname or redis_url


class RedisCache:
    """Enrichment sonuçlarını JSON olarak saklayan Redis sarmalayıcısı.

    Cache hataları enrichment akışını düşürmez; get her zaman dict | None,
    set her zaman bool döndürür. Ancak hatalar 'degraded' bayrağıyla görünür
    kılınır: connect/oku/yaz hataları degraded=True yapar, sonraki başarılı
    işlem bayrağı temizler. Sonuç dict'ine taşınarak sessiz skip önlenir.
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client: redis.Redis | None = None
        self.ttl: int = settings.redis_cache_ttl
        self.degraded: bool = False

    async def connect(self) -> None:
        try:
            client = redis.from_url(self.settings.redis_url)
        except Exception as e:
            self.degraded = True
            self.client = None
            structlog.get_logger().error("Redis connection failed", error=str(e))
            raise
        try:
            await client.ping()
        except Exception as e:
            self.degraded = True
            self.client = None
            structlog.get_logger().error("Redis connection failed", error=str(e))
            await client.aclose()
            raise
        self.client = client
        self.degraded = False
        structlog.get_logger().info("Redis connected", endpoint=_safe_url_label(self.settings.redis_url))

    async def close(self) -> None:
        if self.client is not None:
            await self.client.aclose()
            self.client = None
            structlog.get_logger().info("Redis connection closed")

    async def get(self, key: str) -> dict[str, Any] | None:
        if self.client is None:
            self.degraded = True
            return None
        try:
            raw = await self.client.get(key)
        except redis.RedisError as e:
            self.degraded = True
            structlog.get_logger().error("Cache get failed", key=key, error=str(e))
            return None
        if raw is None:
            return None
        try:
            value: dict[str, Any] = json.loads(raw)
        except json.JSONDecodeError as e:
            self.degraded = True
            structlog.get_logger().warning("Cache parse failed", key=key, error=str(e))
            return None
        self.degraded = False
        return value

    async def set(self, key: str, value: dict[str, Any]) -> bool:
        if self.client is None:
            self.degraded = True
            return False
        try:
            await self.client.setex(key, self.ttl, json.dumps(value))
            self.degraded = False
            return True
        except redis.RedisError as e:
            self.degraded = True
            structlog.get_logger().error("Cache set failed", key=key, error=str(e))
            return False

    def enrichment_key(self, ioc_type: str, ioc_value: str) -> str:
        # URL path'i case-sensitive: lowercase aynı key'e çakıştırır.
        if ioc_type == "url":
            return f"enrichment:{ioc_type}:{ioc_value}"
        return f"enrichment:{ioc_type}:{ioc_value.lower()}"
