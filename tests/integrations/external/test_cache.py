"""RedisCache birim testleri: key üretimi, connect hataları, URL gizleme (Redis'siz)."""

from unittest.mock import AsyncMock, patch

import pytest
import redis.asyncio as redis

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.external.cache import RedisCache, _safe_url_label


def test_enrichment_key_lowercases_except_url(settings: Settings):
    """URL dışındaki tipler lowercase, URL path'i case-sensitive kalır (bulgu 3)."""
    cache = RedisCache(settings)
    assert cache.enrichment_key("ip", "8.8.8.8") == "enrichment:ip:8.8.8.8"
    assert cache.enrichment_key("ip", "2001:0DB8::1") == "enrichment:ip:2001:0db8::1"
    assert cache.enrichment_key("hash", "ABCDEF" * 6 + "A" * 28) == f"enrichment:hash:{'abcdef' * 6 + 'a' * 28}"
    assert cache.enrichment_key("domain", "Evil.COM") == "enrichment:domain:evil.com"
    # URL: büyük/küçük harf farklı path demektir, aynı key'e çakışmamalı.
    assert cache.enrichment_key("url", "http://x.com/AbC") == "enrichment:url:http://x.com/AbC"
    assert cache.enrichment_key("url", "http://x.com/abc") == "enrichment:url:http://x.com/abc"
    assert cache.enrichment_key("url", "http://x.com/AbC") != cache.enrichment_key("url", "http://x.com/abc")


def test_safe_url_label_redacts_credentials(settings: Settings):
    assert _safe_url_label("redis://:s3cret@cache.internal:6380/0") == "cache.internal:6380"
    assert _safe_url_label("redis://localhost") == "localhost"


async def test_connect_marks_degraded_on_invalid_url(settings: Settings):
    cache = RedisCache(settings)
    with (
        patch("siphai_core.integrations.external.cache.redis.from_url", side_effect=ValueError("bad url")),
        pytest.raises(ValueError),
    ):
        await cache.connect()
    assert cache.degraded is True
    assert cache.client is None


async def test_connect_closes_client_on_ping_failure(settings: Settings):
    cache = RedisCache(settings)
    fake_client = AsyncMock()
    fake_client.ping.side_effect = redis.RedisError("down")
    with (
        patch("siphai_core.integrations.external.cache.redis.from_url", return_value=fake_client),
        pytest.raises(redis.RedisError),
    ):
        await cache.connect()
    fake_client.aclose.assert_awaited_once()
    assert cache.degraded is True
