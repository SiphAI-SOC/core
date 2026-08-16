# TODO: redis.asyncio import et
# TODO: json import et
# TODO: structlog import et
# TODO: Settings'i import et


class RedisCache:
    def __init__(self, settings):
        # TODO: settings'i kaydet
        # TODO: client'ı None, ttl'yi ayarla
        pass

    async def connect(self) -> None:
        # TODO: redis.from_url() ile client oluştur
        # TODO: await client.ping() ile test et
        # TODO: Log yaz
        pass

    async def close(self) -> None:
        # TODO: client varsa kapat
        pass

    async def get(self, key: str) -> dict | None:
        # TODO: await client.get(key)
        # TODO: json.loads() ile parse et
        # TODO: Hata alırsan None döndür
        pass

    async def set(self, key: str, value: dict) -> bool:
        # TODO: await client.setex(key, ttl, json.dumps(value))
        # TODO: Başarılıysa True, hata alırsan False döndür
        pass

    def enrichment_key(self, ioc_type: str, ioc_value: str) -> str:
        # TODO: f"enrichment:{ioc_type}:{ioc_value.lower()}" döndür
        pass
