from elasticsearch import AsyncElasticsearch
from elasticsearch.exceptions import ConnectionError, AuthenticationException
import structlog
from src.core.config.settings import Settings

class ElasticsearchService:
    def __init__(self, settings):
        self.settings = settings 
        self.client: AsyncElasticsearch | None = None

    async def connect(self) -> None:
        self.client = AsyncElasticsearch(
            hosts=[self.settings.elasticsearch_host],
            basic_auth=(self.settings.elasticsearch_username, self.settings.elasticsearch_password),
            ca_certs=self.settings.elasticsearch_ca_certs or None,
            verify_certs=self.settings.elasticsearch_ca_certs is not None
        )
    
        # api_key verilmişse onu kullan, yoksa basic_auth'a düş
        auth_kwargs = (
            {"api_key": self.settings.elasticsearch_api_key}
            if self.settings.elasticsearch_api_key
            else {"basic_auth": (self.settings.elasticsearch_username, self.settings.elasticsearch_password)}
        )

        # boş string de .env'den "verilmiş" gibi gelebilir, None'a normalize et
        ca_certs = self.settings.elasticsearch_ca_certs or None

        self.client = AsyncElasticsearch(
            hosts=[self.settings.elasticsearch_host],
            ca_certs=ca_certs,
            verify_certs=ca_certs is not None,
            **auth_kwargs,
        )

        try:
            info = await self.client.info()
            structlog.get_logger().info("Elasticsearch connected", version=info["version"]["number"])
        except Exception as e:
            structlog.get_logger().error("Elasticsearch connection failed", error=str(e))
            raise

    async def close(self) -> None:
        if self.client:
            await self.client.close()
            structlog.get_logger().info("Elasticsearch connection closed")
            self.client = None

    async def health_check(self) -> dict:
        if not self.client:
            return {"status": "disconnected"}
        
        try:
            health = await self.client.cluster.health()
            return {
                "status": health["status"],
                "number_of_nodes": health["number_of_nodes"],
                "active_shards": health["active_shards"]
            }
        except Exception as e:
            return {"status": "error", "error": str(e)}

    # search_alerts() ve get_alert_by_id(): src/core/interfaces/alert_provider.py
    # içindeki ElasticsearchAlertProvider'da implemente edildi.

    async def get_alert_fields(self, alert_id: str) -> dict | None:
        # TODO: get_alert_by_id() ile alert'i al
        # TODO: Nested field'lara eriş (source.ip, destination.ip, rule.name, vb.)
        # TODO: İlgili field'ları dict olarak döndür
        pass

    async def update_alert_status(
        self, alert_id: str, new_status: str, comment: str | None = None
    ) -> bool:
        # TODO: await client.update() ile doc gönder
        # TODO: alert.status ve alert.updated_at güncelle
        # TODO: comment varsa ekle
        # TODO: Başarılıysa True, başarısızsa False döndür
        pass

    async def add_alert_tags(self, alert_id: str, tags: list[str]) -> bool:
        # TODO: await client.update() ile script kullan
        # TODO: Painless script ile alert.tags array'ine ekle
        # TODO: Duplicate check: if (!ctx._source.alert.tags.contains(tag))
        # TODO: params ile tags array'ini gönder
        # TODO: Başarılıysa True, başarısızsa False döndür
        pass

    async def create_case(
        self,
        title: str,
        description: str,
        severity: str,
        alert_ids: list[str],
        status: str = "open",
    ) -> str | None:
        # TODO: case_doc oluştur (title, description, severity, status, related_alerts, timestamps)
        # TODO: await client.index(index="cases", document=case_doc)
        # TODO: Her alert için case_id bağla
        # TODO: case_id döndür, hata alırsan None döndür
        pass

    async def add_alerts_to_case(
        self, alert_ids: list[str], case_id: str
    ) -> bool:
        # TODO: Her alert için await client.update() ile alert.case_id güncelle
        # TODO: Başarılıysa True, başarısızsa False döndür
        pass

    async def add_case_note(
        self, case_id: str, author: str, content: str
    ) -> bool:
        # TODO: await client.update() ile script kullan
        # TODO: case.notes array'ine not ekle (author, content, created_at)
        # TODO: case.updated_at güncelle
        # TODO: Başarılıysa True, başarısızsa False döndür
        pass

    async def get_case(self, case_id: str) -> dict | None:
        # TODO: await client.get(index="cases", id=case_id)
        # TODO: _source + _id birleştir, döndür
        # TODO: Hata alırsan None döndür
        pass
