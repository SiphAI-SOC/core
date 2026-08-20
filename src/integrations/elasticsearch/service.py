from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar

import structlog
from elasticsearch import AsyncElasticsearch
from elasticsearch.exceptions import NotFoundError

# alert_provider.py'deki ALERTS_INDEX ile aynı olmalı — circular import
# yüzünden oradan import edemiyoruz, buraya da tanımlıyoruz.
ALERTS_INDEX = ".alerts-*"

class ElasticsearchService:
    def __init__(self, settings):
        self.settings = settings 
        self.client: AsyncElasticsearch | None = None

    async def connect(self) -> None:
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

    async def _resolve_concrete_index(self, alert_id: str) -> str | None:
        """get()/update() gibi tekli-doküman API'leri wildcard index kabul etmediği
        için, bir alert'in GERÇEKTE hangi concrete index'te olduğunu search+ids
        query ile bulur. Bulunamazsa None döner."""
        assert self.client is not None
        try:
            response = await self.client.search(
                index=ALERTS_INDEX,
                query={"ids": {"values": [alert_id]}},
                size=1,
            )
        except Exception as e:
            structlog.get_logger().error("resolve_concrete_index_failed", alert_id=alert_id, error=str(e))
            return None
        hits = response["hits"]["hits"]
        if not hits:
            return None
        return hits[0]["_index"]

    async def get_alert_fields(self, alert_id: str) -> dict[str, Any] | None:
        """Bir alert'in önemli field'larını structured bir dict olarak döndürür."""
        assert self.client is not None
        try:
            response = await self.client.search(
                index=ALERTS_INDEX,
                query={"ids": {"values": [alert_id]}},
                size=1,
            )
        except Exception as e:
            structlog.get_logger().error("get_alert_fields_failed", alert_id=alert_id, error=str(e))
            return None

        hits = response.get("hits", {}).get("hits", [])
        if not hits:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return None

        hit = hits[0]
        source: dict[str, Any] = hit.get("_source", {})

        # Kibana alert verilerini güvenli bir şekilde alıyoruz
        kibana_alert = source.get("kibana", {}).get("alert", {})

        return {
            "id": hit.get("_id"),
            "timestamp": source.get("@timestamp"),
            "severity": kibana_alert.get("severity"),
            "rule_name": kibana_alert.get("rule", {}).get("name"),
            "source_ip": source.get("source", {}).get("ip"),
            "destination_ip": source.get("destination", {}).get("ip"),
            "host_name": source.get("host", {}).get("name"),
            "message": kibana_alert.get("reason"),
            "status": kibana_alert.get("workflow_status"),
            "tags": kibana_alert.get("workflow_tags", []),
        }

    VALID_STATUSES: ClassVar[set[str]] = {"new", "in_progress", "resolved", "false_positive"}

    async def update_alert_status(
        self,
        alert_id: str,
        new_status: str,
        comment: str | None = None,
    ) -> bool:
        """Alert'in durumunu (new/in_progress/resolved/false_positive) günceller."""
        assert self.client is not None

        if new_status not in self.VALID_STATUSES:
            structlog.get_logger().error(
                "invalid_alert_status",
                new_status=new_status,
                allowed=sorted(self.VALID_STATUSES),
            )
            return False

        concrete_index = await self._resolve_concrete_index(alert_id)
        if concrete_index is None:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False

        doc: dict[str, Any] = {
            "kibana.alert.workflow_status": new_status,
            "kibana.alert.workflow_status_update_timestamp": datetime.now(UTC).isoformat(),
        }
        if comment:
            doc["kibana.alert.comment"] = comment

        try:
            await self.client.update(
                index=concrete_index,
                id=alert_id,
                doc=doc,
                refresh="wait_for",
            )
        except NotFoundError:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False
        except Exception as e:
            structlog.get_logger().error("update_alert_status_failed", alert_id=alert_id, error=str(e))
            return False

        structlog.get_logger().info("alert_status_updated", alert_id=alert_id, new_status=new_status)
        return True

    async def add_alert_tags(self, alert_id: str, tags: list[str]) -> bool:
        """Alert'e, duplicate kontrolü yaparak yeni tag(ler) ekler."""
        assert self.client is not None

        if not tags:
            structlog.get_logger().info("add_alert_tags_noop", alert_id=alert_id, reason="empty_tags")
            return True

        concrete_index = await self._resolve_concrete_index(alert_id)
        if concrete_index is None:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False

        script = {
            "source": (
                "if (ctx._source.kibana == null) { ctx._source.kibana = [:]; } "
                "if (ctx._source.kibana.alert == null) { ctx._source.kibana.alert = [:]; } "
                "if (ctx._source.kibana.alert.workflow_tags == null) { ctx._source.kibana.alert.workflow_tags = []; } "
                "for (tag in params.tags) { "
                "  if (!ctx._source.kibana.alert.workflow_tags.contains(tag)) { "
                "    ctx._source.kibana.alert.workflow_tags.add(tag); "
                "  } "
                "} "
            ),
            "lang": "painless",
            "params": {"tags": tags},
        }

        try:
            await self.client.update(
                index=concrete_index,
                id=alert_id,
                script=script,
                refresh="wait_for",
            )
        except NotFoundError:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False
        except Exception as e:
            structlog.get_logger().error("add_alert_tags_failed", alert_id=alert_id, error=str(e))
            return False

        structlog.get_logger().info("alert_tags_added", alert_id=alert_id, tags=tags)
        return True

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
