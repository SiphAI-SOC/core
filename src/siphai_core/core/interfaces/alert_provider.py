from abc import ABC, abstractmethod
from typing import Any

from siphai_core.core.models.schemas import normalize_alert_status
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

# Kibana'nın rule tipi bağımsız (security, observability threshold, vb.) tüm
# alert'leri yazdığı sistem index deseni. Başındaki nokta önemli, "alerts-*" değil.
ALERTS_INDEX = ".alerts-*"


class AlertProvider(ABC):
    """Alert sorgulama sözleşmesi. Farklı kaynaklar (Elastic, mock, vb.) bunu implemente eder."""

    @abstractmethod
    async def search_alerts(
        self,
        kql_query: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        time_range_start: str | None = None,
        time_range_end: str | None = None,
        assignee: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Filtrelere göre alert listesi + toplam sayı + sayfa bilgisi döner."""
        ...

    @abstractmethod
    async def get_alert_by_id(self, alert_id: str) -> dict[str, Any] | None:
        """Tek bir alert document'ını id ile getirir, yoksa None döner."""
        ...

    @abstractmethod
    async def get_alert_fields(self, alert_id: str) -> dict[str, Any] | None:
        """Alert'in önemli field'larını yapılandırılmış dict olarak döndürür."""
        ...

    @abstractmethod
    async def update_alert_status(
        self, alert_id: str, status: str, comment: str | None = None
    ) -> bool:
        """Alert durumunu günceller (new/in_progress/resolved/false_positive)."""
        ...

    @abstractmethod
    async def add_alert_tags(self, alert_id: str, tags: list[str]) -> bool:
        """Alert'e duplicate kontrolü yaparak tag(ler) ekler."""
        ...


class ElasticsearchAlertProvider(AlertProvider):
    """AlertProvider'ın Elasticsearch implementasyonu. Bağlı bir ElasticsearchService kullanır."""

    def __init__(self, es_service: ElasticsearchService):
        self.es = es_service

    def _build_query(
        self,
        kql_query: str | None,
        severity: str | None,
        status: str | None,
        time_range_start: str | None,
        time_range_end: str | None,
        assignee: str | None = None,
    ) -> dict[str, Any]:
        """Filtrelerden Elasticsearch bool query'si kurar."""
        filters: list[dict[str, Any]] = []

        # zaman aralığı varsa @timestamp üzerinden range filtresi ekle
        if time_range_start or time_range_end:
            time_range: dict[str, Any] = {}
            if time_range_start:
                time_range["gte"] = time_range_start
            if time_range_end:
                time_range["lte"] = time_range_end
            filters.append({"range": {"@timestamp": time_range}})

        # severity/status verildiyse exact-match term filtresi ekle
        if severity:
            filters.append({"term": {"kibana.alert.severity": severity}})
        if status:
            normalized = normalize_alert_status(status)
            if normalized and normalized != status:
                filters.append({"terms": {"kibana.alert.workflow_status": [status, normalized]}})
            else:
                filters.append({"term": {"kibana.alert.workflow_status": normalized or status}})
        if assignee:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"kibana.alert.workflow_assignee_ids": assignee}},
                            {"term": {"kibana.alert.workflow_tags": f"assignee:{assignee}"}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )

        # hiç filtre yoksa tüm dokümanları kapsayan match_all kullan
        query: dict[str, Any] = {"bool": {"filter": filters}} if filters else {"match_all": {}}

        # serbest metin KQL varsa query_string ile must clause olarak ekle
        if kql_query:
            query = {
                "bool": {
                    "filter": filters,
                    "must": [{"query_string": {"query": kql_query}}],
                }
            }

        return query

    async def search_alerts(
        self,
        kql_query: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        time_range_start: str | None = None,
        time_range_end: str | None = None,
        assignee: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        query = self._build_query(
            kql_query,
            severity,
            status,
            time_range_start,
            time_range_end,
            assignee=assignee,
        )

        assert self.es.client is not None
        response = await self.es.client.search(
            index=ALERTS_INDEX,
            query=query,
            sort=[{"@timestamp": {"order": "desc"}}],
            from_=(page - 1) * page_size,
            size=page_size,
        )

        # her hit'in _id'sini _source ile birleştirip düz bir alert dict'ine çevir
        alerts = [{"_id": hit["_id"], **hit["_source"]} for hit in response["hits"]["hits"]]
        total = response["hits"]["total"]["value"]

        return {"alerts": alerts, "total": total, "page": page, "page_size": page_size}

    async def get_alert_by_id(self, alert_id: str) -> dict[str, Any] | None:
        # index="alerts-*" wildcard olduğu için client.get() kullanılamıyor
        # (get API wildcard desteklemiyor), bu yüzden ids query ile search() kullanılıyor
        assert self.es.client is not None
        response = await self.es.client.search(
            index=ALERTS_INDEX,
            query={"ids": {"values": [alert_id]}},
            size=1,
        )

        hits = response["hits"]["hits"]
        if not hits:
            return None

        hit = hits[0]
        return {"_id": hit["_id"], **hit["_source"]}

    async def get_alert_fields(self, alert_id: str) -> dict[str, Any] | None:
        return await self.es.get_alert_fields(alert_id)

    async def update_alert_status(
        self, alert_id: str, status: str, comment: str | None = None
    ) -> bool:
        return await self.es.update_alert_status(alert_id, status, comment)

    async def add_alert_tags(self, alert_id: str, tags: list[str]) -> bool:
        return await self.es.add_alert_tags(alert_id, tags)
