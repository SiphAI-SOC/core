from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import structlog

from siphai_core.core.models.schemas import normalize_alert_status
from siphai_core.integrations.elasticsearch.logs import parse_time_range
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

# Kibana'nın rule tipi bağımsız (security, observability threshold, vb.) tüm
# alert'leri yazdığı sistem index deseni. Başındaki nokta önemli, "alerts-*" değil.
ALERTS_INDEX = ".alerts-*"
SUPPRESSIONS_INDEX = "siphai-alert-suppressions"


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

    @abstractmethod
    async def get_alert_statistics(self, time_range: str = "24h") -> dict[str, Any]:
        """Return aggregated alert statistics for the given time range."""
        ...

    @abstractmethod
    async def bulk_update_alert_status(
        self,
        alert_ids: list[str],
        status: str,
        comment: str | None = None,
    ) -> dict[str, Any]:
        """Update status for multiple alerts, tracking succeeded and failed IDs."""
        ...

    @abstractmethod
    async def suppress_alert(
        self,
        alert_id_or_rule: str,
        duration_minutes: int,
        reason: str,
        author: str,
    ) -> dict[str, Any]:
        """Record a timed suppression document without modifying detection rules."""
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

    async def get_alert_statistics(self, time_range: str = "24h") -> dict[str, Any]:
        if self.es.client is None:
            return {"source": "alert_statistics", "error": "Elasticsearch client is not connected"}

        parsed_range = parse_time_range(time_range)
        query: dict[str, Any] = (
            {"range": {"@timestamp": parsed_range}} if parsed_range is not None else {"match_all": {}}
        )
        aggs: dict[str, Any] = {
            "by_rule": {"terms": {"field": "kibana.alert.rule.name", "size": 50}},
            "by_severity": {"terms": {"field": "kibana.alert.severity", "size": 10}},
            "top_source_ips": {"terms": {"field": "source.ip", "size": 20}},
            "repeated_hosts": {"terms": {"field": "host.name", "size": 20, "min_doc_count": 2}},
            "repeated_users": {"terms": {"field": "user.name", "size": 20, "min_doc_count": 2}},
        }

        try:
            response = await self.es.client.search(
                index=ALERTS_INDEX,
                query=query,
                size=0,
                aggs=aggs,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("get_alert_statistics_failed", time_range=time_range, error=str(e))
            return {"source": "alert_statistics", "error": str(e)}

        resp_dict = dict(response)
        raw_total = resp_dict.get("hits", {}).get("total", 0)
        total = int(raw_total.get("value", 0)) if isinstance(raw_total, dict) else int(raw_total)
        agg_results = resp_dict.get("aggregations", {})

        def _buckets(name: str) -> list[dict[str, Any]]:
            return [
                {"key": b.get("key"), "doc_count": b.get("doc_count", 0)}
                for b in agg_results.get(name, {}).get("buckets", [])
            ]

        return {
            "time_range": time_range,
            "total": total,
            "by_rule": _buckets("by_rule"),
            "by_severity": _buckets("by_severity"),
            "top_source_ips": _buckets("top_source_ips"),
            "repeated_hosts": _buckets("repeated_hosts"),
            "repeated_users": _buckets("repeated_users"),
        }

    async def bulk_update_alert_status(
        self,
        alert_ids: list[str],
        status: str,
        comment: str | None = None,
    ) -> dict[str, Any]:
        canonical_status = normalize_alert_status(status)
        if canonical_status is None:
            return {
                "source": "bulk_update_alert_status",
                "error": f"Invalid alert status: {status}",
                "updated": [],
                "failed": list(alert_ids),
            }

        updated: list[str] = []
        failed: list[str] = []
        for alert_id in alert_ids:
            try:
                ok = await self.update_alert_status(alert_id, canonical_status, comment)
            except Exception as e:  # noqa: BLE001
                structlog.get_logger().error(
                    "bulk_update_alert_status_item_failed",
                    alert_id=alert_id,
                    status=canonical_status,
                    error=str(e),
                )
                ok = False
            if ok:
                updated.append(alert_id)
            else:
                failed.append(alert_id)

        return {
            "status": canonical_status,
            "updated": updated,
            "failed": failed,
            "total": len(alert_ids),
        }

    async def suppress_alert(
        self,
        alert_id_or_rule: str,
        duration_minutes: int,
        reason: str,
        author: str,
    ) -> dict[str, Any]:
        if duration_minutes <= 0:
            return {"source": "suppress_alert", "error": "duration_minutes must be positive"}

        if self.es.client is None:
            return {"source": "suppress_alert", "error": "Elasticsearch client is not connected"}

        now = datetime.now(UTC)
        expires_at = (now + timedelta(minutes=duration_minutes)).isoformat()
        suppression_id = str(uuid4())
        doc: dict[str, Any] = {
            "created_at": now.isoformat(),
            "expires_at": expires_at,
            "duration_minutes": duration_minutes,
            "target": alert_id_or_rule,
            "reason": reason,
            "author": author,
            "status": "active",
        }

        try:
            client = self.es.case_client
            await client.index(
                index=SUPPRESSIONS_INDEX,
                id=suppression_id,
                document=doc,
                refresh="wait_for",
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error(
                "suppress_alert_index_failed",
                target=alert_id_or_rule,
                error=str(e),
            )
            return {"source": "suppress_alert", "error": str(e)}

        tagged_alert = False
        try:
            matched_alert = await self.get_alert_by_id(alert_id_or_rule)
            if matched_alert is not None:
                tagged_alert = await self.add_alert_tags(
                    alert_id_or_rule,
                    [f"suppressed:until:{expires_at}"],
                )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().warning(
                "suppress_alert_tag_failed",
                target=alert_id_or_rule,
                error=str(e),
            )

        return {
            "suppression_id": suppression_id,
            **doc,
            "tagged_alert": tagged_alert,
        }
