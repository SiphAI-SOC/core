from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar

import structlog
from elasticsearch import AsyncElasticsearch
from elasticsearch.exceptions import ConflictError, NotFoundError

from siphai_core.core.config.settings import Settings
from siphai_core.core.models.schemas import AlertWorkflowStatus, normalize_alert_status

# alert_provider.py'deki ALERTS_INDEX ile aynı olmalı — circular import
# yüzünden oradan import edemiyoruz, buraya da tanımlıyoruz.
ALERTS_INDEX = ".alerts-*"

# .alerts-* dökümanlarında workflow_tags, flat dotted key'dir (nested değil).
TAGS_FIELD = "kibana.alert.workflow_tags"
# ConflictError (409) durumunda yeniden okumak için yapılan azami deneme sayısı.
MAX_TAG_UPDATE_RETRIES = 3


class ElasticsearchService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.client: AsyncElasticsearch | None = None
        self._case_client: AsyncElasticsearch | None = None
        self._case_client_fallback_warned: bool = False

    def _build_client(
        self,
        api_key: str | None = None,
        basic_auth: tuple[str, str] | None = None,
    ) -> AsyncElasticsearch:
        # Explicit basic_auth wins; otherwise api_key if provided;
        # otherwise fall back to the settings' own credentials.
        auth_kwargs: dict[str, Any]
        if basic_auth is not None:
            auth_kwargs = {"basic_auth": basic_auth}
        elif api_key:
            auth_kwargs = {"api_key": api_key}
        elif self.settings.elasticsearch_api_key:
            auth_kwargs = {"api_key": self.settings.elasticsearch_api_key}
        else:
            auth_kwargs = {"basic_auth": (self.settings.elasticsearch_username, self.settings.elasticsearch_password)}

        # An empty string may come from .env as if it were provided; normalize it to None.
        ca_certs = self.settings.elasticsearch_ca_certs or None
        tls_kwargs: dict[str, Any] = {"ca_certs": ca_certs} if ca_certs is not None else {}

        return AsyncElasticsearch(
            hosts=[self.settings.elasticsearch_host],
            verify_certs=ca_certs is not None,
            **tls_kwargs,
            **auth_kwargs,
        )

    async def connect(self) -> None:
        self.client = self._build_client()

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
        if self._case_client is not None:
            await self._case_client.close()
            self._case_client = None

    async def health_check(self) -> dict[str, Any]:
        if not self.client:
            return {"status": "disconnected"}

        try:
            health = await self.client.cluster.health()
            return {
                "status": health["status"],
                "number_of_nodes": health["number_of_nodes"],
                "active_shards": health["active_shards"],
            }
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "error": str(e)}

    async def get_system_health(self) -> dict[str, Any]:
        """Return read-only cluster health, version, and .alerts-* index statistics."""
        health = await self.health_check()
        timestamp = datetime.now(UTC).isoformat()

        version: str | None = None
        alerts_index_docs = 0
        alerts_index_size_bytes = 0
        alerts_last_1h = 0

        if self.client is not None:
            try:
                info = await self.client.info()
                version = info.get("version", {}).get("number")
            except Exception as e:  # noqa: BLE001
                structlog.get_logger().warning("get_system_health_info_failed", error=str(e))

            try:
                stats = await self.client.indices.stats(index=ALERTS_INDEX, metric="docs,store")
                totals = dict(stats).get("_all", {}).get("total", {})
                alerts_index_docs = int(totals.get("docs", {}).get("count", 0))
                alerts_index_size_bytes = int(totals.get("store", {}).get("size_in_bytes", 0))
            except Exception as e:  # noqa: BLE001
                structlog.get_logger().warning("get_system_health_stats_failed", error=str(e))

            try:
                count_resp = await self.client.count(
                    index=ALERTS_INDEX,
                    query={"range": {"@timestamp": {"gte": "now-1h"}}},
                )
                alerts_last_1h = int(dict(count_resp).get("count", 0))
            except Exception as e:  # noqa: BLE001
                structlog.get_logger().warning("get_system_health_count_failed", error=str(e))

        result: dict[str, Any] = {
            "status": health.get("status", "unknown"),
            "version": version,
            "number_of_nodes": health.get("number_of_nodes", 0),
            "active_shards": health.get("active_shards", 0),
            "alerts_index_docs": alerts_index_docs,
            "alerts_index_size_bytes": alerts_index_size_bytes,
            "alerts_last_1h": alerts_last_1h,
            "timestamp": timestamp,
        }
        if "error" in health:
            result["error"] = health["error"]
        return result

    @property
    def case_client(self) -> AsyncElasticsearch:
        """Case işlemleri için ayrı client (restricted index yazımı).

        ELASTICSEARCH_CASE_USERNAME/PASSWORD tanımlıysa onları kullanır;
        değilse ana client'a döner (case yazımı büyük olasılıkla 403 alır)."""
        case_user = self.settings.elasticsearch_case_username
        case_pass = self.settings.elasticsearch_case_password
        if case_user and case_pass:
            if self._case_client is None:
                self._case_client = self._build_client(basic_auth=(case_user, case_pass))
            return self._case_client
        if not self._case_client_fallback_warned:
            structlog.get_logger().warning(
                "case_client_fallback_to_main_client",
                hint="ELASTICSEARCH_CASE_USERNAME/PASSWORD not set; case writes may fail with 403",
            )
            self._case_client_fallback_warned = True
        return self.client  # type: ignore[return-value]  # may be None before connect(); callers/tests expect fallback identity

    # search_alerts() ve get_alert_by_id(): siphai_core/core/interfaces/alert_provider.py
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
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("resolve_concrete_index_failed", alert_id=alert_id, error=str(e))
            return None
        hits = response["hits"]["hits"]
        if not hits:
            return None
        return str(hits[0]["_index"])

    async def get_alert_fields(self, alert_id: str) -> dict[str, Any] | None:
        """Bir alert'in ham ES _source verisini döndürür (mapping schemas.py tarafında yapılır)."""
        assert self.client is not None
        try:
            response = await self.client.search(
                index=ALERTS_INDEX,
                query={"ids": {"values": [alert_id]}},
                size=1,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("get_alert_fields_failed", alert_id=alert_id, error=str(e))
            return None

        hits = response.get("hits", {}).get("hits", [])
        if not hits:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return None

        hit = hits[0]
        source: dict[str, Any] = hit.get("_source", {})

        # _id bilgisini koruyoruz (schema isterse kullanır)
        source.setdefault("_id", hit.get("_id"))

        return source

    VALID_STATUSES: ClassVar[set[str]] = {s.value for s in AlertWorkflowStatus}

    async def update_alert_status(
        self,
        alert_id: str,
        new_status: str,
        comment: str | None = None,
    ) -> bool:
        """Alert'in durumunu canonical Kibana status'üne günceller (legacy alias desteklenir)."""
        assert self.client is not None

        canonical_status = normalize_alert_status(new_status)
        if canonical_status is None:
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
            "kibana.alert.workflow_status": canonical_status,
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
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("update_alert_status_failed", alert_id=alert_id, error=str(e))
            return False

        structlog.get_logger().info("alert_status_updated", alert_id=alert_id, new_status=canonical_status)
        return True

    async def add_alert_tags(
        self,
        alert_id: str,
        tags: list[str],
        _max_retries: int | None = None,
    ) -> bool:
        """Alert'e, duplicate kontrolü yaparak yeni tag(ler) ekler.

        .alerts-* dökümanlarında workflow_tags flat dotted key olduğu için
        kısmi nested yazım yapılamaz. Bu yüzden döküman _source'u tamamen
        okunur (OCC için _seq_no/_primary_term ile), flat anahtar yerinde
        değiştirilir ve OCC korumalı (if_seq_no/if_primary_term) geri yazılır.
        Concurrent yazımda ConflictError (409) alınırsa yeniden okuyup dener.
        """
        assert self.client is not None

        if not tags:
            structlog.get_logger().info("add_alert_tags_noop", alert_id=alert_id, reason="empty_tags")
            return True

        concrete_index = await self._resolve_concrete_index(alert_id)
        if concrete_index is None:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False

        max_retries = _max_retries or MAX_TAG_UPDATE_RETRIES

        for attempt in range(max_retries):
            try:
                await self._add_alert_tags_once(concrete_index, alert_id, tags)
            except ConflictError:
                structlog.get_logger().warning(
                    "conflict_retry",
                    alert_id=alert_id,
                    attempt=attempt + 1,
                    max_retries=max_retries,
                )
                continue
            except NotFoundError:
                structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
                return False
            except Exception as e:  # noqa: BLE001
                structlog.get_logger().error("add_alert_tags_failed", alert_id=alert_id, error=str(e))
                return False

            structlog.get_logger().info("alert_tags_added", alert_id=alert_id, tags=tags)
            return True

        structlog.get_logger().error(
            "retries_exhausted",
            alert_id=alert_id,
            max_retries=max_retries,
        )
        return False

    async def _add_alert_tags_once(
        self,
        concrete_index: str,
        alert_id: str,
        tags: list[str],
    ) -> None:
        """Tek denemede read-modify-write uygular; ConflictError'ı yukarı fırlatır."""
        assert self.client is not None

        get_response = await self.client.get(index=concrete_index, id=alert_id)
        source = dict(get_response["_source"])
        seq_no = get_response["_seq_no"]
        primary_term = get_response["_primary_term"]

        existing_list = list(source.get(TAGS_FIELD) or [])
        existing_set = set(existing_list)

        new_tags: list[str] = []
        for tag in tags:
            if tag not in existing_set:
                existing_set.add(tag)
                new_tags.append(tag)

        if not new_tags:
            structlog.get_logger().info("add_alert_tags_noop", alert_id=alert_id, reason="duplicate")
            return

        source[TAGS_FIELD] = existing_list + new_tags

        await self.client.index(
            index=concrete_index,
            id=alert_id,
            document=source,
            if_seq_no=seq_no,
            if_primary_term=primary_term,
            refresh="wait_for",
        )
