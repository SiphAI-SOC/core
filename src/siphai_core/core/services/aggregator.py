"""AggregatorService: Alert aggregation and grouping service."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import uuid4

import structlog
from elasticsearch import AsyncElasticsearch, ConflictError
from elasticsearch.exceptions import NotFoundError

from siphai_core.core.config.settings import get_settings
from siphai_core.core.interfaces.alert_provider import AlertProvider
from siphai_core.core.interfaces.case_provider import CaseProvider
from siphai_core.core.models.schemas import (
    ES_TO_SEVERITY,
    SEVERITY_TO_ES,
    AggregationConfig,
    AggregationGroup,
    AggregationGroupStatus,
    AggregationStrategy,
    AlertSeverity,
)
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

AGGREGATION_INDEX = "siphai-aggregation-groups"

INDEX_MAPPING = {
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0,
    },
    "mappings": {
        "properties": {
            "id": {"type": "keyword"},
            "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
            "strategy": {"type": "keyword"},
            "match_criteria": {
                "type": "object",
                "properties": {
                    "match_key": {"type": "keyword"},
                },
            },
            "alert_ids": {"type": "keyword"},
            "alert_count": {"type": "integer"},
            "severity": {"type": "keyword"},
            "status": {"type": "keyword"},
            "created_at": {"type": "date"},
            "updated_at": {"type": "date"},
            "first_alert_at": {"type": "date"},
            "last_alert_at": {"type": "date"},
        }
    },
}


class AggregatorService:
    """Alert aggregation and grouping service."""

    MAX_ATTEMPTS: int = 5

    def __init__(
        self,
        es: ElasticsearchService,
        config: AggregationConfig | None = None,
        alert_provider: AlertProvider | None = None,
    ):
        self.es = es
        self.config = config or AggregationConfig(
            dedup_window_seconds=get_settings().aggregation_dedup_window_seconds,
            time_window_seconds=get_settings().aggregation_time_window_seconds,
            correlation_window_seconds=get_settings().aggregation_correlation_window_seconds,
            max_alerts_per_group=get_settings().aggregation_max_alerts_per_group,
            enabled=get_settings().aggregation_enabled,
        )
        self.alert_provider = alert_provider
        self._index_created = False

    @property
    def _client(self) -> AsyncElasticsearch:
        """Restricted index yazımı için named user."""
        return self.es.case_client

    async def _ensure_index(self) -> None:
        """Aggregation groups index'ini oluştur (eğer yoksa)."""
        if self._index_created:
            return
        if not await self._client.indices.exists(index=AGGREGATION_INDEX):
            await self._client.indices.create(
                index=AGGREGATION_INDEX,
                body=INDEX_MAPPING,
            )
            structlog.get_logger().info("aggregation_index_created", index=AGGREGATION_INDEX)
        self._index_created = True

    def _build_match_key(self, alert: dict[str, Any], strategy: AggregationStrategy) -> str | None:
        """Stratejiye göre eşleşme anahtarı üretir. Eşleşme yoksa None döner."""
        if strategy == AggregationStrategy.DEDUP:
            fingerprint = alert.get("kibana.alert.rule.execution.uuid") or alert.get("kibana.alert.original_time")
            if fingerprint:
                return f"dedup:{fingerprint}"
            return None

        if strategy == AggregationStrategy.ATTRIBUTE:
            source_ip = alert.get("source.ip") or alert.get("kibana.alert.original_event.module")
            rule_name = alert.get("kibana.alert.rule.name")
            if source_ip and rule_name:
                return f"attribute:{source_ip}:{rule_name}"
            if source_ip:
                return f"attribute:{source_ip}"
            if rule_name:
                return f"attribute:{rule_name}"
            return None

        if strategy == AggregationStrategy.TIME_WINDOW:
            ts = alert.get("@timestamp") or alert.get("kibana.alert.original_time")
            if not ts:
                return None
            try:
                dt = datetime.fromisoformat(ts)
                # tz bilgisi yoksa UTC varsay — yoksa .timestamp() lokal saate göre
                # bucket'ı kaydırır.
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                window = self.config.time_window_seconds
                bucket_start = dt - timedelta(seconds=dt.timestamp() % window)
                return f"time_window:{bucket_start.isoformat()}"
            except (ValueError, AttributeError):
                return None

        if strategy == AggregationStrategy.CORRELATION:
            host = alert.get("host.name") or alert.get("host.hostname") or alert.get("agent.name")
            if host:
                return f"correlation:host:{host}"
            user = alert.get("user.name") or alert.get("user.email")
            if user:
                return f"correlation:user:{user}"
            source_ip = alert.get("source.ip") or alert.get("client.ip")
            if source_ip:
                return f"correlation:source:{source_ip}"
            tactic = self._extract_mitre_tactic(alert)
            if tactic:
                return f"correlation:tactic:{tactic}"
            return None

        return None

    @staticmethod
    def _extract_mitre_tactic(alert: dict[str, Any]) -> str | None:
        """Extract the first MITRE ATT&CK tactic name from flat or nested alert fields."""
        raw = alert.get("threat.tactic.name")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        if isinstance(raw, list) and raw:
            first = raw[0]
            if isinstance(first, str) and first.strip():
                return first.strip()

        threat_entries = alert.get("kibana.alert.rule.threat")
        if isinstance(threat_entries, list):
            for entry in threat_entries:
                if isinstance(entry, dict):
                    tactic = entry.get("tactic")
                    if isinstance(tactic, dict):
                        name = tactic.get("name")
                        if isinstance(name, str) and name.strip():
                            return name.strip()
        return None

    def _alert_severity(self, alert: dict[str, Any]) -> AlertSeverity | None:
        """Alert'ten severity'yi çıkarır (ES integer'ını ya da string'i enum'a çevirir)."""
        # `or` kullanılamaz: ES'te "low" severity integer 0'dır ve falsy'dir.
        raw = alert.get("kibana.alert.severity")
        if raw is None:
            raw = alert.get("event.severity")
        if raw is None:
            return None
        if isinstance(raw, int):
            return ES_TO_SEVERITY.get(raw)
        try:
            return AlertSeverity(raw)
        except ValueError:
            return ES_TO_SEVERITY.get(int(raw)) if str(raw).isdigit() else None

    def _strategy_window_seconds(self, strategy: AggregationStrategy) -> int:
        """Stratejinin pencere süresi (saniye). Pencere dışındaki gruplar 'kapalı' sayılır."""
        if strategy == AggregationStrategy.DEDUP:
            return self.config.dedup_window_seconds
        if strategy in (AggregationStrategy.ATTRIBUTE, AggregationStrategy.CORRELATION):
            return self.config.correlation_window_seconds
        return self.config.time_window_seconds

    async def _find_open_group(self, match_key: str, strategy: AggregationStrategy) -> AggregationGroup | None:
        """Aynı match_key + strategy ile açık grup varsa döndürür.

        'Açık' = PENDING + pencere içinde kalmış + kapasitesi dolmamış.
        Pencere dışındaki ya da dolu grup eşleşmez; yeni alert yeni grup açar.
        """
        await self._ensure_index()
        window_start = (
            datetime.now(UTC) - timedelta(seconds=self._strategy_window_seconds(strategy))
        ).isoformat()
        response = await self._client.search(
            index=AGGREGATION_INDEX,
            query={
                "bool": {
                    "filter": [
                        {"term": {"strategy": strategy.value}},
                        {"term": {"match_criteria.match_key": match_key}},
                        {"term": {"status": AggregationGroupStatus.PENDING.value}},
                        {"range": {"last_alert_at": {"gte": window_start}}},
                        {"range": {"alert_count": {"lt": self.config.max_alerts_per_group}}},
                    ]
                }
            },
            size=1,
        )
        hits = response["hits"]["hits"]
        if not hits:
            return None
        return self._hit_to_group(hits[0])

    def _hit_to_group(self, hit: dict[str, Any]) -> AggregationGroup:
        """ES hit'ini AggregationGroup'a çevirir."""
        src = hit["_source"]
        return AggregationGroup(
            id=src.get("id", hit["_id"]),
            name=src["name"],
            strategy=AggregationStrategy(src["strategy"]),
            match_criteria=src.get("match_criteria", {}),
            alert_ids=src.get("alert_ids", []),
            alert_count=src.get("alert_count", 0),
            severity=src.get("severity"),
            status=AggregationGroupStatus(src["status"]),
            created_at=datetime.fromisoformat(src["created_at"]) if src.get("created_at") else datetime.now(UTC),
            updated_at=datetime.fromisoformat(src["updated_at"]) if src.get("updated_at") else datetime.now(UTC),
            first_alert_at=datetime.fromisoformat(src["first_alert_at"]) if src.get("first_alert_at") else None,
            last_alert_at=datetime.fromisoformat(src["last_alert_at"]) if src.get("last_alert_at") else None,
        )

    def _group_to_doc(self, group: AggregationGroup) -> dict[str, Any]:
        """AggregationGroup'u ES doc'a çevirir."""
        return {
            "id": group.id,
            "name": group.name,
            "strategy": group.strategy.value,
            "match_criteria": group.match_criteria,
            "alert_ids": group.alert_ids,
            "alert_count": group.alert_count,
            "severity": group.severity,
            "status": group.status.value,
            "created_at": group.created_at.isoformat(),
            "updated_at": group.updated_at.isoformat(),
            "first_alert_at": group.first_alert_at.isoformat() if group.first_alert_at else None,
            "last_alert_at": group.last_alert_at.isoformat() if group.last_alert_at else None,
        }

    async def _save_group(self, group: AggregationGroup) -> None:
        """Grubu ES'ye yazar (create veya update)."""
        await self._ensure_index()
        doc = self._group_to_doc(group)
        await self._client.index(
            index=AGGREGATION_INDEX,
            id=group.id,
            document=doc,
            refresh="wait_for",
        )

    async def _get_group_from_es(self, group_id: str) -> AggregationGroup | None:
        """ES'den tek bir grup getirir."""
        await self._ensure_index()
        try:
            response = await self._client.get(index=AGGREGATION_INDEX, id=group_id)
            return self._hit_to_group(cast(dict[str, Any], response))
        except NotFoundError:
            return None

    async def _add_to_group(self, group: AggregationGroup, alert_id: str) -> AggregationGroup:
        """Adds an alert to the existing group. OCC-protected (Python read-modify-write)."""
        if alert_id in group.alert_ids:
            return group

        now = datetime.now(UTC)
        for _attempt in range(self.MAX_ATTEMPTS):
            current = await self._client.get(index=AGGREGATION_INDEX, id=group.id)
            src = current["_source"]

            alert_ids = list(src.get("alert_ids", []))
            if alert_id not in alert_ids:
                alert_ids.append(alert_id)

            doc = {
                "alert_ids": alert_ids,
                "alert_count": len(alert_ids),
                "updated_at": now.isoformat(),
                "last_alert_at": now.isoformat(),
            }

            # Increase severity: if the current severity is absent or the new alert is higher
            severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            current_sev = src.get("severity")
            new_sev = group.severity
            if new_sev and (not current_sev or severity_order.get(new_sev, -1) > severity_order.get(current_sev, -1)):
                doc["severity"] = new_sev

            try:
                await self._client.update(
                    index=AGGREGATION_INDEX,
                    id=group.id,
                    doc=doc,
                    if_seq_no=current["_seq_no"],
                    if_primary_term=current["_primary_term"],
                    refresh="wait_for",
                )
                # Return the updated group
                updated = await self._get_group_from_es(group.id)
                return updated or group
            except ConflictError:
                continue

        raise RuntimeError(
            f"_add_to_group: group {group.id} could not be updated after "
            f"{self.MAX_ATTEMPTS} attempts (persistent concurrent modification)"
        )

    def _create_group(
        self,
        name: str,
        strategy: AggregationStrategy,
        match_criteria: dict[str, Any],
        alert: dict[str, Any],
    ) -> AggregationGroup:
        """Yeni aggregation grubu oluşturur (henüz ES'ye yazmaz)."""
        now = datetime.now(UTC)
        alert_id = alert.get("_id") or alert.get("id") or str(uuid4())
        severity = self._alert_severity(alert)

        return AggregationGroup(
            name=name,
            strategy=strategy,
            match_criteria=match_criteria,
            alert_ids=[alert_id],
            alert_count=1,
            severity=severity,
            status=AggregationGroupStatus.PENDING,
            created_at=now,
            updated_at=now,
            first_alert_at=now,
            last_alert_at=now,
        )

    async def process_alert(self, alert: dict[str, Any]) -> list[AggregationGroup]:
        """Bir alert'i tüm otomatik stratejilerden geçirir.

        Returns: Etkilenen grupların listesi.
        """
        groups: list[AggregationGroup] = []

        for strategy in (
            AggregationStrategy.DEDUP,
            AggregationStrategy.ATTRIBUTE,
            AggregationStrategy.TIME_WINDOW,
            AggregationStrategy.CORRELATION,
        ):
            match_key = self._build_match_key(alert, strategy)
            if not match_key:
                continue

            match_criteria = {"match_key": match_key}

            existing = await self._find_open_group(match_key, strategy)
            if existing:
                updated = await self._add_to_group(existing, alert.get("_id", ""))
                groups.append(updated)
            else:
                group = self._create_group(
                    name=self._group_name(strategy, alert),
                    strategy=strategy,
                    match_criteria=match_criteria,
                    alert=alert,
                )
                await self._save_group(group)
                groups.append(group)

        return groups

    def _group_name(self, strategy: AggregationStrategy, alert: dict[str, Any]) -> str:
        """Stratejiye göre grup adı üretir."""
        if strategy == AggregationStrategy.DEDUP:
            fingerprint = alert.get("kibana.alert.rule.execution.uuid", "unknown")
            return f"Duplicate: {fingerprint[:12]}"

        if strategy == AggregationStrategy.ATTRIBUTE:
            source_ip = alert.get("source.ip", "")
            rule_name = alert.get("kibana.alert.rule.name", "Unknown Rule")
            return f"{rule_name} — {source_ip}"

        if strategy == AggregationStrategy.TIME_WINDOW:
            ts = alert.get("@timestamp") or alert.get("kibana.alert.original_time", "")
            try:
                dt = datetime.fromisoformat(ts)
                return f"Window: {dt.strftime('%Y-%m-%d %H:%M')}"
            except (ValueError, AttributeError):
                return f"Window: {ts}"

        if strategy == AggregationStrategy.CORRELATION:
            match_key = self._build_match_key(alert, AggregationStrategy.CORRELATION)
            label = match_key.removeprefix("correlation:") if match_key else "unknown"
            return f"Correlation: {label}"

        return "Unknown Group"

    async def list_groups(
        self,
        status: AggregationGroupStatus | None = None,
        strategy: AggregationStrategy | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        """Grupları listeler."""
        await self._ensure_index()

        filters: list[dict[str, Any]] = []
        if status is not None:
            filters.append({"term": {"status": status.value}})
        if strategy is not None:
            filters.append({"term": {"strategy": strategy.value}})

        query = {"bool": {"filter": filters}} if filters else {"match_all": {}}

        response = await self._client.search(
            index=AGGREGATION_INDEX,
            query=query,
            sort=[{"created_at": {"order": "desc"}}],
            from_=(page - 1) * page_size,
            size=page_size,
        )

        groups = [self._hit_to_group(hit) for hit in response["hits"]["hits"]]
        total = response["hits"]["total"]["value"]

        return {"groups": groups, "total": total, "page": page, "page_size": page_size}

    async def get_group(self, group_id: str) -> AggregationGroup | None:
        """Tek bir grup getirir."""
        return await self._get_group_from_es(group_id)

    async def dismiss_group(self, group_id: str) -> bool:
        """Grubu DISMISSED yapar."""
        await self._ensure_index()
        try:
            response = await self._client.get(index=AGGREGATION_INDEX, id=group_id)

            await self._client.update(
                index=AGGREGATION_INDEX,
                id=group_id,
                doc={
                    "status": AggregationGroupStatus.DISMISSED.value,
                    "updated_at": datetime.now(UTC).isoformat(),
                },
                if_seq_no=response["_seq_no"],
                if_primary_term=response["_primary_term"],
                refresh="wait_for",
            )
            return True
        except NotFoundError:
            return False
        except ConflictError:
            return False

    async def escalate_to_case(
        self,
        group_id: str,
        case_provider: CaseProvider,
        author: str,
    ) -> dict[str, Any]:
        """Escalate an aggregation group to a case and mark it ESCALATED under OCC."""
        await self._ensure_index()
        group = await self._get_group_from_es(group_id)
        if group is None:
            return {"source": "escalate_to_case", "error": "not_found"}

        severity_enum = group.severity if group.severity is not None else AlertSeverity.MEDIUM
        es_severity = SEVERITY_TO_ES[severity_enum]
        description = (
            f"Escalated from aggregation group {group.id} "
            f"(strategy={group.strategy.value}, alert_count={group.alert_count})."
        )

        try:
            created_case = await case_provider.create_case(
                title=group.name,
                description=description,
                severity=es_severity,
                alert_ids=group.alert_ids,
                author=author,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("escalate_to_case_create_failed", group_id=group_id, error=str(e))
            return {"source": "escalate_to_case", "error": str(e)}

        if isinstance(created_case, dict) and "error" in created_case:
            return {"source": "escalate_to_case", "error": str(created_case["error"])}

        updated = False
        for _attempt in range(self.MAX_ATTEMPTS):
            try:
                current = await self._client.get(index=AGGREGATION_INDEX, id=group_id)
                await self._client.update(
                    index=AGGREGATION_INDEX,
                    id=group_id,
                    doc={
                        "status": AggregationGroupStatus.ESCALATED.value,
                        "updated_at": datetime.now(UTC).isoformat(),
                    },
                    if_seq_no=current["_seq_no"],
                    if_primary_term=current["_primary_term"],
                    refresh="wait_for",
                )
                updated = True
                break
            except ConflictError:
                continue
            except NotFoundError:
                return {"source": "escalate_to_case", "error": "not_found"}
            except Exception as e:  # noqa: BLE001
                structlog.get_logger().error("escalate_to_case_update_failed", group_id=group_id, error=str(e))
                return {"source": "escalate_to_case", "error": str(e)}

        if not updated:
            return {
                "source": "escalate_to_case",
                "error": f"Failed to update group {group_id} after {self.MAX_ATTEMPTS} OCC attempts",
            }

        return {
            "group_id": group_id,
            "case": created_case,
            "status": AggregationGroupStatus.ESCALATED.value,
        }

class AggregatorPoller:
    """Periodic olarak alert'leri çekip AggregatorService'e işleyen poller."""

    def __init__(
        self,
        aggregator: AggregatorService,
        interval_seconds: int | None = None,
    ):
        self.aggregator = aggregator
        self.interval = interval_seconds or get_settings().aggregation_poll_interval_seconds
        self._running = False
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        """Polling döngüsünü başlatır."""
        if self._running:
            structlog.get_logger().warning("aggregator_poller_already_running")
            return
        self._running = True
        self._task = asyncio.create_task(self._poll_loop())
        structlog.get_logger().info("aggregator_poller_started", interval=self.interval)

    def stop(self) -> None:
        """Polling döngüsünü durdurur."""
        self._running = False
        if self._task:
            self._task.cancel()
            self._task = None
        structlog.get_logger().info("aggregator_poller_stopped")

    async def _poll_loop(self) -> None:
        """Ana polling döngüsü."""
        while self._running:
            try:
                count = await self.poll_once()
                if count > 0:
                    structlog.get_logger().info("aggregator_poll_processed", count=count)
            except asyncio.CancelledError:
                break
            except Exception as e:  # noqa: BLE001 — poller must not crash
                structlog.get_logger().error("aggregator_poll_error", error=str(e))
            await asyncio.sleep(self.interval)

    async def poll_once(self) -> int:
        """Son time_window_seconds içindeki alert'leri çeker ve işler.

        Returns: İşlenen alert sayısı.
        """
        if not self.aggregator.config.enabled:
            return 0
        if not self.aggregator.alert_provider:
            return 0

        time_start = (datetime.now(UTC) - timedelta(seconds=self.aggregator.config.time_window_seconds)).isoformat()

        result = await self.aggregator.alert_provider.search_alerts(
            time_range_start=time_start,
            page_size=self.aggregator.config.max_alerts_per_group,
        )

        alerts = result.get("alerts", [])
        processed = 0

        for alert in alerts:
            try:
                await self.aggregator.process_alert(alert)
                processed += 1
            except Exception as e:  # noqa: BLE001 — skip bad alert, continue
                structlog.get_logger().error(
                    "aggregator_process_alert_error",
                    alert_id=alert.get("_id"),
                    error=str(e),
                )

        return processed
