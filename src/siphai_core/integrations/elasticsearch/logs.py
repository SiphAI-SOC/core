"""SIEMLogService: Safe Elasticsearch log search, aggregation, timeline, and rule inspection."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from elasticsearch.exceptions import NotFoundError

from siphai_core.integrations.elasticsearch.service import ElasticsearchService

ALLOWED_INDEX_PREFIXES: tuple[str, ...] = (
    ".alerts-",
    ".internal.alerts-",
    "logs-",
    ".ds-logs-",
    "filebeat-",
    "winlogbeat-",
    "packetbeat-",
    "auditbeat-",
    "metricbeat-",
    "wazuh-alerts-",
    "siphai-",
)

ENTITY_FIELD_MAP: dict[str, list[str]] = {
    "ip": [
        "source.ip",
        "destination.ip",
        "source.address",
        "destination.address",
        "client.ip",
        "server.ip",
    ],
    "user": [
        "user.name",
        "user.email",
        "winlog.event_data.TargetUserName",
    ],
    "host": [
        "host.name",
        "host.hostname",
        "agent.name",
    ],
    "domain": [
        "dns.question.name",
        "url.domain",
        "destination.domain",
    ],
    "hash": [
        "file.hash.sha256",
        "file.hash.md5",
        "file.hash.sha1",
        "process.hash.sha256",
    ],
    "process": [
        "process.name",
        "process.executable",
    ],
}

SUPPORTED_METRICS: frozenset[str] = frozenset({"count", "cardinality", "avg", "sum", "min", "max"})

MAX_LIMIT = 500
DEFAULT_SEARCH_TIMEOUT = "30s"

_RELATIVE_DURATION_RE = re.compile(r"^\d+[smhdwMy]$")
_ES_NOW_EXPR_RE = re.compile(r"^now([+-]\d+[smhdwMy])?(/[smhdwMy])?$")


def parse_time_range(time_range: str | None) -> dict[str, str] | None:
    """Parse a relative duration, ES date math, or ISO-8601 timestamp into an ES range dict.

    Examples:
        "15m" -> {"gte": "now-15m", "lte": "now"}
        "now-1h" -> {"gte": "now-1h", "lte": "now"}
        "2026-01-01T00:00:00Z" -> {"gte": "2026-01-01T00:00:00Z", "lte": "now"}
    """
    if time_range is None:
        return None
    raw = time_range.strip()
    if not raw:
        return None

    if _RELATIVE_DURATION_RE.match(raw):
        return {"gte": f"now-{raw}", "lte": "now"}

    if _ES_NOW_EXPR_RE.match(raw):
        return {"gte": raw, "lte": "now"}

    try:
        datetime.fromisoformat(raw)
        return {"gte": raw, "lte": "now"}
    except ValueError:
        return None


def validate_index_pattern(index: str) -> str | None:
    """Validate comma-separated index patterns against ALLOWED_INDEX_PREFIXES.

    Returns the normalized index pattern string, or None if any part is disallowed.
    """
    parts = [part.strip() for part in index.split(",") if part.strip()]
    if not parts:
        return None

    for part in parts:
        if ".." in part or any(ch.isspace() for ch in part):
            return None
        if not any(part.startswith(prefix) for prefix in ALLOWED_INDEX_PREFIXES):
            return None

    return ",".join(parts)


class SIEMLogService:
    """Service for querying, aggregating, and correlating SIEM logs in Elasticsearch."""

    def __init__(self, es_service: ElasticsearchService):
        self.es_service = es_service

    def _check_client(self, source: str) -> dict[str, Any] | None:
        if self.es_service.client is None:
            return {"source": source, "error": "Elasticsearch client is not connected"}
        return None

    @staticmethod
    def _clamp_limit(limit: int, maximum: int = MAX_LIMIT) -> int:
        return max(1, min(limit, maximum))

    @staticmethod
    def _build_time_filter(
        time_range: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
    ) -> dict[str, Any] | None:
        if start_time or end_time:
            spec: dict[str, str] = {}
            if start_time:
                spec["gte"] = start_time
            if end_time:
                spec["lte"] = end_time
            return {"range": {"@timestamp": spec}}

        parsed = parse_time_range(time_range)
        if parsed is not None:
            return {"range": {"@timestamp": parsed}}
        return None

    @staticmethod
    def _extract_hits(response: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
        hits_obj = response.get("hits", {})
        raw_total = hits_obj.get("total", 0)
        total = int(raw_total.get("value", 0)) if isinstance(raw_total, dict) else int(raw_total)

        results: list[dict[str, Any]] = []
        for hit in hits_obj.get("hits", []):
            entry = dict(hit.get("_source", {}))
            if "_id" in hit:
                entry.setdefault("_id", hit["_id"])
            if "_index" in hit:
                entry.setdefault("_index", hit["_index"])
            results.append(entry)
        return results, total

    async def _run_filtered_search(
        self,
        *,
        source: str,
        index: str,
        filters: list[dict[str, Any]],
        time_range: str | None,
        limit: int,
        extra_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        err = self._check_client(source)
        if err is not None:
            return err

        validated_index = validate_index_pattern(index)
        if validated_index is None:
            return {"source": source, "error": f"Disallowed index pattern: {index}"}

        active_filters = list(filters)
        parsed_time_range = parse_time_range(time_range)
        if parsed_time_range is not None:
            active_filters.append({"range": {"@timestamp": parsed_time_range}})

        es_query: dict[str, Any] = {"bool": {"filter": active_filters}} if active_filters else {"match_all": {}}
        clamped_limit = self._clamp_limit(limit)

        assert self.es_service.client is not None
        try:
            response = await self.es_service.client.search(
                index=validated_index,
                query=es_query,
                sort=[{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
                size=clamped_limit,
                timeout=DEFAULT_SEARCH_TIMEOUT,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error(f"{source}_failed", index=validated_index, error=str(e))
            return {"source": source, "error": str(e)}

        logs, total = self._extract_hits(dict(response))
        result: dict[str, Any] = {
            "source": source,
            "index": validated_index,
            "time_range": parsed_time_range,
            "total": total,
            "count": len(logs),
            "logs": logs,
        }
        if extra_metadata:
            result.update(extra_metadata)
        return result

    async def query_logs(
        self,
        query: str,
        index: str = ".alerts-*",
        time_range: str | None = None,
        fields: list[str] | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search logs using a query_string with index allowlist and time range filtering."""
        source = "query_logs"
        err = self._check_client(source)
        if err is not None:
            return err

        validated_index = validate_index_pattern(index)
        if validated_index is None:
            return {"source": source, "error": f"Disallowed index pattern: {index}"}

        must_clause: list[dict[str, Any]]
        if query and query.strip() and query.strip() != "*":
            must_clause = [{"query_string": {"query": query}}]
        else:
            must_clause = [{"match_all": {}}]

        parsed_time_range = parse_time_range(time_range)
        filters: list[dict[str, Any]] = []
        if parsed_time_range is not None:
            filters.append({"range": {"@timestamp": parsed_time_range}})

        es_query: dict[str, Any] = {"bool": {"must": must_clause, "filter": filters}}
        clamped_limit = self._clamp_limit(limit)

        search_kwargs: dict[str, Any] = {
            "index": validated_index,
            "query": es_query,
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
            "size": clamped_limit,
            "timeout": DEFAULT_SEARCH_TIMEOUT,
        }
        if fields:
            search_kwargs["source"] = fields

        assert self.es_service.client is not None
        try:
            response = await self.es_service.client.search(**search_kwargs)
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("query_logs_failed", index=validated_index, error=str(e))
            return {"source": source, "error": str(e)}

        logs, total = self._extract_hits(dict(response))
        return {
            "source": source,
            "index": validated_index,
            "query": query,
            "time_range": parsed_time_range,
            "total": total,
            "count": len(logs),
            "logs": logs,
        }

    async def aggregate_logs(
        self,
        query: str,
        group_by: str,
        index: str = ".alerts-*",
        metric: str = "count",
        time_range: str | None = None,
        size: int = 50,
    ) -> dict[str, Any]:
        """Aggregate logs by a field with optional metric (count, cardinality, avg, sum, min, max)."""
        source = "aggregate_logs"
        err = self._check_client(source)
        if err is not None:
            return err

        validated_index = validate_index_pattern(index)
        if validated_index is None:
            return {"source": source, "error": f"Disallowed index pattern: {index}"}

        metric_raw = metric.strip()
        if ":" in metric_raw:
            metric_name, metric_field = (part.strip() for part in metric_raw.split(":", 1))
            metric_name = metric_name.lower()
        else:
            metric_name = metric_raw.lower()
            metric_field = ""

        if metric_name not in SUPPORTED_METRICS:
            return {
                "source": source,
                "error": f"Unsupported metric '{metric}'. Supported: {sorted(SUPPORTED_METRICS)}",
            }
        if metric_name != "count" and not metric_field:
            return {
                "source": source,
                "error": f"Metric '{metric_name}' requires a field (e.g. '{metric_name}:source.ip')",
            }

        must_clause: list[dict[str, Any]]
        if query and query.strip() and query.strip() != "*":
            must_clause = [{"query_string": {"query": query}}]
        else:
            must_clause = [{"match_all": {}}]

        parsed_time_range = parse_time_range(time_range)
        filters: list[dict[str, Any]] = []
        if parsed_time_range is not None:
            filters.append({"range": {"@timestamp": parsed_time_range}})

        es_query: dict[str, Any] = {"bool": {"must": must_clause, "filter": filters}}
        agg_body: dict[str, Any] = {"terms": {"field": group_by, "size": self._clamp_limit(size)}}
        if metric_name != "count":
            agg_body["aggs"] = {"metric_value": {metric_name: {"field": metric_field}}}

        assert self.es_service.client is not None
        try:
            response = await self.es_service.client.search(
                index=validated_index,
                query=es_query,
                size=0,
                aggs={"grouped": agg_body},
                timeout=DEFAULT_SEARCH_TIMEOUT,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error(
                "aggregate_logs_failed",
                index=validated_index,
                group_by=group_by,
                metric=metric,
                error=str(e),
            )
            return {"source": source, "error": str(e)}

        resp_dict = dict(response)
        _, total = self._extract_hits(resp_dict)
        raw_buckets = resp_dict.get("aggregations", {}).get("grouped", {}).get("buckets", [])
        buckets: list[dict[str, Any]] = []
        for bucket in raw_buckets:
            entry: dict[str, Any] = {
                "key": bucket.get("key"),
                "doc_count": bucket.get("doc_count", 0),
            }
            if metric_name != "count":
                entry["value"] = bucket.get("metric_value", {}).get("value")
            buckets.append(entry)

        return {
            "source": source,
            "index": validated_index,
            "query": query,
            "group_by": group_by,
            "metric": metric,
            "time_range": parsed_time_range,
            "total_matched": total,
            "buckets": buckets,
        }

    async def get_entity_timeline(
        self,
        entity_type: str,
        entity_value: str,
        start_time: str | None = None,
        end_time: str | None = None,
        indices: list[str] | None = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        """Retrieve a chronological ECS-aware event timeline for an entity across logs and alerts."""
        source = "get_entity_timeline"
        err = self._check_client(source)
        if err is not None:
            return err

        normalized_type = entity_type.strip().lower()
        fields = ENTITY_FIELD_MAP.get(normalized_type)
        if not fields:
            return {
                "source": source,
                "error": f"Unsupported entity_type '{entity_type}'. Supported: {sorted(ENTITY_FIELD_MAP)}",
            }

        target_indices = indices if indices else [".alerts-*", "logs-*"]
        validated_index = validate_index_pattern(",".join(target_indices))
        if validated_index is None:
            return {"source": source, "error": f"Disallowed index pattern: {target_indices}"}

        filters: list[dict[str, Any]] = []
        time_filter = self._build_time_filter(start_time=start_time, end_time=end_time)
        if time_filter is not None:
            filters.append(time_filter)

        es_query: dict[str, Any] = {
            "bool": {
                "should": [{"term": {field: entity_value}} for field in fields],
                "minimum_should_match": 1,
                "filter": filters,
            }
        }
        clamped_limit = self._clamp_limit(limit)

        assert self.es_service.client is not None
        try:
            response = await self.es_service.client.search(
                index=validated_index,
                query=es_query,
                sort=[{"@timestamp": {"order": "asc", "unmapped_type": "date"}}],
                size=clamped_limit,
                timeout=DEFAULT_SEARCH_TIMEOUT,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error(
                "get_entity_timeline_failed",
                entity_type=normalized_type,
                entity_value=entity_value,
                error=str(e),
            )
            return {"source": source, "error": str(e)}

        events, total = self._extract_hits(dict(response))
        return {
            "source": source,
            "entity_type": normalized_type,
            "entity_value": entity_value,
            "fields_searched": fields,
            "indices": target_indices,
            "start_time": start_time,
            "end_time": end_time,
            "total": total,
            "count": len(events),
            "events": events,
        }

    async def search_authentication_logs(
        self,
        username: str | None = None,
        source_ip: str | None = None,
        status: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search ECS authentication logs across system auth and winlogbeat indices."""
        filters: list[dict[str, Any]] = [
            {
                "bool": {
                    "should": [
                        {"term": {"event.category": "authentication"}},
                        {"term": {"event.dataset": "system.auth"}},
                        {"prefix": {"event.dataset": "auth"}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
        if username:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"user.name": username}},
                            {"term": {"winlog.event_data.TargetUserName": username}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        if source_ip:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"source.ip": source_ip}},
                            {"term": {"winlog.event_data.IpAddress": source_ip}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        if status:
            filters.append({"term": {"event.outcome": status}})

        return await self._run_filtered_search(
            source="search_authentication_logs",
            index="logs-system.auth-*,logs-*,winlogbeat-*",
            filters=filters,
            time_range=time_range,
            limit=limit,
        )

    async def search_dns_logs(
        self,
        host_or_domain: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search ECS DNS logs in raw telemetry indices."""
        filters: list[dict[str, Any]] = [
            {
                "bool": {
                    "should": [
                        {"exists": {"field": "dns.question.name"}},
                        {"term": {"event.dataset": "dns"}},
                        {"term": {"network.protocol": "dns"}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
        if host_or_domain:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"dns.question.name": host_or_domain}},
                            {"term": {"host.name": host_or_domain}},
                            {"term": {"destination.domain": host_or_domain}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )

        return await self._run_filtered_search(
            source="search_dns_logs",
            index="logs-*",
            filters=filters,
            time_range=time_range,
            limit=limit,
        )

    async def search_proxy_web_logs(
        self,
        user_or_ip: str | None = None,
        domain_or_url: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search ECS web and proxy logs in raw telemetry indices."""
        filters: list[dict[str, Any]] = [
            {
                "bool": {
                    "should": [
                        {"term": {"event.category": "web"}},
                        {"exists": {"field": "url.full"}},
                        {"exists": {"field": "url.domain"}},
                        {"exists": {"field": "http.request.method"}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
        if user_or_ip:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"user.name": user_or_ip}},
                            {"term": {"source.ip": user_or_ip}},
                            {"term": {"client.ip": user_or_ip}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        if domain_or_url:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"url.domain": domain_or_url}},
                            {"term": {"destination.domain": domain_or_url}},
                            {"wildcard": {"url.full": f"*{domain_or_url}*"}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )

        return await self._run_filtered_search(
            source="search_proxy_web_logs",
            index="logs-*",
            filters=filters,
            time_range=time_range,
            limit=limit,
        )

    async def search_firewall_logs(
        self,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        port: int | None = None,
        action: str | None = None,
        time_range: str | None = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search ECS firewall and network logs in raw telemetry indices."""
        filters: list[dict[str, Any]] = [
            {
                "bool": {
                    "should": [
                        {"term": {"event.category": "network"}},
                        {"term": {"event.dataset": "firewall"}},
                        {"terms": {"event.type": ["allowed", "denied", "connection"]}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
        if src_ip:
            filters.append({"term": {"source.ip": src_ip}})
        if dst_ip:
            filters.append({"term": {"destination.ip": dst_ip}})
        if port is not None:
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"term": {"destination.port": port}},
                            {"term": {"source.port": port}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        if action:
            filters.append({"term": {"event.action": action}})

        return await self._run_filtered_search(
            source="search_firewall_logs",
            index="logs-*",
            filters=filters,
            time_range=time_range,
            limit=limit,
        )

    async def search_past_incidents(
        self,
        rule_id_or_ioc: str,
        days: int = 30,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search historical alerts matching a rule ID or IOC within the last N days."""
        safe_days = max(1, days)
        filters: list[dict[str, Any]] = [
            {
                "bool": {
                    "should": [
                        {"term": {"kibana.alert.rule.id": rule_id_or_ioc}},
                        {"term": {"kibana.alert.rule.rule_id": rule_id_or_ioc}},
                        {"query_string": {"query": rule_id_or_ioc}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
        return await self._run_filtered_search(
            source="search_past_incidents",
            index=".alerts-*",
            filters=filters,
            time_range=f"{safe_days}d",
            limit=limit,
            extra_metadata={"rule_id_or_ioc": rule_id_or_ioc, "days": safe_days},
        )

    async def get_rule_definition(self, rule_id: str) -> dict[str, Any]:
        """Fetch a Kibana detection rule definition from .kibana."""
        source = "get_rule_definition"
        err = self._check_client(source)
        if err is not None:
            return err

        assert self.es_service.client is not None
        for doc_id in (f"alert:{rule_id}", f"rule:{rule_id}"):
            try:
                response = await self.es_service.client.get(index=".kibana", id=doc_id)
                return {
                    "source": source,
                    "rule_id": rule_id,
                    "document_id": doc_id,
                    "definition": response.get("_source", {}),
                }
            except NotFoundError:
                continue
            except Exception as e:  # noqa: BLE001
                structlog.get_logger().error(
                    "get_rule_definition_failed",
                    rule_id=rule_id,
                    document_id=doc_id,
                    error=str(e),
                )
                return {"source": source, "error": str(e)}

        return {
            "source": source,
            "error": f"Rule '{rule_id}' not found",
            "not_found": True,
        }

    async def test_detection_rule(
        self,
        rule_query: str,
        time_range: str | None = "24h",
        index: str = "logs-*",
        limit: int = 50,
    ) -> dict[str, Any]:
        """Run a detection rule query against raw telemetry indices."""
        result = await self.query_logs(
            query=rule_query,
            index=index,
            time_range=time_range,
            limit=limit,
        )
        if "error" in result:
            return {"source": "test_detection_rule", "error": result["error"]}
        return {
            "source": "test_detection_rule",
            "index": result["index"],
            "rule_query": rule_query,
            "time_range": result["time_range"],
            "total_matches": result["total"],
            "count": result["count"],
            "matches": result["logs"],
        }

    @staticmethod
    def _extract_alert_attr(source: dict[str, Any], dotted_key: str) -> str | None:
        raw = source.get(dotted_key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        cur: Any = source
        for part in dotted_key.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        return cur.strip() if isinstance(cur, str) and cur.strip() else None

    async def search_ioc_history(
        self,
        ioc_value: str,
        time_range: str = "30d",
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search historical alerts matching an IOC across ECS fields with query_string fallback."""
        source = "search_ioc_history"
        ioc_fields = (
            ENTITY_FIELD_MAP["ip"]
            + ENTITY_FIELD_MAP["domain"]
            + ENTITY_FIELD_MAP["hash"]
            + ["url.original", "url.full"]
        )
        should_clauses: list[dict[str, Any]] = [{"term": {field: ioc_value}} for field in ioc_fields]
        should_clauses.append({"query_string": {"query": f'"{ioc_value}"'}})
        filters: list[dict[str, Any]] = [
            {
                "bool": {
                    "should": should_clauses,
                    "minimum_should_match": 1,
                }
            }
        ]
        result = await self._run_filtered_search(
            source=source,
            index=".alerts-*",
            filters=filters,
            time_range=time_range,
            limit=limit,
            extra_metadata={"ioc_value": ioc_value},
        )
        if "error" in result:
            return result
        return {
            "source": source,
            "ioc_value": ioc_value,
            "time_range": time_range,
            "total": result["total"],
            "alerts": result["logs"],
        }

    async def get_host_events(
        self,
        host_id: str,
        time_range: str = "7d",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Retrieve events and alerts associated with a host across logs and alerts."""
        filters: list[dict[str, Any]] = [
            {
                "bool": {
                    "should": [
                        {"term": {"host.name": host_id}},
                        {"term": {"host.hostname": host_id}},
                        {"term": {"host.id": host_id}},
                        {"term": {"agent.name": host_id}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
        return await self._run_filtered_search(
            source="get_host_events",
            index="logs-*,.alerts-*",
            filters=filters,
            time_range=time_range,
            limit=limit,
            extra_metadata={"host_id": host_id},
        )

    async def get_user_activity(
        self,
        user_name: str,
        time_range: str = "7d",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Retrieve activity and alerts associated with a user across logs and alerts."""
        filters: list[dict[str, Any]] = [
            {
                "bool": {
                    "should": [
                        {"term": {"user.name": user_name}},
                        {"term": {"user.email": user_name}},
                        {"term": {"winlog.event_data.TargetUserName": user_name}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
        return await self._run_filtered_search(
            source="get_user_activity",
            index="logs-*,.alerts-*",
            filters=filters,
            time_range=time_range,
            limit=limit,
            extra_metadata={"user_name": user_name},
        )

    async def get_alert_event_chain(
        self,
        alert_id: str,
        window_minutes: int = 30,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Fetch an alert and retrieve surrounding process/network/auth events within ±window_minutes."""
        source = "get_alert_event_chain"
        err = self._check_client(source)
        if err is not None:
            return err

        assert self.es_service.client is not None
        try:
            alert_resp = await self.es_service.client.search(
                index=".alerts-*",
                query={"ids": {"values": [alert_id]}},
                size=1,
                timeout=DEFAULT_SEARCH_TIMEOUT,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("get_alert_event_chain_fetch_failed", alert_id=alert_id, error=str(e))
            return {"source": source, "error": str(e)}

        hits = dict(alert_resp).get("hits", {}).get("hits", [])
        if not hits:
            return {"source": source, "error": f"Alert '{alert_id}' not found", "not_found": True}

        alert_src: dict[str, Any] = hits[0].get("_source", {})
        host_name = self._extract_alert_attr(alert_src, "host.name") or self._extract_alert_attr(
            alert_src, "host.hostname"
        )
        user_name = self._extract_alert_attr(alert_src, "user.name")
        source_ip = self._extract_alert_attr(alert_src, "source.ip") or self._extract_alert_attr(
            alert_src, "source.address"
        )
        alert_ts = self._extract_alert_attr(alert_src, "@timestamp")

        entity_should: list[dict[str, Any]] = []
        if host_name:
            entity_should.append({"term": {"host.name": host_name}})
        if user_name:
            entity_should.append({"term": {"user.name": user_name}})
        if source_ip:
            entity_should.append({"term": {"source.ip": source_ip}})

        if not entity_should:
            return {
                "source": source,
                "alert_id": alert_id,
                "window_minutes": window_minutes,
                "entities": {"host.name": host_name, "user.name": user_name, "source.ip": source_ip},
                "total": 0,
                "events": [],
            }

        safe_window = max(1, window_minutes)
        filters: list[dict[str, Any]] = [
            {"bool": {"should": entity_should, "minimum_should_match": 1}},
            {"terms": {"event.category": ["process", "network", "authentication"]}},
        ]

        start_iso: str | None = None
        end_iso: str | None = None
        if alert_ts:
            try:
                dt = datetime.fromisoformat(alert_ts)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                start_iso = (dt - timedelta(minutes=safe_window)).isoformat()
                end_iso = (dt + timedelta(minutes=safe_window)).isoformat()
                filters.append({"range": {"@timestamp": {"gte": start_iso, "lte": end_iso}}})
            except ValueError:
                pass

        clamped_limit = self._clamp_limit(limit)
        try:
            events_resp = await self.es_service.client.search(
                index="logs-*",
                query={"bool": {"filter": filters}},
                sort=[{"@timestamp": {"order": "asc", "unmapped_type": "date"}}],
                size=clamped_limit,
                timeout=DEFAULT_SEARCH_TIMEOUT,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("get_alert_event_chain_search_failed", alert_id=alert_id, error=str(e))
            return {"source": source, "error": str(e)}

        events, total = self._extract_hits(dict(events_resp))
        return {
            "source": source,
            "alert_id": alert_id,
            "alert_timestamp": alert_ts,
            "window_minutes": safe_window,
            "time_window": {"gte": start_iso, "lte": end_iso} if start_iso and end_iso else None,
            "entities": {"host.name": host_name, "user.name": user_name, "source.ip": source_ip},
            "total": total,
            "count": len(events),
            "events": events,
        }
