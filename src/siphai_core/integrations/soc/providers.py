"""Elasticsearch-backed SOC providers and unconfigured adapter stubs (Issue #41)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

import structlog

from siphai_core.core.interfaces.soc_providers import (
    CloudProvider,
    CMDBProvider,
    DetectionProvider,
    EmailProvider,
    IAMProvider,
    NetworkProvider,
)
from siphai_core.integrations.elasticsearch.logs import SIEMLogService
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

WATCHLIST_INDEX = "siphai-watchlist"
SUPPRESSION_INDEX = "siphai-suppression-proposals"
ALERTS_INDEX = ".alerts-*"


def _preview_or_not_configured(
    source: str,
    action: str,
    *,
    dry_run: bool,
    target: dict[str, Any],
    reason: str = "",
) -> dict[str, Any]:
    if dry_run:
        return {
            "source": source,
            "action": action,
            "dry_run": True,
            "status": "preview",
            "reason": reason,
            "target": target,
            "configured": False,
        }
    return {
        "source": source,
        "action": action,
        "dry_run": False,
        "target": target,
        "error": "integration_not_configured",
    }


class ElasticIAMProvider(IAMProvider):
    """IAM provider reading identity/auth events from Elasticsearch via SIEMLogService."""

    def __init__(self, siem_logs: SIEMLogService) -> None:
        self.siem_logs = siem_logs

    async def get_user_context(self, username_or_id: str) -> dict[str, Any]:
        user = username_or_id.strip()
        auth_res = await self.siem_logs.search_authentication_logs(
            username=user,
            time_range="7d",
            limit=50,
        )
        if "error" in auth_res:
            return {"source": "elastic_iam", "error": auth_res["error"]}

        logs: list[dict[str, Any]] = auth_res.get("logs", [])
        source_ips = sorted(
            {
                str(ev["source"]["ip"])
                for ev in logs
                if isinstance(ev.get("source"), dict) and ev["source"].get("ip")
            }
        )
        hosts = sorted(
            {
                str(ev["host"]["name"])
                for ev in logs
                if isinstance(ev.get("host"), dict) and ev["host"].get("name")
            }
        )
        return {
            "source": "elastic_iam",
            "user": user,
            "total_auth_events_7d": auth_res.get("total", 0),
            "observed_source_ips": source_ips,
            "observed_hosts": hosts,
            "recent_events": logs[:10],
        }

    async def get_user_login_history(
        self,
        username_or_id: str,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        res = await self.siem_logs.search_authentication_logs(
            username=username_or_id.strip(),
            time_range=time_range,
            limit=limit,
        )
        if "error" in res:
            return {"source": "elastic_iam", "error": res["error"]}
        return {
            "source": "elastic_iam",
            "user": username_or_id.strip(),
            "total": res.get("total", 0),
            "count": res.get("count", 0),
            "events": res.get("logs", []),
        }

    async def check_privilege_escalation_events(
        self,
        username_or_id: str,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        user = username_or_id.strip()
        query = (
            f'(user.name:"{user}" OR winlog.event_data.TargetUserName:"{user}") AND '
            '(event.action:*priv* OR event.action:*sudo* OR event.action:*role* OR '
            'event.action:*group* OR message:*sudo* OR winlog.event_id:(4672 OR 4728 OR 4732 OR 4756))'
        )
        res = await self.siem_logs.query_logs(
            query=query,
            index="logs-*,winlogbeat-*,.alerts-*",
            time_range=time_range,
            limit=limit,
        )
        if "error" in res:
            return {"source": "elastic_iam", "error": res["error"]}
        return {
            "source": "elastic_iam",
            "user": user,
            "total": res.get("total", 0),
            "count": res.get("count", 0),
            "events": res.get("logs", []),
        }

    async def disable_user_account(
        self,
        username_or_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return _preview_or_not_configured(
            "elastic_iam",
            "disable_user_account",
            dry_run=dry_run,
            reason=reason,
            target={"user": username_or_id},
        )

    async def revoke_user_sessions(
        self,
        username_or_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return _preview_or_not_configured(
            "elastic_iam",
            "revoke_user_sessions",
            dry_run=dry_run,
            reason=reason,
            target={"user": username_or_id},
        )

    async def force_password_reset(
        self,
        username_or_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return _preview_or_not_configured(
            "elastic_iam",
            "force_password_reset",
            dry_run=dry_run,
            reason=reason,
            target={"user": username_or_id},
        )

    async def reset_user_mfa(
        self,
        username_or_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return _preview_or_not_configured(
            "elastic_iam",
            "reset_user_mfa",
            dry_run=dry_run,
            reason=reason,
            target={"user": username_or_id},
        )


class ElasticNetworkProvider(NetworkProvider):
    """Network provider reading flow/WAF/VPN logs from ES and checking siphai-watchlist."""

    def __init__(self, siem_logs: SIEMLogService, es_service: ElasticsearchService | None = None) -> None:
        self.siem_logs = siem_logs
        self.es_service = es_service or siem_logs.es_service

    async def get_network_flows(
        self,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        port: int | None = None,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        res = await self.siem_logs.search_firewall_logs(
            src_ip=src_ip,
            dst_ip=dst_ip,
            port=port,
            time_range=time_range,
            limit=limit,
        )
        if "error" in res:
            return {"source": "elastic_network", "error": res["error"]}
        return {
            "source": "elastic_network",
            "total": res.get("total", 0),
            "count": res.get("count", 0),
            "flows": res.get("logs", []),
        }

    async def get_waf_events(
        self,
        source_ip: str | None = None,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        res = await self.siem_logs.search_proxy_web_logs(
            user_or_ip=source_ip,
            time_range=time_range,
            limit=limit,
        )
        if "error" in res:
            return {"source": "elastic_network", "error": res["error"]}
        return {
            "source": "elastic_network",
            "total": res.get("total", 0),
            "count": res.get("count", 0),
            "events": res.get("logs", []),
        }

    async def get_vpn_logs(
        self,
        username_or_ip: str | None = None,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        base = "(event.dataset:*vpn* OR network.protocol:vpn OR message:*vpn*)"
        query = (
            f'{base} AND (user.name:"{username_or_ip}" OR source.ip:"{username_or_ip}")'
            if username_or_ip
            else base
        )
        res = await self.siem_logs.query_logs(
            query=query,
            index="logs-*",
            time_range=time_range,
            limit=limit,
        )
        if "error" in res:
            return {"source": "elastic_network", "error": res["error"]}
        return {
            "source": "elastic_network",
            "total": res.get("total", 0),
            "count": res.get("count", 0),
            "events": res.get("logs", []),
        }

    async def check_allowlist_or_blocklist(self, value: str) -> dict[str, Any]:
        if self.es_service.client is None:
            return {"source": "elastic_network", "error": "Elasticsearch client is not connected"}
        target = value.strip()
        try:
            response = await self.es_service.client.search(
                index=WATCHLIST_INDEX,
                query={"term": {"value": target}},
                size=10,
            )
            hits = response.get("hits", {}).get("hits", [])
            entries = [{"_id": h.get("_id"), **(h.get("_source") or {})} for h in hits]
            return {
                "source": "elastic_network",
                "value": target,
                "found": len(entries) > 0,
                "count": len(entries),
                "entries": entries,
            }
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().warning("Watchlist check failed", value=target, error=str(e))
            return {"source": "elastic_network", "value": target, "found": False, "count": 0, "entries": [], "note": str(e)}

    async def block_ip(
        self,
        ip: str,
        reason: str,
        *,
        expiration: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return _preview_or_not_configured(
            "elastic_network",
            "block_ip",
            dry_run=dry_run,
            reason=reason,
            target={"ip": ip, "expiration": expiration},
        )

    async def block_domain_or_url(
        self,
        domain_or_url: str,
        reason: str,
        *,
        expiration: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return _preview_or_not_configured(
            "elastic_network",
            "block_domain_or_url",
            dry_run=dry_run,
            reason=reason,
            target={"domain_or_url": domain_or_url, "expiration": expiration},
        )

    async def block_hash_globally(
        self,
        file_hash: str,
        reason: str,
        *,
        expiration: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return _preview_or_not_configured(
            "elastic_network",
            "block_hash_globally",
            dry_run=dry_run,
            reason=reason,
            target={"file_hash": file_hash, "expiration": expiration},
        )


class ElasticDetectionProvider(DetectionProvider):
    """Fully Elasticsearch-backed detection engineering provider."""

    def __init__(self, es_service: ElasticsearchService) -> None:
        self.es_service = es_service

    async def add_ioc_to_watchlist(
        self,
        ioc_type: str,
        value: str,
        expiration: str | None,
        reason: str,
        author: str,
    ) -> dict[str, Any]:
        source = "elastic_detection"
        if not author or not author.strip():
            return {"source": source, "error": "author_required"}
        if self.es_service.client is None:
            return {"source": source, "error": "Elasticsearch client is not connected"}

        normalized_type = ioc_type.strip().lower()
        normalized_value = value.strip()
        if not normalized_type or not normalized_value:
            return {"source": source, "error": "invalid_input"}

        doc_id = hashlib.sha256(f"{normalized_type}|{normalized_value}".encode()).hexdigest()[:32]
        now = datetime.now(UTC).isoformat()
        document = {
            "ioc_type": normalized_type,
            "value": normalized_value,
            "expiration": expiration,
            "reason": reason,
            "author": author.strip(),
            "created_at": now,
            "status": "active",
        }
        try:
            await self.es_service.client.index(
                index=WATCHLIST_INDEX,
                id=doc_id,
                document=document,
                refresh="wait_for",
            )
            return {
                "source": source,
                "index": WATCHLIST_INDEX,
                "id": doc_id,
                "watchlist_entry": document,
            }
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("add_ioc_to_watchlist_failed", error=str(e))
            return {"source": source, "error": str(e)}

    async def propose_suppression_rule(
        self,
        rule_id: str,
        condition: str,
        justification: str,
        author: str,
    ) -> dict[str, Any]:
        source = "elastic_detection"
        if not author or not author.strip():
            return {"source": source, "error": "author_required"}
        if self.es_service.client is None:
            return {"source": source, "error": "Elasticsearch client is not connected"}

        clean_rule = rule_id.strip()
        clean_condition = condition.strip()
        if not clean_rule or not clean_condition:
            return {"source": source, "error": "invalid_input"}

        doc_id = hashlib.sha256(f"{clean_rule}|{clean_condition}".encode()).hexdigest()[:32]
        now = datetime.now(UTC).isoformat()
        document = {
            "rule_id": clean_rule,
            "condition": clean_condition,
            "justification": justification,
            "author": author.strip(),
            "status": "proposed",
            "created_at": now,
        }
        try:
            await self.es_service.client.index(
                index=SUPPRESSION_INDEX,
                id=doc_id,
                document=document,
                refresh="wait_for",
            )
            return {
                "source": source,
                "index": SUPPRESSION_INDEX,
                "id": doc_id,
                "proposal": document,
            }
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("propose_suppression_rule_failed", error=str(e))
            return {"source": source, "error": str(e)}

    async def get_rule_false_positive_rate(self, rule_id: str, days: int = 30) -> dict[str, Any]:
        source = "elastic_detection"
        if self.es_service.client is None:
            return {"source": source, "error": "Elasticsearch client is not connected"}

        safe_days = max(1, days)
        clean_rule = rule_id.strip()
        query: dict[str, Any] = {
            "bool": {
                "filter": [
                    {
                        "bool": {
                            "should": [
                                {"term": {"kibana.alert.rule.id": clean_rule}},
                                {"term": {"kibana.alert.rule.rule_id": clean_rule}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                    {"range": {"@timestamp": {"gte": f"now-{safe_days}d", "lte": "now"}}},
                ]
            }
        }
        try:
            response = await self.es_service.client.search(
                index=ALERTS_INDEX,
                query=query,
                size=0,
                aggs={
                    "by_status": {
                        "terms": {"field": "kibana.alert.workflow_status", "size": 20}
                    }
                },
            )
            raw_total = response.get("hits", {}).get("total", 0)
            total = int(raw_total.get("value", 0)) if isinstance(raw_total, dict) else int(raw_total)
            buckets = response.get("aggregations", {}).get("by_status", {}).get("buckets", [])
            status_counts: dict[str, int] = {
                str(b.get("key")): int(b.get("doc_count", 0)) for b in buckets
            }
            closed_count = status_counts.get("closed", 0) + status_counts.get("false_positive", 0)
            fp_rate = round(closed_count / total, 4) if total > 0 else 0.0
            return {
                "source": source,
                "rule_id": clean_rule,
                "days": safe_days,
                "total_alerts": total,
                "closed_count": closed_count,
                "false_positive_rate": fp_rate,
                "status_breakdown": status_counts,
            }
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("get_rule_false_positive_rate_failed", error=str(e))
            return {"source": source, "error": str(e)}


class UnconfiguredEmailProvider(EmailProvider):
    """Stub email security provider returning integration_not_configured."""

    async def search_emails(self, query: str, time_range: str = "7d", limit: int = 50) -> dict[str, Any]:
        return {"source": "email", "error": "integration_not_configured"}

    async def get_email_headers(self, message_id: str) -> dict[str, Any]:
        return {"source": "email", "error": "integration_not_configured"}

    async def quarantine_email(
        self,
        message_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return _preview_or_not_configured(
            "email",
            "quarantine_email",
            dry_run=dry_run,
            reason=reason,
            target={"message_id": message_id},
        )


class UnconfiguredCloudProvider(CloudProvider):
    """Stub cloud security provider returning integration_not_configured."""

    async def get_cloud_audit_events(
        self,
        principal: str | None = None,
        service: str | None = None,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        return {"source": "cloud", "error": "integration_not_configured"}

    async def get_resource_exposure(self, resource_id: str) -> dict[str, Any]:
        return {"source": "cloud", "error": "integration_not_configured"}


class UnconfiguredCMDBProvider(CMDBProvider):
    """Stub CMDB provider returning integration_not_configured."""

    async def get_asset_info(self, hostname_or_ip: str) -> dict[str, Any]:
        return {"source": "cmdb", "error": "integration_not_configured"}

    async def search_assets(self, query: str, limit: int = 50) -> dict[str, Any]:
        return {"source": "cmdb", "error": "integration_not_configured"}
