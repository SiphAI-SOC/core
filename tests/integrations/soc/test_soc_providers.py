"""Unit tests for WazuhEDRProvider, Elastic SOC providers, stubs, and ReportService."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.elasticsearch.logs import SIEMLogService
from siphai_core.integrations.soc import (
    SUPPRESSION_INDEX,
    WATCHLIST_INDEX,
    ElasticDetectionProvider,
    ElasticIAMProvider,
    ElasticNetworkProvider,
    ReportService,
    UnconfiguredCloudProvider,
    UnconfiguredCMDBProvider,
    UnconfiguredEmailProvider,
)
from siphai_core.integrations.wazuh import WazuhEDRProvider


def _mock_es_service(search_result: dict[str, Any] | None = None) -> MagicMock:
    es = MagicMock()
    client = AsyncMock()
    client.search.return_value = search_result or {
        "hits": {"total": {"value": 0}, "hits": []}
    }
    client.index.return_value = {"result": "created"}
    es.client = client
    return es


async def test_wazuh_configured_api_and_auth() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "jwt-123"}})
        if request.url.path == "/agents":
            return httpx.Response(
                200,
                json={"data": {"affected_items": [{"id": "001", "name": "win-01"}]}},
            )
        if request.url.path == "/syscollector/001/processes":
            return httpx.Response(
                200,
                json={"data": {"affected_items": [{"pid": 4242, "name": "powershell.exe"}]}},
            )
        return httpx.Response(404)

    settings = Settings(
        wazuh_api_url="https://wazuh.local:55000",
        wazuh_api_username="admin",
        wazuh_api_password="secret",
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    provider = WazuhEDRProvider(settings=settings, client=client)

    hosts = await provider.get_host_details("win-01")
    assert hosts["source"] == "wazuh"
    assert hosts["count"] == 1
    assert hosts["agents"][0]["id"] == "001"

    procs = await provider.list_running_processes("001")
    assert procs["count"] == 1
    assert procs["processes"][0]["name"] == "powershell.exe"

    preview = await provider.isolate_host("001", "ransomware suspected", dry_run=True)
    assert preview["dry_run"] is True
    assert preview["status"] == "preview"


async def test_wazuh_unconfigured_falls_back_to_es() -> None:
    es = _mock_es_service(
        {
            "hits": {
                "total": {"value": 1},
                "hits": [{"_id": "1", "_source": {"host": {"name": "web-01"}, "process": {"name": "nginx"}}}],
            }
        }
    )
    siem = SIEMLogService(es)
    provider = WazuhEDRProvider(settings=Settings(), siem_logs=siem)

    res = await provider.get_host_details("web-01")
    assert res["source"] == "wazuh_es_fallback"
    assert res["count"] == 1

    not_cfg = await provider.kill_process("web-01", 123, "malicious", dry_run=False)
    assert not_cfg["error"] == "integration_not_configured"


async def test_elastic_iam_provider() -> None:
    es = _mock_es_service(
        {
            "hits": {
                "total": {"value": 2},
                "hits": [
                    {
                        "_id": "a1",
                        "_source": {
                            "user": {"name": "alice"},
                            "source": {"ip": "10.0.0.10"},
                            "host": {"name": "srv-01"},
                        },
                    },
                    {
                        "_id": "a2",
                        "_source": {
                            "user": {"name": "alice"},
                            "source": {"ip": "10.0.0.11"},
                            "host": {"name": "srv-02"},
                        },
                    },
                ],
            }
        }
    )
    iam = ElasticIAMProvider(SIEMLogService(es))

    ctx = await iam.get_user_context("alice")
    assert ctx["source"] == "elastic_iam"
    assert ctx["total_auth_events_7d"] == 2
    assert ctx["observed_source_ips"] == ["10.0.0.10", "10.0.0.11"]

    hist = await iam.get_user_login_history("alice")
    assert hist["count"] == 2

    priv = await iam.check_privilege_escalation_events("alice")
    assert priv["count"] == 2

    dry = await iam.disable_user_account("alice", "compromised", dry_run=True)
    assert dry["status"] == "preview"
    live = await iam.revoke_user_sessions("alice", "compromised", dry_run=False)
    assert live["error"] == "integration_not_configured"


async def test_elastic_network_provider() -> None:
    es = _mock_es_service(
        {
            "hits": {
                "total": {"value": 1},
                "hits": [{"_id": "w1", "_source": {"value": "1.2.3.4", "ioc_type": "ip"}}],
            }
        }
    )
    net = ElasticNetworkProvider(SIEMLogService(es), es_service=es)

    flows = await net.get_network_flows(src_ip="1.2.3.4")
    assert flows["count"] == 1

    check = await net.check_allowlist_or_blocklist("1.2.3.4")
    assert check["found"] is True
    assert check["count"] == 1

    block_preview = await net.block_ip("1.2.3.4", "c2", dry_run=True)
    assert block_preview["dry_run"] is True
    assert block_preview["status"] == "preview"


async def test_elastic_detection_provider() -> None:
    es = _mock_es_service(
        {
            "hits": {"total": {"value": 10}, "hits": []},
            "aggregations": {
                "by_status": {
                    "buckets": [
                        {"key": "open", "doc_count": 3},
                        {"key": "closed", "doc_count": 5},
                        {"key": "false_positive", "doc_count": 2},
                    ]
                }
            },
        }
    )
    det = ElasticDetectionProvider(es)

    bad_wl = await det.add_ioc_to_watchlist("ip", "1.2.3.4", None, "c2", "")
    assert bad_wl["error"] == "author_required"

    wl = await det.add_ioc_to_watchlist("ip", "1.2.3.4", "2027-01-01", "c2", "analyst1")
    assert wl["index"] == WATCHLIST_INDEX
    assert wl["watchlist_entry"]["value"] == "1.2.3.4"
    es.client.index.assert_awaited()

    sup = await det.propose_suppression_rule("rule-1", "source.ip:10.0.0.1", "scanner", "analyst1")
    assert sup["index"] == SUPPRESSION_INDEX
    assert sup["proposal"]["status"] == "proposed"

    fp = await det.get_rule_false_positive_rate("rule-1", days=30)
    assert fp["total_alerts"] == 10
    assert fp["closed_count"] == 7
    assert fp["false_positive_rate"] == 0.7


async def test_unconfigured_stubs() -> None:
    email = UnconfiguredEmailProvider()
    assert (await email.search_emails("phish"))["error"] == "integration_not_configured"
    assert (await email.quarantine_email("m1", "phish", dry_run=True))["status"] == "preview"

    cloud = UnconfiguredCloudProvider()
    assert (await cloud.get_cloud_audit_events())["error"] == "integration_not_configured"

    cmdb = UnconfiguredCMDBProvider()
    assert (await cmdb.get_asset_info("srv-01"))["error"] == "integration_not_configured"


async def test_report_service_generate_and_export_iocs() -> None:
    case_provider = AsyncMock()
    alert_provider = AsyncMock()

    case_provider.get_case.return_value = {
        "id": "cases:1",
        "references": [{"id": "alert-1", "type": "alert"}],
        "cases": {
            "title": "Suspected C2 Activity",
            "description": "Traffic to 203.0.113.10 and evil.com observed.",
            "severity": 4,
            "status": 10,
            "created_at": "2026-12-30T10:00:00Z",
        },
    }
    case_provider.list_comments.return_value = [
        {
            "created_by": {"username": "analyst"},
            "attachment": {"comment": "Payload at https://evil.com/drop.bin hash " + "a" * 64},
        }
    ]
    alert_provider.get_alert_by_id.return_value = {
        "_id": "alert-1",
        "kibana": {"alert": {"rule": {"name": "C2 Beacon"}}},
        "destination": {"ip": "198.51.100.7", "domain": "beacon.example.com"},
    }

    svc = ReportService()
    report = await svc.generate_incident_report(case_provider, alert_provider, "cases:1")
    assert report["summary"]["alert_count"] == 1
    assert "203.0.113.10" in report["iocs"]["ips"]
    assert "198.51.100.7" in report["iocs"]["ips"]
    assert "# Incident Report: Suspected C2 Activity" in report["markdown"]

    exported_json = await svc.export_iocs(case_provider, alert_provider, "cases:1", fmt="json")
    assert exported_json["format"] == "json"
    assert exported_json["total"] >= 4

    exported_csv = await svc.export_iocs(case_provider, alert_provider, "cases:1", fmt="csv")
    assert exported_csv["format"] == "csv"
    assert "203.0.113.10" in exported_csv["content"]

    exported_stix = await svc.export_iocs(case_provider, alert_provider, "cases:1", fmt="stix")
    assert exported_stix["format"] == "stix"
    assert exported_stix["bundle"]["type"] == "bundle"
    assert len(exported_stix["bundle"]["objects"]) == exported_stix["total"]

    case_provider.get_case.return_value = None
    missing = await svc.generate_incident_report(case_provider, alert_provider, "cases:missing")
    assert missing["error"] == "case_not_found"
