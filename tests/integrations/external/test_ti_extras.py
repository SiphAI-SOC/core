"""Unit tests for ThreatIntelExtrasService using httpx.MockTransport."""

from __future__ import annotations

import json
from typing import Any

import httpx

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.external.ti_extras import ThreatIntelExtrasService


def _make_service(
    handler: Any,
    **settings_overrides: Any,
) -> ThreatIntelExtrasService:
    settings = Settings(**settings_overrides)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return ThreatIntelExtrasService(settings=settings, client=client)


async def test_lookup_whois_domain_and_ip() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/domain/example.com":
            return httpx.Response(
                200,
                json={
                    "ldhName": "example.com",
                    "handle": "DOM-1",
                    "status": ["active"],
                    "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
                    "nameservers": [{"ldhName": "ns1.example.com"}],
                },
            )
        if request.url.path == "/ip/8.8.8.8":
            return httpx.Response(
                200,
                json={"name": "LVLT-GOGL-8-8-8", "country": "US", "handle": "NET-8-8-8-0-1"},
            )
        return httpx.Response(404)

    svc = _make_service(handler)
    dom = await svc.lookup_whois("example.com")
    assert dom["source"] == "rdap"
    assert dom["type"] == "domain"
    assert dom["nameservers"] == ["ns1.example.com"]
    assert dom["events"]["registration"] == "2020-01-01T00:00:00Z"

    ip_res = await svc.lookup_whois("8.8.8.8")
    assert ip_res["type"] == "ip"
    assert ip_res["country"] == "US"


async def test_lookup_whois_http_errors_and_timeout() -> None:
    def handler_429(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    def handler_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    svc_429 = _make_service(handler_429)
    res_429 = await svc_429.lookup_whois("example.com")
    assert res_429["error"] == "rate_limited"

    svc_timeout = _make_service(handler_timeout)
    res_timeout = await svc_timeout.lookup_whois("example.com")
    assert res_timeout["error"] == "timeout"


async def test_get_ssl_certificate_info_dedupes() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "id": 1,
                    "common_name": "example.com",
                    "serial_number": "ABC",
                    "issuer_name": "Let's Encrypt",
                    "not_before": "2026-01-01",
                    "not_after": "2026-04-01",
                },
                {
                    "id": 2,
                    "common_name": "example.com",
                    "serial_number": "ABC",
                    "issuer_name": "Let's Encrypt",
                    "not_before": "2026-01-01",
                    "not_after": "2026-04-01",
                },
                {
                    "id": 3,
                    "common_name": "*.example.com",
                    "serial_number": "DEF",
                    "issuer_name": "Let's Encrypt",
                    "not_before": "2026-02-01",
                    "not_after": "2026-05-01",
                },
            ],
        )

    svc = _make_service(handler)
    res = await svc.get_ssl_certificate_info("example.com")
    assert res["source"] == "crtsh"
    assert res["count"] == 2
    assert res["certificates"][0]["common_name"] == "example.com"


async def test_lookup_cve_valid_invalid_and_not_found() -> None:
    captured_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_headers.update(dict(request.headers))
        if request.url.params.get("cveId") == "CVE-2024-0001":
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-0001",
                                "published": "2024-01-01T00:00:00.000",
                                "descriptions": [{"lang": "en", "value": "Test vuln"}],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "cvssData": {
                                                "baseScore": 9.8,
                                                "baseSeverity": "CRITICAL",
                                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                            }
                                        }
                                    ]
                                },
                                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"}],
                            }
                        }
                    ]
                },
            )
        return httpx.Response(200, json={"vulnerabilities": []})

    svc = _make_service(handler, nvd_api_key="test-nvd-key")
    bad = await svc.lookup_cve("NOT-A-CVE")
    assert bad["error"] == "invalid_cve_id"

    missing = await svc.lookup_cve("CVE-2024-9999")
    assert missing["error"] == "not_found"

    ok = await svc.lookup_cve("cve-2024-0001")
    assert ok["cve_id"] == "CVE-2024-0001"
    assert ok["cvss_score"] == 9.8
    assert ok["cvss_severity"] == "CRITICAL"
    assert captured_headers.get("apikey") == "test-nvd-key"


async def test_check_cisa_kev_caches_catalog() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={
                "catalogVersion": "2026.12.30",
                "vulnerabilities": [
                    {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j"},
                ],
            },
        )

    svc = _make_service(handler)
    hit = await svc.check_cisa_kev("CVE-2021-44228")
    miss = await svc.check_cisa_kev("CVE-2024-1234")
    assert hit["in_kev"] is True
    assert hit["entry"]["product"] == "Log4j"
    assert miss["in_kev"] is False
    assert calls == 1


def test_map_to_mitre_attack_by_id_and_keyword() -> None:
    svc = _make_service(lambda r: httpx.Response(404))
    by_id = svc.map_to_mitre_attack("T1059")
    ids = {m["id"] for m in by_id["matches"]}
    assert "T1059" in ids
    assert "T1059.001" in ids

    by_kw = svc.map_to_mitre_attack("powershell encodedcommand")
    assert any(m["id"] == "T1059.001" for m in by_kw["matches"])

    by_bf = svc.map_to_mitre_attack("SSH brute force")
    assert any(m["id"] == "T1110" for m in by_bf["matches"])


async def test_vt_methods_require_api_key() -> None:
    svc = _make_service(lambda r: httpx.Response(500), virustotal_api_key="")
    assert (await svc.get_passive_dns("example.com"))["error"] == "api_key_not_configured"
    assert (await svc.submit_url_to_sandbox("https://example.com"))["error"] == "api_key_not_configured"
    assert (await svc.submit_file_to_sandbox("abc123"))["error"] == "api_key_not_configured"
    assert (await svc.get_sandbox_report("an-1"))["error"] == "api_key_not_configured"


async def test_vt_passive_dns_and_sandbox_flow() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v3/domains/evil.example/resolutions":
            return httpx.Response(
                200,
                json={"data": [{"attributes": {"ip_address": "1.2.3.4", "date": 1700000000}}]},
            )
        if request.method == "POST" and request.url.path == "/api/v3/urls":
            return httpx.Response(200, json={"data": {"id": "u-123", "type": "analysis"}})
        if request.method == "POST" and request.url.path == "/api/v3/files/deadbeef/analyse":
            return httpx.Response(200, json={"data": {"id": "f-123", "type": "analysis"}})
        if request.url.path == "/api/v3/analyses/u-123":
            return httpx.Response(
                200,
                json={"data": {"attributes": {"status": "completed", "stats": {"malicious": 5}}}},
            )
        return httpx.Response(404)

    svc = _make_service(handler, virustotal_api_key="vt-key")
    pdns = await svc.get_passive_dns("evil.example")
    assert pdns["count"] == 1
    assert pdns["resolutions"][0]["ip_address"] == "1.2.3.4"

    sub_url = await svc.submit_url_to_sandbox("https://evil.example/phish")
    assert sub_url["analysis_id"] == "u-123"

    sub_file = await svc.submit_file_to_sandbox("deadbeef")
    assert sub_file["analysis_id"] == "f-123"

    report = await svc.get_sandbox_report("u-123")
    assert report["status"] == "completed"
    assert report["stats"]["malicious"] == 5


async def test_otx_and_hibp_missing_key_and_success() -> None:
    svc_no_key = _make_service(lambda r: httpx.Response(500), otx_api_key="", hibp_api_key="")
    assert (await svc_no_key.search_threat_feeds("1.2.3.4"))["error"] == "api_key_not_configured"
    assert (await svc_no_key.check_credential_leaks("user@example.com"))["error"] == "api_key_not_configured"

    def handler(request: httpx.Request) -> httpx.Response:
        if "otx.alienvault.com" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "reputation": 3,
                    "pulse_info": {
                        "count": 1,
                        "pulses": [{"id": "p1", "name": "APT Campaign", "tags": ["c2"]}],
                    },
                },
            )
        if "clean@example.com" in str(request.url):
            return httpx.Response(404)
        if "haveibeenpwned.com" in str(request.url):
            return httpx.Response(
                200,
                content=json.dumps(
                    [{"Name": "ExampleBreach", "Domain": "example.com", "BreachDate": "2023-05-01"}]
                ),
            )
        return httpx.Response(404)

    svc = _make_service(handler, otx_api_key="otx-k", hibp_api_key="hibp-k")
    otx = await svc.search_threat_feeds("1.2.3.4")
    assert otx["pulse_count"] == 1
    assert otx["pulses"][0]["name"] == "APT Campaign"

    hibp = await svc.check_credential_leaks("pwned@example.com")
    assert hibp["breached"] is True
    assert hibp["count"] == 1

    hibp_clean = await svc.check_credential_leaks("clean@example.com")
    assert hibp_clean["breached"] is False
    assert hibp_clean["count"] == 0


async def test_enrich_email_sender() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/domain/mailinator.com":
            return httpx.Response(200, json={"ldhName": "mailinator.com", "status": ["active"]})
        return httpx.Response(404)

    svc = _make_service(handler)
    bad = await svc.enrich_email_sender("not-an-email")
    assert bad["valid_format"] is False

    res = await svc.enrich_email_sender("attacker@mailinator.com")
    assert res["valid_format"] is True
    assert res["domain"] == "mailinator.com"
    assert res["is_disposable"] is True
    assert res["is_freemail"] is False
    assert res["whois"]["name"] == "mailinator.com"
