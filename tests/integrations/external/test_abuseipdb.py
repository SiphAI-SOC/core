"""AbuseIPDBService testleri (httpx.MockTransport ile offline)."""

from typing import Any

import httpx
import pytest

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.external.abuseipdb import AbuseIPDBService

CHECK_RESPONSE = {
    "data": {
        "ipAddress": "118.25.6.39",
        "isPublic": True,
        "isWhitelisted": False,
        "abuseConfidenceScore": 100,
        "countryCode": "CN",
        "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Tencent Cloud Computing",
        "domain": "tencent.com",
        "hostnames": [],
        "isTor": False,
        "totalReports": 1,
        "numDistinctUsers": 1,
        "lastReportedAt": "2018-12-20T20:55:14+00:00",
    }
}


def make_service(settings: Settings, handler: Any) -> AbuseIPDBService:
    service = AbuseIPDBService(settings)
    service.client = httpx.AsyncClient(
        base_url=service.BASE_URL,
        headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
        transport=httpx.MockTransport(handler),
    )
    return service


async def test_enrich_ip_success_extracts_all_fields(settings):
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["params"] = dict(request.url.params)
        captured["key"] = request.headers.get("Key")
        captured["accept"] = request.headers.get("Accept")
        return httpx.Response(200, json=CHECK_RESPONSE)

    service = make_service(settings, handler)
    result = await service.enrich_ip("118.25.6.39")
    await service.close()

    assert captured["path"] == "/api/v2/check"
    assert captured["key"] == "aipdb-test-key"
    assert captured["accept"] == "application/json"
    assert captured["params"]["ipAddress"] == "118.25.6.39"
    assert result["abuse_confidence_score"] == 100
    assert result["total_reports"] == 1
    assert result["country_code"] == "CN"
    assert result["is_whitelisted"] is False
    assert result["is_tor"] is False
    assert result["domain"] == "tencent.com"
    assert result["last_reported_at"] == "2018-12-20T20:55:14+00:00"


async def test_default_max_age_days_is_90(settings):
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["params"] = dict(request.url.params)
        return httpx.Response(200, json=CHECK_RESPONSE)

    service = make_service(settings, handler)
    await service.enrich_ip("118.25.6.39")
    await service.close()

    assert captured["params"]["maxAgeInDays"] == "90"


async def test_custom_max_age_days_passed_through(settings):
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["params"] = dict(request.url.params)
        return httpx.Response(200, json=CHECK_RESPONSE)

    service = make_service(settings, handler)
    await service.enrich_ip("118.25.6.39", max_age_days=30)
    await service.close()

    assert captured["params"]["maxAgeInDays"] == "30"


async def test_rate_limited_429(settings):
    service = make_service(settings, lambda request: httpx.Response(429, headers={"Retry-After": "29241"}, json={}))
    result = await service.enrich_ip("118.25.6.39")
    await service.close()

    assert result == {"source": "abuseipdb", "error": "rate_limited"}


@pytest.mark.parametrize(("status", "expected"), [(422, "http_4xx"), (401, "http_4xx"), (503, "http_5xx")])
async def test_http_status_errors(settings, status, expected):
    service = make_service(settings, lambda request: httpx.Response(status, json={}))
    result = await service.enrich_ip("118.25.6.39")
    await service.close()

    assert result == {"source": "abuseipdb", "error": expected}


async def test_timeout(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    service = make_service(settings, handler)
    result = await service.enrich_ip("118.25.6.39")
    await service.close()

    assert result == {"source": "abuseipdb", "error": "timeout"}


async def test_parse_error_on_missing_data_key(settings):
    service = make_service(settings, lambda request: httpx.Response(200, json={"foo": "bar"}))
    result = await service.enrich_ip("118.25.6.39")
    await service.close()

    assert result == {"source": "abuseipdb", "error": "parse_error"}


async def test_empty_api_key_short_circuits_network(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("network must not be called with empty key")

    disabled = settings.model_copy(update={"abuseipdb_api_key": ""})
    service = make_service(disabled, handler)
    result = await service.enrich_ip("118.25.6.39")
    await service.close()

    assert result == {"source": "abuseipdb", "error": "api_key_not_configured"}
