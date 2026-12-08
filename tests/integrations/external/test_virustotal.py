"""VirusTotalService testleri (httpx.MockTransport ile offline)."""

from typing import Any

import httpx
import pytest

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.external.virustotal import VirusTotalService, url_id


def make_service(settings: Settings, handler: Any) -> VirusTotalService:
    service = VirusTotalService(settings)
    service.client = httpx.AsyncClient(
        base_url=service.BASE_URL,
        headers={"x-apikey": settings.virustotal_api_key},
        transport=httpx.MockTransport(handler),
    )
    return service


IP_ATTRIBUTES = {
    "last_analysis_stats": {"harmless": 70, "malicious": 3, "suspicious": 1, "timeout": 0, "undetected": 10},
    "reputation": -5,
    "country": "US",
    "tags": ["scanner"],
}


async def test_enrich_ip_success(settings):
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["apikey"] = request.headers.get("x-apikey")
        return httpx.Response(200, json={"data": {"attributes": IP_ATTRIBUTES}})

    service = make_service(settings, handler)
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert captured["path"] == "/api/v3/ip_addresses/1.2.3.4"
    assert captured["apikey"] == "vt-test-key"
    assert result["country"] == "US"
    assert result["reputation"] == -5
    assert result["last_analysis_stats"]["malicious"] == 3
    assert "error" not in result


def test_url_id_strips_padding():
    assert url_id("https://example.com") == "aHR0cHM6Ly9leGFtcGxlLmNvbQ"


async def test_enrich_domain_success(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        assert "/api/v3/domains/example.com" in str(request.url)
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "harmless": 80,
                            "malicious": 0,
                            "suspicious": 0,
                            "timeout": 0,
                            "undetected": 5,
                        },
                        "registrar": "MarkMonitor Inc.",
                        "creation_date": 1106675546,
                        "categories": {"BitDefender": "business"},
                    }
                }
            },
        )

    service = make_service(settings, handler)
    result = await service.enrich_domain("example.com")
    await service.close()

    assert result["registrar"] == "MarkMonitor Inc."
    assert result["creation_date"] == 1106675546


async def test_enrich_hash_includes_threat_label(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "md5": "a" * 32,
                        "sha1": "b" * 40,
                        "sha256": "c" * 64,
                        "size": 4096,
                        "type_description": "PE executable",
                        "popular_threat_classification": {"suggested_threat_label": "trojan.agent/generic"},
                    }
                }
            },
        )

    service = make_service(settings, handler)
    result = await service.enrich_hash("c" * 64)
    await service.close()

    assert result["type_description"] == "PE executable"
    assert result["popular_threat_classification"]["suggested_threat_label"] == "trojan.agent/generic"


@pytest.mark.parametrize(
    ("status", "expected"),
    [(429, "rate_limited"), (500, "http_5xx"), (404, "http_4xx"), (401, "http_4xx")],
)
async def test_http_status_errors(settings, status, expected):
    service = make_service(settings, lambda request: httpx.Response(status, json={}))
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"source": "virustotal", "error": expected}


async def test_timeout_returns_error_dict(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    service = make_service(settings, handler)
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"source": "virustotal", "error": "timeout"}


async def test_network_error(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    service = make_service(settings, handler)
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"source": "virustotal", "error": "network"}


async def test_unexpected_shape_returns_parse_error(settings):
    service = make_service(settings, lambda request: httpx.Response(200, json={"unexpected": True}))
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"source": "virustotal", "error": "parse_error"}


async def test_empty_api_key_short_circuits_network(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("network must not be called with empty key")

    disabled = settings.model_copy(update={"virustotal_api_key": ""})
    service = make_service(disabled, handler)
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"source": "virustotal", "error": "api_key_not_configured"}
