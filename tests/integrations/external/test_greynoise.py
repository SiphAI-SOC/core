"""GreyNoiseService testleri (httpx.MockTransport ile offline)."""

from typing import Any

import httpx
import pytest

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.external.greynoise import GreyNoiseService

COMMUNITY_RESPONSE = {
    "ip": "1.1.1.1",
    "noise": False,
    "riot": True,
    "classification": "benign",
    "name": "Cloudflare",
    "link": "https://viz.greynoise.io/riot/1.1.1.1",
    "last_seen": "2026-08-01",
    "message": "Success",
}


def make_service(settings: Settings, handler: Any) -> GreyNoiseService:
    service = GreyNoiseService(settings)
    headers = {"key": settings.greynoise_api_key} if settings.greynoise_api_key else {}
    service.client = httpx.AsyncClient(
        base_url=service.BASE_URL,
        headers=headers,
        transport=httpx.MockTransport(handler),
    )
    return service


async def test_enrich_ip_success(settings):
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["key"] = request.headers.get("key")
        return httpx.Response(200, json=COMMUNITY_RESPONSE)

    service = make_service(settings, handler)
    result = await service.enrich_ip("1.1.1.1")
    await service.close()

    assert captured["path"] == "/v3/community/1.1.1.1"
    assert captured["key"] == "gn-test-key"
    assert result["classification"] == "benign"
    assert result["noise"] is False
    assert result["riot"] is True
    assert result["name"] == "Cloudflare"
    assert result["last_seen"] == "2026-08-01"


async def test_empty_api_key_omits_header(settings):
    settings.greynoise_api_key = ""
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["has_key"] = "key" in request.headers
        return httpx.Response(200, json=COMMUNITY_RESPONSE)

    service = make_service(settings, handler)
    result = await service.enrich_ip("1.1.1.1")
    await service.close()

    assert captured["has_key"] is False
    assert result["classification"] == "benign"


async def test_404_is_neutral_not_error(settings):
    """Doküman: 404 = IP hiç gözlemlenmemiş; nötr sonuç dönmeli, error değil."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            404,
            json={"ip": "1.2.3.4", "noise": False, "riot": False, "message": "IP not observed"},
        )

    service = make_service(settings, handler)
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"classification": "unknown", "noise": False, "riot": False}


@pytest.mark.parametrize(("status", "expected"), [(400, "http_4xx"), (429, "rate_limited"), (500, "http_5xx")])
async def test_http_status_errors(settings, status, expected):
    service = make_service(settings, lambda request: httpx.Response(status, json={}))
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"source": "greynoise", "error": expected}


async def test_timeout(settings):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    service = make_service(settings, handler)
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"source": "greynoise", "error": "timeout"}


async def test_missing_classification_is_parse_error(settings):
    service = make_service(settings, lambda request: httpx.Response(200, json={"noise": True}))
    result = await service.enrich_ip("1.2.3.4")
    await service.close()

    assert result == {"source": "greynoise", "error": "parse_error"}
