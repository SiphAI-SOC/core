"""EnrichmentService orkestratör testleri (MockTransport + AsyncMock, Redis'siz)."""

import json
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from src.core.config.settings import Settings
from src.integrations.external.enrichment import EnrichmentService

VT_STATS = {"harmless": 70, "malicious": 3, "suspicious": 1, "timeout": 0, "undetected": 10}


def wire_transports(service: EnrichmentService, vt_response: Any, aipdb_response: Any, gn_response: Any) -> None:
    def vt_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=vt_response)

    def aipdb_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=aipdb_response)

    def gn_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=gn_response)

    service.vt.client = httpx.AsyncClient(
        base_url=service.vt.BASE_URL, headers={"x-apikey": "k"}, transport=httpx.MockTransport(vt_handler)
    )
    service.abuseipdb.client = httpx.AsyncClient(
        base_url=service.abuseipdb.BASE_URL,
        headers={"Key": "k", "Accept": "application/json"},
        transport=httpx.MockTransport(aipdb_handler),
    )
    service.greynoise.client = httpx.AsyncClient(
        base_url=service.greynoise.BASE_URL, headers={"key": "k"}, transport=httpx.MockTransport(gn_handler)
    )


async def test_enrich_ip_full_pipeline(settings: Settings):
    service = EnrichmentService(settings)
    wire_transports(
        service,
        vt_response={"data": {"attributes": {"last_analysis_stats": VT_STATS}}},
        aipdb_response={"data": {"abuseConfidenceScore": 100, "totalReports": 42}},
        gn_response={"classification": "malicious", "noise": True, "riot": False},
    )

    result = await service.enrich_ip("6.6.6.6")
    await service.close()

    assert result["ioc_type"] == "ip"
    assert result["ioc_value"] == "6.6.6.6"
    assert result["verdict"] == "malicious"  # 4 (VT) + 1 (AIPDB) + 1 (GN)
    assert result["cached"] is False
    assert result["virustotal"]["last_analysis_stats"]["malicious"] == 3
    assert result["abuseipdb"]["abuse_confidence_score"] == 100
    assert result["greynoise"]["classification"] == "malicious"
    assert "enriched_at" in result


async def test_cache_hit_skips_http(settings: Settings):
    service = EnrichmentService(settings)

    cached_payload = {
        "ioc_type": "ip",
        "ioc_value": "8.8.8.8",
        "verdict": "benign",
        "virustotal": None,
        "abuseipdb": None,
        "greynoise": None,
    }
    mock_redis = AsyncMock()
    mock_redis.get.return_value = json.dumps(cached_payload)
    service.cache.client = mock_redis

    # HTTP transport'u çağrılırsa test patlar:
    def exploding_handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("cache hit durumunda HTTP isteği atılmamalı")

    service.vt.client = httpx.AsyncClient(
        base_url="https://www.virustotal.com/api/v3", transport=httpx.MockTransport(exploding_handler)
    )
    service.abuseipdb.client = httpx.AsyncClient(
        base_url="https://api.abuseipdb.com/api/v2", transport=httpx.MockTransport(exploding_handler)
    )
    service.greynoise.client = httpx.AsyncClient(
        base_url="https://api.greynoise.io", transport=httpx.MockTransport(exploding_handler)
    )

    result = await service.enrich_ip("8.8.8.8")
    await service.close()

    assert result["cached"] is True
    assert result["verdict"] == "benign"
    mock_redis.get.assert_awaited_once_with("enrichment:ip:8.8.8.8")


async def test_rate_limit_gate_yields_unknown_verdict(settings: Settings):
    service = EnrichmentService(settings)

    async def no_capacity() -> bool:
        return False

    service.rate_limiter.acquire_vt = no_capacity
    service.rate_limiter.acquire_abuseipdb = no_capacity
    service.rate_limiter.acquire_greynoise = no_capacity

    result = await service.enrich_ip("9.9.9.9")
    await service.close()

    assert result["virustotal"] == {"source": "virustotal", "error": "rate_limited"}
    assert result["abuseipdb"] == {"source": "abuseipdb", "error": "rate_limited"}
    assert result["greynoise"] == {"source": "greynoise", "error": "rate_limited"}
    assert result["verdict"] == "unknown"


async def test_batch_enrich_unsupported_ioc_type(settings: Settings):
    service = EnrichmentService(settings)

    results = await service.batch_enrich([{"ioc_type": "email", "ioc_value": "a@b.c"}])
    await service.close()

    assert results == [{"ioc_type": "email", "ioc_value": "a@b.c", "error": "unsupported_ioc_type"}]


async def test_single_source_ioc_has_none_for_other_sources(settings: Settings):
    service = EnrichmentService(settings)
    wire_transports(
        service,
        vt_response={"data": {"attributes": {"last_analysis_stats": VT_STATS, "registrar": "Test"}}},
        aipdb_response={},
        gn_response={},
    )

    result = await service.enrich_domain("example.com")
    await service.close()

    assert result["abuseipdb"] is None
    assert result["greynoise"] is None
    assert result["verdict"] == "malicious"  # VT malicious 3 + suspicious 1 = 4 >= 2


class TestVerdictCalculation:
    """ENRICHMENT_PIPELINE.md'deki tablonun birim testleri."""

    @pytest.fixture
    async def service(self, settings: Settings):
        s = EnrichmentService(settings)
        yield s
        await s.close()

    def test_nothing_seen_is_unknown(self, service: EnrichmentService):
        assert service._calculate_verdict() == "unknown"

    def test_vt_malicious_engines_alone_is_suspicious(self, service: EnrichmentService):
        vt = {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}
        assert service._calculate_verdict(vt=vt) == "suspicious"

    def test_vt_two_engines_is_malicious(self, service: EnrichmentService):
        vt = {"last_analysis_stats": {"malicious": 2, "suspicious": 0}}
        assert service._calculate_verdict(vt=vt) == "malicious"

    def test_abuseipdb_score_above_50_adds_one(self, service: EnrichmentService):
        aipdb = {"abuse_confidence_score": 75}
        assert service._calculate_verdict(abuseipdb=aipdb) == "suspicious"

    def test_greynoise_benign_cancels_one_point(self, service: EnrichmentService):
        vt = {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}
        gn = {"classification": "benign"}
        assert service._calculate_verdict(vt=vt, greynoise=gn) == "benign"

    def test_error_dicts_do_not_affect_verdict(self, service: EnrichmentService):
        err = {"source": "virustotal", "error": "timeout"}
        assert service._calculate_verdict(vt=err, abuseipdb=err, greynoise=err) == "unknown"
