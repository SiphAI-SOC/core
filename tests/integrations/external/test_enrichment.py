"""EnrichmentService orkestratör testleri (MockTransport + AsyncMock, Redis'siz)."""

import json
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import redis.asyncio as redis

from src.core.config.settings import Settings
from src.integrations.external.enrichment import EnrichmentService

VT_STATS = {"harmless": 20, "malicious": 60, "suspicious": 10, "timeout": 0, "undetected": 10}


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
    # VT subscore 70/100 + AIPDB 100 + GN 100 -> ortalama 90 -> malicious
    assert result["verdict"] == "malicious"
    assert result["risk_score"] == pytest.approx(90.0)
    assert result["cached"] is False
    assert result["virustotal"]["last_analysis_stats"]["malicious"] == 60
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


async def test_cache_hit_resets_degraded_flag(settings: Settings):
    """Önceki bir cache hatası degraded=True yapsa bile başarılı bir get
    (cache hit) bayrağı temizlemeli — hit/miss tutarlılığı (Yorum 4)."""
    service = EnrichmentService(settings)
    service.cache.degraded = True  # prior cache failure

    payload = {
        "ioc_type": "ip",
        "ioc_value": "8.8.8.8",
        "verdict": "benign",
        "virustotal": None,
        "abuseipdb": None,
        "greynoise": None,
    }
    mock_redis = AsyncMock()
    mock_redis.get.return_value = json.dumps(payload)
    service.cache.client = mock_redis

    result = await service.enrich_ip("8.8.8.8")
    await service.close()

    assert result["cached"] is True
    assert result["degraded"] is False  # successful get clears the degraded flag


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


async def test_error_result_is_not_cached(settings: Settings):
    """Kaynak hatası içeren sonuç cache'e yazılmamalı (Yorum 2)."""
    service = EnrichmentService(settings)

    async def no_capacity() -> bool:
        return False

    service.rate_limiter.acquire_vt = no_capacity
    service.rate_limiter.acquire_abuseipdb = no_capacity
    service.rate_limiter.acquire_greynoise = no_capacity

    mock_redis = AsyncMock()
    mock_redis.get.return_value = None
    service.cache.client = mock_redis

    result = await service.enrich_ip("9.9.9.9")
    await service.close()

    assert result["verdict"] == "unknown"
    assert result["virustotal"] == {"source": "virustotal", "error": "rate_limited"}
    mock_redis.setex.assert_not_awaited()


async def test_successful_result_is_cached(settings: Settings):
    """Tüm kaynaklar başarılıysa sonuç cache'e yazılmalı."""
    service = EnrichmentService(settings)
    wire_transports(
        service,
        vt_response={"data": {"attributes": {"last_analysis_stats": VT_STATS}}},
        aipdb_response={"data": {"abuseConfidenceScore": 100, "totalReports": 42}},
        gn_response={"classification": "malicious", "noise": True, "riot": False},
    )

    mock_redis = AsyncMock()
    mock_redis.get.return_value = None
    service.cache.client = mock_redis

    result = await service.enrich_ip("7.7.7.7")
    await service.close()

    assert result["verdict"] == "malicious"
    assert result["degraded"] is False
    mock_redis.setex.assert_awaited_once()


async def test_degraded_flag_when_cache_unavailable(settings: Settings):
    """Cache erişilemezse sonuç degraded: true işareti taşır (Yorum 4)."""
    service = EnrichmentService(settings)
    wire_transports(
        service,
        vt_response={"data": {"attributes": {"last_analysis_stats": VT_STATS}}},
        aipdb_response={"data": {"abuseConfidenceScore": 100, "totalReports": 42}},
        gn_response={"classification": "malicious", "noise": True, "riot": False},
    )
    service.cache.client = None  # cache yok

    result = await service.enrich_ip("5.5.5.5")
    await service.close()

    assert result["verdict"] == "malicious"
    assert result["degraded"] is True


async def test_degraded_flag_set_on_cache_write_error(settings: Settings):
    """Cache yazım hatası sonucu degraded olarak işaretler."""
    service = EnrichmentService(settings)
    wire_transports(
        service,
        vt_response={"data": {"attributes": {"last_analysis_stats": VT_STATS}}},
        aipdb_response={"data": {"abuseConfidenceScore": 100, "totalReports": 42}},
        gn_response={"classification": "malicious", "noise": True, "riot": False},
    )

    mock_redis = AsyncMock()
    mock_redis.get.return_value = None
    mock_redis.setex.side_effect = redis.RedisError("connection lost")
    service.cache.client = mock_redis

    result = await service.enrich_ip("4.4.4.4")
    await service.close()

    assert result["verdict"] == "malicious"
    assert result["degraded"] is True


async def test_batch_enrich_unsupported_ioc_type(settings: Settings):
    service = EnrichmentService(settings)

    results = await service.batch_enrich([{"ioc_type": "email", "ioc_value": "a@b.c"}])
    await service.close()

    assert results == [{"ioc_type": "email", "ioc_value": "a@b.c", "error": "unsupported_ioc_type"}]


async def test_batch_skips_remaining_when_quota_exhausted(settings: Settings):
    """Kota doluysa IOC'ler skipped_quota ile döner, API'ye istek atılmaz (Yorum 1)."""
    service = EnrichmentService(settings)
    wire_transports(
        service,
        vt_response={"data": {"attributes": {"last_analysis_stats": VT_STATS}}},
        aipdb_response={"data": {"abuseConfidenceScore": 0, "totalReports": 0}},
        gn_response={"classification": "unknown"},
    )
    service.rate_limiter.has_capacity_vt = lambda: False

    results = await service.batch_enrich(
        [
            {"ioc_type": "ip", "ioc_value": "1.1.1.1"},
            {"ioc_type": "hash", "ioc_value": "d" * 64},
            {"ioc_type": "email", "ioc_value": "a@b.c"},
        ]
    )
    await service.close()

    assert results[0] == {"ioc_type": "ip", "ioc_value": "1.1.1.1", "source": "virustotal", "error": "skipped_quota"}
    assert results[1] == {"ioc_type": "hash", "ioc_value": "d" * 64, "source": "virustotal", "error": "skipped_quota"}
    assert results[2] == {"ioc_type": "email", "ioc_value": "a@b.c", "error": "unsupported_ioc_type"}


async def test_batch_processes_in_arrival_order_until_quota(settings: Settings):
    """Gönderim sırasını korur: kota yeten kadar işler, kalanları skipped_quota yapar."""
    service = EnrichmentService(settings)
    wire_transports(
        service,
        vt_response={"data": {"attributes": {"last_analysis_stats": VT_STATS}}},
        aipdb_response={"data": {"abuseConfidenceScore": 0, "totalReports": 0}},
        gn_response={"classification": "unknown"},
    )

    # Gate ilk 2 IOC'yi geçirsin, sonrası için kota tükenmiş görünsün.
    gate_calls = {"n": 0}

    def vt_gate() -> bool:
        gate_calls["n"] += 1
        return gate_calls["n"] <= 2

    service.rate_limiter.has_capacity_vt = vt_gate

    hashes = [{"ioc_type": "hash", "ioc_value": f"h{i}" * 32} for i in range(5)]
    results = await service.batch_enrich(hashes)
    await service.close()

    assert len(results) == 5
    processed = [r for r in results if "error" not in r]
    skipped = [r for r in results if r.get("error") == "skipped_quota"]
    assert [r["ioc_value"] for r in processed] == [f"h{i}" * 32 for i in range(2)]
    assert [r["ioc_value"] for r in skipped] == [f"h{i}" * 32 for i in range(2, 5)]
    assert all(r["source"] == "virustotal" for r in skipped)


async def test_batch_gate_allows_vt_only_iocs_when_aipdb_depleted(settings: Settings):
    """AbuseIPDB kotası doluysa yalnızca IP'ler skippelenir; hash/domain/url devam eder."""
    service = EnrichmentService(settings)
    wire_transports(
        service,
        vt_response={"data": {"attributes": {"last_analysis_stats": VT_STATS}}},
        aipdb_response={"data": {"abuseConfidenceScore": 0, "totalReports": 0}},
        gn_response={"classification": "unknown"},
    )
    service.rate_limiter.has_capacity_abuseipdb = lambda: False

    results = await service.batch_enrich(
        [
            {"ioc_type": "ip", "ioc_value": "1.1.1.1"},
            {"ioc_type": "domain", "ioc_value": "example.com"},
        ]
    )
    await service.close()

    assert results[0] == {"ioc_type": "ip", "ioc_value": "1.1.1.1", "source": "abuseipdb", "error": "skipped_quota"}
    assert results[1].get("ioc_type") == "domain"
    assert "error" not in results[1]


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
    # VT tek kaynak: (60+10)/100 = 70 -> malicious eşiği
    assert result["verdict"] == "malicious"


class TestVerdictCalculation:
    """ENRICHMENT_PIPELINE.md'deki ağırlıklı-normalize tablonun birim testleri (Yorum 3)."""

    @pytest.fixture
    async def service(self, settings: Settings):
        s = EnrichmentService(settings)
        yield s
        await s.close()

    def test_nothing_seen_is_unknown(self, service: EnrichmentService):
        assert service._calculate_verdict() == "unknown"

    def test_error_dicts_do_not_affect_verdict(self, service: EnrichmentService):
        err = {"source": "virustotal", "error": "timeout"}
        assert service._calculate_verdict(vt=err, abuseipdb=err, greynoise=err) == "unknown"

    def test_vt_without_stats_is_no_signal(self, service: EnrichmentService):
        assert service._calculate_verdict(vt={"reputation": -5}) == "unknown"

    @pytest.mark.parametrize(
        ("stats", "expected"),
        [
            # 14/20 = 70 -> eşiğin tam üstü
            ({"malicious": 14, "suspicious": 0, "harmless": 6, "undetected": 0, "timeout": 0}, "malicious"),
            # 5/15 ≈ 33 -> suspicious aralığı
            ({"malicious": 5, "suspicious": 0, "harmless": 10, "undetected": 0, "timeout": 0}, "suspicious"),
            # 1/100 = 1 -> benign
            ({"malicious": 1, "suspicious": 0, "harmless": 99, "undetected": 0, "timeout": 0}, "benign"),
        ],
    )
    def test_vt_alone_follows_thresholds(self, service: EnrichmentService, stats, expected):
        assert service._calculate_verdict(vt={"last_analysis_stats": stats}) == expected

    @pytest.mark.parametrize(
        ("score", "expected"),
        [(75, "malicious"), (50, "suspicious"), (10, "benign")],
    )
    def test_abuseipdb_alone_follows_thresholds(self, service: EnrichmentService, score, expected):
        assert service._calculate_verdict(abuseipdb={"abuse_confidence_score": score}) == expected

    def test_greynoise_alone(self, service: EnrichmentService):
        assert service._calculate_verdict(greynoise={"classification": "malicious"}) == "malicious"
        assert service._calculate_verdict(greynoise={"classification": "benign"}) == "benign"
        assert service._calculate_verdict(greynoise={"classification": "unknown"}) == "unknown"

    def test_weighted_average_uses_all_sources(self, service: EnrichmentService):
        vt = {"last_analysis_stats": {"malicious": 14, "suspicious": 0, "harmless": 6, "undetected": 0, "timeout": 0}}
        # (70 + 100) / 2 = 85 -> malicious (tek kaynak tek başına belirleyemez)
        assert service._calculate_verdict(vt=vt, abuseipdb={"abuse_confidence_score": 100}) == "malicious"

    def test_settings_weights_are_applied(self, service: EnrichmentService):
        service.settings.verdict_weight_greynoise = 3.0
        vt = {"last_analysis_stats": {"malicious": 14, "suspicious": 0, "harmless": 6, "undetected": 0, "timeout": 0}}
        # (70*1 + 0*3) / 4 = 17.5 -> benign
        assert service._calculate_verdict(vt=vt, greynoise={"classification": "benign"}) == "benign"
        assert service._risk_score(vt=vt, greynoise={"classification": "benign"}) == pytest.approx(17.5)
