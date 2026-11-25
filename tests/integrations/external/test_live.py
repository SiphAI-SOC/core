"""Gerçek dış API'leri çağıran entegrasyon testleri.

Çalıştırmak için (anahtarlar .env'de olmalı):
    RUN_LIVE_TESTS=1 uv run pytest tests/integrations/external/test_live.py -v -m live

Varsayılan pytest koşularında bu dosya atlanır (kota yakmamak için).
Not: GreyNoise anahtarı yoksa anonim erişim kullanılır (günde 10 sorgu).
"""

import os

import pytest

from siphai_core.core.config.settings import get_settings
from siphai_core.integrations.external.abuseipdb import AbuseIPDBService
from siphai_core.integrations.external.enrichment import EnrichmentService
from siphai_core.integrations.external.greynoise import GreyNoiseService
from siphai_core.integrations.external.virustotal import VirusTotalService

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.getenv("RUN_LIVE_TESTS") != "1", reason="RUN_LIVE_TESTS=1 gerekli"),
]

BENIGN_IP = "8.8.8.8"  # Google DNS: her üç kaynakta da temiz/iyi bilinen IP
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


async def test_virustotal_live_ip():
    settings = get_settings()
    if not settings.virustotal_api_key:
        pytest.skip("VIRUSTOTAL_API_KEY yok")

    service = VirusTotalService(settings)
    result = await service.enrich_ip(BENIGN_IP)
    await service.close()

    assert "error" not in result, f"VT hata döndürdü: {result}"
    stats = result["last_analysis_stats"]
    assert isinstance(stats, dict) and "harmless" in stats
    print(f"\nVT live 8.8.8.8 -> malicious={stats.get('malicious')}, reputation={result.get('reputation')}")


async def test_virustotal_live_known_malicious_hash():
    settings = get_settings()
    if not settings.virustotal_api_key:
        pytest.skip("VIRUSTOTAL_API_KEY yok")

    service = VirusTotalService(settings)
    result = await service.enrich_hash(EICAR_SHA256)  # EICAR test dosyası
    await service.close()

    assert "error" not in result, f"VT hata döndürdü: {result}"
    stats = result["last_analysis_stats"]
    assert stats["malicious"] > 0, f"EICAR malicious çıkmadı: {stats}"
    label = (result.get("popular_threat_classification") or {}).get("suggested_threat_label")
    print(f"\nVT live EICAR -> malicious={stats['malicious']}, label={label}")


async def test_abuseipdb_live_benign_ip():
    settings = get_settings()
    if not settings.abuseipdb_api_key:
        pytest.skip("ABUSEIPDB_API_KEY yok")

    service = AbuseIPDBService(settings)
    result = await service.enrich_ip(BENIGN_IP)
    await service.close()

    assert "error" not in result, f"AbuseIPDB hata döndürdü: {result}"
    assert result["abuse_confidence_score"] < 50, f"8.8.8.8 yüksek skor aldı: {result}"
    print(f"\nAIPDB live 8.8.8.8 -> score={result['abuse_confidence_score']}, reports={result['total_reports']}")


async def test_greynoise_live_benign_ip():
    """Key boşsa anonim erişim (günde 10 sorgu) kullanılır."""
    settings = get_settings()

    service = GreyNoiseService(settings)
    result = await service.enrich_ip(BENIGN_IP)
    await service.close()

    assert "error" not in result, f"GreyNoise hata döndürdü: {result}"
    assert result["classification"] in {"benign", "unknown", "malicious"}
    print(f"\nGN live 8.8.8.8 -> classification={result['classification']}, riot={result['riot']}")


async def test_enrichment_pipeline_live():
    """Uçtan uca pipeline: cache'siz (Redis yoksa graceful) tam akış."""
    settings = get_settings()
    if not settings.virustotal_api_key or not settings.abuseipdb_api_key:
        pytest.skip("VT/AIPDB anahtarları yok")

    service = EnrichmentService(settings)
    await service.connect()
    try:
        result = await service.enrich_ip(BENIGN_IP)
        assert result["verdict"] in {"benign", "suspicious", "malicious", "unknown"}
        print(f"\nPipeline live 8.8.8.8 -> verdict={result['verdict']}")
    finally:
        await service.close()
