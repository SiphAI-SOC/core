"""Paylaşılan fixture'lar: test Settings'i (dummy anahtarlar, .env override edilir)."""

import pytest

from siphai_core.core.config.settings import Settings


@pytest.fixture
def settings() -> Settings:
    return Settings(
        # Geliştiricinin yerel .env'inden bağımsız ol (orada farklı alanlar olabilir).
        _env_file=None,
        virustotal_api_key="vt-test-key",
        abuseipdb_api_key="aipdb-test-key",
        greynoise_api_key="gn-test-key",
        redis_url="redis://localhost:6379/0",
    )
