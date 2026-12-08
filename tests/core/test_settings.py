"""Settings validasyonu: verdict ağırlıkları negatif olamaz (review bulgusu)."""

import pytest
from pydantic import ValidationError

from siphai_core.core.config.settings import Settings


def test_negative_verdict_weight_rejected():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, verdict_weight_virustotal=-1.0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, verdict_weight_abuseipdb=-0.5)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, verdict_weight_greynoise=-0.1)


def test_zero_verdict_weight_accepted():
    s = Settings(
        _env_file=None,
        verdict_weight_virustotal=0.0,
        verdict_weight_abuseipdb=0.0,
        verdict_weight_greynoise=0.0,
    )
    assert s.verdict_weight_virustotal == 0.0
    assert s.verdict_weight_abuseipdb == 0.0
    assert s.verdict_weight_greynoise == 0.0
