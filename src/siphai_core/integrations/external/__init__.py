"""Dış API entegrasyonları: ortak yardımcılar + client modülleri."""

from __future__ import annotations


def status_error(status_code: int) -> str:
    """HTTP durum kodunu hata türüne çevirir (tüm dış API client'lar ortak kullanır)."""
    if status_code == 429:
        return "rate_limited"
    if status_code >= 500:
        return "http_5xx"
    return "http_4xx"


from siphai_core.integrations.external.ti_extras import ThreatIntelExtrasService

__all__ = ["ThreatIntelExtrasService", "status_error"]
