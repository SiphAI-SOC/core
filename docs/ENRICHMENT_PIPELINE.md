# Enrichment Pipeline - Detaylı Dokümantasyon

## Akış

```
IOC Girisi (IP/Domain/Hash/URL)
         │
         ▼
┌─────────────────┐
│  Redis Cache?   │ ← Key: enrichment:{type}:{value}
└────────┬────────┘
         │
    Hit? │
    ┌────┴────┐
    │         │
   EVET      HAYIR
    │         │
    ▼         ▼
  Döndür   ┌─────────────────────────────────┐
  (cached) │  Parallel API Calls (asyncio)   │
           │                                 │
           │  VirusTotal  AbuseIPDB  GreyNoise│
           │  (rate lim)  (rate lim) (rate lim)│
           └────────┬────────────────────────┘
                    │
                    ▼
           ┌─────────────────┐
           │  Verdict Hesapla│
           │  malicious/     │
           │  suspicious/    │
           │  benign/unknown │
           └────────┬────────┘
                    │
                    ▼
           ┌─────────────────┐
           │  Redis'e Yaz    │ ← TTL: 24h
           └────────┬────────┘
                    │
                    ▼
              Sonucu Döndür
```

## IOC Tipine Göre Hangi API'ler Çağrılır

| IOC Tipi | VirusTotal | AbuseIPDB | GreyNoise |
|----------|------------|-----------|-----------|
| IP | ✅ | ✅ | ✅ |
| Domain | ✅ | ❌ | ❌ |
| Hash | ✅ | ❌ | ❌ |
| URL | ✅ | ❌ | ❌ |

## Rate Limiting

| API | Limit | Window | Strateji |
|-----|-------|--------|----------|
| VirusTotal | 4 req | 1 dakika | `aiolimiter` + skip on limit |
| AbuseIPDB | 1000 req | 24 saat | `aiolimiter` + skip on limit |
| GreyNoise | 100 req | 1 dakika | `aiolimiter` + skip on limit |

Rate limit aşıldığında API çağrısı atlanır, sonuçta `{"error": "rate_limited"}` döner.

## Verdict Hesaplama

```python
malicious_count = 0

# VirusTotal: malicious + suspicious engine sayısı
malicious_count += vt["last_analysis_stats"]["malicious"]
malicious_count += vt["last_analysis_stats"]["suspicious"]

# AbuseIPDB: confidence score > 50 ise +1
if abuseipdb["abuse_confidence_score"] > 50:
    malicious_count += 1

# GreyNoise: classification == "malicious" ise +1
if greynoise["classification"] == "malicious":
    malicious_count += 1
elif greynoise["classification"] == "benign":
    malicious_count -= 1

# Sonuç
malicious_count >= 2  → "malicious"
malicious_count == 1  → "suspicious"
malicious_count == 0  → "benign"
hiçbir API yok        → "unknown"
```

## Cache Stratejisi

- **Key format:** `enrichment:{ioc_type}:{ioc_value}` (lowercase)
- **TTL:** 24 saat (86400 saniye)
- **Hit:** Direkt döndür, `cached: true`
- **Miss:** API'lere git, sonucu cache'le, `cached: false`

## Dosya Yapısı

```
src/integrations/external/
├── virustotal.py      # VirusTotal API client
├── abuseipdb.py       # AbuseIPDB API client
├── greynoise.py       # GreyNoise API client
├── cache.py           # Redis cache wrapper
├── rate_limiter.py    # aiolimiter wrapper
└── enrichment.py      # Ana enrichment pipeline (orchestrator)
```

## API Endpoint'leri

### Tek IOC Enrichment
```
POST /enrichment/
{
  "ioc_type": "ip",
  "ioc_value": "192.168.1.1"
}

Response:
{
  "ioc_type": "ip",
  "ioc_value": "192.168.1.1",
  "virustotal": { ... },
  "abuseipdb": { ... },
  "greynoise": { ... },
  "verdict": "malicious",
  "cached": false,
  "enriched_at": "2025-01-15T10:30:00"
}
```

### Batch Enrichment
```
POST /enrichment/batch
{
  "iocs": [
    {"ioc_type": "ip", "ioc_value": "1.2.3.4"},
    {"ioc_type": "domain", "ioc_value": "evil.com"},
    {"ioc_type": "hash", "ioc_value": "abc123..."}
  ]
}

Response:
{
  "results": [ ... ],
  "total": 3
}
```

## Error Handling

- API çağrısı başarısız olursa `{"source": "...", "error": "..."}` döner
- Rate limit aşıldığında `{"source": "...", "error": "rate_limited"}` döner
- Pipeline devam eder, diğer API'ler çağrılır
- Verdict hesaplaması sadece başarılı sonuçları kullanır

## Phase 2 Görev Dağılımı

| Developer | Görev | Dosya |
|-----------|-------|-------|
| Dev 1 | Enrichment models + schemas | `src/core/models/schemas.py` |
| Dev 2 | VirusTotal + AbuseIPDB integrations | `virustotal.py`, `abuseipdb.py` |
| Dev 3 | GreyNoise + Redis cache + rate limiter | `greynoise.py`, `cache.py`, `rate_limiter.py` |
| Dev 4 | Enrichment pipeline orchestrator + endpoint | `enrichment.py`, `routers/enrichment.py` |
| Dev 5 | AggregatorService + Case models | `src/integrations/external/enrichment.py` |
