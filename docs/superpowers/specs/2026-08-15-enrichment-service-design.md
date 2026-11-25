# Enrichment Service Tasarımı

**Tarih:** 2026-08-15
**Issue:** #2 — enrichment.py yazılacak (zehraheray, Eraybeylik)
**Repo:** SiphAI-SOC/ai-soc-project, branch `feature/enrichment-service`

## 1. Amaç ve Kapsam

SOC alarmlarındaki IOC'leri (IP, hash, domain, URL) harici tehdit istihbaratı kaynaklarıyla zenginleştiren ve alarm düzeyinde risk skoru + intel tag üreten `enrichment.py` modülünü yazmak.

**Kapsamda:**
- `src/core/config/settings.py` doldurulması (pydantic-settings, .env'den API anahtarları)
- `src/integrations/external/enrichment.py` — tek dosyada tüm mantık
- `src/integrations/external/cache.py` — Redis (aiocache) önbellek
- Birim testler

**Kapsam dışı:** GreyNoise, OTX, Whois, URLhaus; Telegram; REST API; rate_limiter.py'nin bağımsız kullanımı (aiolimiter enrichment içinde kullanılacak).

## 2. Mimari

Yaklaşım A: tek `enrichment.py` içinde kalıtımla servis client'ları + orkestratör.

```
src/
├── core/config/settings.py      # pydantic-settings
└── integrations/external/
    ├── enrichment.py            # tüm zenginleştirme mantığı
    └── cache.py                 # Redis (aiocache) önbellek
```

### Sınıflar

| Sınıf | Görev |
|-------|-------|
| `BaseEnrichmentClient` | httpx.AsyncClient, Redis cache, aiolimiter, tenacity retry; ortak `_get`; 429/timeout yönetimi |
| `VirusTotalClient(BaseEnrichmentClient)` | `enrich_ip`, `enrich_hash`, `enrich_domain`, `enrich_url` — VT v3 API |
| `AbuseIPDBClient(BaseEnrichmentClient)` | `enrich_ip` — sadece IP |
| `EnrichmentService` | Orkestratör: `enrich`, `enrich_alert`; risk + tag hesaplama; IOC çıkarma |

## 3. Veri Akışı

```
enrich_alert(alert: dict)
    │
    ├─ _extract_iocs(alert) → {ips: [], hashes: [], domains: [], urls: []}
    │
    ├─ her IOC için:
    │   VirusTotalClient.enrich_*()  ┐  her ikisi de Redis cache'e bakar,
    │   AbuseIPDBClient.enrich_ip()  ┘  miss ise API + cache'e yazar
    │
    ├─ _calculate_risk(results) → int (0-100, cap)
    └─ _extract_tags(results) → list[str]
```

### Ana Yöntem İmzaları

```python
class EnrichmentService:
    def __init__(self, config: Settings): ...
    async def enrich(self, ioc_type: str, value: str) -> dict
    async def enrich_alert(self, alert: dict) -> dict   # enrichment + aggregated_risk + intel_tags ekler
    async def health_check(self) -> dict
```

### Normalize Çıktı Şeması

Her servis aynı formu döndürür:

```python
{
    "ioc": value,
    "provider": "virustotal" | "abuseipdb",
    "found": bool,
    "data": {...},       # servise özgü ham veriler
    "error": None | str,
}
```

Risk/tag hesaplama yalnızca normalize formu okur; yeni servis eklemek risk/tag kodunu değiştirmez.

## 4. Risk Skoru ve Intel Tag'leri

### Risk Skoru (0-100, cap)

| Kaynak | Koşul | Katkı |
|--------|-------|-------|
| VT | malicious_count > 10 | +30 |
| VT | malicious_count > 5 | +20 |
| VT | malicious_count > 2 | +10 |
| VT | malicious_count > 0 | +5 |
| VT | suspicious_count > 3 | +5 |
| AbuseIPDB | confidence > 80 | +30 |
| AbuseIPDB | confidence > 50 | +15 |
| AbuseIPDB | confidence > 30 | +5 |
| AbuseIPDB | total_reports > 5 | +5 |

### Intel Tag'leri

`vt-malicious`, `vt-highly-malicious`, `vt-suspicious`, `abuseipdb-high-confidence`, `abuseipdb-malicious`, `abuse-category-{ilk_kategori}`

## 5. Hata Yönetimi

- **Rate limit (429):** aiolimiter kotaya uyar; kalan 429'lar tenacity exponential backoff ile (max 3 deneme)
- **Timeout:** httpx timeout 15s; retry sonrası normalize `{"error": "timeout"}` — exception fırlatılmaz
- **Cache hatası:** Redis yoksa/fail ederse `cache_disabled=True` ile devam; API'ye düşülür, enrichment çalışmaya devam eder
- **Eksik API key:** ilgili servis `enabled: False`; `enrich()` o provider'ı atlar
- **httpx.ClientError:** retry sonrası normalize hata formu

## 6. Cache (Redis)

- `cache.py`: aiocache `RedisCache` sarmalayıcı; `get`, `set` (TTL), `get_or_set`
- Cache anahtarı: `enrich:{provider}:{ioc_type}:{value}`
- Varsayılan TTL: 300s (Settings'ten okunur)
- Redis erişilemezse cache devre dışı, istekler API'ye gider

## 7. Config (settings.py)

pydantic-settings `BaseSettings`:

```
VIRUSTOTAL_API_KEY: str = ""
ABUSEIPDB_API_KEY: str = ""
REDIS_URL: str = "redis://localhost:6379/0"
CACHE_TTL: int = 300
RATE_LIMIT_REQUESTS: int = 60
RATE_LIMIT_PERIOD: int = 60
HTTP_TIMEOUT: int = 15
MAX_RETRIES: int = 3
ENRICHMENT_ENABLED: bool = True
```

## 8. Test Stratejisi

pytest + pytest-asyncio + httpx.MockTransport:

- Her client'ın normalize çıktısı (VT IP/hash/domain/URL, AbuseIPDB IP) — mock response'lar
- Cache hit → API çağrılmaz (MockTransport çağrı sayısı 0)
- 429/timeout/error → retry + normalize hata formu
- Risk skoru eşik tablosu ve tag çıkarımı — saf mantık birim testleri
- `enrich_alert` entegrasyonu: mock sonuçlarla risk + tag doğruluğu
- API key eksikken `enabled: False` davranışı

## 9. Bağımlılıklar

pyproject.toml'da mevcut: `httpx`, `pydantic-settings`, `aiolimiter`, `tenacity`, `redis`, `aiocache`, `pytest`, `pytest-asyncio`. Yeni bağımlılık gerekmez (aiocache Redis için `aiocache[redis]` gerektirebilir — kurulum sırasında doğrulanacak).
