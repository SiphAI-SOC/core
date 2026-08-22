# Enrichment Servisleri Tasarımı (API Client'ları + Altyapı)

**Tarih:** 2026-08-22
**Branch:** `feature/enrichment-service`
**Kapsam:** `src/integrations/external/` altında 5 dosyanın gerçek implementasyonu
**Önceki spec:** `2026-08-15-enrichment-service-design.md` — mimari kararı geçersiz kılar; bu belge ekip liderinin görev tanımına ve repo'daki TODO skeleton'lara göre yazılmıştır.

## 1. Amaç ve Kapsam

SOC alarmlarındaki IOC'leri (IP, domain, hash, URL) harici tehdit istihbaratı kaynaklarıyla zenginleştirecek servis katmanını yazmak. API key'ler .env'ye eklendiğinde servisler gerçek istek atabilmeli (kabul kriteri). Mock/pseudo data yoktur.

**Kapsamda:**
- `virustotal.py`, `abuseipdb.py`, `greynoise.py` — httpx.AsyncClient ile gerçek API client'ları
- `cache.py` — RedisCache wrapper
- `rate_limiter.py` — aiolimiter tabanlı rate limiter

**Kapsam dışı:**
- `enrichment.py` orkestratörü (ayrı görevde)
- FastAPI / router katmanı (ileride ayrı görevde bağlanacak)
- Unit testler (key'ler geldikten sonra ayrıca ele alınacak)

## 2. Mimari Karar: Dict Dönüş Sözleşmesi (Yaklaşım A)

Servisler exception fırlatmaz; her koşulda dict döner:

- **Başarı:** sadece extract edilmiş attribute dict'i
- **Hata:** `{"source": "<servis-adı>", "error": "<tür>"}`

Bu, `docs/ENRICHMENT_PIPELINE.md`'de belgelenmiş sözleşmenin aynısıdır ("Pipeline devam eder, diğer API'ler çağrılır"). Sonradan yazılacak orkestratörün işi yalnızca dict birleştirmek olur.

### Hata Türleri

| error değeri | Koşul |
|--------------|-------|
| `"rate_limited"` | Upstream API 429 döndü |
| `"http_4xx"` | Diğer 4xx |
| `"http_5xx"` | 5xx |
| `"timeout"` | httpx.TimeoutException |
| `"network"` | Diğer httpx.RequestError |
| `"parse_error"` | Yanıt beklenen şemada değil |

## 3. Servis Sözleşmeleri

Ortak desen (`ElasticsearchService` ile aynı): `__init__(settings)` içinde lazy client kurulumu, `close()` ile temizlik, `structlog` loglama.

İçeride ortak `_get_json(path)` helper'ı: istek atar, hataları normalize eder, başarılıysa JSON body'sini döndürür. Her servis extract mantığını kendisi bilir.

| Metot | Endpoint | Header | Extract Edilen Alanlar |
|-------|----------|--------|------------------------|
| VT `enrich_ip(ip)` | `GET /ip_addresses/{ip}` | `x-apikey` | `last_analysis_stats`, `reputation`, `country`, `tags` |
| VT `enrich_domain(domain)` | `GET /domains/{domain}` | aynı | `last_analysis_stats`, `reputation`, `categories`, `registrar`, `creation_date` |
| VT `enrich_hash(file_hash)` | `GET /files/{file_hash}` | aynı | `last_analysis_stats`, `reputation`, `type_description`, `size`, `md5`, `sha1`, `sha256` |
| VT `enrich_url(url)` | `GET /urls/{urlsafe_b64(url)}` | aynı | `last_analysis_stats`, `threat_names` |
| AbuseIPDB `enrich_ip(ip, max_age_days=90)` | `GET /check?ipAddress={ip}&maxAgeInDays=` | `Key`, `Accept: application/json` | `abuseConfidenceScore`, `totalReports`, `countryCode`, `hostnames`, `usageType`, `isp` |
| GreyNoise `enrich_ip(ip)` | `GET /v3/community/{ip}` | `key` | `classification`, `noise`, `riot`, `name`, `tags` |

Base URL'ler skeleton'lardaki gibi: VT `https://www.virustotal.com/api/v3`, AbuseIPDB `https://api.abuseipdb.com/api/v2`, GreyNoise `https://api.greynoise.io`. Timeout: 30s.

VT URL encoding: `base64.urlsafe_b64encode(url.encode()).decode().strip("=")` (VT v3 kuralı).

### GreyNoise 404 Özel Durumu

Community API hiç gözlemlenmemiş IP için 404 döner. Bu bir hata değil, nötr sonuçtur: `{"classification": "unknown", "noise": False, "riot": False}` döner — verdict hesabını etkilemez.

## 4. cache.py — RedisCache

```python
class RedisCache:
    def __init__(self, settings):
        self.client: Redis | None = None      # redis.asyncio
        self.ttl = settings.redis_cache_ttl   # 86400
```

- `connect()`: `redis.from_url(settings.redis_url)` → `await ping()` → info log. Bağlantı hatası fırlatır (çağıran karar verir; ES service deseni).
- `get(key) -> dict | None`: JSON parse. **Herhangi bir hata (Redis down, bozuk JSON) → None + warning log.** Cache asla enrichment akışını düşürmez.
- `set(key, value: dict) -> bool`: `setex(key, ttl, json.dumps(value))`; hata → False + warning.
- `enrichment_key(ioc_type, ioc_value) -> str`: `f"enrichment:{ioc_type}:{ioc_value.lower()}"` (senkron). Pipeline dokümanındaki key formatı.
- `close()`: client varsa kapat.

## 5. rate_limiter.py — RateLimiter

```python
from aiolimiter import AsyncLimiter

class RateLimiter:
    VIRUSTOTAL_LIMIT, VIRUSTOTAL_WINDOW = 4, 60       # 4/dk
    ABUSEIPDB_LIMIT,  ABUSEIPDB_WINDOW  = 1000, 86400 # 1000/gün
    GREYNOISE_LIMIT,  GREYNOISE_WINDOW  = 100, 60     # 100/dk
```

- `__init__`: her API için bir `AsyncLimiter(limit, window)`.
- `acquire_vt() -> bool`, `acquire_abuseipdb() -> bool`, `acquire_greynoise() -> bool`
- Mantık: `has_capacity()` varsa `acquire()` + debug log + True; yoksa warning log + False.
- Strateji: **skip on limit** — bekleme yok, çağrı atlanır (pipeline dokümanıyla uyumlu).
- Limitler sınıf sabitleri (skeleton tarifine uygun), Settings'ten okunmaz.
- Not: `has_capacity()` ile `acquire()` arasında teorik yarış penceresi vardır; bu kullanım senaryosunda kabul edilebilir.

## 6. Loglama

Proje deseni: metot içinden `structlog.get_logger().info/warning/error(...)` inline çağrılar. Bağlam alanları (`ip=`, `domain=`, `status=`, `error=`) her logda taşınır.

## 7. Doğrulama

Unit test bu PR'da yok. Doğrulama adımları:

1. `uv run ruff check src/integrations/external/` sıfır uyarı
2. `uv run mypy src/integrations/external/` — yeni yazılan satırlar hata içermemeli (mevcut codebase strict değilse bile yeni dosyalar tip güvenli yazılır)
3. Smoke kontrol: her class `Settings()` ile construct edilip `close()` çağrılabilmeli (key boş olsa bile client kurulmalı)
4. Gerçek kabul testi: key'ler .env'ye girildiğinde gerçek API istekleri (ekip liderinde)

## 8. Sonradan Yazılacaklar (Bu PR'a Dahil Değil)

- `enrichment.py` EnrichmentService: cache kontrolü → acquire_* → paralel enrich → verdict → cache write
- Verdict hesabı: ENRICHMENT_PIPELINE.md'deki malicious/suspicious/benign tablosu
- Router bağlantısı, unit testler
