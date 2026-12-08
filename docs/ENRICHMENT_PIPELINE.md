# Enrichment Pipeline - Detaylı Dokümantasyon

## Akış

```
IOC Girisi (IP/Domain/Hash/URL)
         │
         ▼
┌─────────────────────────┐
│  IOC Doğrulama          │ ← ip/domain/hash format kontrolü
│  geçersiz → invalid_ioc │   (path traversal girişi engellenir)
└────────┬────────────────┘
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

| API | Gerçek limit | Limiter ayarı | Strateji |
|-----|--------------|---------------|----------|
| VirusTotal | 4 req / dakika **+ 500 req / gün** | 4 / 60 saniye · 500 / 86400 saniye | `aiolimiter` + skip on limit |
| AbuseIPDB | 1000 req / gün | 1000 / 86400 saniye | `aiolimiter` + skip on limit |
| GreyNoise | anonim: 10/gün · business-email free tier: **50 sorgu/hafta** (Community API + Visualizer ortak havuz) | key'li: 50/hafta · keysiz: 9/gün | `aiolimiter` + skip on limit |

> VirusTotal ikinci limiter: sadece 4/dk ile teorik 5760 istek/gün çıkar; upstream 500/gün sonrası
> 429 döndürür. Dakika **ve** günlük limiter birlikte (tek kritik bölgede) tüketilir; biri doluysa istek atılmaz.

Kota aşıldığında ilgili API çağrısı atlanır, ilgili kaynak `{"error": "rate_limited"}` döner.
Batch'te kota kapısına takılan kalan IOC'ler `{"error": "skipped_quota"}` ile döner (bkz. Batch Enrichment).

## Verdict Hesaplama

Yöntem: her kaynak **0-100 normalize alt skor** üretir; ağırlıklı ortalamadan nihai `risk_score` çıkar. Ağırlıklar `Settings.verdict_weight_virustotal|abuseipdb|greynoise` ile ayarlanır (varsayılan 1.0 = eşit; ileride gerçek veriyle kalibre edilecek). Bu model eski "ham motor toplama" yaklaşımının aksine tek kaynağın tek başına sonucu belirlemesini engeller.

| Kaynak | Alt skor formülü |
|--------|------------------|
| VirusTotal | `(malicious + suspicious) / toplam_oy` × 100 (toplam_oy = `last_analysis_stats` toplamı) |
| AbuseIPDB | `abuse_confidence_score` (zaten 0-100) |
| GreyNoise | `malicious` → 100 · `benign` → 0 · `unknown`/404-nötr → sinyal üretmez |

```python
vt_sub    = (stats.malicious + stats.suspicious) / toplam_oy * 100
aipdb_sub = abuse_confidence_score
gn_sub    = 100 (malicious) | 0 (benign) | yok (unknown)

risk_score = Σ(alt_skor × ağırlık) / Σ(ağırlık)

risk_score < 30  → "benign"
30 <= ris < 70   → "suspicious"
risk_score >= 70 → "malicious"
hiç kaynak puan üretmezse → "unknown"
```

Kod: `EnrichmentService._risk_score` / `_calculate_verdict` (`siphai_core/integrations/external/enrichment.py`).

## Cache Stratejisi

- **Key format:** `enrichment:{ioc_type}:{ioc_value}` — ip/domain/hash lowercase, **url olduğu gibi** (URL path case-sensitive; küçültmek aynı key'e çakıştırır)
- **TTL:** 24 saat (86400 saniye)
- **Hit:** Direkt döndür, `cached: true`
- **Miss:** API'lere git, sonucu cache'le, `cached: false`
- **Yalnızca başarılı sonuçlar cache'lenir**; kaynak hataları (`rate_limited`, `http_*`, `timeout`, ...) içeren sonuçlar cache'e yazılmaz ki üst katman yeniden deneyebilsin.
- **Degraded mod:** Redis erişilemezse (connect/okuma/yazma/parse hatası) ERROR seviyesinde log düşer ve sonuç `"degraded": true` işareti taşır; sonraki başarılı cache işlemi bayrağı temizler.

## IOC Doğrulama

IOC değerleri dış API path'lerine (`/ip_addresses/{ip}`, `/v3/community/{ip}`, ...) f-string ile gömülür.
Saldırgan etkisindeki alert alanlarından geldikleri için giriş doğrulaması zorunludur: geçersiz değer
HTTP çağrısı **ve cache erişimi olmadan** reddedilir:

| IOC Tipi | Kural |
|----------|-------|
| IP | `ipaddress.ip_address()` ile geçerli IPv4/IPv6 literali |
| Domain | yalnız harfler/rakamlar/hyphen/dot, ≤253 karakter, `/` ve boşluk yasak |
| Hash | tam hex — MD5(32)/SHA-1(40)/SHA-256(64) |
| URL | base64 ile encode edildiği için path güvenli; ayrı kontrol gerekmez |

Geçersiz değer → `{"ioc_type": ..., "ioc_value": ..., "source": "enrichment", "error": "invalid_ioc"}`.

## Dosya Yapısı

```
siphai_core/integrations/external/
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
  "risk_score": 90.0,
  "verdict": "malicious",
  "cached": false,
  "degraded": false,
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

İşleme sırası gönderim sırasıdır (deterministik). Her IOC için sıralı akış:
**IOC doğrulama → cache hit → kota kapısı → API çağrısı**.

- Geçersiz IOC → `invalid_ioc` (kota dolu olsa bile önceliklidir)
- Cache'te hazır sonuç **kota kapısından geçirilmez** — API çağrısı gerektirmediği için quota tükenmiş olsa bile `skipped_quota`'ya düşmez.
- Kota kapısına takılan kalan IOC'ler API'ye istek atılmadan ayrıştırılabilir bir durumla döner; üst katman bunları yeniden kuyruğa alabilir:

```
{"ioc_type": "ip", "ioc_value": "...", "source": "virustotal", "error": "skipped_quota"}
```

## Error Handling

- Geçersiz IOC formatı → `{"source": "enrichment", "error": "invalid_ioc"}`; HTTP ve cache erişimi yapılmaz
- API çağrısı başarısız olursa `{"source": "...", "error": "..."}` döner
- Rate limit aşıldığında `{"source": "...", "error": "rate_limited"}` döner
- API key `.env`'de boşsa ağ çağrısı hiç yapılmaz; `{"source": "...", "error": "api_key_not_configured"}` döner (config hatası gerçek API hatasından ayrışır)
- Batch'te kota kapısına takılan IOC'ler `{"source": "...", "error": "skipped_quota"}` döner
- Pipeline devam eder, diğer API'ler çağrılır
- Verdict hesaplaması sadece başarılı sonuçları kullanır; hatalı sonuç cache'lenmez

## Phase 2 Görev Dağılımı

| Developer | Görev | Dosya |
|-----------|-------|-------|
| Dev 1 | Enrichment models + schemas | `siphai_core/core/models/schemas.py` |
| Dev 2 | VirusTotal + AbuseIPDB integrations | `virustotal.py`, `abuseipdb.py` |
| Dev 3 | GreyNoise + Redis cache + rate limiter | `greynoise.py`, `cache.py`, `rate_limiter.py` |
| Dev 4 | Enrichment pipeline orchestrator + endpoint | `enrichment.py`, `routers/enrichment.py` |
| Dev 5 | AggregatorService + Case models | `siphai_core/integrations/external/enrichment.py` |
