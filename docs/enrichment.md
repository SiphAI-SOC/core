# Enrichment Katmanı (`siphai_core/integrations/external/`)

IOC (Indicators of Compromise) zenginleştirme katmanı: alert'lerdeki IP/domain/hash/url değerlerini VirusTotal, AbuseIPDB ve GreyNoise API'lerinden sorgulayıp tek bir verdict ile birleştirir.

## Sorumluluk Dağılımı

| Modül | Sorumluluk |
|-------|-----------|
| `virustotal.py` | VT v3 API istemcisi — ip/domain/hash/url raporları |
| `abuseipdb.py` | AbuseIPDB v2 `/check` istemcisi — IP itibar sorgusu |
| `greynoise.py` | GreyNoise Community API istemcisi — internet-tarama gürültüsü bağlamı |
| `enrichment.py` | Orkestratör — cache, rate limit ve üç kaynağı birleştirip verdict üretir |
| `cache.py`, `rate_limiter.py` | Altyapı bileşenleri (dokümanları ayrı tutulur) |

## Temel Sözleşme

**Servisler asla exception fırlatmaz.**

- Başarıda: extract edilmiş alanlar içeren `dict`
- Hatada: `{"source": "<servis_adı>", "error": "<hata_türü>"}`

Hata türleri: `rate_limited` (upstream 429), `http_4xx`, `http_5xx`, `timeout`, `network`, `parse_error`, `api_key_not_configured` (key `.env`'de boş), batch'te `skipped_quota`

Bu sayede tek bozuk kaynak tüm enrichment akışını düşürmez; hatalar verdict hesabına dahil edilmez.

> `api_key_not_configured`: API key boşsa network çağrısı hiç yapılmaz; config hatası gerçek API hatasından ayrışır ve API kotası israf edilmez.

## Kullanım Örneği

```python
from src.core.config.settings import get_settings
from src.integrations.external.enrichment import EnrichmentService

settings = get_settings()
service = EnrichmentService(settings)

await service.connect()          # Redis'e bağlanır; yoksa cache'siz devam eder
result = await service.enrich_ip("185.220.101.45")
await service.close()
```

Örnek sonuç:

```json
{
  "ioc_type": "ip",
  "ioc_value": "185.220.101.45",
  "virustotal": {"last_analysis_stats": {"malicious": 5, "...": "..."}, "reputation": -20},
  "abuseipdb": {"abuse_confidence_score": 100, "is_tor": true},
  "greynoise": {"classification": "malicious", "noise": true},
  "risk_score": 96.0,
  "verdict": "malicious",
  "cached": false,
  "degraded": false,
  "enriched_at": "2026-08-23T14:22:01+00:00"
}
```

Toplu işlem:

```python
results = await service.batch_enrich([
    {"ioc_type": "ip", "ioc_value": "8.8.8.8"},
    {"ioc_type": "domain", "ioc_value": "example.com"},
    {"ioc_type": "email", "ioc_value": "a@b.c"},   # -> unsupported_ioc_type hatası
])
```

Batch gönderim sırasıyla (deterministik) işlenir; kotalı bir kaynağın limiti
dolunca kalan IOC'lere `{"source": ..., "error": "skipped_quota"}` döner
(üst katman yeniden kuyruğa alabilir, bkz. `docs/ENRICHMENT_PIPELINE.md`).

## Verdict Hesabı (`docs/ENRICHMENT_PIPELINE.md`)

Ağırlıklı-normalize model: her kaynak 0-100 alt skor üretir, ağırlıklı ortalamadan `risk_score` çıkar.

```
vt_sub    = (VT.malicious + VT.suspicious) / toplam_oy * 100
aipdb_sub = AIPDB.abuse_confidence_score          (zaten 0-100)
gn_sub    = 100 (malicious) | 0 (benign) | eklentisi yok (unknown/404-nötr)

risk_score = Σ(alt_skor × ağırlık) / Σ(ağırlık)   → sonuç dict'inde risk_score
ağırlıklar: Settings.verdict_weight_* (varsayılan 1.0; ileride veriyle kalibre edilecek)

risk_score >= 70 → malicious · 30-69 → suspicious · < 30 → benign
hiç kaynak puan üretmezse           → unknown
```

Hata dönen kaynaklar (`{"source", "error"}`) verdict'e etki etmez.
Alt skorların normalize olması, tek kaynağın (ör. VT'nin 60+ motorunun) sonucu tek başına belirlemesini engeller.

## IOC Tipi → Kaynak Eşlemesi

| IOC | VirusTotal | AbuseIPDB | GreyNoise |
|-----|-----------|-----------|-----------|
| IP | ✅ | ✅ | ✅ (paralel çağrılır) |
| Domain | ✅ | — | — |
| Hash (md5/sha1/sha256) | ✅ | — | — |
| URL | ✅ | — | — |

Tek kaynaklı tiplerde diğer kaynak alanları `None` döner.

## Akış

```
enrich_x(ioc)
  │
  ├─ 1. Cache kontrolü      key = enrichment:{ioc_type}:{ioc_value.lower()}
  │                         hit ise HTTP çağrısı YAPILMAZ, {"cached": true} ile döner
  │
  ├─ 2. Rate limit kapısı   kota doluysa o kaynak skip edilir (beklemez),
  │                         {"source", "error": "rate_limited"} yazılır
  │
  ├─ 3. Paralel çağrılar    IP için üç kaynak asyncio.gather ile
  │
  ├─ 4. Verdict             yukarıdaki ağırlıklı-normalize formül
  │
  └─ 5. Cache yazımı        TTL = settings.redis_cache_ttl (86400 sn);
                            yalnızca BAŞARILI sonuçlar yazılır (hata içerenler atlanır)
```

- Cache/Redis hataları akışı düşürmez: `get` her zaman `dict | None`, `set` her zaman `bool` döner.
- Redis erişilemezse (connect/okuma/yazma hatası) ERROR log düşer ve sonuç `"degraded": true` işareti taşır — sessiz cache'siz çalışma yoktur.

## Env Değişkenleri

```bash
VIRUSTOTAL_API_KEY=   # zorunlu (VT sorguları için)
ABUSEIPDB_API_KEY=    # zorunlu (IP sorguları için)
GREYNOISE_API_KEY=    # opsiyonel — BOŞSA header gönderilmez, anonim erişim kullanılır
REDIS_URL=redis://localhost:6379/0
REDIS_CACHE_TTL=86400
VERDICT_WEIGHT_VIRUSTOTAL=1.0   # opsiyonel verdict ağırlıkları (varsayılan 1.0)
VERDICT_WEIGHT_ABUSEIPDB=1.0
VERDICT_WEIGHT_GREYNOISE=1.0
```

Bağımlılıklar: `httpx`, `aiolimiter`, `redis>=5`, `structlog` (hepsi `pyproject.toml`).

## Testler

```bash
uv run pytest tests/integrations/external -v          # 39 offline test (MockTransport)
RUN_LIVE_TESTS=1 uv run pytest -m live -v -s          # 5 gerçek-API testi (kota harcar!)
```

Offline testler gerçek ağa çıkmaz; canlı testler varsayılan atlanır.

## Bilinen Sınırlamalar

- **GreyNoise anahtar moduna göre iki kota**: key boşken anonim mod (~10 sorgu/gün, limiter 9/gün ile sınırlar); business-email ücretsiz tier'da 50 sorgu/hafta (limiter 50/hafta). Haftalık kota Community API + Visualizer toplamıdır. Anahtar `.env`'e girildiğinde kod değişikliği gerekmez, limiter otomatik geçer.
- **GreyNoise sadece IPv4**: community endpoint IPv6'da 400 döner → `http_4xx` hatası.
- **AbuseIPDB günlük kota burst'i**: token bucket başta 1000 token verir; çok büyük batch kotayı erken tüketebilir.
- **Skip-on-limit stratejisi**: kota dolunca beklenmez, o kaynak skip edilir; verdict düşer ama akış sürer (ekip kararı). Batch'te kalan IOC'ler `skipped_quota` ile döner.
- **Verdict ağırlıkları ilk sürümde eşit**: `Settings.verdict_weight_*` kalibrasyonu gerçek veriyle sonraki adımda yapılacak.
- **Cache-hit'te tazelik**: TTL boyunca eski sonuç dönmesi tasarım gereğidir.
- **Boş API key**: VT/AbuseIPDB key'i boşsa o kaynak `api_key_not_configured` döner; hata düzeltilene kadar kaynak pasif kalır.
