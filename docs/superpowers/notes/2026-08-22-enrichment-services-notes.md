# Enrichment Servisleri — Geliştirme Notları ve Bilinen Sorunlar

**Branch:** `feature/enrichment-service` · **Başlangıç:** 2026-08-22

Karşılaşılan hatalar, çözümleri (veya çözülememişse durumu) buraya not edilir.

---

## 1. `.env` eski değişken adları — ÇÖZÜLDÜ

**Belirti:** `Settings()` construct edilirken pydantic ValidationError:
`elasticsearch_user: Extra inputs are not permitted`, `rate_limit_period: Extra inputs are not permitted`

**Sebep:** Rebase öncesi yerel `.env`, arkadaşın güncellediği `settings.py` ile uyumsuz eski isimler içeriyordu.

**Çözüm:** `.env` içindeki satırlar yeniden adlandırıldı:
- `ELASTICSEARCH_USER=` → `ELASTICSEARCH_USERNAME=`
- `RATE_LIMIT_PERIOD=` → `RATE_LIMIT_WINDOW=`

> Not: Ekip üyelerinin de pull sonrası kendi `.env`lerini aynı şekilde güncellemesi gerekebilir.

## 2. mypy ilk çalıştırma timeout — ÇÖZÜLDÜ

**Belirti:** `uv run mypy src/integrations/external/cache.py` 120s timeout'a takıldı.

**Sebep:** İlk çalıştırmada venv + type stub cache'inin soğuk olması.

**Çözüm:** Tekrar çalıştırınca normal tamamlandı. İlk kurulumdan sonra sorun değil.

## 3. Smoke testte AssertionError — ÇÖZÜLDÜ (hata testteydi, kodda değil)

**Belirti:** Task 1 smoke script'inde `line 9, in main` → `AssertionError`. İlk teşhistte
satır numarasını `set()` assert'i sanmıştık; aslında line 9 `enrichment_key("IP", ...)`
assert'iydi.

**Sebep:** Skeleton TODO'suna göre key formatı `f"enrichment:{ioc_type}:{ioc_value.lower()}"`
— yani **sadece value** lowercase edilir, type edilmez. Kod buna uygun yazılmıştı; smoke
script'i ise type'ın da küçültülmesini bekleyerek yanlıştı (`"IP"` → `"ip"` bekledi).

**Çözüm:** Kod değiştirilmedi (skeleton doğru); smoke script'inin beklentisi düzeltildi.
`ENRICHMENT_PIPELINE.md`'deki "(lowercase)" ifadesinin yalnızca `ioc_value` için geçerli
olduğu not edildi; orkestratör zaten `ioc_type`'ı küçük harfle geçirecek.

## 4. `mypy src/integrations/external/` dizin geneli 14 hata — BİZDEN ÖNCE VARDI (kapsam dışı)

**Belirti:** Yazdığımız 5 dosya tek tek mypy'den temiz geçerken, dizin geneli kontrolde
14 hata çıktı. Hataların **tamamı `enrichment.py`'de** (no-untyped-def, empty-body, type-arg).

**Sebep:** `enrichment.py` hâlâ TODO skeleton (commit `7abc515`, ekip liderinin push'u).
Orkestratör bu görevde bilinçli olarak kapsam dışı bırakıldı; dosyaya dokunulmadı.

**Durum:** Orkestratör görevi geldiğinde dosya zaten yeniden yazılacak ve hatalar o şekilde
giderilecek. Yeni yazılan dosyalarda regresyon yok: `cache.py`, `rate_limiter.py`,
`abuseipdb.py`, `greynoise.py`, `virustotal.py` — hepsi ruff + mypy temiz.
- **GreyNoise gerçek limitler:** docs.greynoise.io — kimliksiz 10 sorgu/gün, business-email free tier 50 sorgu/hafta (Gmail vb. key alamıyor). PROJECT_PLANdaki "100/dk" güncel değil; RateLimiter sabiti şimdilik duruyor, upstream 429 verirse skip stratejisi devrede.

## 5. PR review kararları (merge öncesi uygulandı)

**Yorum 1 — Batch politikası:** `(b)` seçildi (ekip kararı): batch gönderim sırasıyla
(deterministik) işlenir; IOC'nin ihtiyaç duyduğu kaynaklardan biri tükenmişse istek
atılmadan `{"source": ..., "error": "skipped_quota"}` döner. Eski davranış: hepsi paralel.
`RateLimiter.has_capacity_*` peek metodları batch gate'i için eklendi (tüketmez).

**Yorum 2 — Hata sonuçları cache'lenmez:** Yalnızca tüm kaynakları başarılı sonuçlar
`cache.set` ile yazılır; `rate_limited`/`http_*`/vb. içerenler atlanır.

**Yorum 3 — Verdict ağırlıklı-normalize model:** Eski ham motor toplama modeli, her
kaynak için 0-100 alt skor + `Settings.verdict_weight_*` ağırlıklı ortalamaya çevrildi.
Eşikler: ≥70 malicious, 30-69 suspicious, <30 benign; puan üretmeyen kaynak → unknown.
`risk_score` sonuç dict'ine eklendi. Eşit ağırlıklar kalibrasyonu ileride.

**Yorum 4 — Degraded görünürlüğü:** Redis erişilemezse ERROR log + sonuçta
`"degraded": true`; runtime oku/yaz hataları da aynı bayrakla görünür yapıldı.

**Yorum 5 — ENRICHMENT_PIPELINE.md:** Dosya bu repoda mevcut ve güncellendi (yeni
verdict tablosu, gerçek rate limitler, cache/degraded kuralları, batch skipped_quota).

**Yorum 6 — EnrichmentProvider ABC (takip):** `core/interfaces/enrichment_provider.py`
altına ev desenine uygun (ABC + implementasyon aynı dosyada) SONRAKİ adımda eklenecek;
bu PR'a engel değil.

**Yorum 7 — pyproject conflict:** `live` + `integration` marker'ları tek listede birleştirildi.

**Ek 2 — Boş API key:** VT `_request` + AIPDB `enrich_ip` artık `enabled=False` iken
ağ çağrısı yapmadan `{"error": "api_key_not_configured"}` döner (GreyNoise deseni).
Config hatası gerçek API hatasından ayrışır, kota israfı olmaz.

**Ek 1 — Race iddiası: bugünkü kodda yarış yok, YİNE DE lock savunmacı sigorta olarak eklendi**
- Orijinal iddia (concurrent sıkışmada bloke) reddedildi: aiolimiter.acquire içinde ilk
  kapasite kontrolünden tüketime (`self._level += amount`) kadar `await` yok; bizim kodda da
  `has_capacity()` → `acquire()` arasında yield yok → cooperative asyncio'da check+consume
  atomiktir. Ampirik: 200 eşzamanlı `_acquire` → tam kapasite geçti, 196 skip, 0 bloke.
- Ekip lideri ikinci turda senaryoyu netleştirdi: "ileride farklı yerlerden aynı fonksiyonu
  çağırınca ikisi başta True görür, biri işini bitirip kapasite dolunca diğeri kilitlenir."
  Bu senaryo tek event loop'ta yine imkânsız (trace + gerçek-HTTP-beklemeli 200'lü test:
  ok=4, skip=196, blocked=0, 0.011s). Lock eklemek davranışı değiştirmezdi.
- **Karar (ekip + artı/eksi değerlendirmesi):** lock savunmacı sigorta olarak EKLENDİ.
  Gerekçe: bugünkü atomiklik örtük; ileride fonksiyona araya `await` girecek bir düzenleme
  yarışı gerçek yapar, lock bunu somut/gürültülü yapar. Sınırları kod yorumunda belgeli:
  `asyncio.Lock` reentrant değil (aynı kaynağa iç içe acquire deadlock) ve çoklu event
  loop/thread senaryosunda tek başına yetmez.
- `RateLimiter._locks` (kaynak başına asyncio.Lock) eklendi; `_acquire` check+consume'u
  `async with self._locks[source]` içinde yapar. `tests/integrations/external/test_rate_limiter.py`
  concurrency testleri eklendi. Davranış değişmedi; tüm offline suite geçiyor.

---

## Tur 3 (2026-09-14) — Revizyon sonrası yeni bulgular (Sena + Eray)

İlk round'un tüm kritik bulguları kapandı (Eray onayladı: cache-leme, lock, boş key,
VT dominasyon, GreyNoise 404). Yeni 3 küçük düzeltme + kota notları + follow-up'lar.

### Blocker 1 — IOC path injection → `invalid_ioc`
`enrich_ip`'te değer f-string ile path'e gömülüyor (VT `/ip_addresses/{ip}`, `/domains/{domain}`,
`/files/{file_hash}`; GreyNoise `/v3/community/{ip}`); httpx `../`'i RFC 3986'ya göre
normalize ediyor → alert etkisindeki değer aynı host üzerinde farklı endpoint'e gidebilir.
AbuseIPDB query param (güvenli), VT URL base64 (güvenli).
Çözüm: `_valid_ip` (ipaddress), `_valid_hash` (MD5/SHA1/SHA256 hex), `_valid_domain`
(alnum/hyphen/dot ≤253). Eray yalnız ip+hash demişti, domain'i de aynı vektör olduğu için
ekledim. Doğrulama cache'ten ve HTTP'den ÖNCE; error dict
`{ioc_type, ioc_value, source: "enrichment", error: "invalid_ioc"}`. Batch'te de validasyon
ilktir (kota dolu olsa bile invalid_ioc öncelikli).

### Blocker 2 — Kota kapısı cache'ten önce (batch)
`batch_enrich`'te gate önceydi; cache'te hazır sonuç olan IOC bile kapı doluysa
`skipped_quota` ile atlanıyordu. Yeni akış: doğrulama → **cache hit?** → gate → handler.
Cache hit API çağrısı gerektirmez, kapıya takılmaz; cache get sonuçlarının `cached: true`
şekli tek-IOC yoluyla birebir aynı.

### Blocker 3 — enrichment_key URL'yi lowercase'liyor
`enrichment:{type}:{value.lower()}` URL path case-sensitive olduğu için yanlış verdict
servis edebilirdi. `ioc_type == "url"` artık aynen bırakılır; ip/domain/hash lowercase kalır.

### Kota (docs doğrulaması, 2026-09-01)
- GreyNoise: anonim 10/gün + business-email 50/hafta — kod doğru; Visualizer ile ortak havuz, Gmail'e key verilmiyor (ops notu).
- AbuseIPDB 1000/gün ✅; webmaster doğrulamasıyla 3000/gün (ucuz kazanım — ops notu).
- **VT 500/gün AYRI MODELMEDİ** — sadece 4/dk ile teorik 5760/gün. `AsyncLimiter(500, 86400)`
  eklendi; `_acquire` kaynak başına limiter tuple'ı (`_limiters`) üzerinden dakika+günlüğü tek
  kritik bölgede check+consume yapar; `has_capacity_vt` ikisini birden görür. (not: VT public API
  ticari ürün kullanımı yasak — Premium gerekir, ürün kararı notu.)

### Hijyen (hızlı düzeltmeler)
- `connect()` artık `redis.RedisError` YANINDA `ValueError` yakalar (geçersiz redis_url servisi
  patlatmıyor → degraded mod); ping hatasında client `aclose()` ediliyor, sızıntı yok.
- `close()` zincirleme değildi; `asyncio.gather(..., return_exceptions=True)` ile bir client
  kapanışındaki hata diğerlerini engellemez.
- Redis connect log'unda URL düz yazılıyordu → `_safe_url_label` ile yalnızca `host:port`.
- `verdict_weight_*` → `Field(ge=0)` (negatif ağırlık pydantic'te reddedilir).

### Karar — AGENTS.md + docs/superpowers/* (KALDI)
Eray 'agent artefaktları ayrı vault repo'da, PR'dan çıkarılsın' dedi. KARAR: **kalsın**;
PR yanıtında savunma hazırlanacak — bu dosyalar repo ekiplerinin çalışma dokümanları,
vault ayrımı henüz yapılmadı; kaldırmak ajan çalışmasını bozar.

### Karar — tek kaynak "malicious" (öneri ekip onayına gidecek)
AbuseIPDB=100 → risk 100 → malicious. Kural önerisi: "tek kaynak puan ürettiyse en fazla
suspicious" — ekip onayı bekliyor, kod değişmedi.

### Follow-up (merge engellemez, Eray)
- Faz3: `batch_enrich` paralelliği (`asyncio.gather`, sıra korunur, per-source lock durur).
  Eray'ın "-2 cache-before-gate" düzeltmesi zaten Blocker 2'de yapıldı.
- Faz4: çoklu API anahtarı sharding (`hash(ioc) → key`), en az 2 credential gerekir.

### TDD / Doğrulama
Yeni testler: validators (legit + parametrik geçersiz, network+cache erişimi yok),
batch cache-hit kota dolu olsa da geçer, URL key case-sensitive, VT günlük limit,
settings Field(ge=0), connect ValueError aclose, close choreography. Toplam **101 passed,
8 skipped**; ruff (bizim dosyalar) + mypy temiz. settings.py import sırası da baştan sıralandı (I001).
