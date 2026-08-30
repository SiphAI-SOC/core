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
