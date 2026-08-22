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
