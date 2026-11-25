# PR: Alert Aggregation Service (DEDUP / ATTRIBUTE / TIME_WINDOW)

## 🔗 İlgili Issue'lar
- Closes #21: Alert Aggregation Service

## 📋 Özet
Gelen alert'leri stratejilere göre gruplayıp `siphai-aggregation-groups` (restricted) index'ine yazan `AggregatorService` + periyodik `AggregatorPoller` eklendi. Kullanıcı ayrıcalıklı (named user) client üzerinden yazar; gruplar **OCC-safe** read‑modify‑write ile güncellenir (eşzamanlı değişiklikte çakışmaya dayanıklı).

## ✅ Tamamlanan Görevler
- [x] Aggregation modelleri: `AggregationGroup`, `AggregationConfig`, `AggregationReport`, `AggregationStrategy`, `AggregationGroupStatus`
- [x] Aggregation ayarları (`aggregation_*`)
- [x] `ElasticsearchService.case_client` — namet user client instance cache (tekrar açılmaz)
- [x] `AggregatorService`: index oluşturma, match‑key üretimi (dedup / attribute / time_window), grup bul‑oluştur‑güncelle, ES severity→enum parse
- [x] `AggregatorPoller`: periyodik işleme (start/stop)
- [x] Unit + canlı ES integration testleri
- [x] Tip düzeltmeleri (mypy --strict — dokunulan 3 dosya `Success`)
- [x] `pyproject.toml` → `[dependency-groups] dev` (deprecated `tool.uv.dev-dependencies` yerine)
- [x] docs: `verify_certs=False` bilinçli kararı + tooling backlog notu

> Bir görevde bir sorun olursa görünmek için işaretle kaldırın.

## 🏗️ Mimari
```
alert ─→ process_alert(strategy)
            │  match_key üret (dedup/attribute/time_window)
            ▼
        var olan açık grup var mı? ── hayır ─→ _create_group → _save_group
            │
            evet
            ▼
        _add_to_group (OCC-safe, MAX_ATTEMPTS=5) → ES'e yaz (refresh="wait_for")
```
- Yazım `case_client` (named user) üzerinden `siphai-aggregation-groups`'a.
- `AggregatorPoller` `interval_seconds` (varsayılan `aggregation_poll_interval_seconds`) ile döngü.

## 📁 Değişen Dosyalar
| Dosya | Değişiklik |
|-------|------------|
| `src/core/services/aggregator.py` | `AggregatorService` + `AggregatorPoller` (yeni) |
| `src/core/models/schemas.py` | Aggregation modelleri, `AggregationGroup`, strateji/status enum, `_alert_severity` tip uyumu |
| `src/core/config/settings.py` | `aggregation_*` ayarları |
| `src/integrations/elasticsearch/service.py` | `case_client` cache, `_build_client` tip uyumu |
| `tests/core/services/test_aggregator.py` | Unit testler (yeni) |
| `tests/integrations/elasticsearch/test_aggregator_integration.py` | Canlı ES integration testleri (yeni) |
| `pyproject.toml` | `[dependency-groups] dev` |
| `docs/PHASE_1_2_TODO.md` | Tooling backlog notu |
| `docs/PHASE_1_CODE_GUIDE.md` | TLS `verify_certs` bilinçli kararı notu |

## 🔍 Test Durumu
```bash
uv run pytest -q
# 84 passed, 10 warnings in ~43s (⚠️ warning: SecurityWarning verify_certs=False — bilinçli)
```
- Coverage: `aggregator.py` ~%80 (kritik yol kapsanmış).
- `uv run mypy src/core/services/aggregator.py src/core/models/schemas.py src/integrations/elasticsearch/service.py` → Success

## ⚠️ Dikkat Edilecek Noktalar
- `verify_certs = ca_certs is not None`: geliştirme için bilinçli olarak TLS doğrulaması kapalı (`ca_certs` yoksa `verify_certs=False`). **Üretimde `ca_certs` verilip `verify_certs=True` olmalı** (man-in-the-middle riski). Detay: `docs/PHASE_1_CODE_GUIDE.md`.
- OCC: `_add_to_group` 5 deneme sonrası `max_attempts exceeded` hatası fırlatır (concurrent modification).
- Cache/enrichment (RedisCache) **bu PR kapsamı dışında** — müsaade edilen enrichment PR'ına aittir; buraya bilerek eklenmedi.

## 📌 Sıradaki Görevler
| Görev | Kim |
|-------|-----|
| `CORRELATION` stratejisini tamamlama (şimdilik `None`/NotImplemented) | — |
| `escalate_to_case` (Faz 3) | — |
| `AggregatorPoller`'ı MCP server yaşam döngüsüne bağlama | — |

> **Not:** REST API yazılmayacak — ağırlık **MCP serve**. `AggregatorService` + `AggregatorPoller`, MCP server başlarken ayağa kalkacak (startup: `poller.start()`, shutdown: `await poller.stop()` + `es_service.close()`). Bu bağlantı MCP server PR'ında (Faz 3) yapılacak.

## 👀 Review Checklist
- [ ] Kod mantığı anlaşıldı
- [ ] Testler başarılı (84/84, canlı cluster)
- [ ] Migration/geri alma planı düşünüldü (index `_ensure_index` ile kendiliğinden oluşur; veri kaybı yok)
- [ ] Sıradaki görevler net mi?
