# Phase 1-2 Todo List (External API ve Redis Hariç)

## Phase 1: Alert → Telegram (1 Hafta)

### 1. Proje Kurulumu
- [x] `.env.example` → `.env` kopyala
- [x] `pyproject.toml` ile dependencies yükle (`uv sync`)
- [x] Elasticsearch bağlantı testi

### 2. Pydantic Models (Alert)
- [x] `Alert` modeli (id, timestamp, severity, source_ip, dest_ip, rule_name, status, raw_event)
- [x] `AlertFilters` modeli (kql_query, severity, status, time_range, page, page_size)
- [x] `AlertListResponse` modeli (alerts[], total, page, page_size)
- [x] `AlertDetailResponse` modeli (Alert + enrichment, related_alerts)
- [x] `AlertStatusUpdate` modeli (status, comment)
- [ ] `AlertTagsUpdate` modeli (tags[])
- [x] `AlertSeverity` enum (low, medium, high, critical, + alertSeverity.*)
- [x] `AlertStatus` enum (new, in_progress, resolved, false_positive, escalated, open, acknowledged, closed)

### 3. Elasticsearch Service
- [x] `connect()` - AsyncElasticsearch client başlatma + api_key/basic_auth desteği
- [x] `close()` - Client kapatma
- [x] `health_check()` - Cluster health, node count, status
- [ ] `get_alert_fields()` - Alert field'larını structured döndür
- [ ] `update_alert_status()` - Alert status güncelle + comment
- [ ] `add_alert_tags()` - Alert'e tag ekle (duplicate check)

### 4. Alert Provider
- [x] `AlertProvider` ABC (search_alerts, get_alert_by_id)
- [x] `ElasticsearchAlertProvider` implementasyonu
- [x] `search_alerts()` - KQL query + filtreler (severity, status, time_range, pagination)
- [x] `get_alert_by_id()` - Tek alert document'ı getir (ids query ile)

### 5. Telegram Service
- [ ] Bot token ve chat_id ayarla
- [ ] `send_alert()` - Alert'i formatla, Telegram'a gönder
- [ ] `_format_alert_message()` - Severity emoji, rule, IP, host, message
- [ ] Error handling (TelegramError catch, retry)

### 6. FastAPI App
- [ ] `create_app()` - FastAPI instance, lifespan, CORS
- [ ] `GET /health/` - Elasticsearch health check
- [ ] `GET /alerts/` - KQL ile alert listeleme (query params)
- [ ] `GET /alerts/{id}` - ID'ye göre alert getir
- [ ] `GET /alerts/{id}/fields` - Alert field bilgileri
- [ ] `PATCH /alerts/{id}/status` - Alert status güncelle
- [ ] `POST /alerts/{id}/tags` - Alert'e tag ekle

### 7. Entegrasyon Testi
- [ ] Alert çek → Telegram'a gönder
- [ ] `/alerts/` endpoint test
- [ ] `/alerts/{id}` endpoint test
- [ ] `/health/` endpoint test

---

## Phase 2: Case + REST API (2 Hafta)

### 1. Case Models
- [ ] `Case` modeli (id, title, description, severity, status, related_alerts, created_at, updated_at)
- [ ] `CaseCreateRequest` modeli (title, description, severity, alert_ids[], status)
- [ ] `CaseNoteRequest` modeli (author, content)
- [ ] `AddAlertsToCaseRequest` modeli (alert_ids[])
- [ ] `CaseStatus` enum (open, investigating, closed, escalated)
- [ ] `CaseResponse` modeli (Case + notes)

### 2. Elasticsearch Service - Case
- [ ] `create_case()` - Case oluştur, alert'lere case_id bağla
- [ ] `get_case()` - Case detayını getir
- [ ] `add_case_note()` - Case'e not ekle (script ile array'e push)
- [ ] `add_alerts_to_case()` - Var olan case'e alert bağla

### 3. FastAPI - Case Routers
- [ ] `POST /cases/` - Case oluştur (tek veya çoklu alert_id)
- [ ] `GET /cases/{id}` - Case detayını getir
- [ ] `POST /cases/{id}/notes` - Case'e yorum ekle
- [ ] `POST /cases/{id}/alerts` - Var olan case'e alert ekle

### 4. FastAPI - Enrichment Router (Skeleton)
- [ ] `POST /enrichment/` - Tek IOC enrich (TODO: external API'ler Phase 2 sonu)
- [ ] `POST /enrichment/batch` - Batch IOC enrich (TODO: external API'ler Phase 2 sonu)
- [ ] `IOCType` enum (ip, hash, domain, url)
- [ ] `EnrichmentRequest` / `BatchEnrichmentRequest` modelleri

### 5. Alert Enrichment Integration
- [ ] `GET /alerts/{id}?include_enrichment=true` - Alert detayına enrichment ekle
- [ ] `GET /alerts/{id}/fields?include_enrichment=true` - Field response'una enrichment ekle
- [ ] Alert'teki source_ip ve destination_ip'leri otomatik enrich et

### 6. Telegram - Case Notification
- [ ] `send_case_notification()` - Case oluşturulduğunda Telegram'a bildir
- [ ] `_format_case_message()` - Case title, severity, alert count, description

### 7. AggregatorService
- [ ] Alert deduplication logic (aynı rule + aynı IP + yakın zaman)
- [ ] Alert grouping (benzer alert'leri tek case'te topla)

### 8. Lifespan & Dependency Injection
- [ ] FastAPI lifespan'a ElasticsearchService ekle
- [ ] App state'e servisleri bağla (`app.state.es_service`, `app.state.alert_provider`)
- [ ] Router'larda `get_es_service()` / `get_alert_provider()` dependency

### 9. Error Handling & Logging
- [ ] Structlog konfigürasyonu
- [ ] Global exception handler
- [ ] HTTP error responses (404, 500, 400)

### 10. Test & Deployment
- [ ] Tüm endpoint'leri test et
- [ ] `.gitignore` güncelle
- [ ] README yaz

---

## Hariç Tutulanlar (Bu Fazda Yapılmayacak)

| Görev | Sebep |
|-------|-------|
| VirusTotal API integration | External API - ertelendi |
| AbuseIPDB API integration | External API - ertelendi |
| GreyNoise API integration | External API - ertelendi |
| Redis cache | ertelendi |
| Rate limiter | External API yok, gerek yok |
| Enrichment pipeline implementasyonu | External API'lere bağımlı |

---

## Tamamlanan Görevler Özeti

| Görev | Durum | Tarih |
|-------|-------|-------|
| Settings (config/settings.py) | ✅ | Phase 1 |
| ES connect/close/health | ✅ | Phase 1 |
| AlertProvider + ElasticsearchAlertProvider | ✅ | Phase 1 |
| Alert Pydantic Models + ES field mapping | ✅ | Phase 1 |
| Test scripts (test_alert_schema.py, test_case_provider.py) | ✅ | Phase 1 |

---

## Dosya Ağacı (Phase 1-2)

```
src/
├── core/
│   ├── config/
│   │   └── settings.py          ✅
│   ├── models/
│   │   └── schemas.py           ✅ (Alert kısımları tamam)
│   └── interfaces/
│       └── alert_provider.py    ✅
├── integrations/
│   ├── elasticsearch/
│   │   └── service.py           ✅ (connect/close/health)
│   └── telegram/
│       └── service.py           ⬜
├── api/
│   ├── main.py                  ⬜
│   └── routers/
│       ├── alerts.py            ⬜
│       ├── cases.py             ⬜
│       ├── enrichment.py        ⬜ (skeleton)
│       └── health.py            ⬜
└── utils/
    └── aggregator.py            ⬜

scripts/
├── query_alerts.py              ❌ kaldırıldı (yerini tests/ altındaki unit testler aldı)
├── test_alert_schema.py         ✅
└── test_case_provider.py        ✅

tests/
├── test_elasticsearch.py       ✅ 
├── test_telegram.py            ⬜
├── test_alerts_router.py        ⬜
└── test_cases_router.py        ⬜

.github/
└── pull_request_template.md   ✅
```

---

## Sıradaki Görevler (Kim Ne Yapacak)

| Görev | Kim | Öncelik |
|-------|-----|---------
| provide fields and tags | @elif | HIGH
| Case schemas + ES service | @sena | HIGH |
| Telegram service | @ömer | MEDIUM |
| FastAPI app + routers | @all | MEDIUM |
| Enrichment.py | @zehra | MEDIUM |
| Unit testler | @all | LOW |

### Faz 1/2 — Merkezi Logging (structlog) — MCP harici

| Görev | Kim | Öncelik |
|-------|-----|---------
| `src/core/logging_config.py` oluştur (JSON/console renderer, level Settings'ten) | | HIGH
| Mevcut servis logger'larını merkezi config'e geçir | | HIGH
| Global/standart structured-log hata yakalama davranışı | | MEDIUM
| Log formatının her modülde JSON & tutarlı olması | | MEDIUM

> **Kapsam dışı (Faz 3 / MCP):** `health_check` MCP tool'u, tool hatasının handler global hata çevirisi (#16) uyumu, canlı cluster'da durum döndürme.

---

## Proje Geneli Backlog: Tooling & Code Quality

> Bu bölüm, `pytest` geçmesine rağmen repo'nun `mypy --strict` / `ruff` kapılarını
> tam geçirememesinin sebeplerini toplar. PR'lar bu maddelerden **yalnızca kendisinin
> dokunduğu dosyalardakileri** çözmelidir; gerisi aşağı yukarı ayrı iş kalemidir.

### 1. mypy --strict (repo geneli ~98 hata, dokunulmamış dosyalarda)
- `src/api/*` (main, routers): TODO stub'lar — tip argümanı eksik, untyped def
- `src/integrations/external/*` (enrichment, virustotal, greynoise, abuseipdb, rate_limiter)
- `src/integrations/telegram/service.py`
- `src/core/interfaces/case_provider.py`: `create_case` override LSP ihlali (`str | None` vs `str`)
- `src/core/interfaces/alert_provider.py`: `Union-attr` (`AsyncElasticsearch | None` üzerinde `.search`)

### 2. ruff BLE001 (blind except) — pre-existing
- `src/integrations/elasticsearch/service.py`: 5 adet (`health_check`, `_resolve_concrete_index`,
  `get_alert_fields`, `update_alert_status`, `add_alert_tags`)
- `scripts/test_alert_schema.py:60` ve `test_conn.py:27`

### 3. ruff F821 (undefined-name) — API TODO stub'ları
- `src/api/*` dosyaları `FastAPI`, `APIRouter`, `AlertStatusUpdate`, `CaseCreateRequest` vb.
  import etmeden kullanıyor. API gerçekten yazıldığında çözülecek (şimdilik stub).

### 4. Notlar
- `pyproject.toml` ayrıca `[dependency-groups] dev` biçimine taşındı (deprecated
  `tool.uv.dev-dependencies` yerine).
- `verify_certs=False` (TLS doğrulaması kapalı) geliştirme için **bilinçli** bir tercih —
  üretimde `ca_certs` verilip `verify_certs=True` olacak. Bkz. PHASE_1_CODE_GUIDE.md.
