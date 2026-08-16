# Phase 1-2 Todo List (External API ve Redis Hariç)

## Phase 1: Alert → Telegram (1 Hafta)

### 1. Proje Kurulumu
- [ ] `.env.example` → `.env` kopyala
- [ ] `pyproject.toml` ile dependencies yükle (`pip install -e ".[dev]"`)
- [ ] Docker compose up (redis container)
- [ ] Elasticsearch bağlantı testi

### 2. Pydantic Models
- [ ] `Alert` modeli (id, timestamp, severity, source_ip, dest_ip, rule_name, status, raw_event)
- [ ] `AlertFilters` modeli (severity, status, time_range, source_ip, rule_name)
- [ ] `AlertListResponse` modeli (alerts[], total, page, page_size)
- [ ] `AlertStatusUpdate` modeli (status, comment)
- [ ] `AlertTagsUpdate` modeli (tags[])

### 3. Elasticsearch Service
- [ ] `connect()` - AsyncElasticsearch client başlatma
- [ ] `health_check()` - Cluster health, node count, status
- [ ] `search_alerts()` - KQL query + filtreler (severity, status, time_range, pagination)
- [ ] `get_alert_by_id()` - Tek alert document'ı getir
- [ ] `get_alert_fields()` - Alert field'larını structured döndür
- [ ] `update_alert_status()` - Alert status güncelle + comment
- [ ] `add_alert_tags()` - Alert'e tag ekle (duplicate check)

### 4. Telegram Service
- [ ] Bot token ve chat_id ayarla
- [ ] `send_alert()` - Alert'i formatla, Telegram'a gönder
- [ ] `_format_alert_message()` - Severity emoji, rule, IP, host, message
- [ ] Error handling (TelegramError catch, retry)

### 5. FastAPI App
- [ ] `create_app()` - FastAPI instance, lifespan, CORS
- [ ] `GET /health/` - Elasticsearch health check
- [ ] `GET /alerts/` - KQL ile alert listeleme (query params)
- [ ] `GET /alerts/{id}` - ID'ye göre alert getir
- [ ] `GET /alerts/{id}/fields` - Alert field bilgileri
- [ ] `PATCH /alerts/{id}/status` - Alert status güncelle
- [ ] `POST /alerts/{id}/tags` - Alert'e tag ekle

### 6. Entegrasyon Testi
- [ ] Elastic'ten alert çek → Telegram'a gönder
- [ ] `/alerts/` endpoint test
- [ ] `/alerts/{id}` endpoint test
- [ ] `/health/` endpoint test
- [ ] Docker compose ile ayağa kaldır

---

## Phase 2: Case + REST API (2 Hafta)

### 1. Case Models
- [ ] `Case` modeli (id, title, description, severity, status, related_alerts, created_at, updated_at)
- [ ] `CaseCreateRequest` modeli (title, description, severity, alert_ids[], status)
- [ ] `CaseNoteRequest` modeli (author, content)
- [ ] `AddAlertsToCaseRequest` modeli (alert_ids[])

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
- [ ] App state'e servisleri bağla (`app.state.es_service`)
- [ ] Router'larda `get_es_service()` dependency

### 9. Error Handling & Logging
- [ ] Structlog konfigürasyonu
- [ ] Global exception handler
- [ ] HTTP error responses (404, 500, 400)

### 10. Test & Deployment
- [ ] Tüm endpoint'leri test et
- [ ] Docker compose ile ayağa kaldır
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

## Dosya Ağacı (Phase 1-2)

```
src/
├── core/
│   ├── config/
│   │   └── settings.py          ✅
│   └── models/
│       └── schemas.py           ⬜ Phase 1
├── integrations/
│   ├── elasticsearch/
│   │   └── service.py           ⬜ Phase 1-2
│   └── telegram/
│       └── service.py           ⬜ Phase 1
├── api/
│   ├── main.py                  ⬜ Phase 1
│   └── routers/
│       ├── alerts.py            ⬜ Phase 1
│       ├── cases.py             ⬜ Phase 2
│       ├── enrichment.py        ⬜ Phase 2 (skeleton)
│       └── health.py            ⬜ Phase 1
└── utils/
    └── aggregator.py            ⬜ Phase 2

tests/
├── test_elasticsearch.py        ⬜
├── test_telegram.py             ⬜
├── test_alerts_router.py        ⬜
└── test_cases_router.py         ⬜
```
