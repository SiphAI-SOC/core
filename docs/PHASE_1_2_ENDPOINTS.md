# Phase 1-2 Kodlanmış Endpoint'ler

## ElasticsearchService (src/integrations/elasticsearch/service.py)

| Feature | Method | Açıklama |
|---------|--------|----------|
| KQL ile alarm çekme | `search_alerts()` | KQL query + severity/status/time_range filtreleri |
| ID'ye göre alarm çekme | `get_alert_by_id()` | Tek alert document'ını getir |
| Alarm field bilgileri | `get_alert_fields()` | Alert'in tüm field'larını structured döndür |
| Alarm status güncelleme | `update_alert_status()` | new/in_progress/resolved/false_positive |
| Alarma etiket ekleme | `add_alert_tags()` | Duplicate check ile tag ekle |
| Elasticsearch health check | `health_check()` | Cluster status, node count, shard info |
| Case oluşturma | `create_case()` | Tek veya çoklu alert_id ile case oluştur, alert'lere case_id bağla |
| Case'e alert ekleme | `add_alerts_to_case()` | Var olan case'e alert bağla |
| Case'e yorum yazma | `add_case_note()` | Case'e author + content ile not ekle |
| Case getirme | `get_case()` | Case detayını getir |

## REST API Endpoints

### Alerts
| Endpoint | Method | Feature |
|----------|--------|---------|
| `GET /alerts/` | GET | KQL ile alarm çekme (query params: kql_query, severity, status, time_range_start, time_range_end, page, page_size) |
| `GET /alerts/{alert_id}` | GET | ID'ye göre alarm çekme |
| `GET /alerts/{alert_id}/fields` | GET | Alarmın field bilgilerini çekme |
| `PATCH /alerts/{alert_id}/status` | PATCH | Alarm statusunu güncelleme (body: status, comment) |
| `POST /alerts/{alert_id}/tags` | POST | Alarma etiket ekleme (body: tags[]) |

### Cases
| Endpoint | Method | Feature |
|----------|--------|---------|
| `POST /cases/` | POST | Case oluşturma (body: title, description, severity, alert_ids[], status) |
| `GET /cases/{case_id}` | GET | Case detayını getirme |
| `POST /cases/{case_id}/notes` | POST | Case'e yorum yazma (body: author, content) |
| `POST /cases/{case_id}/alerts` | POST | Var olan case'e alert ekleme (body: alert_ids[]) |

### Enrichment (Phase 2)
| Endpoint | Method | Feature |
|----------|--------|---------|
| `POST /enrichment/` | POST | Tek IOC enrich etme (body: ioc_type, ioc_value) |
| `POST /enrichment/batch` | POST | Batch IOC enrich etme (body: [ioc_type, ioc_value][]) |

### Health
| Endpoint | Method | Feature |
|----------|--------|---------|
| `GET /health/` | GET | Elasticsearch health check |

## Telegram Integration

| Feature | Method | Açıklama |
|---------|--------|----------|
| Alert bildirimi | `send_alert()` | Alert'i formatla, Telegram'a gönder |
| Case bildirimi | `send_case_notification()` | Case oluşturulduğunda Telegram'a gönder |
| Formatlama | `_format_alert_message()` | Severity emoji, rule, IP, host, message |
| Formatlama | `_format_case_message()` | Case title, severity, alert count, description |

## Faz Uygunluğu

| Feature | Faz | Durum |
|---------|-----|-------|
| KQL ile alarm çekme | Phase 1 | ✅ Kodlandı |
| ID'ye göre alarm çekme | Phase 1 | ✅ Kodlandı |
| Alarm field bilgileri | Phase 1 | 📝 Skeleton (TODO) |
| Alarm status güncelleme | Phase 1 | 📝 Skeleton (TODO) |
| Alarma etiket ekleme | Phase 1 | 📝 Skeleton (TODO) |
| Elasticsearch health check | Phase 1 | ✅ Kodlandı |
| Telegram alert bildirimi | Phase 1 | 📝 Skeleton (TODO) |
| Case oluşturma | Phase 2 | 📝 Skeleton (TODO) |
| Case'e alert ekleme | Phase 2 | 📝 Skeleton (TODO) |
| Case'e yorum yazma | Phase 2 | 📝 Skeleton (TODO) |
| Enrichment (tek IOC) | Phase 2 | 📝 Skeleton (TODO) |
| Enrichment (batch) | Phase 2 | 📝 Skeleton (TODO) |
| Redis cache | Phase 2 | ❌ Henüz yok |
| External API integrations | Phase 2 | ❌ Henüz yok |
