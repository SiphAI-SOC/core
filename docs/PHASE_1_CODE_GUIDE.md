# Phase 1 Kodlama Rehberi

## Kurulum

```bash
uv sync
cp .env.example .env
# .env dosyasını düzenle: ELASTICSEARCH_HOST, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
```

---

## 1. Library Imports

### `src/core/config/settings.py`
- `pydantic_settings.BaseSettings` → env variables okumak için
- `functools.lru_cache` → settings'i tek sefer yüklemek için

### `src/integrations/elasticsearch/service.py`
- `elasticsearch.AsyncElasticsearch` → ES'e async bağlanmak için
- `elasticsearch.exceptions` → ConnectionError, AuthenticationException catchlemek için
- `structlog` → logging için

### `src/integrations/telegram/service.py`
- `telegram.Bot` → Telegram API client
- `telegram.error.TelegramError` → hata yakalamak için
- `structlog` → logging için

### `src/api/main.py`
- `fastapi.FastAPI` → app oluşturmak için
- `fastapi.middleware.cors.CORSMiddleware` → CORS için
- `contextlib.asynccontextmanager` → lifespan için

### `src/api/routers/alerts.py`
- `fastapi.APIRouter` → router oluşturmak için
- `fastapi.HTTPException` → hata dönmek için
- `fastapi.Query` → query parametreleri için
- `pydantic.BaseModel` → request body modelleri için

---

## 2. Elasticsearch Connection

**Amaç:** `AsyncElasticsearch` client'ı başlat, bağlantıyı test et.

**Adımlar:**
1. `Settings`'ten `elasticsearch_host`, `username`, `password`, `ca_certs` al
2. `AsyncElasticsearch()` constructor'ına bu değerleri ver:
   - `hosts=[...]`
   - `basic_auth=(username, password)`
   - `ca_certs` varsa ver, yoksa `None`
   - `verify_certs` → ca_certs varsa True, yoksa False
3. `await client.info()` ile bağlantıyı test et
4. Başarılıysa log'a yaz, başarısızsa hata fırlat

**Class yapısı:**
```python
class ElasticsearchService:
    def __init__(self, settings):
        # settings'i kaydet, client'ı None başlat

    async def connect(self) -> None:
        # client'ı oluştur
        # bağlantıyı test et (client.info())
        # log yaz

    async def close(self) -> None:
        # client varsa kapat
```

> ⚠️ **Bilinçli karar:** `verify_certs = ca_certs is not None` — yani `ca_certs` tanımlı değilse TLS doğrulaması devre dışı (`verify_certs=False`). Bu, geliştirme/test aşamasındaki ES cluster için **bilinçli** bir tercih (self-signed sertifika takılmamak için). **Üretim (production) ortamında `ca_certs` sağlanıp `verify_certs=True` olmalıdır**; aksi halde TLS doğrulaması olmadan bağlanmak man-in-the-middle riski taşır. Üretim geçişinde düzeltilecek — yoğunlaştırma sırasında takip edilen TODO.

---

## 3. search_alerts() Fonksiyonu

**Amaç:** Elastic'ten alert'leri KQL + filtrelerle çek, pagination ile döndür.

**Parametreler:**
- `kql_query: str | None` → opsiyonel KQL sorgusu
- `severity: str | None` → "low", "medium", "high", "critical"
- `status: str | None` → "new", "in_progress", "resolved", "false_positive"
- `time_range_start: str | None` → ISO format başlangıç zamanı
- `time_range_end: str | None` → ISO format bitiş zamanı
- `page: int` → sayfa numarası (default 1)
- `page_size: int` → sayfa başına alert sayısı (default 50)

**Dönüş:**
```python
{
    "alerts": [...],      # alert listesi
    "total": 123,         # toplam alert sayısı
    "page": 1,            # mevcut sayfa
    "page_size": 50       # sayfa boyutu
}
```

**Adımlar:**
1. `must_filters` listesi oluştur
2. `time_range_start` veya `time_range_end` varsa → `range` filter ekle (`@timestamp` field'ına)
3. `severity` varsa → `term` filter ekle (`event.severity` field'ına)
4. `status` varsa → `term` filter ekle (`alert.status` field'ına)
5. `must_filters` boşsa → `match_all` query kullan
6. `must_filters` doluysa → `bool` query kullan
7. `kql_query` varsa → `query_string` ile `should` clause'a ekle
8. `await client.search()` çağır:
   - `index="alerts-*"`
   - `query=...`
   - `from_=(page - 1) * page_size`
   - `size=page_size`
   - `sort=[{"@timestamp": "desc"}]`
9. Response'dan `hits` ve `total` değerlerini çıkar
10. Her hit için `_source`'u al, `_id`'yi ekle
11. Sonucu dict olarak döndür

**Elasticsearch search API response yapısı:**
```python
result["hits"]["hits"]        # alert listesi
result["hits"]["total"]["value"]  # toplam sayı
hit["_source"]                # alert document'ı
hit["_id"]                    # document ID
```

---

## 4. Diğer Fonksiyonlar İçin Yönlendirme

### `get_alert_by_id(alert_id: str)`
- `await client.get(index="alerts-*", id=alert_id)`
- `_source` ve `_id`'yi birleştir, döndür
- Hata alırsan `None` döndür

### `get_alert_fields(alert_id: str)`
- Önce `get_alert_by_id()` ile alert'i al
- Nested field'lara eriş: `alert.get("source", {}).get("ip")`
- İlgili field'ları dict olarak döndür

### `update_alert_status(alert_id, new_status, comment)`
- `await client.update(index="alerts-*", id=alert_id, doc={...})`
- `doc` içinde `alert.status` ve `alert.updated_at` güncelle
- `comment` varsa ekle
- Başarılıysa `True`, başarısızsa `False` döndür

### `add_alert_tags(alert_id, tags)`
- `await client.update()` ile `script` kullan
- Painless script ile `alert.tags` array'ine ekle
- Duplicate check: `if (!ctx._source.alert.tags.contains(tag))`
- `params` ile tags array'ini gönder

### `health_check()`
- `await client.cluster.health()`
- `status`, `number_of_nodes`, `active_shards` döndür
- Hata alırsan `{"status": "error", "error": str(e)}` döndür

---

## 5. Telegram Service

### `send_alert(alert: dict)`
- Alert dict'ini string'e çevir (`_format_alert_message`)
- `await bot.send_message(chat_id=..., text=..., parse_mode="Markdown")`
- Başarılıysa `True`, `TelegramError` alırsan `False` döndür

### `_format_alert_message(alert)`
- Severity'a göre emoji seç: low=🟢, medium=🟡, high=🟠, critical=🔴
- Alert'ten field'ları çıkar: rule_name, source_ip, dest_ip, timestamp, alert_id, host_name, message
- Markdown formatında string oluştur
- Sonuna komut ekle: `/status {alert_id} new|resolved|false_positive`

---

## 6. FastAPI App

### `create_app()`
- `FastAPI(title=..., description=..., version=..., lifespan=...)`
- CORS middleware ekle
- Router'ları include et: `app.include_router(alerts.router, prefix="/alerts")`
- `app` instance'ını döndür

### `lifespan(app)`
- Startup: `ElasticsearchService` oluştur, `connect()` çağır, `app.state.es_service`'e kaydet
- Shutdown: `es_service.close()` çağır
- `yield` ile startup/shutdown arasını ayır

---

## 7. FastAPI Routers

### `GET /alerts/`
- Query parametreleri: `kql_query`, `severity`, `status`, `time_range_start`, `time_range_end`, `page`, `page_size`
- `es_service.search_alerts()` çağır
- Sonucu döndür

### `GET /alerts/{alert_id}`
- `es_service.get_alert_by_id()` çağır
- Bulunamadıysa `HTTPException(status_code=404)`
- Bulunduysa alert'i döndür

### `PATCH /alerts/{alert_id}/status`
- Request body: `AlertStatusUpdate(status, comment)`
- `es_service.update_alert_status()` çağır
- Başarısızsa `HTTPException(status_code=500)`
- Başarılıysa `{"status": "ok", "alert_id": ..., "new_status": ...}` döndür

### `POST /alerts/{alert_id}/tags`
- Request body: `AlertTagsUpdate(tags: list[str])`
- `es_service.add_alert_tags()` çağır
- Sonucu döndür

---

## 8. Çalıştırma

```bash
uv run uvicorn src.api.main:app --reload --port 8001
```

Tarayıcıda:
- `http://localhost:8001/docs` → Swagger UI
- `http://localhost:8001/health/` → Health check
- `http://localhost:8001/alerts/` → Alert listesi
