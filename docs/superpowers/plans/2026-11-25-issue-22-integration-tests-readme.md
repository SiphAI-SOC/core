# Issue #22 — Entegrasyon Testleri + README Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Gerçek ES'e karşı alert/case tool akışlarının integration testlerini ekle, README'ye test koşu talimatları + MCP tool listesini yaz, `.gitignore`'ı son kontrolden geçir (SiphAI-SOC/core issue #22).

**Architecture:** Mevcut pattern'ler aynen takip edilir: canlı cluster testleri `pytest.mark.integration` + `RUN_LIVE_TESTS=1` kapısı kullanır (`tests/mcp/test_health_check_integration.py` gibi), fixture verisi test'in kendi index/doc'larına yazılır ve teardown'da silinir (`tests/integrations/elasticsearch/test_aggregator_integration.py` gibi). Yeni MCP tool'u **yok** — bugün kayıtlı tek tool `health_check`; o yüzden akışlar provider katmanında (tool'ların sarmalayacağı `AlertProvider`/`CaseProvider` arayüzleri) test edilir. Enrichment canlı akışı zaten mevcut (`tests/integrations/external/test_live.py`, `-m live`) — yeni kod gerekmez, sadece README'de dokümante edilir.

**Tech Stack:** pytest + pytest-asyncio (`asyncio_mode = "auto"`), elasticsearch-py `AsyncElasticsearch`, uv.

**Spec:** https://github.com/SiphAI-SOC/core/issues/22

## Global Constraints

- Test komutu: `uv run pytest tests/ -v`; marker'lar `pyproject.toml`'da tanımlı (`integration`, `live`).
- Servisler exception fırlatmaz: hata durumunda `{"source": ..., "error": ...}` dict'i veya `bool` döner.
- Loglama: `structlog.get_logger()` inline çağrılar.
- Dış API kotası tüketilmez: enrichment canlı testleri zaten ayrı (`-m live`); bu plandaki integration testleri sadece ES'e dokunur.
- Kabul kriteri: temiz ortamda (RUN_LIVE_TESTS kapalı, cluster yok) `uv run pytest -m integration` temiz geçer → tüm canlı testler SKIP olmalı, hiçbiri ERROR vermemeli.
- Gerçek alert/case verisine dokunulmaz: fixture'lar kendi oluşturdukları index/doc'lara yazar ve teardown'da siler.

## Review Focus

1. **Cluster yok / RUN_LIVE_TESTS kapalı** → yeni testler hata değil SKIP vermeli. Test: Task 1 Adım 2 (env'siz koşu → SKIPPED).
2. **Gerçek alert verisinin bozulması** → test yalnızca kendi `.alerts-itest-22` index'ine yazar, teardown tüm index'i silmeli. Test: Task 1 teardown sonrası `indices.exists` → False assert'i.
3. **Gerçek case verisinin bozulması** → cleanup yalnızca kendi `case_id` doc'unu (ve o case'e ait attachment doc'unu) silmeli. Test: Task 2, teardown sonrası `get_case(case_id)` → None assert'i.
4. **Olmayan alert id** → `update_alert_status` exception değil `False` dönmeli (servis konvansiyonu). Test: Task 1 `test_update_alert_status_not_found`.
5. **`create_case` başarısızlığı** (izin/cluster hatası) → exception değil `{"error": ...}` dict'i dönmeli. Test: Task 2'de sonuç dict'i `"case_id"` **veya** `"error"` taşımalı assert'i.

---

### Task 1: Alert akışı integration testi

**Files:**
- Create: `tests/integrations/elasticsearch/test_alert_flow_integration.py`

**Interfaces:**
- Consumes: `ElasticsearchAlertProvider(es_service)` (`src/core/interfaces/alert_provider.py:51`) — `search_alerts(kql_query, severity, status, time_range_start, time_range_end, page, page_size)`, `get_alert_by_id(alert_id)`, `get_alert_fields(alert_id)`, `update_alert_status(alert_id, status, comment=None) -> bool`, `add_alert_tags(alert_id, tags) -> bool`. Sorgu alanları: `@timestamp`, `kibana.alert.severity`, `kibana.alert.workflow_status` (`_build_query`, alert_provider.py:57-95). `ALERTS_INDEX = ".alerts-*"` (alert_provider.py:8).
- Produces: `TEST_ALERTS_INDEX = ".alerts-itest-22"` modül sabiti (`.alerts-*` wildcard'ına uyar; Task 2 bu isimlendirmeyi örnek alır ama bağımlı değildir).

- [ ] **Adım 1: Test dosyasını yaz**

`pytestmark = [pytest.mark.integration, pytest.mark.skipif(os.getenv("RUN_LIVE_TESTS") != "1", reason="...")]` (health_check testinin kapısı). Fixture'lar `get_settings()` + `ElasticsearchService` (aggregator testinin `es_service` fixture'ı gibi). `client = es_service.client`.

```python
@pytest.fixture
async def seeded_alert(es_service):
    marker = f"issue22-{uuid4().hex[:8]}"
    # .alerts-itest-22 index'ine @timestamp, kibana.alert.severity="high",
    # kibana.alert.workflow_status="new", itest_marker=marker içeren bir doc index'le
    # (client.index, refresh="wait_for"); _id'yi yield et
    # teardown: await client.indices.delete(index=TEST_ALERTS_INDEX, ignore=[400, 404])
```

Testler:
- `test_alert_flow(seeded_alert)`: `search_alerts(kql_query=f"itest_marker:{marker}", status="new")` → dönen `alerts` listesinde kendi `_id`'si var ve `total >= 1`; `get_alert_by_id(alert_id)` → `kibana.alert.workflow_status == "new"`; `get_alert_fields(alert_id)` → None değil; `update_alert_status(alert_id, "in_progress")` → True; `search_alerts(kql_query=marker, status="in_progress")` → `_id` hâlâ listede; `add_alert_tags(alert_id, ["itest-22"])` → True; `get_alert_by_id` → tag alanında `"itest-22"` (alan adı için `src/integrations/elasticsearch/service.py:203` `add_alert_tags`'i oku).
- `test_update_alert_status_not_found(es_service)`: var olmayan UUID ile `update_alert_status(...)` → `False`, exception yok.
- `test_teardown_cleans_index(es_service)`: fixture teardown sonrası `await client.indices.exists(index=TEST_ALERTS_INDEX)` → False. (Bu assert'i `test_alert_flow`'un sonuna koymak da kabul — ayrı test gerekmez.)

- [ ] **Adım 2: Env'siz koş — SKIP doğrula**

Run: `uv run pytest tests/integrations/elasticsearch/test_alert_flow_integration.py -v`
Expected: dosyadaki tüm testler `SKIPPED (RUN_LIVE_TESTS gerekli)`; hiçbiri PASS/FAIL değil.

- [ ] **Adım 3: Canlı cluster'da koş (cluster ayaktaysa)**

Run: `RUN_LIVE_TESTS=1 uv run pytest tests/integrations/elasticsearch/test_alert_flow_integration.py -v`
Expected: cluster ayaktaysa 3 PASS; ayakta değilse bağlantı hatasını raporla ve plan sahibine bildir (test kodunda değişiklik yapma).

- [ ] **Adım 4: Tam koşuda regresyon yok**

Run: `uv run pytest tests/ -q`
Expected: mevcut durum `251 passed, 28 skipped` — yeni testler skip olarak sayılır, mevcut hiçbir test bozulmaz.

- [ ] **Adım 5: Commit**

```bash
git add tests/integrations/elasticsearch/test_alert_flow_integration.py
git commit -m "test(integration): alert flow against live ES (issue #22)"
```

---

### Task 2: Case akışı integration testi

**Files:**
- Create: `tests/integrations/elasticsearch/test_case_flow_integration.py`

**Interfaces:**
- Consumes: `ElasticsearchCaseProvider(es_service)` (`src/core/interfaces/case_provider.py:63`) — `create_case(title, description, severity, alert_ids=None, author=None) -> dict`, `get_case(case_id) -> dict | None`, `update_case_status(case_id, status) -> bool`, `add_comment(case_id, comment, author) -> bool`, `list_cases(status, severity, page, page_size) -> dict`. Yorumlar `.cases-attachments` index'ine yazılır (case_provider.py:208). `CASE_INDEX = ".kibana_alerting_cases_9.5.0_001"` (case_provider.py:18). Yazımlar `es_service.case_client` üzerinden (main client değil).
- Consumes (Task 1'den): `RUN_LIVE_TESTS=1` kapısı ve `es_service` fixture pattern'i — aynı yapıyı kullan.

- [ ] **Adım 1: Test dosyasını yaz**

`test_case_flow(es_service)`: `create_case(title=f"itest {marker}", description="issue-22 integration test", severity=2, author="itest")` → sonuç dict'inde `"case_id"` **veya** `"error"` olmalı (`"error"` varsa `pytest.fail(result)` — servis konvansiyonu: exception fırlatılmaz). Sonra: `get_case(case_id)` → title eşleşir; `update_case_status(case_id, 10)` → True; `add_comment(case_id, "itest comment", "itest")` → True; `list_cases()` → case listede.
Teardown: `case_client.delete(index=CASE_INDEX, id=case_id)` + attachment doc'unu sil (`case_client.delete(index=".cases-attachments", id=<add_comment'in döndürdüğü/kullandığı id — case_provider.py:186-208'i oku>`), sonra `get_case(case_id)` → None assert'i.

- [ ] **Adım 2: Env'siz koş — SKIP doğrula**

Run: `uv run pytest tests/integrations/elasticsearch/test_case_flow_integration.py -v`
Expected: `SKIPPED (RUN_LIVE_TESTS gerekli)`.

- [ ] **Adım 3: Canlı cluster'da koş (cluster ayaktaysa)**

Run: `RUN_LIVE_TESTS=1 uv run pytest tests/integrations/elasticsearch/test_case_flow_integration.py -v`
Expected: cluster ayaktaysa PASS; değilse hatayı raporla.

- [ ] **Adım 4: Tam koşuda regresyon yok**

Run: `uv run pytest tests/ -q`
Expected: `251 passed` + yeni skip'ler.

- [ ] **Adım 5: Commit**

```bash
git add tests/integrations/elasticsearch/test_case_flow_integration.py
git commit -m "test(integration): case flow (create/update/comment/list) against live ES (issue #22)"
```

---

### Task 3: README — test talimatları + MCP tool listesi

**Files:**
- Modify: `README.md:107-112` (Test bölümü) ve yeni bir `### MCP Tools` bölümü (`### 5. Çalıştırma`'dan sonra, ~satır 103)

**Interfaces:**
- Consumes: Kayıtlı tool listesi `src/mcp/server.py:34`'ten (`register_health_check` — tek tool) ve `src/mcp/tools/health_check.py`'den (parametre yok, ES `client.info()` döner).

- [ ] **Adım 1: README'yi güncelle**

Test bölümüne ekle:

```bash
# Canlı cluster / canlı dış API gerektirmeyen koşu
uv run pytest -m "not integration"

# Gerçek Elasticsearch'e karşı integration testleri
RUN_LIVE_TESTS=1 uv run pytest -m integration

# Gerçek dış API'lere karşı enrichment testleri (kota tüketir!)
RUN_LIVE_TESTS=1 uv run pytest -m live
```

Yeni `### MCP Tools` bölümü: tablo halinde `health_check` (parametre yok; ES cluster bilgisini döner) + not: "Faz 3'te alerts/cases/enrichment tool'ları eklenecek." README:105'teki "src/mcp/ iskelettir" notunu güncelle — MCP server çalışır durumda (`lifespan` ES bağlantısı + aggregator poller ile).

- [ ] **Adım 2: Doğrula**

Run: `uv run pytest tests/ -q`
Expected: `251 passed, ...` (README değişikliği testleri etkilemez — koşunun hâlâ yeşil olduğunu doğrula).
Ayrıca markdown'ı gözden geçir: env tablosundaki değişken adları `src/core/config/settings.py` ile eşleşmeli.

- [ ] **Adım 3: Commit**

```bash
git add README.md
git commit -m "docs(readme): integration/live test instructions + MCP tool list (issue #22)"
```

---

### Task 4: .gitignore son kontrol

**Files:**
- Modify: `.gitignore:41-46` (Testing bölümü) ve IDE bölümü (~satır 60)

**Interfaces:**
- Consumes: yok.

- [ ] **Adım 1: .gitignore'ı düzelt**

- `.serena/` satırını ekle (şu an untracked, repo kökünde duruyor — `git status`'ta görünüyor).
- `Testing` bölümündeki `.xml` pattern'ini `coverage.xml` ile değiştir (`.xml` repodaki **tüm** xml dosyalarını ignore eder — yanlışlıkla commit edilmemesi gereken dosyaları engeller).
- **Değiştirme, sadece PR'da not et:** `docker-compose.yml` ignore'lu ama README:159'da proje yapısında geçiyor — ekibin kararı gereken bir tutarsızlık.

- [ ] **Adım 2: Doğrula**

Run: `git check-ignore .serena/ coverage.xml && git status --porcelain`
Expected: iki ignore eşleşmesi çıkar; `git status` çıktısında `.serena/` artık görünmez; `coverage.xml` yoksa komut `git status`'a düşer — check-ignore çıkış kodu 0 olmalı.

- [ ] **Adım 3: Commit**

```bash
git add .gitignore
git commit -m "chore(gitignore): ignore .serena/, narrow .xml to coverage.xml (issue #22)"
```
