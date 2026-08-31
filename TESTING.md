# Test Rehberi & Metrik Sistemi

Bu doküman, projenin test yeterliliğini ölçmek için bir **metrik sistemi** ve yeni test
yazarken izlenecek **best-practice** rehberini içerir. Amaç: hem "kodu ne ölçüde test
ediyoruz" (coverage) hem de "gerçek dış bağımlılıkları gerçekten test ediyor muyuz"
(live/integration) ayrı ayrı görünür olsun — sadece mock ile yeşil olmak yetmez.

---

## 1. Metrik Sistemi — Test Yeterliliği Puanı

İki bağımsız boyut; tek bir sayıya indirgememek, ikisini de raporlamak daha dürüst.

### Skor A — Kod Kapsamı (Coverage) [0-100]

Kod ne ölçüde çalıştırılıyor? `coverage.py` ölçer.

```bash
uv run pytest --cov=src --cov-report=term-missing tests/
```

- **Kapsam dışı (paydadan çıkar):** `__init__.py`, iskele/TODO stub'lar
  (`api/*`, `agent/*`, `telegram` — henüz aktif değil), `mcp/*` (Faz 3).
- Bunlar kod değil şablon; test etmek yanıltıcı olur.

**Eşikler:** `<40` zayıf · `40-70` işlenmeli · `70-90` iyi · `≥90` mükemmel

> Bu projede hedeflenen: aktif servis katmanı (core services + integrations) ≥80,
> toplam (stub'lar hariç) ≥70.

### Skor B — Canlı/Entegrasyon Oranı (Live Ratio) [0-100]

Gerçek dış bağımlılığa dokunan alt sistemler **gerçekten** (canlı/integration testle)
mi test ediliyor, yoksa sadece mock mu? Mock, alan adı/maplenmesi yanlış olsa da
geçer — canlı test gerçek doğrulamayı verir.

**Yöntem:** Dış bağımlılığa dokunan her alt sistem için:
- `integration` (canlı ES) veya `live` (gerçek dış-API) işaretli test var mı?

```
live_ratio = (# gerçek-live/integration testi olan dış sistem) / (# dış sistem) × 100
```

**Dış sistemler (bu projede):**
| Alt sistem | Bağımlılık | Live/integration testi |
|---|---|---|
| ElasticsearchService | canlı ES cluster | `.alerts-*` / aggregator integration |
| AggregatorService | canlı ES | `test_aggregator_integration` |
| RedisCache | Redis | enrichment `test_live` |
| VirusTotal/AbuseIPDB/GreyNoise | dış API | `test_live.py` |

**Eşikler:** `<50` sadece mock (riskli) · `50-80` kısmi · `≥80` sağlam

### Bileşik Puan (rehber amaçlı)

```
Skor = 0.6 × SkorA + 0.4 × SkorB
```
- `>70` → "sağlamlaştırma yeterli"
- `50-70` → "boşluklar var, önce canlı kapsamı artır"
- `<50` → "test disiplini zayıf, rehberi izle"

### Hızlı rapor komutu
```bash
# Coverage özeti (stub'ları filtrelemeden ham)
uv run pytest --cov=src --cov-report=term tests/ 2>/dev/null | tail -2

# Integration + canlı test sayısı
uv run pytest tests/ -q -m "integration or live" --co 2>/dev/null | tail -1
uv run pytest tests/ -q --co 2>/dev/null | tail -1
```

---

## 2. Test Yazma Rehberi (Best Practices)

### Test türleri (üç katman)

| Tür | Ne yapar | İşaret | Ne zaman çalışır |
|---|---|---|---|
| **Unit** | Mantık, mock ile (dış yok) | — | default |
| **Integration** | Gerçek **ES cluster** | `@pytest.mark.integration` | default (canlı ES varsa) |
| **Live** | Gerçek **dış API'ler** (kota!) | `@pytest.mark.live` + `RUN_LIVE_TESTS=1` | sadece isteyince |

- **default** koşum `-m "not integration"` ile `integration` dışarıda tutulabilir.
- **live** asla default çalışmaz (`skipif RUN_LIVE_TESTS != 1`); kota yakar.

### Dizin yapısı
```
tests/
  core/services/test_aggregator.py
  core/test_elasticsearch_service.py
  integrations/elasticsearch/test_aggregator_integration.py   # canlı ES
  integrations/external/test_enrichment.py                     # unit (mock)
  integrations/external/test_live.py                           # gerçek API
```
- `tests/` **src/'i yansıtır**; aynı paket adları.
- Bir test dosyası = bir modülün/kavramın davranışı.

### İsimlendirme
- Dosya: `test_<modül>_<davranış>.py`
- Fonksiyon: `test_<ne_yapar>` → `test_returns_benign_for_benign_ip`, `test_debug_suppressed_at_info`
- Türkçe değil **İngilizce**, davranış-odaklı, okunabilir.

### Async
`pyproject.toml`'da `asyncio_mode = "auto"` → test fonksiyonlarını `async def` yaz,
**`@pytest.mark.asyncio` ekleme.**

### Fixture'lar (izolasyon)
- **`settings` fixture** (conftest) her zaman `Settings(_env_file=None, ...)` ile yerel
  `.env`'den **bağımsız** — geliştiricinin `.env`'indeki ekstra alanlar testi bozmasın.
- Global state'i sıfırlayan **`autouse` fixture** kullan (ör. structlog için
  `reset_structlog`: `structlog.reset_defaults()` + `contextvars.clear_contextvars()`).
- Testin ihtiyaç duyduğu minimumu ver; tüm `Settings`'i değil.

### Mocking (sınırda mockla, test edilen kodu asla)
- Dış istemcileri mockla: `unittest.mock.AsyncMock` (async metot), `MagicMock` (sync).
- HTTP dış API'ler için: `httpx.MockTransport` (gerçek parse'ı doğrular, ağ yok).
- **Test ettiğin kodu mocklamak yasak** — o zaman testin hiçbir şeyi doğrulamaz.
- `redis.asyncio` için `AsyncMock`; canlı için ayrı `test_live`.

### Markers
pyproject'ta tanımlı:
```
integration: gerçek Elasticsearch cluster (deselect -m "not integration")
live: gerçek dış API'ler (RUN_LIVE_TESTS=1)
```
Dosya başına: `pytestmark = pytest.mark.integration` (hepsi için) ya da tekil.

### İzolasyon/temizlik
- Canlı ES yazan testler **öncesinde/sonrasında index temizler** (test verisi bırakma).
- Redis/cache: test sonrası `close()`; auth kullanacaksa `aclose`.
- Global config (`structlog`) her test öncesi reset.

### `scripts/` toplama sorunu
`scripts/test_*.py` **test değil, canlı script** — `tests/` altında olmadıkları ve
`testpaths = ["tests"]` yoksa toplanırlar. **`pyproject.toml`'a ekle:**
```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
```

### Coverage disiplini
- Yeni dosya eklerken **%0 kapsam bırakma** (iskeleyse `exclude`/işaretle, değilse test yaz).
- `--cov-fail-under=70` gibi bir taban CI'a koyulabilir (stub'lar hariç hedeflenirse).

### Komutlar
```bash
uv run pytest -q                                   # hepsi (integration dahil)
uv run pytest tests/ -q -m "not integration"       # sadece unit
uv run pytest tests/integrations/external/test_live.py -q -m live
RUN_LIVE_TESTS=1 uv run pytest tests/integrations/external/test_live.py -q
uv run pytest --cov=src --cov-report=term-missing tests/   # kapsam
uv run ruff check tests/
uv run mypy src/          # application code; tests are exempt (pytest fixtures are dynamic)
```
