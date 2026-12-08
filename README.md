# AI-SOC Triage Alert System

## Kurulum (uv + brew)

### 1. Brew (macOS + Linux)

```bash
# macOS
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Linux
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"
```

### 2. uv Kurulumu

```bash
# macOS
brew install uv

# Linux
brew install uv
```

### 3. Redis (Phase 2)

```bash
brew install redis

# Servisi başlat
brew services start redis

# Manuel başlat
redis-server
```

### 4. Proje Kurulumu

```bash
# Projeye git
cd ai-soc-project

# Virtual env oluştur ve dependencies kur
uv sync

# Virtual env'i aktif et
source .venv/bin/activate

# .env dosyasını oluştur
cp .env.example .env
# .env dosyasını düzenle (aşağıdaki tablo)
```

### 4.1 `.env` Değişkenleri

| Grup | Değişken | Açıklama |
|------|----------|----------|
| **Core** | `APP_NAME` | Uygulama adı |
| | `DEBUG` | Hata ayıklama (dev) |
| | `LOG_LEVEL` | `DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL` |
| | `LOG_FORMAT` | `json`/`console` (yoksa `DEBUG`'a göre) |
| **Elasticsearch** | `ELASTICSEARCH_HOST` | Cluster URL |
| | `ELASTICSEARCH_USERNAME` / `ELASTICSEARCH_PASSWORD` | Basic auth |
| | `ELASTICSEARCH_API_KEY` | API key (varsa) |
| | `ELASTICSEARCH_CA_CERTS` | TLS CA (varsa → `verify_certs=True`) |
| | `ELASTICSEARCH_CASE_USERNAME` / `ELASTICSEARCH_CASE_PASSWORD` / `ELASTICSEARCH_CASE_API_KEY` | Case yazımı için named user / API key (ELASTICSEARCH_CASE_API_KEY henüz case_client tarafından kullanılmıyor) |
| | `ELASTICSEARCH_PROFILE_UID` | `created_by.profile_uid` |
| **Telegram** | `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | Faz 1 |
| **Dış API** | `VIRUSTOTAL_API_KEY` | VirusTotal |
| | `ABUSEIPDB_API_KEY` | AbuseIPDB |
| | `GREYNOISE_API_KEY` | GreyNoise (boş = anonim kota) |
| | `OPENAI_API_KEY` / `OPENAI_MODEL` | Faz 4 agent |
| **Redis** | `REDIS_URL` | cache |
| | `REDIS_CACHE_TTL` | saniye |
| **Aggregation** | `AGGREGATION_ENABLED` | gruplama açık/kapalı |
| | `AGGREGATION_DEDUP_WINDOW_SECONDS` / `AGGREGATION_TIME_WINDOW_SECONDS` | — |
| | `AGGREGATION_CORRELATION_WINDOW_SECONDS` / `AGGREGATION_MAX_ALERTS_PER_GROUP` | — |
| | `AGGREGATION_POLL_INTERVAL_SECONDS` | poller aralığı |

### 5. Çalıştırma

Bu depo artık **core kütüphanesi**'dir; MCP server ayrı depoya taşındı. Servisleri ve
entegrasyonları import ederek kullanın:

```python
from siphai_core.core.services.aggregator import AggregatorService
from siphai_core.integrations.elasticsearch import ElasticsearchService
```

### 6. Test

```bash
uv run pytest
uv run pytest --cov=src

# Canlı cluster / canlı dış API gerektirmeyen koşu
uv run pytest -m "not integration"

# Gerçek Elasticsearch'e karşı integration testleri
RUN_LIVE_TESTS=1 uv run pytest -m integration

# Gerçek dış API'lere karşı enrichment testleri (kota tüketir!)
RUN_LIVE_TESTS=1 uv run pytest -m live
```

### 7. Lint & Type Check

```bash
uv run ruff check .
uv run ruff format .
uv run mypy src/
```

## Komutlar Özeti

| Komut | Açıklama |
|-------|----------|
| `uv sync` | Dependencies kur (pyproject.toml'dan) |
| `uv run <command>` | Virtual env içinde komut çalıştır |
| `uv add <package>` | Yeni dependency ekle |
| `uv remove <package>` | Dependency kaldır |
| `uv pip list` | Kurulu paketleri listele |
| `brew services start redis` | Redis'i başlat |
| `brew services stop redis` | Redis'i durdur |

## Proje Yapısı

```
ai-soc-project/
├── src/
│   ├── core/
│   │   ├── config/settings.py
│   │   ├── config/logging_config.py       # merkezi structlog (JSON/console, censor)
│   │   ├── models/schemas.py
│   │   ├── interfaces/                    # case_provider, alert_provider
│   │   └── services/                      # aggregator.py (alert gruplama)
│   ├── integrations/
│   │   ├── elasticsearch/service.py       # ES + case_client (OCC)
│   │   ├── telegram/service.py
│   │   └── external/                      # virustotal, abuseipdb, greynoise,
│   │       │                              #   cache, rate_limiter, enrichment
│   ├── mcp/                               # Faz 3 — MCP server/tools (iskelet)
│   └── agent/                             # Faz 4 — LangChain agent
├── tests/
│   ├── core/
│   └── integrations/
├── docs/
├── pyproject.toml
├── .env.example
└── docker-compose.yml
```

## Fazlar

| Faz | Açıklama | Süre |
|-----|----------|------|
| Phase 1 | Alert → Telegram | 1 hafta |
| Phase 2 | Case + Enrichment + **MCP** (REST iptal) | 2 hafta |
| Phase 3 | MCP Server | 2 hafta |
| Phase 4 | AI Agent (LangChain) | 2-3 hafta |
| Phase 5 | Slack + Wazuh + Deployment | İsteğe bağlı |
