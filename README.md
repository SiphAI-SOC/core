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
# .env dosyasını düzenle (ELASTICSEARCH_HOST, TELEGRAM_BOT_TOKEN vb.)
```

### 5. Çalıştırma

REST (FastAPI) **kaldırıldı** — entry point **MCP server**'dır (Faz 3). Transport/port
`Settings.mcp_transport` (`stdio` | `http`) ve `mcp_server_port` ile ayarlanır.

```bash
# MCP server (stdio)
uv run python -m src.mcp.server

# MCP server (http) — MCP_TRANSPORT=http ise
MCP_TRANSPORT=http uv run python -m src.mcp.server

# veya aktif venv ile
python -m src.mcp.server
```

> MCP server entry point'i Faz 3'te tamamlanacak; şu an `src/mcp/` iskelettir.

### 6. Test

```bash
uv run pytest
uv run pytest --cov=src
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
| `uv run python -m src.mcp.server` | MCP server başlat (Faz 3) |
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
