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

```bash
# FastAPI app (auto-reload)
uv run uvicorn src.api.main:app --reload --host 0.0.0.0 --port 8001

# veya aktif venv ile
uvicorn src.api.main:app --reload --host 0.0.0.0 --port 8001
```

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
| `brew services start redis` | Redis'i başlat |
| `brew services stop redis` | Redis'i durdur |

## Proje Yapısı

```
ai-soc-project/
├── src/
│   ├── core/
│   │   ├── config/settings.py
│   │   ├── models/schemas.py
│   │   ├── interfaces/providers.py
│   │   └── services/
│   ├── integrations/
│   │   ├── elasticsearch/service.py
│   │   ├── telegram/service.py
│   │   └── external/
│   │       ├── virustotal.py
│   │       ├── abuseipdb.py
│   │       ├── greynoise.py
│   │       ├── cache.py
│   │       ├── rate_limiter.py
│   │       └── enrichment.py
│   ├── api/
│   │   ├── main.py
│   │   └── routers/
│   │       ├── alerts.py
│   │       ├── cases.py
│   │       ├── enrichment.py
│   │       └── health.py
│   └── agent/
├── tests/
├── docs/
├── pyproject.toml
├── .env.example
└── docker-compose.yml
```

## Fazlar

| Faz | Açıklama | Süre |
|-----|----------|------|
| Phase 1 | Alert → Telegram | 1 hafta |
| Phase 2 | Case + Enrichment + REST API | 2 hafta |
| Phase 3 | MCP Server | 2 hafta |
| Phase 4 | AI Agent (LangChain) | 2-3 hafta |
| Phase 5 | Slack + Wazuh + Deployment | İsteğe bağlı |
