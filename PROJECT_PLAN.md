# AI-Managed SOC Triage Alert System - Proje Planı

## 📐 Mimari Genel Bakış

### Phase 1-2 Hedef Mimari (İlk Ürün)

```
┌──────────────────────────────────────────────────────────────┐
│                    Core Layer                                  │
│  ┌──────────┐  ┌──────────────┐  ┌──────────┐  ┌──────────┐  │
│  │ Models   │  │  Services    │  │Interfaces│  │ Config   │  │
│  │Alert,Case│  │ES,ExtAPI,Agg │  │Providers │  │Cache,Rate│  │
│  └──────────┘  └──────────────┘  └──────────┘  └──────────┘  │
└────────────────────────┬─────────────────────────────────────┘
                         │
         ┌───────────────┼───────────────┐
         ▼               ▼               ▼
┌──────────────┐  ┌──────────────┐  ┌──────────────┐
│Elasticsearch │  │External APIs │  │    Redis     │
│  (Alert DB)  │  │VT,AbuseIPDB, │  │  (Cache +    │
│              │  │  GreyNoise   │  │   RateLimit) │
└──────────────┘  └──────────────┘  └──────────────┘
                         │
                         ▼
┌──────────────────────────────────────────────────────────────┐
│              REST API (FastAPI Port 8001)                     │
│  /alerts  /cases  /enrichment  /health                       │
└────────────────────────────────┬─────────────────────────────┘
                                 │
                     ┌────────────┐
                     ▼
               ┌──────────┐
               │ Telegram │
               └──────────┘
               (Slack: ihtiyaç olursa Phase 2+)
```

### Final Mimari (Phase 3-4 Sonrası)

```
┌──────────────────────────────────────────────────────────────┐
│              AI Agent Layer (LangChain + GPT-4o)              │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────────────┐  │
│  │  Brain      │  │   Muscle     │  │  Knowledge Base     │  │
│  │ (Decision)  │──│ (Execution)  │  │  (Playbooks, Cases) │  │
│  └─────────────┘  └──────────────┘  └─────────────────────┘  │
└─────────────────────────────┬────────────────────────────────┘
                              │ MCP (Port 8000)
                              ▼
              [Phase 1-2 mimarisinin tamamı]
```

---

## 🔄 Akış: Alert → Agent → Case

### Phase 1-2 (Agent YOK, Manuel Akış)
```
Elasticsearch → Alert çek → Formatla → Telegram'a gönder
```
- Agent yok, enrichment yok
- Sadece alert'leri Elastic'ten al, Telegram'a bas
- Ekip kodlamaya burada başlar

### Phase 3-4 (Agent VAR, Otomatik Akış)
```
Elasticsearch → Alert çek → Agent değerlendir → IOC enrich et
     → Case oluştur → Telegram/Slack'e gönder
```
- Agent alert'i analiz eder (severity, false positive, escalation)
- IOC'leri enrich eder (VT, AbuseIPDB, GreyNoise)
- Case oluşturur, notification channel'a gönderir

---

## 🔧 Component Detayları

### 1. Core Layer

#### 📦 Models (Pydantic)
| Model | Açıklama | Önemli Alanlar |
|-------|----------|----------------|
| `Alert` | Elastic'ten gelen alert | id, timestamp, severity, source_ip, dest_ip, rule_name, status, raw_event |
| `Case` | Oluşturulan vakalar | id, title, description, severity, status, created_at, related_alerts |
| `Enrichment` | Zenginleştirme sonuçları | ioc_type, ioc_value, vt_result, abuseipdb_score, greynoise_classification, verdict |

#### 🔧 Services
| Service | Teknoloji | Açıklama | Faz |
|---------|-----------|----------|-----|
| `ElasticsearchService` | elasticsearch-py (v8.x) | Alert query, aggregation, index management | Phase 1 |
| `TelegramService` | python-telegram-bot | Alert notification, command interface | Phase 1 |
| `AggregatorService` | Custom | Çoklu kaynaktan gelen alert'leri birleştirme, deduplication | Phase 2 |
| `SlackService` | slack-sdk | Alert notification, interactive buttons, case updates | Phase 2+ (opsiyonel) |

> **Not:** `elasticsearch-py` zaten Elasticsearch REST API'sinin Python wrapper'ı. Connection pooling, retry, serialization, type safety sağlıyor. Direkt `requests` kullanmaya gerek yok, bu library REST API'yi kullanıyor.

#### 📡 Interfaces (Provider Pattern)
```python
class AlertProvider(Protocol):
    async def list_alerts(self, filters: AlertFilters) -> AlertListResponse
    async def get_alert_details(self, alert_id: str) -> Alert
    async def update_status(self, alert_id: str, status: str, comment: str | None = None) -> bool

class EnrichmentProvider(Protocol):
    async def enrich(self, request: EnrichmentRequest) -> EnrichmentResponse
    async def batch_enrich(self, requests: list[EnrichmentRequest]) -> list[EnrichmentResponse]

class CaseProvider(Protocol):
    async def create_case(self, case: CaseCreate) -> Case
    async def get_case(self, case_id: str) -> Case
    async def add_note(self, case_id: str, note: str) -> bool
    async def list_cases(self, status: str | None = None) -> list[Case]
```

#### ⚙️ Configuration
| Component | Teknoloji | Açıklama |
|-----------|-----------|----------|
| Settings | pydantic-settings | Environment variables, .env management |
| RateLimiter | aiolimiter / redis | API rate limiting (VT, AbuseIPDB limits) |
| CacheManager | redis / aiocache | Enrichment sonuçlarını cache'leme (TTL: 24h) |

---

### 2. MCP Server (Port 8000) — Phase 3

#### 🔌 MCP Adapter
- **Framework**: `mcp` (Model Context Protocol SDK for Python)
- **Transport**: stdio + HTTP SSE
- **Amaç**: AI Agent'ın dış sistemlerle iletişim kurması için standart arayüz

#### 📋 Handlers
```
Alert Handlers:
  - list_alerts(filters: severity, time_range, status)
  - get_alert_details(alert_id)
  - update_status(alert_id, new_status)

Case Handlers:
  - create_case(title, description, severity, related_alerts)
  - add_note(case_id, note_content)

Enrichment Handlers:
  - enrich_ioc(ioc_type, ioc_value)
  - batch_enrich(iocs: list)
```

---

### 3. REST API (Port 8001) — Phase 2

#### 🌐 FastAPI App
| Component | Teknoloji | Açıklama |
|-----------|-----------|----------|
| Framework | FastAPI | Async support, auto docs, Pydantic integration |
| Lifespan | async context manager | ES connection pool, Redis init, service startup |
| CORS | fastapi.middleware.cors | Frontend/dashboard erişimi için |
| Dependencies | FastAPI DI | Auth, rate limiting, service injection |

#### 📌 Routers
| Router | Endpoint | Method | Açıklama |
|--------|----------|--------|----------|
| /alerts | GET /alerts | List alerts with filters |
| /alerts | GET /alerts/{id} | Get alert details |
| /alerts | PATCH /alerts/{id}/status | Update alert status |
| /cases | POST /cases | Create new case |
| /cases | POST /cases/{id}/notes | Add case note |
| /enrichment | POST /enrichment | Enrich IOC |
| /health | GET /health | Health check |
| /webhook/elastic | POST /webhook/elastic | Elastic alert ingestion |

#### 📋 API Schemas (Pydantic)
```python
AlertListResponse, AlertDetailResponse
AlertStatusUpdate, CaseCreate, CaseResponse
EnrichmentRequest, EnrichmentResponse
WebhookPayload (Elastic)
HealthResponse
```

---

### 4. External APIs — Phase 2 (Agent'tan Bağımsız)

> **Önemli:** Enrichment agentsız çalışır. REST API `/enrichment` endpoint'i IOC alır → external API'lere gider → sonucu döner. Agent sadece bu sonucu "yorumlar" (severity karar verir, case oluşturur vs). Enrichment pipeline'ı agent'tan tamamen bağımsızdır.

| API | Kullanım | Ücretsiz Limit | Rate Limit |
|-----|----------|----------------|------------|
| **VirusTotal** | File hash, URL, domain, IP reputation | 500 req/day, 4 req/min | 4/min |
| **AbuseIPDB** | IP reputation, abuse confidence score | 1000 req/day | - |
| **GreyNoise** | IP background noise classification | Community: limited | - |

#### 🔒 Enrichment Strategy
```
1. Cache kontrolü (Redis) → Hit ise döndür
2. Cache miss ise API'ye git
3. Rate limiter kontrolü
4. Parallel API calls (VT + AbuseIPDB + GreyNoise)
5. Sonuçları birleştir (Aggregator)
6. Redis'e yaz (TTL: 24h)
7. Döndür
```

---

### 5. AI Agent Layer (LangChain) — Phase 4

#### 🤖 BaseSOCAgent
| Component | Teknoloji | Açıklama |
|-----------|-----------|----------|
| LLM | OpenAI GPT-4o / GPT-4o-mini | Decision making, analysis, summarization |
| Agent Type | LangChain Agent Executor | Tool calling, reasoning |
| Memory | ConversationBufferMemory + Redis | Context retention across sessions |
| Prompt | Custom SOC L1 playbook | Triage workflow, escalation rules |

#### 🧠 Agent Roles
| Role | Açıklama | Sorumluluklar |
|------|----------|---------------|
| **Brain** | Karar verici | Alert triage, severity assessment, escalation decision |
| **Muscle** | Uygulayıcı | Tool execution, API calls, case creation, notification |

#### 💾 Memory & Context
- **Short-term**: ConversationBufferMemory (session bazlı)
- **Long-term**: Redis (case history, alert patterns, analyst feedback)
- **Knowledge Base**: Vector store (playbook'lar, runbook'lar, past cases)

---

### 6. Data Sources & Integrations

#### ☁️ Elasticsearch — Free Edition
| Kullanım | Detay |
|----------|-------|
| **Alert Storage** | winlogbeat, filebeat, auditbeat index'leri |
| **Query** | KQL ile alert search, aggregation |
| **Webhook** | Elastic Alerting → /webhook/elastic |

**Alert Storage Component'leri Açıklaması:**
- **Index**: Alert'lerin tutulduğu Elasticsearch index'i (örn: `alerts-*`). Her alert bir document olarak saklanır.
- **Document**: Tek bir alert kaydı. Fields: `@timestamp`, `rule.name`, `event.severity`, `source.ip`, `destination.ip`, `agent.id`, vs.
- **Mapping**: Index'teki field'ların tipleri (keyword, text, ip, date, etc.). Query performansını etkiler.
- **ILM (Index Lifecycle Management)**: Eski alert'lerin otomatik silinmesi veya hot/warm/cold tier'lara taşınması. Free edition'da manuel yapılabilir.
- **KQL (Kibana Query Language)**: Alert'leri filtrelemek için kullanılan query dili. Python'da elasticsearch-py ile KQL query'leri çalıştırılır.
- **Aggregation**: Alert'leri gruplamak, saymak, özetlemek için kullanılır (örn: "son 24 saatte severity'a göre alert sayısı").

> **Not:** elasticsearch-py library'si Elasticsearch'ün REST API'sini kullanan resmi Python client'ıdır. Connection pooling, retry logic, serialization, type hinting sağlar. Direkt HTTP request atmak yerine bu kullanılmalıdır.

#### 📢 Notification Channels
| Channel | Kullanım | Açıklama |
|---------|----------|----------|
| **Telegram** | Primary (Phase 1) | Alert notifications, bot commands |
| **Slack** | Opsiyonel (Phase 2+) | İhtiyaç doğarsa eklenir, aynı işi yapıyor |

> **Karar:** Telegram ve Slack aynı notification işlevini görüyor. Phase 1'de sadece Telegram yapın. Phase 2'de "Slack'e de geçelim" ihtiyacı netleşirse eklenir. İkisini aynı anda yapmak ekip israfı.

#### 🎫 OSTicket Durumu
OSTicket, Elastic'in ücretli bir özelliği DEĞİLDIR. Ayrı bir açık kaynak ticketing sistemidir.
- **Entegrasyon olmadan kullanılamaz**: OSTicket kendi API'sine sahip, bizim sistemimizden OSTicket'a case göndermek için API entegrasyonu yazmak gerekir.
- **Phase 1-2 için önerilmez**: Önce Telegram/Slack ile notification yapısını kurun, OSTicket sonrasına bırakın.
- **Ne zaman eklenir**: Phase 5+ (ticketing ihtiyacı netleştiğinde).

---

### 7. 📚 Knowledge Base, Playbook, Runbook Kavramları

#### 📘 Playbook
**"Bu alert tipinde ne yapılır?"** — Adım adım prosedür.

Örnek: **Phishing Alert Playbook**
1. Sender email'i kontrol et (internal mi, external mi?)
2. Attachment varsa hash'ini çıkar, VT'de sorgula
3. URL varsa tarayıcıda açma, sandbox'ta analiz et
4. Receiver'ın mailbox'ında başka benzer email var mı kontrol et
5. Confirm edilirse: sender'ı blockla, email'leri sil, kullanıcıya bilgi ver

> **Agent kullanımı:** Agent playbook'u referans alarak alert'i değerlendirir. "Bu alert phishing playbook'undaki kriterlere uyuyor, severity: HIGH, action: escalate" der.

#### 📗 Runbook
**"Bu operasyonu nasıl yaparım?"** — Teknik prosedür.

Örnek: **Endpoint Isolation Runbook**
1. Wazuh agent ID'yi bul
2. Active response trigger'ı çalıştır
3. Network isolation script'i deploy et
4. Endpoint'in network erişimini kes
5. Log'ları topla, case'e ekle

> **Phase 1-2 için gerek yok.** Wazuh ertelendiği için runbook'lar da Phase 4+ konusudur.

#### 📙 Knowledge Base
Geçmiş case'ler, IOC'ler, pattern'ler, analyst feedback'lerinin toplandığı yer.

> **Agent kullanımı:** "Bu IP daha önce 3 case'te görülmüş, hepsi false positive çıktı" → Agent bu bilgiyi kullanarak karar verir.
> **Phase 1-2 için gerek yok.** Vector store, embedding, semantic search gibi kavramlar Phase 4'te gelir.

**Özet:** Phase 1-2'de playbook/runbook/knowledge base'e ihtiyaç yok. Bunları Agent'ı yaparken (Phase 3-4) düşünün.

---

### 8. Docker Deployment

| File | Port | Açıklama |
|------|------|----------|
| `Dockerfile.mcp` | 8000 | MCP Server container (Phase 3) |
| `Dockerfile.rest` | 8001 | FastAPI REST container (Phase 2) |
| `docker-compose.yml` | - | Tüm servisler orchestration |

#### docker-compose.yml Servisleri
```yaml
services:
  redis:           # Port 6379 (Cache + Rate Limiter)
  rest-api:        # Port 8001 (Phase 2)
  mcp-server:      # Port 8000 (Phase 3)
```

> **Not:** Elasticsearch ve Wazuh docker-compose'a dahil edilmeyecek. Elasticsearch ayrı kurulu (mevcut altyapı), Wazuh ileriki fazlarda.

---

## 📚 Öğrenilmesi Gerekenler — Fazlara Göre

### ✅ Tamamlandı
- [x] Pydantic fundamentals
- [x] LangChain fundamentals
- [x] Crash Elastic course
- [x] 30 Day SOC Analyst Challenge (mydifr)

---

### 🟢 Phase 1: Alert → Telegram (ŞİMDİ KODLANACAK)

| Konu | Durum | Kaynak |
|------|-------|--------|
| Elasticsearch Python Client (elasticsearch-py) | 📖 Araştır | [Official Docs](https://www.elastic.co/guide/en/elasticsearch/client/python-api/current/index.html) |
| python-telegram-bot | 📖 Araştır | [PTB Docs](https://docs.python-telegram-bot.org/) |
| FastAPI basics | 📖 Araştır | [FastAPI Tutorial](https://fastapi.tiangolo.com/tutorial/) |
| Docker Compose | ✅ Biliyor | - |

> **Süre:** 1 hafta (3 gün araştırma + 4 gün kodlama)

---

### 🟡 Phase 2: Enrichment + Redis + Case + REST API

| Konu | Durum | Kaynak |
|------|-------|--------|
| Redis (cache, rate limiting) | 📖 Araştır | [Redis Docs](https://redis.io/docs/) |
| VirusTotal API | 📖 Araştır | [VT API Docs](https://docs.virustotal.com/reference/overview) |
| AbuseIPDB API | 📖 Araştır | [AbuseIPDB Docs](https://docs.abuseipdb.com/) |
| GreyNoise API | 📖 Araştır | [GreyNoise Docs](https://docs.greynoise.io/) |
| FastAPI routers, schemas | 📖 Araştır | FastAPI docs |
| aiolimiter / rate limiting | 📖 Araştır | [aiolimiter GitHub](https://github.com/alisaifee/aiolimiter) |
| Slack SDK (opsiyonel) | 📖 Araştır | [slack.dev](https://slack.dev/) |

> **Süre:** 2 hafta

---

### 🟠 Phase 3: MCP Server (Araştırma + Kodlama)

| Konu | Durum | Kaynak |
|------|-------|--------|
| MCP Specification | 📖 Araştır | [modelcontextprotocol.io](https://modelcontextprotocol.io) |
| Python MCP SDK | 📖 Araştır | [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) |
| Tool definition & schema | 📖 Araştır | MCP docs |
| MCP Transport (stdio, SSE) | 📖 Araştır | MCP docs |

> **Süre:** 2 hafta (1 hafta araştırma + 1 hafta kodlama)
> **Not:** Phase 1-2 kodlanırken paralel olarak araştırılabilir.

---

### 🔴 Phase 4: AI Agent (LangChain + GPT-4o)

| Konu | Durum | Kaynak |
|------|-------|--------|
| LangChain Tool calling | 📖 Araştır | [LangChain Tools](https://python.langchain.com/docs/modules/tools/) |
| Agent Executor patterns | 📖 Araştır | [LangChain Agents](https://python.langchain.com/docs/modules/agents/) |
| Memory management | 📖 Araştır | [LangChain Memory](https://python.langchain.com/docs/modules/memory/) |
| Prompt engineering (SOC playbook) | 📖 Araştır | OpenAI docs + deneyim |
| Knowledge Base (Vector store) | 📖 Araştır | [LangChain Vector Stores](https://python.langchain.com/docs/modules/data_connection/vectorstores/) |

> **Süre:** 2-3 hafta

---

### ⚪ Phase 5: Wazuh + OSTicket (İsteğe Bağlı)

| Konu | Durum | Kaynak |
|------|-------|--------|
| Wazuh API + Active Response | 📖 Araştır | [Wazuh Docs](https://documentation.wazuh.com/) |
| OSTicket API | 📖 Araştır | [OSTicket API](https://docs.osticket.com/) |

> **Süre:** İhtiyaca göre

---

## 👥 İş Bölümü Önerisi — Fazlara Göre

### Phase 1: Alert → Telegram (1 hafta)

| Developer | Görev |
|-----------|-------|
| **Dev 1** | Pydantic models (Alert, AlertFilters, AlertListResponse) |
| **Dev 2** | ElasticsearchService (connect, list_alerts, get_alert_details) |
| **Dev 3** | TelegramService (bot setup, send_alert, format_message) |
| **Dev 4** | FastAPI app skeleton + /health endpoint |
| **Dev 5** | Docker compose (redis + rest-api), .env setup, config |

**Teslim:** Elastic'ten alert çek → Telegram'a gönder

---

### Phase 2: Enrichment + Redis + Case + REST API (2 hafta)

| Developer | Görev |
|-----------|-------|
| **Dev 1** | Enrichment models + schemas (EnrichmentRequest, EnrichmentResponse) |
| **Dev 2** | External API integrations (VT, AbuseIPDB, GreyNoise) |
| **Dev 3** | Redis cache + rate limiter (aiocache + aiolimiter) |
| **Dev 4** | REST API routers (/alerts, /cases, /enrichment) |
| **Dev 5** | Case models + CaseProvider + AggregatorService |

**Teslim:** IOC enrich et → Redis cache → REST API → Case oluştur

> **Not:** Enrichment agentsız çalışır. `/enrichment` endpoint'i IOC alır, external API'lere gider, sonucu döner. Agent bu sonucu sadece yorumlar.

---

### Phase 3: MCP Server (2 hafta, paralel araştırma)

| Developer | Görev |
|-----------|-------|
| **Dev 1** | MCP Server setup + transport (SSE) |
| **Dev 2** | MCP Alert tools (list_alerts, get_alert_details, update_status) |
| **Dev 3** | MCP Case tools (create_case, add_note) |
| **Dev 4** | MCP Enrichment tools (enrich_ioc, batch_enrich) |
| **Dev 5** | MCP testing + documentation |

**Teslim:** MCP Server çalışır durumda, Agent'ın kullanabileceği tools tanımlı

---

### Phase 4: AI Agent (2-3 hafta)

| Developer | Görev |
|-----------|-------|
| **Dev 1** | BaseSOCAgent setup (LangChain Agent Executor + GPT-4o) |
| **Dev 2** | LangChain Tool wrappers (MCP tools → LangChain tools) |
| **Dev 3** | Memory management (ConversationBufferMemory + Redis) |
| **Dev 4** | Prompt engineering (SOC L1 playbook) |
| **Dev 5** | Agent testing + evaluation + Knowledge Base (opsiyonel) |

**Teslim:** Agent alert triage yapabiliyor, case oluşturabiliyor, enrich edebiliyor

---

## 🚀 Aksiyon Planı — Güncellenmiş

### Phase 1: Alert → Telegram (1 hafta)
```
Gün 1-2:  Araştırma (elasticsearch-py, python-telegram-bot, FastAPI)
Gün 3-4:  Pydantic models + ElasticsearchService
Gün 5-6:  TelegramService + FastAPI /health
Gün 7:    Docker compose + entegrasyon testi
```
**Çıktı:** Elastic'ten alert çek → Telegram'a gönder

### Phase 2: Enrichment + Redis + Case + REST API (2 hafta)
```
Hafta 1: External API integrations (VT, AbuseIPDB, GreyNoise)
         Redis cache + rate limiter
         Enrichment models + pipeline
Hafta 2: REST API routers (/alerts, /cases, /enrichment)
         Case models + CaseProvider
         AggregatorService
         End-to-end test
```
**Çıktı:** IOC enrich → Redis cache → REST API → Case oluştur → Notification

### Phase 3: MCP Server (2 hafta)
```
Hafta 1:  MCP araştırma + spec öğrenme
          MCP Server setup + transport
Hafta 2:  MCP Tool definitions (Alert, Case, Enrichment)
          Testing + documentation
```
**Çıktı:** MCP Server çalışır, Agent tools tanımlı

### Phase 4: AI Agent (2-3 hafta)
```
Hafta 1:  BaseSOCAgent setup + LangChain Tool wrappers
Hafta 2:  Memory management + Prompt engineering
Hafta 3:  Agent testing + evaluation + Knowledge Base (opsiyonel)
```
**Çıktı:** Agent alert triage, case creation, enrichment yapabiliyor

### Phase 5: Wazuh + OSTicket (İsteğe bağlı)
```
İhtiyaç netleştiğinde planlanır
```

---

## 🔐 Güvenlik Notları

| Önlem | Açıklama | Faz |
|-------|----------|-----|
| API Token auth | Tüm endpoint'lerde JWT/token auth | Phase 2 |
| Rate limiting | External API'ler ve internal endpoint'ler için | Phase 2 |
| Secret management | Environment variables, .env, Docker secrets | Phase 1 |
| Input validation | Pydantic ile strict validation | Phase 1 |
| Webhook HMAC validation | Elastic webhook'unu doğrula | Phase 2 |
| TLS/SSL | Tüm external communication için | Phase 5 |

---

## 📝 Kararlar

| Karar | Seçim | Sebep |
|-------|-------|-------|
| Elastic vs OpenSearch | Elasticsearch (free) | Ücretsiz tier yeterli, ekip biliyor |
| EDR | Wazuh (Phase 5+) | Açık kaynak ama ekip bilmiyor, ertelendi |
| Notification | Telegram (Phase 1) | Slack aynı işi yapıyor, gereksiz |
| Slack | Phase 2+ (opsiyonel) | İhtiyaç doğarsa eklenir |
| Ticketing | OSTicket (Phase 5+, opsiyonel) | Entegrasyon gerekir, acele yok |
| Agent Framework | LangChain | Ekip zaten öğreniyor |
| LLM | OpenAI GPT-4o | En iyi reasoning, tool calling |
| Cache | Redis | Hızlı, mature, rate limiting |
| API Framework | FastAPI | Async, Pydantic native, auto docs |
| Protocol | MCP (Phase 3) | AI agent standart iletişim |
| ES Client | elasticsearch-py | REST API wrapper, resmi client |
| Knowledge Base | Phase 4+ | Agent olmadan gerek yok |
