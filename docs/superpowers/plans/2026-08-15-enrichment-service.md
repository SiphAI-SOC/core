# Enrichment Service Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement Redis-cached IOC enrichment (VirusTotal + AbuseIPDB) with risk scoring and intel tags in `enrichment.py`.

**Architecture:** Single `enrichment.py` file with a `BaseEnrichmentClient` (httpx, aiolimiter, tenacity, Redis cache) subclassed by `VirusTotalClient` and `AbuseIPDBClient`, orchestrated by an `EnrichmentService` that extracts IOCs from alerts, normalizes provider results, and computes an aggregate risk score (0-100) plus intel tags.

**Tech Stack:** Python 3.11+, httpx, pydantic-settings, aiolimiter, tenacity, aiocache (Redis), pytest + pytest-asyncio, ruff, mypy.

## Global Constraints

- Target Python >= 3.11, line length 120 (ruff), mypy `strict = true`
- Normalized response schema: `{"ioc": str, "provider": str, "found": bool, "data": dict, "error": None | str}`
- Errors never raise out of `enrich_*`; they return the normalized form with `error` set
- Retry policy: max 3 attempts, exponential backoff (1s, 2s, 4s cap 10s) on `httpx.HTTPStatusError`, `httpx.TimeoutException`, `httpx.ConnectError`
- Rate limit: `AsyncLimiter(RATE_LIMIT_REQUESTS, RATE_LIMIT_PERIOD)` shared per client
- Cache key format: `enrich:{provider}:{ioc_type}:{value}`; TTL from `CACHE_TTL` (default 300s)
- Cache failures must not break enrichment: degrade to direct API calls
- Missing API key → client `enabled = False`; `enrich()` skips that provider
- Risk score cap 100; thresholds exactly as in the design spec (section 4)
- Every task ends with a green `uv run pytest` and a commit
- `.env.example` must be restored with the full setting list (currently emptied in working tree)

**Repo note:** working branch is `feature/enrichment-service`. Do NOT touch `rate_limiter.py` (empty file, out of scope) or `src/integrations/elasticsearch/service.py`.

---

### Task 1: Settings (pydantic-settings) + pytest pythonpath

**Files:**
- Modify: `src/core/config/settings.py`
- Modify: `pyproject.toml` (`[tool.pytest.ini_options]` section)
- Test: `tests/test_settings.py`

**Interfaces:**
- Produces: `from core.config.settings import Settings` with attributes `VIRUSTOTAL_API_KEY: str`, `ABUSEIPDB_API_KEY: str`, `REDIS_URL: str`, `CACHE_TTL: int`, `RATE_LIMIT_REQUESTS: int`, `RATE_LIMIT_PERIOD: int`, `HTTP_TIMEOUT: int`, `MAX_RETRIES: int`, `ENRICHMENT_ENABLED: bool`. All defaulted; reads `.env` via pydantic-settings; `_env_file=None` supported for tests.

- [ ] **Step 1: Write the failing test**

Create `tests/test_settings.py`:

```python
from core.config.settings import Settings


def test_settings_defaults():
    settings = Settings(_env_file=None)
    assert settings.VIRUSTOTAL_API_KEY == ""
    assert settings.ABUSEIPDB_API_KEY == ""
    assert settings.REDIS_URL == "redis://localhost:6379/0"
    assert settings.CACHE_TTL == 300
    assert settings.RATE_LIMIT_REQUESTS == 60
    assert settings.RATE_LIMIT_PERIOD == 60
    assert settings.HTTP_TIMEOUT == 15
    assert settings.MAX_RETRIES == 3
    assert settings.ENRICHMENT_ENABLED is True


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-vt-key")
    monkeypatch.setenv("CACHE_TTL", "120")
    settings = Settings(_env_file=None)
    assert settings.VIRUSTOTAL_API_KEY == "test-vt-key"
    assert settings.CACHE_TTL == 120
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/test_settings.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'core'` (no settings class and no pythonpath).

- [ ] **Step 3: Configure pytest pythonpath**

In `pyproject.toml`, replace the existing `[tool.pytest.ini_options]` block:

```toml
[tool.pytest.ini_options]
asyncio_mode = "auto"
pythonpath = ["src"]
```

- [ ] **Step 4: Write minimal implementation**

Replace the contents of `src/core/config/settings.py`:

```python
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    REDIS_URL: str = "redis://localhost:6379/0"
    CACHE_TTL: int = 300
    RATE_LIMIT_REQUESTS: int = 60
    RATE_LIMIT_PERIOD: int = 60
    HTTP_TIMEOUT: int = 15
    MAX_RETRIES: int = 3
    ENRICHMENT_ENABLED: bool = True
```

- [ ] **Step 5: Run test to verify it passes**

Run: `uv run pytest tests/test_settings.py -v`
Expected: PASS (2 passed).

- [ ] **Step 6: Commit**

```bash
git add pyproject.toml src/core/config/settings.py tests/test_settings.py
git commit -m "feat: add pydantic-settings config with pytest pythonpath"
```

---

### Task 2: RedisCache wrapper (cache.py)

**Files:**
- Modify: `src/integrations/external/cache.py`
- Test: `tests/external/test_cache.py`

**Interfaces:**
- Consumes: `Settings.REDIS_URL`, `Settings.CACHE_TTL` (Task 1)
- Produces: `class RedisCache` with `__init__(self, url: str, ttl: int = 300)`, `async get(self, key: str) -> Any | None`, `async set(self, key: str, value: Any, ttl: int | None = None) -> None`, property `enabled: bool`. On Redis error: sets `enabled = False`, `get` returns `None`, `set` is a no-op.

- [ ] **Step 1: Write the failing test**

Create `tests/external/test_cache.py`:

```python
import pytest

from integrations.external.cache import RedisCache


class FakeRedisBackend:
    def __init__(self):
        self.store = {}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, ttl=None):
        self.store[key] = value


class FailingRedisBackend(FakeRedisBackend):
    async def get(self, key):
        raise ConnectionError("redis down")

    async def set(self, key, value, ttl=None):
        raise ConnectionError("redis down")


def make_cache(backend) -> RedisCache:
    cache = RedisCache(url="redis://localhost:6379/0", ttl=300)
    cache._cache = backend  # type: ignore[attr-defined]
    cache._enabled = True
    return cache


@pytest.mark.asyncio
async def test_set_and_get_roundtrip():
    cache = make_cache(FakeRedisBackend())
    await cache.set("key:1", {"a": 1})
    assert await cache.get("key:1") == {"a": 1}


@pytest.mark.asyncio
async def test_get_returns_none_when_redis_fails():
    cache = make_cache(FailingRedisBackend())
    assert await cache.get("key:1") is None
    assert cache.enabled is False


@pytest.mark.asyncio
async def test_get_returns_none_after_disabled():
    cache = make_cache(FailingRedisBackend())
    await cache.get("key:1")
    backend = FakeRedisBackend()
    cache._cache = backend
    assert await cache.get("key:2") is None


@pytest.mark.asyncio
async def test_set_is_noop_when_disabled():
    cache = make_cache(FailingRedisBackend())
    await cache.set("key:1", {"a": 1})
    assert await cache.get("key:1") is None


def test_url_parsing():
    cache = RedisCache(url="redis://myhost:1234/2", ttl=300)
    assert cache._endpoint == "myhost"
    assert cache._port == 1234
    assert cache._db == 2
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/external/test_cache.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'integrations.external.cache'`.

- [ ] **Step 3: Write minimal implementation**

Replace the contents of `src/integrations/external/cache.py`:

```python
from typing import Any, Optional
from urllib.parse import urlparse

from aiocache import Cache
from aiocache.serializers import JsonSerializer


class RedisCache:
    """Redis-backed cache wrapper. Degrades to disabled on Redis errors."""

    def __init__(self, url: str, ttl: int = 300):
        parsed = urlparse(url)
        self._endpoint = parsed.hostname or "localhost"
        self._port = parsed.port or 6379
        self._db = int(parsed.path.lstrip("/") or 0)
        self.ttl = ttl
        self._enabled = True
        self._cache = Cache(
            Cache.REDIS,
            endpoint=self._endpoint,
            port=self._port,
            db=self._db,
            namespace="enrich",
            serializer=JsonSerializer(),
        )

    @property
    def enabled(self) -> bool:
        return self._enabled

    async def get(self, key: str) -> Optional[Any]:
        if not self._enabled:
            return None
        try:
            return await self._cache.get(key)
        except Exception:
            self._enabled = False
            return None

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        if not self._enabled:
            return
        try:
            await self._cache.set(key, value, ttl=ttl or self.ttl)
        except Exception:
            self._enabled = False
```

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run pytest tests/external/test_cache.py -v`
Expected: PASS (5 passed).

- [ ] **Step 5: Commit**

```bash
git add src/integrations/external/cache.py tests/external/test_cache.py
git commit -m "feat: add RedisCache wrapper with failure degradation"
```

---

### Task 3: BaseEnrichmentClient + VirusTotalClient + AbuseIPDBClient

**Files:**
- Modify: `src/integrations/external/enrichment.py`
- Test: `tests/conftest.py` (shared fakes), `tests/external/test_clients.py`

**Interfaces:**
- Consumes: `Settings` (Task 1), `RedisCache` (Task 2)
- Produces:
  - `_error_response(ioc: str, provider: str, error: str) -> dict[str, Any]`
  - `_ok_response(ioc: str, provider: str, data: dict[str, Any]) -> dict[str, Any]`
  - `class BaseEnrichmentClient` with `provider: str`, `enabled: bool`, `__init__(config: Settings, cache: RedisCache | None = None, transport: httpx.AsyncBaseTransport | None = None)`, `async enrich_ip(ip) -> dict`, `async close()`
  - `class VirusTotalClient(BaseEnrichmentClient)` with `enrich_ip`, `enrich_hash`, `enrich_domain`, `enrich_url`
  - `class AbuseIPDBClient(BaseEnrichmentClient)` with `enrich_ip`

- [ ] **Step 1: Write shared test fakes**

Create `tests/conftest.py`:

```python
from __future__ import annotations

from typing import Any

import pytest
import httpx


class FakeCache:
    def __init__(self):
        self.store: dict[str, Any] = {}
        self.enabled = True
        self.set_calls = 0

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def set(self, key: str, value: Any, ttl: int | None = None) -> None:
        self.set_calls += 1
        self.store[key] = value


def make_transport(handler):
    return httpx.MockTransport(handler)


VT_IP_RESPONSE = {
    "data": {
        "attributes": {
            "asn": 15169,
            "country": "US",
            "reputation": 0,
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 80, "undetected": 100},
        }
    }
}

VT_HASH_RESPONSE = {
    "data": {
        "attributes": {
            "md5": "md5value",
            "sha256": "sha256value",
            "size": 1024,
            "type_description": "PE32 executable",
            "last_analysis_stats": {"malicious": 7, "suspicious": 2, "harmless": 20, "undetected": 50},
        }
    }
}

VT_DOMAIN_RESPONSE = {
    "data": {
        "attributes": {
            "registrar": "Example Registrar",
            "creation_date": 1500000000,
            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 30, "undetected": 60},
        }
    }
}

VT_URL_RESPONSE = {
    "data": {
        "attributes": {
            "url": "http://example.com/bad",
            "last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 5, "undetected": 20},
        }
    }
}

ABUSEIPDB_RESPONSE = {
    "data": {
        "ipAddress": "1.2.3.4",
        "abuseConfidenceScore": 85,
        "categories": [3, 4],
        "countryCode": "US",
        "isp": "Example ISP",
        "domain": "example.com",
        "totalReports": 10,
        "lastReportedAt": "2026-01-01T00:00:00Z",
        "isPublic": True,
    }
}


@pytest.fixture
def fake_cache():
    return FakeCache()
```

- [ ] **Step 2: Write the failing client tests**

Create `tests/external/test_clients.py`:

```python
from __future__ import annotations

from typing import Callable

import httpx
import pytest

from core.config.settings import Settings
from integrations.external.enrichment import AbuseIPDBClient, VirusTotalClient
from tests.conftest import (
    ABUSEIPDB_RESPONSE,
    VT_DOMAIN_RESPONSE,
    VT_HASH_RESPONSE,
    VT_IP_RESPONSE,
    VT_URL_RESPONSE,
    FakeCache,
)


def make_config(**overrides) -> Settings:
    return Settings(
        _env_file=None,
        VIRUSTOTAL_API_KEY="vt-key",
        ABUSEIPDB_API_KEY="abuse-key",
        **overrides,
    )


def json_handler(payload: dict) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    return handler


@pytest.mark.asyncio
async def test_vt_enrich_ip_returns_normalized(fake_cache):
    client = VirusTotalClient(
        make_config(),
        cache=fake_cache,
        transport=httpx.MockTransport(json_handler(VT_IP_RESPONSE)),
    )
    result = await client.enrich_ip("8.8.8.8")
    assert result["provider"] == "virustotal"
    assert result["found"] is True
    assert result["error"] is None
    assert result["data"]["malicious_count"] == 2
    await client.close()


@pytest.mark.asyncio
async def test_vt_enrich_hash_returns_normalized(fake_cache):
    client = VirusTotalClient(
        make_config(),
        cache=fake_cache,
        transport=httpx.MockTransport(json_handler(VT_HASH_RESPONSE)),
    )
    result = await client.enrich_hash("sha256value")
    assert result["found"] is True
    assert result["data"]["sha256"] == "sha256value"
    assert result["data"]["is_malicious"] is True
    await client.close()


@pytest.mark.asyncio
async def test_vt_enrich_domain_returns_normalized(fake_cache):
    client = VirusTotalClient(
        make_config(),
        cache=fake_cache,
        transport=httpx.MockTransport(json_handler(VT_DOMAIN_RESPONSE)),
    )
    result = await client.enrich_domain("example.com")
    assert result["found"] is True
    assert result["data"]["registrar"] == "Example Registrar"
    await client.close()


@pytest.mark.asyncio
async def test_vt_enrich_url_encodes_base64(fake_cache):
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=VT_URL_RESPONSE)

    client = VirusTotalClient(make_config(), cache=fake_cache, transport=httpx.MockTransport(handler))
    result = await client.enrich_url("http://example.com/bad")
    assert result["found"] is True
    assert result["data"]["malicious_count"] == 12
    assert "urls/" in requests[0].url.path
    assert "/" not in requests[0].url.path.rsplit("/", 1)[1]
    await client.close()


@pytest.mark.asyncio
async def test_abuseipdb_enrich_ip_returns_normalized(fake_cache):
    client = AbuseIPDBClient(
        make_config(),
        cache=fake_cache,
        transport=httpx.MockTransport(json_handler(ABUSEIPDB_RESPONSE)),
    )
    result = await client.enrich_ip("1.2.3.4")
    assert result["provider"] == "abuseipdb"
    assert result["found"] is True
    assert result["data"]["confidence_score"] == 85
    assert result["data"]["is_abuse"] is True
    await client.close()


@pytest.mark.asyncio
async def test_cache_hit_skips_api_call(fake_cache):
    cached = {
        "ioc": "8.8.8.8",
        "provider": "virustotal",
        "found": True,
        "data": {"malicious_count": 1},
        "error": None,
    }
    fake_cache.store["virustotal:ip:8.8.8.8"] = cached

    client = VirusTotalClient(make_config(), cache=fake_cache, transport=httpx.MockTransport(json_handler(VT_IP_RESPONSE)))
    result = await client.enrich_ip("8.8.8.8")
    assert result == cached
    assert fake_cache.set_calls == 0
    await client.close()


@pytest.mark.asyncio
async def test_error_result_not_cached(fake_cache):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={})

    client = VirusTotalClient(make_config(), cache=fake_cache, transport=httpx.MockTransport(handler))
    result = await client.enrich_ip("8.8.8.8")
    assert result["error"] is not None
    assert fake_cache.set_calls == 0
    await client.close()


@pytest.mark.asyncio
async def test_missing_api_key_disables_client(fake_cache):
    client = VirusTotalClient(
        make_config(VIRUSTOTAL_API_KEY=""),
        cache=fake_cache,
        transport=httpx.MockTransport(json_handler(VT_IP_RESPONSE)),
    )
    assert client.enabled is False
    result = await client.enrich_ip("8.8.8.8")
    assert result["error"] == "api_key_not_configured"
    assert fake_cache.set_calls == 0
    await client.close()


@pytest.mark.asyncio
async def test_retry_on_500_then_success(fake_cache):
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(500, json={})
        return httpx.Response(200, json=VT_IP_RESPONSE)

    client = VirusTotalClient(make_config(), cache=fake_cache, transport=httpx.MockTransport(handler))
    result = await client.enrich_ip("8.8.8.8")
    assert result["found"] is True
    assert calls["count"] == 2
    await client.close()


@pytest.mark.asyncio
async def test_retry_gives_up_after_max_attempts(fake_cache):
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(503, json={})

    config = make_config()
    client = VirusTotalClient(config, cache=fake_cache, transport=httpx.MockTransport(handler))
    result = await client.enrich_ip("8.8.8.8")
    assert result["error"] is not None
    assert calls["count"] == config.MAX_RETRIES
    await client.close()
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `uv run pytest tests/external/test_clients.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'integrations.external.enrichment'`.

- [ ] **Step 4: Write minimal implementation**

Replace the contents of `src/integrations/external/enrichment.py`:

```python
from __future__ import annotations

import base64
import logging
from typing import Any, Awaitable, Callable, Optional

import httpx
from aiolimiter import AsyncLimiter
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from core.config.settings import Settings
from integrations.external.cache import RedisCache

logger = logging.getLogger(__name__)


def _error_response(ioc: str, provider: str, error: str) -> dict[str, Any]:
    return {"ioc": ioc, "provider": provider, "found": False, "data": {}, "error": error}


def _ok_response(ioc: str, provider: str, data: dict[str, Any]) -> dict[str, Any]:
    return {"ioc": ioc, "provider": provider, "found": True, "data": data, "error": None}


class BaseEnrichmentClient:
    provider: str = "base"

    def __init__(
        self,
        config: Settings,
        cache: Optional[RedisCache] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.config = config
        self.enabled = bool(self._api_key())
        self.cache = cache or RedisCache(config.REDIS_URL, config.CACHE_TTL)
        self._limiter = AsyncLimiter(config.RATE_LIMIT_REQUESTS, config.RATE_LIMIT_PERIOD)
        self._client = httpx.AsyncClient(timeout=config.HTTP_TIMEOUT, transport=transport)

    def _api_key(self) -> str:
        raise NotImplementedError

    def _headers(self) -> dict[str, str]:
        raise NotImplementedError

    @property
    def _base_url(self) -> str:
        raise NotImplementedError

    def _cache_key(self, ioc_type: str, value: str) -> str:
        return f"{self.provider}:{ioc_type}:{value}"

    @retry(
        retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.TimeoutException, httpx.ConnectError)),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
    )
    async def _get(self, path: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        async with self._limiter:
            response = await self._client.get(
                f"{self._base_url}/{path}",
                params=params,
                headers=self._headers(),
            )
            response.raise_for_status()
            return response.json()

    async def _enrich(
        self,
        ioc_type: str,
        value: str,
        fetcher: Callable[[str], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        if not self.enabled:
            return _error_response(value, self.provider, "api_key_not_configured")
        cache_key = self._cache_key(ioc_type, value)
        cached = await self.cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            result = await fetcher(value)
        except httpx.HTTPStatusError as exc:
            result = _error_response(value, self.provider, f"http_{exc.response.status_code}")
        except (httpx.TimeoutException, httpx.ConnectError):
            result = _error_response(value, self.provider, "timeout")
        except Exception as exc:  # noqa: BLE001
            logger.exception("Enrichment failed for %s %s via %s", ioc_type, value, self.provider)
            result = _error_response(value, self.provider, str(exc))
        if result.get("error") is None:
            await self.cache.set(cache_key, result)
        return result

    async def close(self) -> None:
        await self._client.aclose()


class VirusTotalClient(BaseEnrichmentClient):
    provider = "virustotal"
    _base_url = "https://www.virustotal.com/api/v3"

    def _api_key(self) -> str:
        return self.config.VIRUSTOTAL_API_KEY

    def _headers(self) -> dict[str, str]:
        return {"x-apikey": self.config.VIRUSTOTAL_API_KEY, "Accept": "application/json"}

    async def enrich_ip(self, ip: str) -> dict[str, Any]:
        return await self._enrich("ip", ip, self._fetch_ip)

    async def enrich_hash(self, file_hash: str) -> dict[str, Any]:
        return await self._enrich("hash", file_hash, self._fetch_hash)

    async def enrich_domain(self, domain: str) -> dict[str, Any]:
        return await self._enrich("domain", domain, self._fetch_domain)

    async def enrich_url(self, url: str) -> dict[str, Any]:
        return await self._enrich("url", url, self._fetch_url)

    async def _fetch_ip(self, ip: str) -> dict[str, Any]:
        data = await self._get(f"ip_addresses/{ip}")
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        return _ok_response(
            ip,
            self.provider,
            {
                "asn": attributes.get("asn"),
                "country": attributes.get("country"),
                "reputation": attributes.get("reputation"),
                "malicious_count": stats.get("malicious", 0),
                "suspicious_count": stats.get("suspicious", 0),
                "harmless_count": stats.get("harmless", 0),
                "total_scanners": sum(stats.values()),
                "is_malicious": stats.get("malicious", 0) > 3,
            },
        )

    async def _fetch_hash(self, file_hash: str) -> dict[str, Any]:
        data = await self._get(f"files/{file_hash}")
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        return _ok_response(
            file_hash,
            self.provider,
            {
                "md5": attributes.get("md5"),
                "sha256": attributes.get("sha256"),
                "size": attributes.get("size"),
                "type": attributes.get("type_description"),
                "names": attributes.get("names", []),
                "malicious_count": stats.get("malicious", 0),
                "suspicious_count": stats.get("suspicious", 0),
                "harmless_count": stats.get("harmless", 0),
                "total_scanners": sum(stats.values()),
                "is_malicious": stats.get("malicious", 0) > 3,
            },
        )

    async def _fetch_domain(self, domain: str) -> dict[str, Any]:
        data = await self._get(f"domains/{domain}")
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        return _ok_response(
            domain,
            self.provider,
            {
                "registrar": attributes.get("registrar"),
                "creation_date": attributes.get("creation_date"),
                "malicious_count": stats.get("malicious", 0),
                "suspicious_count": stats.get("suspicious", 0),
                "harmless_count": stats.get("harmless", 0),
                "total_scanners": sum(stats.values()),
                "is_malicious": stats.get("malicious", 0) > 3,
            },
        )

    async def _fetch_url(self, url: str) -> dict[str, Any]:
        encoded = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        data = await self._get(f"urls/{encoded}")
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        return _ok_response(
            url,
            self.provider,
            {
                "url": attributes.get("url", url),
                "malicious_count": stats.get("malicious", 0),
                "suspicious_count": stats.get("suspicious", 0),
                "harmless_count": stats.get("harmless", 0),
                "total_scanners": sum(stats.values()),
                "is_malicious": stats.get("malicious", 0) > 3,
            },
        )


class AbuseIPDBClient(BaseEnrichmentClient):
    provider = "abuseipdb"
    _base_url = "https://api.abuseipdb.com/api/v2"

    def _api_key(self) -> str:
        return self.config.ABUSEIPDB_API_KEY

    def _headers(self) -> dict[str, str]:
        return {"Key": self.config.ABUSEIPDB_API_KEY, "Accept": "application/json"}

    async def enrich_ip(self, ip: str) -> dict[str, Any]:
        return await self._enrich("ip", ip, self._fetch_ip)

    async def _fetch_ip(self, ip: str) -> dict[str, Any]:
        data = await self._get("check", params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True})
        item = data["data"]
        confidence = item.get("abuseConfidenceScore", 0)
        return _ok_response(
            ip,
            self.provider,
            {
                "confidence_score": confidence,
                "categories": item.get("categories", []),
                "country": item.get("countryCode"),
                "isp": item.get("isp"),
                "domain": item.get("domain"),
                "total_reports": item.get("totalReports", 0),
                "is_abuse": confidence > 30,
            },
        )
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `uv run pytest tests/external/test_clients.py -v`
Expected: PASS (10 passed). Note: retry tests may take a few seconds (backoff 1s). If the 500-retry test is slow, that is expected behavior.

- [ ] **Step 6: Commit**

```bash
git add src/integrations/external/enrichment.py tests/conftest.py tests/external/test_clients.py
git commit -m "feat: add VirusTotal and AbuseIPDB enrichment clients"
```

---

### Task 4: EnrichmentService (orchestration, risk, tags)

**Files:**
- Modify: `src/integrations/external/enrichment.py` (append `EnrichmentService`)
- Test: `tests/external/test_enrichment_service.py`

**Interfaces:**
- Consumes: `Settings`, `RedisCache`, `VirusTotalClient`, `AbuseIPDBClient`, `_error_response` (Tasks 1-3)
- Produces:
  - `class EnrichmentService` with:
    - `__init__(self, config: Settings, cache: RedisCache | None = None, transport: httpx.AsyncBaseTransport | None = None)`
    - `async enrich(self, ioc_type: str, value: str) -> dict[str, Any]` — returns `{provider: normalized_response}`; for `ip` queries both providers, otherwise only VirusTotal
    - `async enrich_alert(self, alert: dict[str, Any]) -> dict[str, Any]` — returns a copy of alert with keys `enrichment`, `aggregated_risk`, `intel_tags`
    - `async health_check(self) -> dict[str, Any]` — `{"cache_enabled": bool, "providers": {name: "ok"|"disabled"|"error"}}`
    - `async close(self) -> None`
    - `_calculate_risk(self, enrichment: dict[str, Any]) -> int`
    - `_extract_tags(self, enrichment: dict[str, Any]) -> list[str]`
    - `_extract_iocs(self, alert: dict[str, Any]) -> dict[str, list[str]]`

- [ ] **Step 1: Write the failing service tests**

Create `tests/external/test_enrichment_service.py`:

```python
from __future__ import annotations

import httpx
import pytest

from core.config.settings import Settings
from integrations.external.enrichment import EnrichmentService
from tests.conftest import (
    ABUSEIPDB_RESPONSE,
    VT_DOMAIN_RESPONSE,
    VT_IP_RESPONSE,
    FakeCache,
)


def make_config(**overrides) -> Settings:
    return Settings(
        _env_file=None,
        VIRUSTOTAL_API_KEY="vt-key",
        ABUSEIPDB_API_KEY="abuse-key",
        **overrides,
    )


def make_transport_by_path() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if "ip_addresses" in request.url.path:
            return httpx.Response(200, json=VT_IP_RESPONSE)
        if "domains" in request.url.path:
            return httpx.Response(200, json=VT_DOMAIN_RESPONSE)
        if request.url.host == "api.abuseipdb.com":
            return httpx.Response(200, json=ABUSEIPDB_RESPONSE)
        return httpx.Response(404, json={})

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_enrich_ip_queries_both_providers(fake_cache):
    service = EnrichmentService(make_config(), cache=fake_cache, transport=make_transport_by_path())
    result = await service.enrich("ip", "8.8.8.8")
    assert set(result.keys()) == {"virustotal", "abuseipdb"}
    assert result["virustotal"]["found"] is True
    assert result["abuseipdb"]["found"] is True
    await service.close()


@pytest.mark.asyncio
async def test_enrich_hash_queries_only_virustotal(fake_cache):
    service = EnrichmentService(make_config(), cache=fake_cache, transport=make_transport_by_path())
    result = await service.enrich("hash", "sha256value")
    assert set(result.keys()) == {"virustotal"}
    await service.close()


@pytest.mark.asyncio
async def test_enrich_unsupported_type_returns_error(fake_cache):
    service = EnrichmentService(make_config(), cache=fake_cache, transport=make_transport_by_path())
    result = await service.enrich("file", "something")
    assert result["error"] == "unsupported_ioc_type:file"
    await service.close()


@pytest.mark.asyncio
async def test_enrich_skips_disabled_provider(fake_cache):
    service = EnrichmentService(
        make_config(ABUSEIPDB_API_KEY=""),
        cache=fake_cache,
        transport=make_transport_by_path(),
    )
    result = await service.enrich("ip", "8.8.8.8")
    assert set(result.keys()) == {"virustotal"}
    await service.close()


def test_calculate_risk_thresholds():
    service = EnrichmentService(make_config(), cache=FakeCache())

    def vt(malicious: int, suspicious: int = 0) -> dict:
        return {
            "virustotal": {
                "ioc": "x",
                "provider": "virustotal",
                "found": True,
                "data": {"malicious_count": malicious, "suspicious_count": suspicious},
                "error": None,
            }
        }

    assert service._calculate_risk(vt(11)) == 30
    assert service._calculate_risk(vt(6)) == 20
    assert service._calculate_risk(vt(3)) == 10
    assert service._calculate_risk(vt(1)) == 5
    assert service._calculate_risk(vt(1, 4)) == 10


def test_calculate_risk_abuseipdb():
    service = EnrichmentService(make_config(), cache=FakeCache())

    def abuse(confidence: int, total_reports: int = 0) -> dict:
        return {
            "abuseipdb": {
                "ioc": "x",
                "provider": "abuseipdb",
                "found": True,
                "data": {"confidence_score": confidence, "total_reports": total_reports},
                "error": None,
            }
        }

    assert service._calculate_risk(abuse(85)) == 30
    assert service._calculate_risk(abuse(60)) == 15
    assert service._calculate_risk(abuse(40)) == 5
    assert service._calculate_risk(abuse(40, 10)) == 10


def test_calculate_risk_caps_at_100():
    service = EnrichmentService(make_config(), cache=FakeCache())
    one_ip = {
        "virustotal": {
            "ioc": "1.1.1.1",
            "provider": "virustotal",
            "found": True,
            "data": {"malicious_count": 11, "suspicious_count": 4},
            "error": None,
        }
    }
    enrichment = {f"ip_{i}": one_ip for i in range(3)}
    assert service._calculate_risk(enrichment) == 100


def test_extract_tags():
    service = EnrichmentService(make_config(), cache=FakeCache())
    enrichment = {
        "ip_1": {
            "virustotal": {
                "ioc": "1.1.1.1",
                "provider": "virustotal",
                "found": True,
                "data": {"malicious_count": 7, "suspicious_count": 0},
                "error": None,
            },
            "abuseipdb": {
                "ioc": "1.1.1.1",
                "provider": "abuseipdb",
                "found": True,
                "data": {"confidence_score": 90, "is_abuse": True, "categories": [3]},
                "error": None,
            },
        }
    }
    tags = service._extract_tags(enrichment)
    assert "vt-highly-malicious" in tags
    assert "abuseipdb-high-confidence" in tags
    assert "abuseipdb-malicious" in tags


def test_extract_iocs_supports_dot_and_flat_keys():
    service = EnrichmentService(make_config(), cache=FakeCache())
    alert = {
        "source.ip": "1.1.1.1",
        "destination.ip": "2.2.2.2",
        "file.hash.sha256": "abc123",
        "url.full": "http://evil.com/path",
        "url.domain": "evil.com",
    }
    iocs = service._extract_iocs(alert)
    assert iocs["ips"] == ["1.1.1.1", "2.2.2.2"]
    assert iocs["hashes"] == ["abc123"]
    assert iocs["domains"] == ["evil.com"]
    assert iocs["urls"] == ["http://evil.com/path"]


@pytest.mark.asyncio
async def test_enrich_alert_adds_risk_and_tags(fake_cache):
    alert = {"source.ip": "1.1.1.1", "file.hash.sha256": "abc123"}
    service = EnrichmentService(make_config(), cache=fake_cache, transport=make_transport_by_path())
    result = await service.enrich_alert(alert)
    assert "enrichment" in result
    assert "aggregated_risk" in result
    assert "intel_tags" in result
    assert isinstance(result["aggregated_risk"], int)
    assert result["enrichment"]["ip_1.1.1.1"]["virustotal"]["found"] is True
    await service.close()


@pytest.mark.asyncio
async def test_health_check_reports_providers(fake_cache):
    service = EnrichmentService(make_config(), cache=fake_cache, transport=make_transport_by_path())
    status = await service.health_check()
    assert set(status["providers"].keys()) == {"virustotal", "abuseipdb"}
    assert status["cache_enabled"] is True
    await service.close()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/external/test_enrichment_service.py -v`
Expected: FAIL — `AttributeError: module 'integrations.external.enrichment' has no attribute 'EnrichmentService'`.

- [ ] **Step 3: Write minimal implementation**

Append to `src/integrations/external/enrichment.py`:

```python
class EnrichmentService:
    """Orchestrates IOC enrichment across providers and computes risk + tags."""

    VALID_TYPES = {"ip", "hash", "domain", "url"}

    def __init__(
        self,
        config: Settings,
        cache: Optional[RedisCache] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.config = config
        self.cache = cache or RedisCache(config.REDIS_URL, config.CACHE_TTL)
        self._virustotal = VirusTotalClient(config, self.cache, transport)
        self._abuseipdb = AbuseIPDBClient(config, self.cache, transport)

    @property
    def providers(self) -> dict[str, BaseEnrichmentClient]:
        return {
            "virustotal": self._virustotal,
            "abuseipdb": self._abuseipdb,
        }

    def _clients_for(self, ioc_type: str) -> list[BaseEnrichmentClient]:
        clients: list[BaseEnrichmentClient] = [self._virustotal]
        if ioc_type == "ip":
            clients.append(self._abuseipdb)
        return clients

    async def enrich(self, ioc_type: str, value: str) -> dict[str, Any]:
        if not self.config.ENRICHMENT_ENABLED:
            return _error_response(value, "enrichment", "enrichment_disabled")
        if ioc_type not in self.VALID_TYPES:
            return _error_response(value, "enrichment", f"unsupported_ioc_type:{ioc_type}")
        results: dict[str, Any] = {}
        for client in self._clients_for(ioc_type):
            if not client.enabled:
                continue
            method = getattr(client, f"enrich_{ioc_type}", None)
            if method is None:
                continue
            results[client.provider] = await method(value)
        return results

    async def enrich_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        iocs = self._extract_iocs(alert)
        enrichment: dict[str, Any] = {}
        for ioc_type, plural in (
            ("ip", "ips"),
            ("hash", "hashes"),
            ("domain", "domains"),
            ("url", "urls"),
        ):
            for value in iocs[plural]:
                enrichment[f"{ioc_type}_{value}"] = await self.enrich(ioc_type, value)
        enriched = dict(alert)
        enriched["enrichment"] = enrichment
        enriched["aggregated_risk"] = self._calculate_risk(enrichment)
        enriched["intel_tags"] = self._extract_tags(enrichment)
        return enriched

    def _extract_iocs(self, alert: dict[str, Any]) -> dict[str, list[str]]:
        def first(*keys: str) -> Optional[str]:
            for key in keys:
                value = alert.get(key)
                if isinstance(value, str) and value:
                    return value
            return None

        iocs: dict[str, list[str]] = {"ips": [], "hashes": [], "domains": [], "urls": []}
        for key in ("source.ip", "source_ip", "destination.ip", "destination_ip"):
            value = first(key)
            if value:
                iocs["ips"].append(value)
        hash_value = first("file.hash.sha256", "file_hash", "hash")
        if hash_value:
            iocs["hashes"].append(hash_value)
        domain_value = first("url.domain", "domain")
        if domain_value and "." in domain_value:
            iocs["domains"].append(domain_value)
        url_value = first("url.full", "url")
        if url_value:
            iocs["urls"].append(url_value)
        for key in ("ips", "hashes", "domains", "urls"):
            iocs[key] = list(dict.fromkeys(iocs[key]))
        return iocs

    def _calculate_risk(self, enrichment: dict[str, Any]) -> int:
        score = 0
        for provider_results in enrichment.values():
            for provider, result in provider_results.items():
                if result.get("error"):
                    continue
                data = result.get("data", {})
                if provider == "virustotal":
                    malicious = data.get("malicious_count", 0)
                    if malicious > 10:
                        score += 30
                    elif malicious > 5:
                        score += 20
                    elif malicious > 2:
                        score += 10
                    elif malicious > 0:
                        score += 5
                    if data.get("suspicious_count", 0) > 3:
                        score += 5
                elif provider == "abuseipdb":
                    confidence = data.get("confidence_score", 0)
                    if confidence > 80:
                        score += 30
                    elif confidence > 50:
                        score += 15
                    elif confidence > 30:
                        score += 5
                    if data.get("total_reports", 0) > 5:
                        score += 5
        return min(score, 100)

    def _extract_tags(self, enrichment: dict[str, Any]) -> list[str]:
        tags: set[str] = set()
        for provider_results in enrichment.values():
            for provider, result in provider_results.items():
                if result.get("error"):
                    continue
                data = result.get("data", {})
                if provider == "virustotal":
                    malicious = data.get("malicious_count", 0)
                    if malicious > 5:
                        tags.add("vt-highly-malicious")
                    elif malicious > 0:
                        tags.add("vt-malicious")
                    if data.get("suspicious_count", 0) > 3:
                        tags.add("vt-suspicious")
                elif provider == "abuseipdb":
                    confidence = data.get("confidence_score", 0)
                    if confidence > 70:
                        tags.add("abuseipdb-high-confidence")
                    if data.get("is_abuse"):
                        tags.add("abuseipdb-malicious")
                    categories = data.get("categories", [])
                    if categories:
                        tags.add(f"abuse-category-{categories[0]}")
        return sorted(tags)

    async def health_check(self) -> dict[str, Any]:
        status: dict[str, str] = {}
        for name, client in self.providers.items():
            if not client.enabled:
                status[name] = "disabled"
                continue
            result = await client.enrich_ip("8.8.8.8")
            status[name] = "ok" if result.get("error") is None else "error"
        return {"cache_enabled": self.cache.enabled, "providers": status}

    async def close(self) -> None:
        await self._virustotal.close()
        await self._abuseipdb.close()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/external/test_enrichment_service.py -v`
Expected: PASS (12 passed).

- [ ] **Step 5: Commit**

```bash
git add src/integrations/external/enrichment.py tests/external/test_enrichment_service.py
git commit -m "feat: add EnrichmentService with risk scoring and intel tags"
```

---

### Task 5: Restore .env.example, full suite, lint, typecheck

**Files:**
- Modify: `.env.example`
- Modify: `pyproject.toml` (optional dev deps if needed)

**Interfaces:**
- Consumes: final `Settings` fields (Task 1)

- [ ] **Step 1: Restore .env.example**

Replace the contents of `.env.example` (currently emptied in the working tree):

```dotenv
# External APIs
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
GREYNOISE_API_KEY=your_greynoise_api_key_here

# Elasticsearch
ELASTICSEARCH_HOST=http://localhost:9200
ELASTICSEARCH_USER=elastic
ELASTICSEARCH_PASSWORD=changeme

# Redis
REDIS_URL=redis://localhost:6379/0

# Rate Limiter
RATE_LIMIT_REQUESTS=60
RATE_LIMIT_PERIOD=60

# Enrichment
CACHE_TTL=300
HTTP_TIMEOUT=15
MAX_RETRIES=3
ENRICHMENT_ENABLED=true
```

- [ ] **Step 2: Run the full test suite**

Run: `uv run pytest -v`
Expected: ALL PASS (2 settings + 5 cache + 10 clients + 12 service = 29 tests).

- [ ] **Step 3: Run lint and typecheck**

Run: `uv run ruff check .`
Expected: no errors.

Run: `uv run mypy src/`
Expected: no errors. If mypy complains about tenacity's `@retry` decorating `_get` or `httpx.AsyncClient(transport=...)` types, fix the offending annotations (e.g., annotate `_get` return explicitly) rather than adding `# type: ignore`.

If `aiocache[redis]` extra is missing at runtime, add `"aiocache[redis]>=0.12"` to `pyproject.toml` dependencies and run `uv sync`.

- [ ] **Step 4: Commit**

```bash
git add .env.example pyproject.toml
git commit -m "chore: restore env example and finalize enrichment deps"
```

- [ ] **Step 5: Verify final commit history**

Run: `git log --oneline -6`
Expected: the five commits from Tasks 1-5 on top of the enrichment-service branch.
