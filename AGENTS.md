# AI-SOC Project — Agent Notları

## Test Kuralları
- Testler **pytest** ile yazılır (`tests/` altına). Mock için `httpx.MockTransport`, async için `pytest-asyncio` kullanılır (pyproject'te `asyncio_mode = "auto"` hazır).
- Test komutu: `uv run pytest tests/ -v`

## Proje Konvansiyonları
- Servisler exception fırlatmaz; hata durumunda `{"source": ..., "error": ...}` dict'i döner.
- Loglama: `structlog.get_logger()` inline çağrılar.
- Lint/tip kontrolü: `uv run ruff check .` ve `uv run mypy <dosya>`
