"""RateLimiter davranış testleri: skip-on-limit, asla bloke olmama, concurrency güvenliği."""

import asyncio
import time

from siphai_core.integrations.external.rate_limiter import RateLimiter


async def _run_concurrent(rl: RateLimiter, source: str, total: int, work_after_ok: float = 0.0) -> tuple[int, int]:
    """Bir kaynağa aynı anda `total` çağrı gönder.

    work_after_ok > 0 ise başarılı consumer gerçek akıştaki HTTP çağrısını
    temsil eden kısa bir beklemeye girer (diğer coroutine'ler araya girer).
    Dönüş: (ok, blocked) — blocked>0 ise "skip on limit, asla bekleme" ihlal edildi.
    """
    acquire = getattr(rl, f"acquire_{source}")

    async def caller() -> str:
        try:
            ok = await asyncio.wait_for(acquire(), timeout=0.5)
        except TimeoutError:
            return "blocked"
        if not ok:
            return "skip"
        if work_after_ok:
            await asyncio.sleep(work_after_ok)
        return "ok"

    results = await asyncio.gather(*[caller() for _ in range(total)])
    return results.count("ok"), results.count("blocked")


async def test_concurrent_vt_never_exceeds_capacity_and_never_blocks():
    rl = RateLimiter(greynoise_api_key="")
    ok, blocked = await _run_concurrent(rl, "vt", total=200)
    assert ok == min(200, RateLimiter.VIRUSTOTAL_LIMIT)
    assert blocked == 0


async def test_concurrent_abuseipdb_never_exceeds_capacity_and_never_blocks():
    rl = RateLimiter(greynoise_api_key="")
    ok, blocked = await _run_concurrent(rl, "abuseipdb", total=200)
    assert ok == min(200, RateLimiter.ABUSEIPDB_LIMIT)
    assert blocked == 0


async def test_concurrent_greynoise_anonymous_never_exceeds_capacity_and_never_blocks():
    rl = RateLimiter(greynoise_api_key="")
    ok, blocked = await _run_concurrent(rl, "greynoise", total=200)
    assert ok == min(200, RateLimiter.GREYNOISE_LIMIT_ANONYMOUS)
    assert blocked == 0


async def test_concurrent_with_parallel_work_never_blocks():
    # "Biri işini bitirirken diğeri acquire'da takılır mı?" senaryosu:
    # başarılı consumerlar gerçek HTTP çağrısı gibi beklemeye girerken aynı
    # kaynağa yeni çağrılar gelir. Kapasite dolan çağrılar BLOKE olmadan reddedilmeli.
    rl = RateLimiter(greynoise_api_key="")
    ok, blocked = await _run_concurrent(rl, "vt", total=200, work_after_ok=0.01)
    assert ok == RateLimiter.VIRUSTOTAL_LIMIT
    assert blocked == 0


async def test_concurrent_returns_quickly_when_exhausted():
    rl = RateLimiter(greynoise_api_key="")
    start = time.monotonic()
    ok, blocked = await _run_concurrent(rl, "vt", total=200, work_after_ok=0.01)
    elapsed = time.monotonic() - start
    assert ok == RateLimiter.VIRUSTOTAL_LIMIT
    assert blocked == 0
    # Kotayı dolduran 4 çağrı yalnızca iş beklemesi (0.01s) kadar sürer;
    # kalan 196 çağrı anında False alır. 1sn tolerans bloke olmadığını kanıtlar.
    assert elapsed < 1.0


async def test_acquire_returns_false_immediately_when_exhausted():
    rl = RateLimiter(greynoise_api_key="")
    for _ in range(RateLimiter.VIRUSTOTAL_LIMIT):
        assert await rl.acquire_vt() is True
    assert await asyncio.wait_for(rl.acquire_vt(), timeout=0.2) is False


async def test_vt_daily_limit_blocks_even_with_minute_capacity():
    """Dakika limiti açık olsa bile günlük 500 limiti doluysa acquire/has_capacity False (bulgu)."""
    rl = RateLimiter(greynoise_api_key="")
    assert rl.has_capacity_vt() is True
    for _ in range(RateLimiter.VIRUSTOTAL_DAILY_LIMIT):
        await rl.vt_daily_limiter.acquire()
    assert rl.has_capacity_vt() is False
    assert await rl.acquire_vt() is False


async def test_vt_acquire_tracks_daily_limit():
    """Başarılı acquire_vt günlük limiter'ı da tüketir (iki limiter tek kritik bölgede)."""
    rl = RateLimiter(greynoise_api_key="")
    for _ in range(RateLimiter.VIRUSTOTAL_DAILY_LIMIT - 1):
        await rl.vt_daily_limiter.acquire()

    assert await rl.acquire_vt() is True  # son günlük token'ı dakika ile birlikte tüketti
    assert await rl.acquire_vt() is False  # dakika açık ama günlük dolu
