"""The cache of a document fetched from the provider."""

import asyncio
from collections.abc import Awaitable, Callable

import pytest

from aiooidc.rp import OidcTransientError
from aiooidc.rp._cache import Cached
from tests.conftest import Clock


async def test_waiters_for_a_newer_value_share_one_fetch(clock: Clock) -> None:
    """Test callers that ask for a newer value at once cause a single fetch."""
    fetches = 0
    release = asyncio.Event()

    async def fetch() -> int:
        nonlocal fetches
        fetches += 1
        await release.wait()
        return fetches

    cache = Cached("document", fetch)
    release.set()
    await cache.get(ttl=60, max_stale=0, retry_interval=1)
    release.clear()
    clock.tick(1)

    first = asyncio.create_task(
        cache.get(ttl=60, max_stale=0, retry_interval=1, fetched_after=clock.now)
    )
    second = asyncio.create_task(
        cache.get(ttl=60, max_stale=0, retry_interval=1, fetched_after=clock.now)
    )
    await asyncio.sleep(0)
    clock.tick(1)
    release.set()

    assert (await first)[0] == (await second)[0] == 2
    assert fetches == 2


def _failing_after(clock: Clock, seconds: float) -> Callable[[], Awaitable[int]]:
    """Return a fetch that succeeds once, then fails after taking a while."""
    calls = 0

    async def fetch() -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            return calls
        clock.tick(seconds)
        raise OidcTransientError("down")

    return fetch


async def test_retry_window_starts_when_the_failure_ends(clock: Clock) -> None:
    """Test a slow failure still gives a full retry window, so callers don't queue."""
    attempts: list[float] = []
    failing = _failing_after(clock, 30)

    async def fetch() -> int:
        attempts.append(clock.now)
        return await failing()

    cache = Cached("document", fetch)
    await cache.get(ttl=60, max_stale=3600, retry_interval=10)
    clock.tick(60)

    # The fetch takes 30 seconds, longer than the retry interval of 10.
    assert (await cache.get(ttl=60, max_stale=3600, retry_interval=10))[0] == 1
    clock.tick(9)
    assert (await cache.get(ttl=60, max_stale=3600, retry_interval=10))[0] == 1
    assert len(attempts) == 2

    clock.tick(1)
    await cache.get(ttl=60, max_stale=3600, retry_interval=10)
    assert len(attempts) == 3


async def test_stale_bound_counts_the_time_of_the_failure(clock: Clock) -> None:
    """Test a value is not used past ttl + max_stale, measured after the fetch."""
    cache = Cached("document", _failing_after(clock, 30))
    await cache.get(ttl=60, max_stale=100, retry_interval=10)
    # 140 seconds old when the fetch starts, 170 when it fails.
    clock.tick(140)

    with pytest.raises(OidcTransientError):
        await cache.get(ttl=60, max_stale=100, retry_interval=10)


async def test_forced_fetch_ignores_the_retry_window(clock: Clock) -> None:
    """Test a caller that needs a newer value fetches, and gets the failure."""
    cache = Cached("document", _failing_after(clock, 0))
    await cache.get(ttl=60, max_stale=3600, retry_interval=10)
    clock.tick(60)
    await cache.get(ttl=60, max_stale=3600, retry_interval=10)

    with pytest.raises(OidcTransientError):
        await cache.get(
            ttl=60, max_stale=3600, retry_interval=10, fetched_after=clock.now
        )
