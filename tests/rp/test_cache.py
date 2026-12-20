"""The cache of a document fetched from the provider."""

import asyncio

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
