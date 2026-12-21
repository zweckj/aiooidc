"""A document fetched from the provider and kept for a while."""

import asyncio
from collections.abc import Awaitable, Callable
import logging
import time

from aiooidc._core.errors import OidcTransientError

_LOGGER = logging.getLogger(__name__)


class Cached[T]:
    """Keep what a fetch returned for a TTL, measured on the monotonic clock.

    A failure is not kept: the next call fetches again. Only when the provider
    fails with a transient error is an expired value still used, for up to
    ``max_stale`` past its TTL, and the next fetch waits ``retry_interval``.
    """

    def __init__(
        self,
        what: str,
        fetch: Callable[[], Awaitable[T]],
        *,
        ttl: float,
        max_stale: float,
        retry_interval: float,
    ) -> None:
        """Initialize an empty cache; ``what`` names the document in logs."""
        self._what = what
        self._fetch = fetch
        self._ttl = ttl
        self._max_stale = max_stale
        self._retry_interval = retry_interval
        # The value and the monotonic time it was fetched at.
        self._entry: tuple[T, float] | None = None
        # After a transient failure, no fetch is tried before this time.
        self._retry_at: float | None = None
        self._lock = asyncio.Lock()

    async def get(self, *, fetched_after: float | None = None) -> T:
        """Return the value, fetching it when it is too old.

        With ``fetched_after``, a value fetched before that time is fetched
        again, and a failure to do so is raised: the caller needs a newer one.
        Several callers asking at once share one fetch.
        """
        async with self._lock:
            now = time.monotonic()
            if self._entry is not None:
                fetched_at = self._entry[1]
                age = now - fetched_at
                if fetched_after is not None:
                    if fetched_at > fetched_after:
                        return self._entry[0]
                elif age < self._ttl or (
                    self._retry_at is not None
                    and now < self._retry_at
                    and age < self._ttl + self._max_stale
                ):
                    return self._entry[0]
            _LOGGER.debug("Fetching the %s", self._what)
            try:
                value = await self._fetch()
            except OidcTransientError:
                # Read again: a failing fetch may have taken as long as the timeout.
                failed_at = time.monotonic()
                if (
                    fetched_after is not None
                    or self._entry is None
                    or failed_at - self._entry[1] >= self._ttl + self._max_stale
                ):
                    raise
                _LOGGER.warning(
                    "Could not refresh the %s, using the one fetched %d seconds ago",
                    self._what,
                    failed_at - self._entry[1],
                )
                self._retry_at = failed_at + self._retry_interval
                return self._entry[0]
            self._entry = (value, time.monotonic())
            self._retry_at = None
            return value
