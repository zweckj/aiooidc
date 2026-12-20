"""The aiohttp session: the application's when given, else one the library owns."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from types import TracebackType
from typing import Self

from aiohttp import ClientSession, DummyCookieJar


def _new_session() -> ClientSession:
    """Return a session of the library's own, which keeps no cookies.

    A provider's cookies are the browser's business, never the server's.
    """
    return ClientSession(cookie_jar=DummyCookieJar())


class SessionOwner:
    """Give a client the application's session, or one it opens and closes itself.

    A session made here is created on the first request, since a session has
    to be created while the event loop runs and a client that is never used
    should open nothing. A session the application passed is never closed.
    """

    def __init__(self, session: ClientSession | None) -> None:
        """Keep the application's session, or remember to create one."""
        self._session = session
        self._owns_session = session is None

    def _client_session(self) -> ClientSession:
        """Return the session every request of this client goes through."""
        if self._session is None:
            self._session = _new_session()
        return self._session

    async def close(self) -> None:
        """Close the session if this client created it.

        Safe to call more than once; a later request opens a new session. A
        session the application passed in is left open.
        """
        if self._owns_session and self._session is not None:
            session, self._session = self._session, None
            await session.close()

    async def __aenter__(self) -> Self:
        """Return the client; leaving the block calls close()."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the session if this client created it."""
        await self.close()


@asynccontextmanager
async def session_for_call(
    session: ClientSession | None,
) -> AsyncGenerator[ClientSession]:
    """Yield the application's session, or one opened and closed for this call."""
    if session is not None:
        yield session
        return
    async with _new_session() as owned:
        yield owned
