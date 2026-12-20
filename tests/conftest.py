"""Fixtures: the session, the fake provider over TLS and plain HTTP, the clock."""

from collections.abc import AsyncIterator, Iterator
import ssl
from typing import Any

from aiohttp import ClientSession, DummyCookieJar, TCPConnector
import pytest
import trustme

from aiooidc.rp import RelyingParty, _cache, _relying_party, _session
from tests.provider import FakeProvider
from tests.tokens import CLIENT_ID


@pytest.fixture(autouse=True)
def owned_sessions(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[ClientSession]]:
    """Record every session the library creates, and fail a test that leaks one.

    aiohttp only warns about an unclosed session when it is collected, which
    may be after the test; this checks at the end of each test instead.
    """
    sessions: list[ClientSession] = []
    real = _session.ClientSession

    def create(*args: Any, **kwargs: Any) -> ClientSession:
        # A session with aiohttp's default settings, but that keeps no cookies.
        assert not args
        assert kwargs.keys() == {"cookie_jar"}
        assert type(kwargs["cookie_jar"]) is DummyCookieJar
        created = real(**kwargs)
        sessions.append(created)
        return created

    monkeypatch.setattr(_session, "ClientSession", create)
    yield sessions
    assert all(created.closed for created in sessions), "a test leaked a session"


@pytest.fixture(scope="session")
def tls_ca() -> trustme.CA:
    """Return the certificate authority the test session trusts."""
    return trustme.CA()


@pytest.fixture
def client_tls(tls_ca: trustme.CA) -> ssl.SSLContext:
    """Return a client TLS context that trusts the fake provider's certificate."""
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    tls_ca.configure_trust(context)
    return context


@pytest.fixture
async def session(client_tls: ssl.SSLContext) -> AsyncIterator[ClientSession]:
    """Return a real session that trusts the fake provider's certificate."""
    async with ClientSession(connector=TCPConnector(ssl=client_tls)) as client_session:
        yield client_session


@pytest.fixture
async def provider(tls_ca: trustme.CA) -> AsyncIterator[FakeProvider]:
    """Return a fake provider served over HTTPS, as the default policy needs."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls_ca.issue_cert("127.0.0.1").configure_cert(context)
    fake = FakeProvider()
    await fake.start(context)
    yield fake
    await fake.close()


@pytest.fixture
async def http_provider() -> AsyncIterator[FakeProvider]:
    """Return a fake provider served over plain HTTP."""
    fake = FakeProvider()
    await fake.start(None)
    yield fake
    await fake.close()


@pytest.fixture
def idp(provider: FakeProvider) -> FakeProvider:
    """Return a provider that serves the default discovery document and key set."""
    provider.serve_openid()
    return provider


def make_rp(
    session: ClientSession, provider: FakeProvider, **kwargs: Any
) -> RelyingParty:
    """Return a relying party for a fake provider."""
    return RelyingParty(
        session=session, issuer=provider.issuer, client_id=CLIENT_ID, **kwargs
    )


@pytest.fixture
def rp(session: ClientSession, idp: FakeProvider) -> RelyingParty:
    """Return a relying party for the default provider."""
    return make_rp(session, idp)


class Clock:
    """The monotonic time the caches see; the claims are checked on the real one."""

    def __init__(self) -> None:
        """Start at a fixed instant.

        Not the machine's monotonic time: float sums such as start + 60 - start
        round differently at different starts, which made the outcome of a
        boundary depend on the machine's uptime.
        """
        self.now = 1_000_000.0

    def monotonic(self) -> float:
        """Return the current time."""
        return self.now

    def tick(self, seconds: float) -> None:
        """Move time forward."""
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Replace the clock of the relying party's caches."""
    fake = Clock()
    monkeypatch.setattr(_relying_party, "time", fake)
    monkeypatch.setattr(_cache, "time", fake)
    return fake
