"""The session: the application's when given, else one the library owns."""

from collections.abc import Awaitable, Callable
from typing import Any

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
    OAuth2Client,
    OidcAccessTokenRejectedError,
    OidcDiscoveryError,
    Policy,
    RelyingParty,
    bearer_get_json,
    discover,
)
from tests.provider import DISCOVERY_PATH, FakeProvider, Reply
from tests.tokens import CLIENT_ID

# A library-made session does not trust the test CA, so these use plain HTTP.
INSECURE = Policy(allow_insecure_transport=True)
BEARER = {"access_token": "at", "token_type": "Bearer"}


def _rp(provider: FakeProvider, **kwargs: Any) -> RelyingParty:
    """Return a relying party for the plain HTTP provider."""
    return RelyingParty(
        issuer=provider.issuer, client_id=CLIENT_ID, policy=INSECURE, **kwargs
    )


def _oauth2(provider: FakeProvider, **kwargs: Any) -> OAuth2Client:
    """Return an OAuth 2.0 client for the plain HTTP provider."""
    return OAuth2Client(
        authorization_endpoint=provider.url("/authorize"),
        token_endpoint=provider.url("/token"),
        client_id=CLIENT_ID,
        policy=INSECURE,
        **kwargs,
    )


def _rp_request(client: Any) -> Awaitable[object]:
    """Return a request of a relying party that is never answered from a cache."""
    return client.refresh("rt")


def _oauth2_request(client: Any) -> Awaitable[object]:
    """Return a request of an OAuth 2.0 client."""
    return client.exchange_code(
        code="c", redirect_uri="https://app.example.com/cb", code_verifier="v" * 43
    )


type Request = Callable[[Any], Awaitable[object]]
CLIENTS: list[tuple[Callable[..., RelyingParty | OAuth2Client], Request]] = [
    (_rp, _rp_request),
    (_oauth2, _oauth2_request),
]
CLIENT_IDS = ["relying-party", "oauth2"]


@pytest.fixture
def plain(http_provider: FakeProvider) -> FakeProvider:
    """Return the plain HTTP provider, serving discovery and the token endpoint."""
    http_provider.serve_openid()
    http_provider.reply_json("POST", "/token", BEARER)
    return http_provider


@pytest.mark.parametrize(("make", "request_with"), CLIENTS, ids=CLIENT_IDS)
async def test_owned_session_is_created_on_first_use(
    plain: FakeProvider,
    owned_sessions: list[ClientSession],
    make: Callable[..., Any],
    request_with: Request,
) -> None:
    """Test no session is created until the first request, then one is reused."""
    client = make(plain)
    assert not owned_sessions

    await request_with(client)
    await request_with(client)

    assert len(owned_sessions) == 1
    assert not owned_sessions[0].closed
    await client.close()
    assert owned_sessions[0].closed


@pytest.mark.parametrize(("make", "request_with"), CLIENTS, ids=CLIENT_IDS)
async def test_close_is_idempotent_and_a_later_request_reopens(
    plain: FakeProvider,
    owned_sessions: list[ClientSession],
    make: Callable[..., Any],
    request_with: Request,
) -> None:
    """Test close() before any request and twice, and a request after close()."""
    client = make(plain)
    await client.close()
    assert not owned_sessions

    await request_with(client)
    await client.close()
    await client.close()
    await request_with(client)

    assert len(owned_sessions) == 2
    assert owned_sessions[0].closed
    assert not owned_sessions[1].closed
    await client.close()
    assert owned_sessions[1].closed


@pytest.mark.parametrize(("make", "request_with"), CLIENTS, ids=CLIENT_IDS)
async def test_async_with_closes_the_owned_session(
    plain: FakeProvider,
    owned_sessions: list[ClientSession],
    make: Callable[..., Any],
    request_with: Request,
) -> None:
    """Test leaving async with closes the session, and returns the client."""
    client = make(plain)
    async with client as entered:
        assert entered is client
        await request_with(client)

    assert len(owned_sessions) == 1
    assert owned_sessions[0].closed


class BodyError(Exception):
    """Raised inside an async with block."""


@pytest.mark.parametrize(("make", "request_with"), CLIENTS, ids=CLIENT_IDS)
async def test_async_with_closes_when_the_body_raises(
    plain: FakeProvider,
    owned_sessions: list[ClientSession],
    make: Callable[..., Any],
    request_with: Request,
) -> None:
    """Test the session is closed, and the error passes, when the block raises."""
    with pytest.raises(BodyError):  # noqa: PT012  # the whole block is under test
        async with make(plain) as client:
            await request_with(client)
            raise BodyError

    assert len(owned_sessions) == 1
    assert owned_sessions[0].closed


@pytest.mark.parametrize(("make", "request_with"), CLIENTS, ids=CLIENT_IDS)
async def test_a_given_session_is_never_closed(
    plain: FakeProvider,
    session: ClientSession,
    owned_sessions: list[ClientSession],
    make: Callable[..., Any],
    request_with: Request,
) -> None:
    """Test close() and async with leave the application's session open."""
    async with make(plain, session=session) as client:
        await request_with(client)
        await client.close()
        assert not session.closed
        await request_with(client)

    assert not session.closed
    assert not owned_sessions
    assert len(plain.requests_to("/token")) == 2


async def test_relying_party_uses_one_session_for_every_request(
    plain: FakeProvider, owned_sessions: list[ClientSession]
) -> None:
    """Test discovery, the key set, the token endpoint and revocation share it."""
    plain.serve_discovery(revocation_endpoint=plain.url("/revoke"))
    plain.reply("POST", "/revoke", Reply())
    async with _rp(plain) as client:
        await client.refresh("rt")
        await client.revoke("rt")
        await client.verify_authorization_response_issuer(None)

    assert len(owned_sessions) == 1
    assert owned_sessions[0].closed


async def test_discover_closes_its_session(
    plain: FakeProvider, owned_sessions: list[ClientSession]
) -> None:
    """Test discover() opens a session for the call and closes it on success."""
    metadata = await discover(plain.url(DISCOVERY_PATH), policy=INSECURE)

    assert metadata.issuer == plain.issuer
    assert len(owned_sessions) == 1
    assert owned_sessions[0].closed


async def test_discover_closes_its_session_on_error(
    http_provider: FakeProvider, owned_sessions: list[ClientSession]
) -> None:
    """Test discover() closes its session when the request fails."""
    http_provider.reply("GET", DISCOVERY_PATH, Reply(status=404))

    with pytest.raises(OidcDiscoveryError):
        await discover(http_provider.url(DISCOVERY_PATH), policy=INSECURE)

    assert len(owned_sessions) == 1
    assert owned_sessions[0].closed


async def test_bearer_get_json_closes_its_session(
    http_provider: FakeProvider, owned_sessions: list[ClientSession]
) -> None:
    """Test bearer_get_json() closes its session on success and on error."""
    http_provider.reply_json("GET", "/user", {"id": 1})
    assert await bearer_get_json(http_provider.url("/user"), "at", policy=INSECURE) == {
        "id": 1
    }

    http_provider.reply("GET", "/user", Reply(status=401))
    with pytest.raises(OidcAccessTokenRejectedError):
        await bearer_get_json(http_provider.url("/user"), "at", policy=INSECURE)

    assert len(owned_sessions) == 2
    assert all(created.closed for created in owned_sessions)


@pytest.mark.parametrize("call", ["discover", "bearer"])
async def test_functions_leave_a_given_session_open(
    plain: FakeProvider,
    session: ClientSession,
    owned_sessions: list[ClientSession],
    call: str,
) -> None:
    """Test the functions use, and never close, the application's session."""
    plain.reply_json("GET", "/user", {"id": 1})
    if call == "discover":
        await discover(plain.url(DISCOVERY_PATH), session=session, policy=INSECURE)
    else:
        await bearer_get_json(
            plain.url("/user"), "at", session=session, policy=INSECURE
        )

    assert not session.closed
    assert not owned_sessions


async def test_a_bad_url_opens_no_session(owned_sessions: list[ClientSession]) -> None:
    """Test the functions check their URL before opening a session."""
    with pytest.raises(ValueError, match="url"):
        await discover("http://idp.example.com/x")
    with pytest.raises(ValueError, match="url"):
        await bearer_get_json("http://idp.example.com/x", "at")

    assert not owned_sessions
