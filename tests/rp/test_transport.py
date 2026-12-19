"""Reading responses: the read loop, the cap, timeouts and redirects."""

from collections.abc import AsyncIterator, Awaitable, Callable
import functools
import ssl
import tracemalloc
from typing import Any
import zlib

from aiohttp import ClientSession, TCPConnector
import pytest

from aiooidc.rp import (
    OidcAccessTokenRejectedError,
    OidcDiscoveryError,
    OidcError,
    OidcInvalidGrantError,
    OidcRevocationError,
    OidcTokenError,
    OidcTransientError,
    Policy,
    bearer_get_json,
    discover,
)
from tests.conftest import make_rp
from tests.provider import DISCOVERY_PATH, FakeProvider, Reply, json_reply
from tests.tokens import (
    SUBJECT,
    discovery_document,
    make_id_token,
    padded_json,
)

CAP = 1024


def fast_policy(**kwargs: Any) -> Policy:
    """Return a policy with a small cap and a short timeout, for quick tests.

    The timeout is below the bound Policy accepts, so it is set past the check.
    """
    policy = Policy(max_response_bytes=CAP, **kwargs)
    object.__setattr__(policy, "http_timeout", 0.3)
    return policy


async def test_a_body_in_pieces_is_read_whole(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a 60 KiB body sent in 8 KiB pieces is read whole.

    A single read would return the first piece only.
    """
    document = discovery_document(provider.issuer)
    body = padded_json(document, 60 * 1024)
    provider.reply("GET", DISCOVERY_PATH, Reply(body=body, pieces=8, piece_delay=0.01))

    async with session.get(provider.url(DISCOVERY_PATH)) as response:
        first_read = await response.content.read(len(body) + 1)
    metadata = await discover(provider.url(DISCOVERY_PATH), session=session)

    assert len(first_read) < len(body)
    assert metadata.issuer == provider.issuer


@pytest.mark.parametrize("pieces", [1, 3])
async def test_exactly_the_cap_passes(
    session: ClientSession, provider: FakeProvider, pieces: int
) -> None:
    """Test a body of exactly max_response_bytes is accepted for every shape."""
    policy = fast_policy()
    provider.reply(
        "GET",
        DISCOVERY_PATH,
        Reply(
            body=padded_json(discovery_document(provider.issuer), CAP), pieces=pieces
        ),
    )
    provider.reply(
        "POST",
        "/token",
        Reply(body=padded_json({"access_token": "at", "token_type": "Bearer"}, CAP)),
    )
    provider.reply(
        "GET",
        "/userinfo",
        Reply(body=padded_json({"sub": SUBJECT}, CAP), pieces=pieces),
    )
    client = make_rp(session, provider, policy=policy)

    await client.metadata()
    await client.refresh("rt")
    assert await client.userinfo("at", subject=SUBJECT) is not None


@pytest.mark.parametrize("pieces", [1, 3])
async def test_one_byte_over_the_cap_is_refused(
    session: ClientSession, provider: FakeProvider, pieces: int
) -> None:
    """Test a body one byte over max_response_bytes is refused for every shape."""
    policy = fast_policy()
    document = discovery_document(provider.issuer)
    provider.reply(
        "GET", DISCOVERY_PATH, Reply(body=padded_json(document, CAP + 1), pieces=pieces)
    )

    with pytest.raises(OidcDiscoveryError, match="larger than"):
        await discover(provider.url(DISCOVERY_PATH), session=session, policy=policy)

    provider.reply_json("GET", DISCOVERY_PATH, document)
    provider.reply(
        "POST",
        "/token",
        Reply(
            body=padded_json({"access_token": "at", "token_type": "Bearer"}, CAP + 1)
        ),
    )
    provider.reply(
        "GET",
        "/userinfo",
        Reply(body=padded_json({"sub": SUBJECT}, CAP + 1), pieces=pieces),
    )
    client = make_rp(session, provider, policy=policy)
    with pytest.raises(OidcTokenError, match="more than"):
        await client.refresh("rt")
    with pytest.raises(OidcError, match="more than"):
        await client.userinfo("at", subject=SUBJECT)


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(Reply(delay=5), OidcTransientError, id="slow-headers"),
        pytest.param(
            Reply(body=b"{}", stall_body=True), OidcTransientError, id="stall"
        ),
        # Decided before the body is read.
        pytest.param(
            Reply(status=404, body=b"{}", stall_body=True),
            OidcDiscoveryError,
            id="404-stall",
        ),
        pytest.param(
            Reply(status=503, body=b"{}", stall_body=True),
            OidcTransientError,
            id="503-stall",
        ),
        pytest.param(
            Reply(status=302, body=b"{}", stall_body=True),
            OidcDiscoveryError,
            id="302-stall",
        ),
    ],
)
async def test_json_document_timeouts(
    session: ClientSession,
    provider: FakeProvider,
    reply: Reply,
    error: type[Exception],
) -> None:
    """Test a slow discovery response times out, unless its status decides first."""
    provider.reply("GET", DISCOVERY_PATH, reply)

    with pytest.raises(error) as err:
        await discover(
            provider.url(DISCOVERY_PATH), session=session, policy=fast_policy()
        )

    assert type(err.value) is error


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(Reply(delay=5), id="slow-headers"),
        # The token endpoint always reads the body first, whatever its status.
        pytest.param(Reply(status=400, body=b"{}", stall_body=True), id="400-stall"),
        pytest.param(Reply(status=302, body=b"{}", stall_body=True), id="302-stall"),
        pytest.param(Reply(body=b"{}", pieces=2, piece_delay=5), id="slow-piece"),
    ],
)
async def test_token_endpoint_timeouts(
    session: ClientSession, idp: FakeProvider, reply: Reply
) -> None:
    """Test a token response whose body stalls is transient whatever its status."""
    idp.reply("POST", "/token", reply)
    client = make_rp(session, idp, policy=fast_policy())

    with pytest.raises(OidcTransientError):
        await client.refresh("rt")


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(Reply(delay=5), OidcTransientError, id="slow-headers"),
        # Bearer requests read the body for 401 and 5xx too.
        pytest.param(
            Reply(status=401, body=b"{}", stall_body=True),
            OidcTransientError,
            id="401-stall",
        ),
        pytest.param(
            Reply(status=503, body=b"{}", stall_body=True),
            OidcTransientError,
            id="503-stall",
        ),
        pytest.param(
            Reply(status=302, body=b"{}", stall_body=True), OidcError, id="302-stall"
        ),
        pytest.param(
            Reply(status=401), OidcAccessTokenRejectedError, id="401-no-stall"
        ),
    ],
)
async def test_bearer_timeouts(
    session: ClientSession,
    provider: FakeProvider,
    reply: Reply,
    error: type[Exception],
) -> None:
    """Test a bearer response is decided by status only for a redirect."""
    provider.reply("GET", "/user", reply)

    with pytest.raises(error) as err:
        await bearer_get_json(
            provider.url("/user"), "at", session=session, policy=fast_policy()
        )

    assert type(err.value) is error


async def test_a_connection_dropped_mid_body_is_transient(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a body cut short by a closed connection is a transient error."""
    provider.reply("GET", "/user", Reply(body=b'{"a": 1', cut_body=True))

    with pytest.raises(OidcTransientError, match="Error fetching"):
        await bearer_get_json(
            provider.url("/user"), "at", session=session, policy=fast_policy()
        )


@pytest.fixture
async def one_connection(
    client_tls: ssl.SSLContext,
) -> AsyncIterator[ClientSession]:
    """Return a session with a single connection, so a leak blocks the next call."""
    async with ClientSession(
        connector=TCPConnector(ssl=client_tls, limit=1)
    ) as client_session:
        yield client_session


async def test_the_connection_is_released_on_every_path(
    one_connection: ClientSession, provider: FakeProvider
) -> None:
    """Test every error path releases its connection.

    With one connection in the pool, a response that is not released makes
    the next request wait for a connection until it times out.
    """
    policy = fast_policy()
    session = one_connection
    provider.serve_openid(revocation_endpoint=provider.url("/revoke"))
    client = make_rp(session, provider, policy=policy)
    await client.metadata()
    calls: list[tuple[str, str, Reply, Callable[[], Awaitable[object]]]] = [
        ("POST", "/token", reply, lambda: client.refresh("rt"))
        for reply in (
            Reply(status=302),
            Reply(status=400, body=b"{}"),
            Reply(status=503),
            Reply(body=b"x" * (CAP + 1)),
            Reply(body=b"<html>"),
            Reply(body=b"{}", stall_body=True),
        )
    ]
    calls += [
        ("GET", "/userinfo", reply, lambda: client.userinfo("at", subject="other"))
        for reply in (
            Reply(status=302),
            Reply(status=401),
            Reply(status=404),
            Reply(body=b"x" * (CAP + 1)),
            json_reply({"sub": SUBJECT}),
        )
    ]
    calls += [
        ("POST", "/revoke", reply, lambda: client.revoke("rt"))
        for reply in (Reply(status=400), Reply(status=503), Reply(body=b"ignored"))
    ]
    calls += [
        (
            "GET",
            DISCOVERY_PATH,
            reply,
            lambda: discover(
                provider.url(DISCOVERY_PATH), session=session, policy=policy
            ),
        )
        for reply in (
            Reply(status=302),
            Reply(status=404, body=b"x" * 10),
            Reply(body=b"x" * (CAP + 1)),
        )
    ]

    unexpected = []
    for method, path, reply, call in calls:
        provider.reply(method, path, reply)
        try:
            await call()
        except OidcTransientError:
            # Only a 5xx or a stalled body is transient; a leak would be too.
            if reply.status < 500 and not reply.stall_body:
                unexpected.append((path, reply))
        except OidcError:
            pass

    assert not unexpected

    provider.serve_discovery()
    assert await discover(provider.url(DISCOVERY_PATH), session=session, policy=policy)


@pytest.fixture
async def raising_session(
    client_tls: ssl.SSLContext,
) -> AsyncIterator[ClientSession]:
    """Return a session whose application asked aiohttp to raise for statuses."""
    async with ClientSession(
        connector=TCPConnector(ssl=client_tls), raise_for_status=True
    ) as client_session:
        yield client_session


async def test_raise_for_status_session_does_not_change_the_classification(
    raising_session: ClientSession, provider: FakeProvider
) -> None:
    """Test each request shape classifies the status on a raising session."""
    session = raising_session
    provider.serve_openid(revocation_endpoint=provider.url("/revoke"))
    provider.reply_json("POST", "/token", {"error": "invalid_grant"}, status=400)
    provider.reply("GET", "/userinfo", Reply(status=401))
    provider.reply("POST", "/revoke", Reply(status=400))
    provider.reply("GET", "/missing", Reply(status=404))
    client = make_rp(session, provider)

    with pytest.raises(OidcInvalidGrantError):
        await client.refresh("rt")
    with pytest.raises(OidcAccessTokenRejectedError):
        await client.userinfo("at", subject=SUBJECT)
    with pytest.raises(OidcRevocationError) as err:
        await client.revoke("rt")
    assert err.value.status == 400
    with pytest.raises(OidcDiscoveryError, match="404"):
        await discover(provider.url("/missing"), session=session)


BOMB_INFLATED = 64 * 1024 * 1024
# The whole call may use this much; inflating the bomb in one go needs 64 MiB.
BOMB_MEMORY_LIMIT = 8 * 1024 * 1024


@functools.cache
def _gzip_bomb() -> bytes:
    """Return a small gzip body that inflates to 64 MiB of spaces."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    piece = b" " * (1024 * 1024)
    body = b"".join(compressor.compress(piece) for _ in range(64))
    return body + compressor.flush()


async def _peak_memory(call: Callable[[], Awaitable[object]]) -> tuple[int, Exception]:
    """Return the peak traced memory of a call that must raise, and its error."""
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        try:
            await call()
        except Exception as err:  # noqa: BLE001  # the caller checks the class
            error = err
        else:
            pytest.fail("the call did not raise")
        return tracemalloc.get_traced_memory()[1], error
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("shape", ["discovery", "key set", "token", "bearer"])
async def test_a_compressed_bomb_costs_no_more_than_the_cap(
    session: ClientSession, provider: FakeProvider, shape: str
) -> None:
    """Test a gzip body that inflates far past the cap is refused cheaply.

    aiohttp before 3.14.0 inflates a whole received chunk before the read loop
    can stop, which costs most of the inflated size.
    """
    bomb = Reply(body=_gzip_bomb(), headers={"Content-Encoding": "gzip"})
    assert len(bomb.body) < 256 * 1024
    provider.serve_openid()
    client = make_rp(session, provider)
    calls: dict[str, tuple[str, str, Callable[[], Awaitable[object]], type]] = {
        "discovery": (
            "GET",
            DISCOVERY_PATH,
            lambda: discover(provider.url(DISCOVERY_PATH), session=session),
            OidcDiscoveryError,
        ),
        "key set": (
            "GET",
            "/jwks",
            lambda: client.verify_id_token(
                make_id_token(provider.issuer),
                nonce=None,
                access_token=None,
                expected_subject=None,
            ),
            OidcDiscoveryError,
        ),
        "token": ("POST", "/token", lambda: client.refresh("rt"), OidcTokenError),
        "bearer": (
            "GET",
            "/user",
            lambda: bearer_get_json(provider.url("/user"), "at", session=session),
            OidcError,
        ),
    }
    method, path, call, error = calls[shape]
    if shape == "key set":
        await client.metadata()
    provider.reply(method, path, bomb)

    peak, raised = await _peak_memory(call)

    assert type(raised) is error
    assert "than" in str(raised)
    assert peak < BOMB_MEMORY_LIMIT, f"peak {peak / 2**20:.1f} MiB"
