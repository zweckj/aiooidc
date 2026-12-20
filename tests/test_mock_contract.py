"""The small part of aiohttp's session and response API the library uses.

Applications often test with a mock session that records (method, url, data,
headers) and answers with a canned response. This stand-in implements only
what the library may use and fails on anything else, so a change that would
break such mocks fails here first.
"""

from collections.abc import Mapping
import json
from types import TracebackType
from typing import Any, Self, cast
from unittest import mock

from aiohttp import ClientConnectionError, ClientSession, StreamReader
import pytest

from aiooidc.rp import (
    ClientAuthMethod,
    OAuth2Client,
    OidcTransientError,
    RelyingParty,
    bearer_get_json,
    discover,
)
from tests.tokens import (
    CLIENT_ID,
    NONCE,
    SUBJECT,
    discovery_document,
    jwk,
    make_id_token,
)

ISSUER = "https://idp.example.com"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
ALLOWED_HEADER_NAMES = {"Authorization", "Accept", "X-Api-Version"}


def mock_stream(data: bytes) -> StreamReader:
    """Return a stream holding the whole body."""
    stream = StreamReader(mock.Mock(_reading_paused=False), limit=2**16)
    stream.feed_data(data)
    stream.feed_eof()
    return stream


class StandInResponse:
    """A response that offers .status, .headers and .content, and nothing else."""

    __slots__ = ("_body", "_closing", "headers", "released", "status")

    def __init__(self, status: int, body: bytes, *, closing: bool = False) -> None:
        """Initialize the response."""
        self.status = status
        self.headers: Mapping[str, str] = {}
        self._body = body
        self._closing = closing
        self.released = False

    @property
    def content(self) -> StreamReader:
        """Return a new stream with the whole body on every access, as mocks do."""
        if self._closing:
            raise ClientConnectionError("Connection closed")
        return mock_stream(self._body)


class StandInRequest:
    """What session.get and session.post return: used with async with only."""

    def __init__(self, response: StandInResponse) -> None:
        """Initialize the request."""
        self._response = response

    async def __aenter__(self) -> StandInResponse:
        """Return the response."""
        return self._response

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Release the response, as a real response does."""
        self._response.released = True

    def __await__(self) -> Any:
        """Refuse a bare await: the response would never be released."""
        raise AssertionError("use async with")


class StandInSession:
    """A session with only get and post, checking every argument."""

    def __init__(self) -> None:
        """Initialize the session."""
        self.responses: dict[tuple[str, str], StandInResponse] = {}
        self.mock_calls: list[tuple[str, str, Any, Any]] = []

    def respond(
        self, method: str, url: str, body: Any = b"", *, status: int = 200, **kw: Any
    ) -> StandInResponse:
        """Register a canned response."""
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        response = StandInResponse(status, raw, **kw)
        self.responses[method, url] = response
        return response

    def _request(  # noqa: PLR0917  # mirrors the recorded call
        self,
        method: str,
        url: Any,
        data: Any,
        headers: Any,
        allow_redirects: Any,
        raise_for_status: Any,
    ) -> StandInRequest:
        """Check the arguments, record the call and return the canned response."""
        assert type(url) is str, url
        assert allow_redirects is False
        # Per request, so the application's session setting cannot apply.
        assert raise_for_status is False
        if data is not None:
            # Mocks often compare the form with == and <=.
            assert type(data) is dict, type(data)
            assert all(
                type(key) is str and type(value) is str for key, value in data.items()
            )
        if headers is not None:
            assert isinstance(headers, Mapping)
            assert set(headers) <= ALLOWED_HEADER_NAMES, headers
        self.mock_calls.append((method, url, data, headers))
        return StandInRequest(self.responses[method, url])

    def get(
        self,
        url: str,
        *,
        allow_redirects: bool,
        raise_for_status: bool,
        headers: Any = None,
    ) -> StandInRequest:
        """Answer a GET request."""
        return self._request(
            "GET", url, None, headers, allow_redirects, raise_for_status
        )

    def post(
        self,
        url: str,
        *,
        data: Any,
        allow_redirects: bool,
        raise_for_status: bool,
        headers: Any = None,
    ) -> StandInRequest:
        """Answer a POST request."""
        assert data is not None
        return self._request(
            "POST", url, data, headers, allow_redirects, raise_for_status
        )

    def __enter__(self) -> Self:
        """Refuse use as a context manager: the session is the application's."""
        raise AssertionError("the library must not manage the session")

    def __exit__(self, *args: object) -> None:
        """Never reached."""


@pytest.fixture
def stand_in() -> StandInSession:
    """Return a stand-in session serving a full provider."""
    session = StandInSession()
    session.respond(
        "GET",
        DISCOVERY_URL,
        discovery_document(ISSUER, revocation_endpoint=f"{ISSUER}/revoke"),
    )
    session.respond("GET", f"{ISSUER}/jwks", {"keys": [jwk()]})
    session.respond(
        "POST",
        f"{ISSUER}/token",
        {"access_token": "at", "token_type": "Bearer", "id_token": "id"},
    )
    session.respond("GET", f"{ISSUER}/userinfo", {"sub": SUBJECT})
    session.respond("POST", f"{ISSUER}/revoke")
    session.respond("GET", "https://api.example.com/user", {"id": 1})
    return session


def _session(stand_in: StandInSession) -> ClientSession:
    """Return the stand-in typed as the session the library expects."""
    return cast("ClientSession", stand_in)


async def test_stand_in_streams_are_new_on_every_access() -> None:
    """Test the stand-in reproduces what makes a per-read .content loop fail."""
    response = StandInResponse(200, b"body")

    assert response.content is not response.content
    with pytest.raises(AttributeError):
        response.json  # noqa: B018  # ty: ignore[missing-attribute]  # the attribute access is the test


async def test_every_operation_keeps_the_mock_contract(
    stand_in: StandInSession,
) -> None:
    """Test every public operation through the stand-in."""
    session = _session(stand_in)
    client = RelyingParty(
        session=session, issuer=ISSUER, client_id=CLIENT_ID, client_secret="s3cret"
    )

    await client.metadata()
    await client.authorization_url(
        redirect_uri="https://app.example.com/cb",
        state="s",
        nonce="n",
        code_verifier="v" * 43,
    )
    await client.verify_authorization_response_issuer(ISSUER)
    tokens = await client.exchange_code(
        code="code", redirect_uri="https://app.example.com/cb", code_verifier="v" * 43
    )
    await client.refresh("rt")
    claims = await client.verify_id_token(
        make_id_token(ISSUER), nonce=NONCE, access_token=None
    )
    assert await client.userinfo(tokens.access_token, subject=claims["sub"])
    assert await client.revoke("rt") is True
    await discover(DISCOVERY_URL, session=session)
    assert await bearer_get_json(
        "https://api.example.com/user",
        "at",
        session=session,
        headers={"X-Api-Version": "1"},
    ) == {"id": 1}
    oauth2 = OAuth2Client(
        session=session,
        authorization_endpoint=f"{ISSUER}/authorize",
        token_endpoint=f"{ISSUER}/token",
        client_id=CLIENT_ID,
        client_secret="s3cret",
        token_endpoint_auth_method=ClientAuthMethod.CLIENT_SECRET_POST,
    )
    await oauth2.exchange_code(
        code="code", redirect_uri="https://app.example.com/cb", code_verifier="v" * 43
    )

    assert all(response.released for response in stand_in.responses.values())
    token_calls = [call for call in stand_in.mock_calls if call[1].endswith("/token")]
    assert token_calls[0][2] == {
        "grant_type": "authorization_code",
        "code": "code",
        "redirect_uri": "https://app.example.com/cb",
        "code_verifier": "v" * 43,
    }
    assert token_calls[0][3]["Accept"] == "application/json"
    assert token_calls[0][3]["Authorization"].startswith("Basic ")
    assert {"client_id": CLIENT_ID, "client_secret": "s3cret"}.items() <= token_calls[
        -1
    ][2].items()
    bearer = next(call for call in stand_in.mock_calls if call[1].endswith("/user"))
    assert bearer[3] == {
        "X-Api-Version": "1",
        "Accept": "application/json",
        "Authorization": "Bearer at",
    }
    revoke = next(call for call in stand_in.mock_calls if call[1].endswith("/revoke"))
    assert revoke[2] == {"token": "rt", "token_type_hint": "refresh_token"}


async def test_a_closing_response_is_transient(stand_in: StandInSession) -> None:
    """Test .content raising for a closing mock response is a transient error."""
    stand_in.respond("GET", DISCOVERY_URL, discovery_document(ISSUER), closing=True)
    client = RelyingParty(
        session=_session(stand_in), issuer=ISSUER, client_id=CLIENT_ID
    )

    with pytest.raises(OidcTransientError):
        await client.metadata()


async def test_a_large_body_is_read_through_one_stream(
    stand_in: StandInSession,
) -> None:
    """Test a body above the stream's buffer limit is read whole."""
    document = discovery_document(ISSUER) | {"pad": "x" * 200_000}
    stand_in.respond("GET", DISCOVERY_URL, document)
    client = RelyingParty(
        session=_session(stand_in), issuer=ISSUER, client_id=CLIENT_ID
    )

    assert (await client.metadata()).issuer == ISSUER
