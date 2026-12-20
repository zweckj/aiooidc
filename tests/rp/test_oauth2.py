"""The plain OAuth 2.0 client."""

from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlsplit

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
    ClientAuthMethod,
    OAuth2Client,
    OidcConfigurationError,
    OidcError,
    OidcInvalidGrantError,
    OidcTokenError,
    OidcTransientError,
    Policy,
)
from tests.provider import FakeProvider, Reply
from tests.tokens import CLIENT_ID

CODE_VERIFIER = "v" * 43
BASIC = ClientAuthMethod.CLIENT_SECRET_BASIC
POST = ClientAuthMethod.CLIENT_SECRET_POST
REDIRECT_URI = "https://app.example.com/cb"


def _oauth2_client(
    session: ClientSession, provider: FakeProvider | None = None, **kwargs: Any
) -> OAuth2Client:
    """Return an OAuth2 client with test endpoints."""
    base = provider.base_url if provider else "https://idp.example.com"
    arguments: dict[str, Any] = {
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "client_id": CLIENT_ID,
        "client_secret": "secret",
    } | kwargs
    return OAuth2Client(session=session, **arguments)


async def test_oauth2_authorize_url(session: ClientSession) -> None:
    """Test the OAuth2 client builds a PKCE authorization URL."""
    client = _oauth2_client(
        session,
        authorization_endpoint="https://idp.example.com/authorize?prompt=login",
        scopes=("read:user", "user:email"),
    )

    url = client.authorization_url(
        redirect_uri="https://app.example.com/auth/callback",
        state="state",
        code_verifier=CODE_VERIFIER,
    )
    query = parse_qs(urlsplit(url).query)

    assert query["prompt"] == ["login"]
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [CLIENT_ID]
    assert query["scope"] == ["read:user user:email"]
    assert query["code_challenge_method"] == ["S256"]


@pytest.mark.parametrize(
    ("client_secret", "token_endpoint_auth_method", "expected_body", "has_auth"),
    [
        pytest.param("secret", BASIC, {}, True, id="basic"),
        pytest.param(
            "secret",
            POST,
            {"client_id": CLIENT_ID, "client_secret": "secret"},
            False,
            id="post",
        ),
        pytest.param(None, BASIC, {"client_id": CLIENT_ID}, False, id="public"),
    ],
)
async def test_oauth2_exchange_auth_methods(
    session: ClientSession,
    provider: FakeProvider,
    *,
    client_secret: str | None,
    token_endpoint_auth_method: ClientAuthMethod,
    expected_body: dict[str, str],
    has_auth: bool,
) -> None:
    """Test supported token endpoint client authentication methods."""
    provider.reply_json(
        "POST", "/token", {"access_token": "at", "token_type": "Bearer"}
    )
    client = _oauth2_client(
        session,
        provider,
        client_secret=client_secret,
        token_endpoint_auth_method=token_endpoint_auth_method,
    )

    tokens = await client.exchange_code(
        code="code", redirect_uri=REDIRECT_URI, code_verifier=CODE_VERIFIER
    )

    assert tokens.access_token == "at"
    request = provider.requests_to("/token")[-1]
    assert expected_body.items() <= request.form.items()
    assert ("Authorization" in request.headers) is has_auth
    assert request.headers["Accept"] == "application/json"


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        pytest.param(
            200, {"error": "bad_verification_code"}, OidcTokenError, id="ok-error"
        ),
        pytest.param(
            400, {"error": "invalid_grant"}, OidcInvalidGrantError, id="invalid-grant"
        ),
        pytest.param(
            400, {"error": "invalid_client"}, OidcTokenError, id="invalid-client"
        ),
        pytest.param(401, {}, OidcTokenError, id="rejected-without-code"),
        pytest.param(
            200, {"access_token": "at", "token_type": "mac"}, OidcTokenError, id="mac"
        ),
        pytest.param(503, {}, OidcTransientError, id="transient"),
    ],
)
async def test_oauth2_exchange_errors(
    session: ClientSession,
    provider: FakeProvider,
    status: int,
    body: dict[str, str],
    error: type[OidcError],
) -> None:
    """Test token endpoint failures are mapped to OIDC errors."""
    provider.reply_json("POST", "/token", body, status=status)
    client = _oauth2_client(session, provider)

    with pytest.raises(error) as err:
        await client.exchange_code(
            code="code", redirect_uri=REDIRECT_URI, code_verifier=CODE_VERIFIER
        )

    # Only a rejected grant may end sessions, so the subclass must not leak.
    assert type(err.value) is error


async def test_oauth2_exchange_refuses_redirects(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test token endpoint redirects are refused."""
    provider.reply(
        "POST",
        "/token",
        Reply(status=307, headers={"Location": "https://evil.example.com"}),
    )
    client = _oauth2_client(session, provider)

    with pytest.raises(OidcTokenError, match="redirects elsewhere"):
        await client.exchange_code(
            code="code", redirect_uri=REDIRECT_URI, code_verifier=CODE_VERIFIER
        )


@pytest.mark.parametrize("url_field", ["authorization_endpoint", "token_endpoint"])
def test_oauth2_rejects_insecure_urls(session: ClientSession, url_field: str) -> None:
    """Test OAuth2 endpoint URLs have to be HTTPS."""
    arguments: dict[str, Any] = {url_field: "http://api.example.com/plain"}
    with pytest.raises(OidcConfigurationError, match=url_field):
        _oauth2_client(session, **arguments)


def test_oauth2_allows_insecure_transport(session: ClientSession) -> None:
    """Test an administrator can allow plain HTTP endpoints."""
    client = _oauth2_client(
        session,
        authorization_endpoint="http://idp.example.com/authorize",
        token_endpoint="http://idp.example.com/token",
        policy=Policy(allow_insecure_transport=True),
    )

    assert client.authorization_endpoint == "http://idp.example.com/authorize"
    assert client.token_endpoint == "http://idp.example.com/token"


@pytest.mark.parametrize(
    "method", ["private_key_jwt", "client_secret_jwt", "none", "", None]
)
def test_oauth2_refuses_an_unknown_auth_method(
    session: ClientSession, method: Any
) -> None:
    """Test an unknown authentication method is refused at construction."""
    with pytest.raises(OidcConfigurationError, match="token_endpoint_auth_method"):
        _oauth2_client(session, token_endpoint_auth_method=method)


def test_oauth2_attributes(session: ClientSession) -> None:
    """Test the read-only attributes keep what was given."""
    client = _oauth2_client(session, scopes=["read"], token_endpoint_auth_method=POST)

    assert client.authorization_endpoint == "https://idp.example.com/authorize"
    assert client.token_endpoint == "https://idp.example.com/token"
    assert client.client_id == CLIENT_ID
    assert client.scopes == ("read",)
    assert client.token_endpoint_auth_method is POST
    assert client.policy == Policy()
    assert "secret" not in repr(client)


def test_oauth2_authorization_url_order(session: ClientSession) -> None:
    """Test the parameter order, and no scope without scopes."""
    client = _oauth2_client(session)

    url = client.authorization_url(
        redirect_uri=REDIRECT_URI, state="s", code_verifier=CODE_VERIFIER
    )

    assert [name for name, _ in parse_qsl(urlsplit(url).query)] == [
        "response_type",
        "client_id",
        "redirect_uri",
        "state",
        "code_challenge",
        "code_challenge_method",
    ]
    with_scope = _oauth2_client(session, scopes=("a", "b")).authorization_url(
        redirect_uri=REDIRECT_URI, state="s", code_verifier=CODE_VERIFIER
    )
    assert parse_qsl(urlsplit(with_scope).query)[-1] == ("scope", "a b")


def test_oauth2_authorization_url_extra_params(session: ClientSession) -> None:
    """Test extra parameters come last and cannot replace ours."""
    client = _oauth2_client(session, scopes=("a",))

    url = client.authorization_url(
        redirect_uri=REDIRECT_URI,
        state="s",
        code_verifier=CODE_VERIFIER,
        extra_params={"prompt": "consent"},
    )

    assert parse_qsl(urlsplit(url).query)[-1] == ("prompt", "consent")
    for name in ("scope", "response_mode", "request_uri"):
        with pytest.raises(OidcConfigurationError, match=f"must not set {name}"):
            client.authorization_url(
                redirect_uri=REDIRECT_URI,
                state="s",
                code_verifier=CODE_VERIFIER,
                extra_params={name: "x"},
            )


@pytest.mark.parametrize(
    "scopes", ["read write", ("read write",), ("",)], ids=["string", "space", "empty"]
)
def test_oauth2_scopes_are_scope_tokens(session: ClientSession, scopes: Any) -> None:
    """Test a bare string or a scope with a space is refused, not split."""
    with pytest.raises(OidcConfigurationError, match="scopes"):
        _oauth2_client(session, scopes=scopes)


def test_oauth2_authorization_url_refuses_a_bad_verifier(
    session: ClientSession,
) -> None:
    """Test a verifier outside 43 to 128 characters is a configuration error."""
    with pytest.raises(OidcConfigurationError, match="43"):
        _oauth2_client(session).authorization_url(
            redirect_uri=REDIRECT_URI, state="s", code_verifier="v" * 129
        )


async def test_oauth2_exchange_sends_the_grant(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the exchange posts the grant with basic authentication."""
    provider.reply_json(
        "POST", "/token", {"access_token": "at", "token_type": "bearer"}
    )
    client = _oauth2_client(session, provider)

    await client.exchange_code(
        code="the-code", redirect_uri=REDIRECT_URI, code_verifier=CODE_VERIFIER
    )

    assert provider.requests_to("/token")[-1].form == {
        "grant_type": "authorization_code",
        "code": "the-code",
        "redirect_uri": REDIRECT_URI,
        "code_verifier": CODE_VERIFIER,
    }


@pytest.mark.parametrize(
    "verifier",
    ["v" * 42, "v" * 129, "v" * 42 + "+", "v" * 42 + "%"],
    ids=["short", "long", "plus", "percent"],
)
async def test_oauth2_exchange_refuses_a_bad_verifier_before_any_request(
    session: ClientSession, provider: FakeProvider, verifier: str
) -> None:
    """Test a bad verifier is a ValueError and nothing is sent."""
    client = _oauth2_client(session, provider)

    with pytest.raises(ValueError, match="43"):
        await client.exchange_code(
            code="code", redirect_uri=REDIRECT_URI, code_verifier=verifier
        )

    assert not provider.requests
