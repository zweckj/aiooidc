"""The token endpoint through the relying party."""

import base64
from urllib.parse import quote_plus

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
    ClientAuthMethod,
    OidcInvalidGrantError,
    OidcTokenError,
    OidcTokenResponse,
    OidcTransientError,
    Policy,
    RelyingParty,
    TokenResponse,
)
from tests.conftest import make_rp
from tests.provider import FakeProvider, Reply
from tests.tokens import CLIENT_ID

REDIRECT_URI = "https://app.example.com/auth/login_callback"
BEARER = {"access_token": "at", "token_type": "Bearer"}


async def test_token_response_must_be_a_bearer_token(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a token the provider does not call a bearer is refused."""
    idp.reply_json("POST", "/token", {"access_token": "at", "token_type": "mac"})

    with pytest.raises(OidcTokenError, match="token_type") as err:
        await rp.refresh("refresh")

    assert type(err.value) is OidcTokenError


@pytest.mark.parametrize("field", ["id_token", "refresh_token"])
async def test_token_response_rejects_non_string_tokens(
    rp: RelyingParty, idp: FakeProvider, field: str
) -> None:
    """Test every token in a successful response has the required type."""
    idp.reply_json("POST", "/token", BEARER | {field: ["token"]})

    with pytest.raises(OidcTokenError, match=field):
        await rp.refresh("refresh")


async def test_token_endpoint_does_not_follow_redirects(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test the client secret is not replayed to a redirect target."""
    idp.reply("POST", "/token", Reply(status=307, headers={"Location": "/elsewhere"}))

    with pytest.raises(OidcTokenError, match="redirects elsewhere") as err:
        await rp.refresh("refresh")

    assert err.value.status == 307
    assert not idp.requests_to("/elsewhere")


@pytest.mark.parametrize(
    ("body", "error"),
    [
        pytest.param({"error": "invalid_grant"}, OidcInvalidGrantError, id="grant"),
        # A proxy's refusal without an OAuth error says nothing about the grant.
        pytest.param({}, OidcTokenError, id="no-error-code"),
        # An expired client secret must not sign everybody out.
        pytest.param({"error": "invalid_client"}, OidcTokenError, id="client"),
    ],
)
async def test_token_request_reports_a_rejected_grant(
    rp: RelyingParty,
    idp: FakeProvider,
    body: dict[str, str],
    error: type[OidcTokenError],
) -> None:
    """Test only a rejected grant is reported as the end of the session."""
    idp.reply_json("POST", "/token", body, status=400)

    with pytest.raises(error) as err:
        await rp.refresh("dead-token")

    assert type(err.value) is error
    assert err.value.status == 400
    assert err.value.error == body.get("error")


async def test_token_request_refuses_an_oversized_response(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a token response far larger than any real one is refused."""
    idp.reply("POST", "/token", Reply(body=b" " * (rp.policy.max_response_bytes + 1)))

    with pytest.raises(OidcTokenError, match="more than"):
        await rp.exchange_code(
            code="code", redirect_uri=REDIRECT_URI, code_verifier="v" * 43
        )


async def test_token_request_reports_invalid_json(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a response that is not JSON is reported as a token error."""
    idp.reply("POST", "/token", Reply(body=b"<html>"))

    with pytest.raises(OidcTokenError, match="invalid JSON") as err:
        await rp.refresh("some-token")

    assert type(err.value) is OidcTokenError


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(Reply(status=503, body=b"{}"), id="server-error"),
        pytest.param(Reply(status=429, body=b"{}"), id="rate-limited"),
        pytest.param(Reply(drop=True), id="unreachable"),
    ],
)
async def test_token_request_reports_transient_error(
    rp: RelyingParty, idp: FakeProvider, reply: Reply
) -> None:
    """Test a failure the identity provider may recover from is retryable."""
    idp.reply("POST", "/token", reply)

    with pytest.raises(OidcTransientError):
        await rp.refresh("some-token")


async def test_token_request_uses_basic_auth(
    session: ClientSession, idp: FakeProvider
) -> None:
    """Test the client secret is sent in the authorization header by default."""
    idp.reply_json("POST", "/token", BEARER)
    client = make_rp(session, idp, client_secret="s3cret")

    await client.refresh("refresh")

    request = idp.requests_to("/token")[-1]
    assert request.headers["Authorization"].startswith("Basic ")
    assert "client_secret" not in request.form


async def test_token_request_uses_post_auth_when_advertised(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the client secret goes in the body when basic auth is unsupported."""
    provider.serve_discovery(
        token_endpoint_auth_methods_supported=["client_secret_post"]
    )
    provider.reply_json("POST", "/token", BEARER)
    client = make_rp(session, provider, client_secret="s3cret")

    await client.refresh("refresh")

    assert provider.requests_to("/token")[-1].form["client_secret"] == "s3cret"


async def test_token_request_rejects_unsupported_client_auth(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a secret is not sent with an explicitly unsupported auth method."""
    provider.serve_discovery(token_endpoint_auth_methods_supported=["private_key_jwt"])
    provider.reply_json("POST", "/token", BEARER)
    client = make_rp(session, provider, client_secret="s3cret")

    with pytest.raises(OidcTokenError, match="authentication method") as err:
        await client.refresh("refresh")

    assert type(err.value) is OidcTokenError
    assert err.value.status is None
    assert not any(request.method == "POST" for request in provider.requests)


async def test_exchange_code_sends_the_grant(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test the code exchange posts the grant, the verifier and asks for JSON."""
    idp.reply_json(
        "POST",
        "/token",
        BEARER | {"id_token": "id", "refresh_token": "rt", "expires_in": 3600},
    )

    tokens = await rp.exchange_code(
        code="the-code", redirect_uri=REDIRECT_URI, code_verifier="v" * 43
    )

    assert tokens == OidcTokenResponse(
        access_token="at", id_token="id", refresh_token="rt", expires_in=3600
    )
    request = idp.requests_to("/token")[-1]
    assert request.form == {
        "grant_type": "authorization_code",
        "code": "the-code",
        "redirect_uri": REDIRECT_URI,
        "code_verifier": "v" * 43,
        "client_id": CLIENT_ID,
    }
    assert request.headers["Accept"] == "application/json"
    assert "Authorization" not in request.headers


async def test_refresh_sends_the_refresh_token(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a refresh posts the refresh token grant."""
    idp.reply_json("POST", "/token", BEARER | {"id_token": None})

    tokens = await rp.refresh("the-refresh-token")

    assert tokens == TokenResponse(access_token="at")
    assert idp.requests_to("/token")[-1].form == {
        "grant_type": "refresh_token",
        "refresh_token": "the-refresh-token",
        "client_id": CLIENT_ID,
    }


@pytest.mark.parametrize(
    ("client_id", "client_secret"),
    [
        ("client:id", "se:cret"),
        ("client%id", "se%cret"),
        ("client+id", "se+cret"),
        ("client id", "se cret"),
        ("cliënt-ïd", "sécret-ß"),
    ],
)
async def test_basic_auth_form_encodes_the_credentials(
    session: ClientSession, idp: FakeProvider, client_id: str, client_secret: str
) -> None:
    """Test the credentials are form encoded before base64 (RFC 6749 2.3.1)."""
    idp.reply_json("POST", "/token", BEARER)
    client = RelyingParty(
        session=session,
        issuer=idp.issuer,
        client_id=client_id,
        client_secret=client_secret,
    )

    await client.refresh("refresh")

    header = idp.requests_to("/token")[-1].headers["Authorization"]
    decoded = base64.b64decode(header.removeprefix("Basic ")).decode()
    assert decoded == (
        f"{quote_plus(client_id, safe='')}:{quote_plus(client_secret, safe='')}"
    )


@pytest.mark.parametrize(
    ("advertised", "expect_header", "expect_form"),
    [
        pytest.param(
            ["client_secret_basic"], True, {}, id="basic-advertised-empty-secret"
        ),
        pytest.param(
            ["client_secret_post"],
            False,
            {"client_id": CLIENT_ID},
            id="post-advertised-empty-secret",
        ),
    ],
)
async def test_empty_secret(
    session: ClientSession,
    provider: FakeProvider,
    advertised: list[str],
    *,
    expect_header: bool,
    expect_form: dict[str, str],
) -> None:
    """Test an empty secret is a secret for basic and sends client_id only for post."""
    provider.serve_discovery(token_endpoint_auth_methods_supported=advertised)
    provider.reply_json("POST", "/token", BEARER)
    client = make_rp(session, provider, client_secret="")

    await client.refresh("refresh")

    request = provider.requests_to("/token")[-1]
    if expect_header:
        assert request.headers["Authorization"] == (
            f"Basic {base64.b64encode(f'{CLIENT_ID}:'.encode()).decode()}"
        )
        assert "client_id" not in request.form
    else:
        assert "Authorization" not in request.headers
        assert expect_form.items() <= request.form.items()
        assert "client_secret" not in request.form


async def test_public_client_falls_back_to_post(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a client without a secret posts its id when basic is not advertised."""
    provider.serve_discovery(token_endpoint_auth_methods_supported=["private_key_jwt"])
    provider.reply_json("POST", "/token", BEARER)

    await make_rp(session, provider).refresh("refresh")

    assert provider.requests_to("/token")[-1].form["client_id"] == CLIENT_ID


async def test_token_error_carries_the_description(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test the error and its description are exposed for logs."""
    idp.reply_json(
        "POST",
        "/token",
        {"error": "invalid_client", "error_description": "Secret expired"},
        status=401,
    )

    with pytest.raises(OidcTokenError) as err:
        await rp.refresh("refresh")

    assert (err.value.status, err.value.error, err.value.error_description) == (
        401,
        "invalid_client",
        "Secret expired",
    )


async def test_insecure_token_endpoint(
    session: ClientSession, http_provider: FakeProvider
) -> None:
    """Test the token endpoint over plain HTTP when the policy allows it."""
    http_provider.serve_openid()
    http_provider.reply_json("POST", "/token", BEARER)
    client = make_rp(
        session, http_provider, policy=Policy(allow_insecure_transport=True)
    )

    tokens = await client.refresh("refresh")

    assert tokens.access_token == "at"


@pytest.mark.parametrize(
    "body",
    [BEARER, BEARER | {"id_token": None}, BEARER | {"refresh_token": "rt"}],
    ids=["absent", "null", "refresh-token-only"],
)
async def test_exchange_code_requires_an_id_token(
    rp: RelyingParty, idp: FakeProvider, body: dict[str, str | None]
) -> None:
    """Test a code exchange without an ID token is refused (OIDC Core 3.1.3.3)."""
    idp.reply_json("POST", "/token", body | {"access_token": "the-secret-token"})

    with pytest.raises(OidcTokenError, match="id_token") as err:
        await rp.exchange_code(
            code="code", redirect_uri=REDIRECT_URI, code_verifier="v" * 43
        )

    assert type(err.value) is OidcTokenError
    assert err.value.status == 200
    assert "the-secret-token" not in str(err.value)
    assert "rt" not in str(err.value).split()


async def test_refresh_allows_no_id_token(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test a refresh response may leave the ID token out."""
    idp.reply_json("POST", "/token", BEARER | {"refresh_token": "rt"})

    tokens = await rp.refresh("refresh")

    assert tokens == TokenResponse(access_token="at", refresh_token="rt")


@pytest.mark.parametrize(
    "verifier",
    ["v" * 42, "v" * 129, "v" * 42 + "=", "v" * 42 + "/", "v" * 43 + "\n"],
    ids=["short", "long", "equals", "slash", "newline"],
)
async def test_exchange_code_refuses_a_bad_verifier_before_any_request(
    session: ClientSession, provider: FakeProvider, verifier: str
) -> None:
    """Test a bad verifier is a ValueError before even the metadata is fetched."""
    client = make_rp(session, provider)

    with pytest.raises(ValueError, match="43"):
        await client.exchange_code(
            code="code", redirect_uri=REDIRECT_URI, code_verifier=verifier
        )

    assert not provider.requests


@pytest.mark.parametrize(
    ("method", "advertised", "basic"),
    [
        pytest.param(
            ClientAuthMethod.CLIENT_SECRET_POST,
            ["client_secret_basic", "client_secret_post"],
            False,
            id="post-where-both-advertised",
        ),
        pytest.param(
            ClientAuthMethod.CLIENT_SECRET_BASIC,
            ["client_secret_post"],
            True,
            id="basic-where-only-post-advertised",
        ),
        pytest.param(
            ClientAuthMethod.CLIENT_SECRET_POST,
            ["private_key_jwt"],
            False,
            id="post-where-neither-advertised",
        ),
    ],
)
async def test_configured_auth_method_is_used_as_is(
    session: ClientSession,
    provider: FakeProvider,
    method: ClientAuthMethod,
    advertised: list[str],
    *,
    basic: bool,
) -> None:
    """Test a configured method is used whatever the provider advertises."""
    provider.serve_discovery(token_endpoint_auth_methods_supported=advertised)
    provider.reply_json("POST", "/token", BEARER)
    client = make_rp(
        session, provider, client_secret="s3cret", token_endpoint_auth_method=method
    )

    await client.refresh("refresh")

    request = provider.requests_to("/token")[-1]
    assert ("Authorization" in request.headers) is basic
    assert ("client_secret" in request.form) is not basic
