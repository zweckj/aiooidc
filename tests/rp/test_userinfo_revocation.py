"""Userinfo, revocation and bearer requests."""

import json
from typing import Any

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
    ClientAuthMethod,
    IdTokenErrorReason,
    OidcAccessTokenRejectedError,
    OidcConfigurationError,
    OidcDiscoveryError,
    OidcError,
    OidcIdTokenError,
    OidcRevocationError,
    OidcTokenError,
    OidcTransientError,
    Policy,
    RelyingParty,
    TokenTypeHint,
    bearer_get_json,
)
from tests.conftest import make_rp
from tests.provider import DISCOVERY_PATH, FakeProvider, Reply
from tests.tokens import CLIENT_ID, SUBJECT

MAX_RESPONSE_BYTES = Policy().max_response_bytes


async def test_userinfo_does_not_follow_redirects(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test the access token is not replayed to a redirect target."""
    idp.reply("GET", "/userinfo", Reply(status=302, headers={"Location": "/elsewhere"}))

    with pytest.raises(OidcError, match="redirects") as err:
        await rp.userinfo("at", subject=SUBJECT)

    assert type(err.value) is OidcError
    assert not idp.requests_to("/elsewhere")


async def test_revocation_raises_discovery_failure(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a provider outage is raised; ignoring it is the caller's choice."""
    provider.reply("GET", DISCOVERY_PATH, Reply(status=503))
    client = make_rp(session, provider)

    with pytest.raises(OidcTransientError):
        await client.revoke("refresh")


async def test_revocation_posts_the_refresh_token(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a refresh token is revoked at the advertised endpoint."""
    provider.serve_discovery(revocation_endpoint=provider.url("/revoke"))
    provider.reply("POST", "/revoke", Reply())
    client = make_rp(session, provider)

    assert await client.revoke("refresh") is True

    request = provider.requests[-1]
    assert request.path == "/revoke"
    assert request.form == {
        "token": "refresh",
        "token_type_hint": "refresh_token",
        "client_id": CLIENT_ID,
    }


async def test_revocation_without_an_endpoint_does_nothing(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test nothing is sent to a provider that offers no revocation."""
    provider.serve_discovery()
    client = make_rp(session, provider)

    assert await client.revoke("refresh") is False

    assert not any(request.method == "POST" for request in provider.requests)


async def test_bearer_get_sends_the_token_and_headers(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test bearer requests carry the access token and the caller's headers."""
    provider.reply_json("GET", "/user", {"id": 1})

    body = await bearer_get_json(
        provider.url("/user"),
        "token",
        session=session,
        endpoint="profile",
        headers={"X-Api-Version": "1"},
    )

    assert body == {"id": 1}
    request = provider.requests_to("/user")[-1]
    assert request.headers["Authorization"] == "Bearer token"
    assert request.headers["X-Api-Version"] == "1"


async def test_bearer_get_refuses_redirects(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test bearer requests do not follow redirects."""
    provider.reply(
        "GET",
        "/user",
        Reply(status=302, headers={"Location": "https://evil.example.com"}),
    )

    with pytest.raises(OidcError, match="redirects"):
        await bearer_get_json(
            provider.url("/user"), "token", session=session, endpoint="profile"
        )


@pytest.mark.parametrize(
    ("body", "match"),
    [
        pytest.param(b" " * (MAX_RESPONSE_BYTES + 1), "more than", id="oversized"),
        pytest.param(b"not json", "invalid JSON", id="not-json"),
    ],
)
async def test_bearer_get_refuses_unusable_bodies(
    session: ClientSession, provider: FakeProvider, body: bytes, match: str
) -> None:
    """Test a profile that is not a small JSON document is refused."""
    provider.reply("GET", "/user", Reply(body=body))

    with pytest.raises(OidcError, match=match) as err:
        await bearer_get_json(
            provider.url("/user"), "token", session=session, endpoint="profile"
        )

    assert type(err.value) is OidcError


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(Reply(drop=True), OidcTransientError, id="connection-error"),
        pytest.param(Reply(status=301), OidcError, id="redirect"),
        pytest.param(Reply(status=401), OidcAccessTokenRejectedError, id="401"),
        pytest.param(Reply(status=403), OidcAccessTokenRejectedError, id="403"),
        pytest.param(Reply(status=429), OidcTransientError, id="429"),
        pytest.param(Reply(status=500), OidcTransientError, id="500"),
        pytest.param(Reply(status=404), OidcError, id="404"),
        pytest.param(Reply(status=400), OidcError, id="400"),
        pytest.param(
            Reply(body=b"x" * (MAX_RESPONSE_BYTES + 1)), OidcError, id="oversized"
        ),
        pytest.param(Reply(body=b"{"), OidcError, id="not-json"),
    ],
)
async def test_bearer_get_rows(
    session: ClientSession,
    provider: FakeProvider,
    reply: Reply,
    error: type[Exception],
) -> None:
    """Test each bearer request outcome against a real server."""
    provider.reply("GET", "/user", reply)

    with pytest.raises(error) as err:
        await bearer_get_json(provider.url("/user"), "token", session=session)

    assert type(err.value) is error


@pytest.mark.parametrize("status", [401, 403])
async def test_rejected_token_carries_the_status(
    session: ClientSession, provider: FakeProvider, status: int
) -> None:
    """Test a 401 (invalid token) and a 403 (insufficient scope) can be told apart."""
    provider.reply("GET", "/user", Reply(status=status))

    with pytest.raises(OidcAccessTokenRejectedError) as err:
        await bearer_get_json(provider.url("/user"), "token", session=session)

    assert err.value.status == status


@pytest.mark.parametrize("body", [b"[1, 2]", b'"text"', b"null", b"1.5"])
async def test_bearer_get_returns_any_json(
    session: ClientSession, provider: FakeProvider, body: bytes
) -> None:
    """Test the decoded value of any JSON type is returned."""
    provider.reply("GET", "/user", Reply(body=body))

    result = await bearer_get_json(provider.url("/user"), "token", session=session)

    assert result == json.loads(body)


async def test_bearer_get_replaces_the_callers_authorization(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a caller's own Authorization header, in any case, is dropped."""
    provider.reply_json("GET", "/user", {})

    await bearer_get_json(
        provider.url("/user"),
        "token",
        session=session,
        headers={"authorization": "Basic x", "AUTHORIZATION": "y", "X-Other": "z"},
    )

    request = provider.requests_to("/user")[-1]
    assert request.headers.getall("Authorization") == ["Bearer token"]  # ty: ignore[missing-attribute]  # a CIMultiDictProxy at runtime
    assert request.headers["X-Other"] == "z"
    assert request.headers["Accept"] == "application/json"


async def test_bearer_get_keeps_the_callers_accept(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a caller's own Accept header, in any case, is sent as it is."""
    provider.reply_json("GET", "/user", {})

    await bearer_get_json(
        provider.url("/user"),
        "token",
        session=session,
        headers={"accept": "application/vnd.example+json"},
    )

    request = provider.requests_to("/user")[-1]
    assert request.headers.getall("Accept") == ["application/vnd.example+json"]  # ty: ignore[missing-attribute]  # a CIMultiDictProxy at runtime


async def test_signed_userinfo_is_refused_by_name(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a userinfo response signed as a JWT says it is not supported."""
    idp.reply(
        "GET",
        "/userinfo",
        Reply(body=b"eyJ.eyJ.sig", headers={"Content-Type": "application/jwt"}),
    )

    with pytest.raises(OidcError, match="signed JWT"):
        await rp.userinfo("at", subject=SUBJECT)


async def test_bearer_get_refuses_plain_http(
    session: ClientSession, http_provider: FakeProvider
) -> None:
    """Test a plain HTTP URL is refused before any request."""
    with pytest.raises(OidcConfigurationError, match="url"):
        await bearer_get_json(http_provider.url("/user"), "token", session=session)

    assert not http_provider.requests


async def test_bearer_get_allows_plain_http_when_insecure(
    session: ClientSession, http_provider: FakeProvider
) -> None:
    """Test a plain HTTP URL is used when the policy allows it."""
    http_provider.reply_json("GET", "/user", {"id": 1})

    body = await bearer_get_json(
        http_provider.url("/user"),
        "token",
        session=session,
        policy=Policy(allow_insecure_transport=True),
    )

    assert body == {"id": 1}


async def test_userinfo(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test the whole userinfo object is returned, unknown members included."""
    idp.reply_json("GET", "/userinfo", {"sub": SUBJECT, "email": "a@example.com"})

    info = await rp.userinfo("the-access-token", subject=SUBJECT)

    assert info == {"sub": SUBJECT, "email": "a@example.com"}
    assert idp.requests_to("/userinfo")[-1].headers["Authorization"] == (
        "Bearer the-access-token"
    )


async def test_userinfo_without_an_endpoint(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test no request is sent without a userinfo endpoint."""
    provider.serve_discovery(userinfo_endpoint=None)
    client = make_rp(session, provider)

    assert await client.userinfo("at", subject=SUBJECT) is None
    assert not provider.requests_to("/userinfo")


@pytest.mark.parametrize(
    "body",
    [[], "text", {}, {"sub": 1}, {"sub": None}],
    ids=["list", "string", "no-sub", "sub-number", "sub-null"],
)
async def test_userinfo_invalid(rp: RelyingParty, idp: FakeProvider, body: Any) -> None:
    """Test a userinfo response that is not an object with a string sub."""
    idp.reply_json("GET", "/userinfo", body)

    with pytest.raises(OidcError, match="Userinfo response is invalid") as err:
        await rp.userinfo("at", subject=SUBJECT)

    assert type(err.value) is OidcError


@pytest.mark.parametrize(
    "sub", ["someone-else", "USER-1234", "user-1234 "], ids=["other", "case", "space"]
)
async def test_userinfo_for_another_subject(
    rp: RelyingParty, idp: FakeProvider, sub: str
) -> None:
    """Test userinfo describing another subject is refused."""
    idp.reply_json("GET", "/userinfo", {"sub": sub})

    with pytest.raises(OidcIdTokenError) as err:
        await rp.userinfo("at", subject=SUBJECT)

    assert err.value.reason is IdTokenErrorReason.USERINFO_SUBJECT_MISMATCH


async def test_userinfo_access_token_rejected(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a 401 from userinfo is a rejected access token."""
    idp.reply("GET", "/userinfo", Reply(status=401))

    with pytest.raises(OidcAccessTokenRejectedError):
        await rp.userinfo("at", subject=SUBJECT)


@pytest.mark.parametrize(
    ("reply", "outcome"),
    [
        pytest.param(Reply(status=200), True, id="200"),
        # RFC 7009 section 2.2 answers with a 200.
        pytest.param(Reply(status=204), OidcRevocationError, id="204"),
        pytest.param(Reply(drop=True), OidcTransientError, id="connection-error"),
        pytest.param(Reply(status=429), OidcTransientError, id="429"),
        pytest.param(Reply(status=503), OidcTransientError, id="503"),
        pytest.param(Reply(status=307), OidcRevocationError, id="307"),
        pytest.param(Reply(status=400), OidcRevocationError, id="400"),
        pytest.param(Reply(status=401), OidcRevocationError, id="401"),
    ],
)
async def test_revoke_rows(
    session: ClientSession,
    provider: FakeProvider,
    reply: Reply,
    *,
    outcome: bool | type[Exception],
) -> None:
    """Test each row of the revocation outcome."""
    provider.serve_discovery(revocation_endpoint=provider.url("/revoke"))
    provider.reply("POST", "/revoke", reply)
    client = make_rp(session, provider)

    if outcome is True:
        assert await client.revoke("rt") is True
        return
    assert isinstance(outcome, type)
    with pytest.raises(outcome) as err:
        await client.revoke("rt")
    assert type(err.value) is outcome
    if isinstance(err.value, OidcRevocationError):
        assert err.value.status == reply.status


async def test_revoke_does_not_read_the_body(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a revocation response whose body stalls is decided by its status."""
    provider.serve_discovery(revocation_endpoint=provider.url("/revoke"))
    provider.reply("POST", "/revoke", Reply(body=b"{}", stall_body=True))
    client = make_rp(
        session,
        provider,
        policy=Policy(http_timeout=1),
    )

    assert await client.revoke("rt") is True


async def test_revoke_hint_and_auth(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the hint can be changed or left out, and the client authenticates."""
    provider.serve_discovery(revocation_endpoint=provider.url("/revoke"))
    provider.reply("POST", "/revoke", Reply())
    client = make_rp(session, provider, client_secret="s3cret")

    await client.revoke("at", token_type_hint=TokenTypeHint.ACCESS_TOKEN)
    await client.revoke("at", token_type_hint=None)

    first, second = provider.requests_to("/revoke")
    assert first.form == {"token": "at", "token_type_hint": "access_token"}
    assert second.form == {"token": "at"}
    assert first.headers["Authorization"].startswith("Basic ")
    # aiohttp's default, not the token endpoint's application/json.
    assert first.headers.get("Accept") == "*/*"


@pytest.mark.parametrize(
    ("discovery", "error"),
    [
        pytest.param(
            {"revocation_endpoint_auth_methods_supported": ["private_key_jwt"]},
            OidcTokenError,
            id="no-auth-method",
        ),
        pytest.param(
            {"token_endpoint": "http://plain.example.com/token"},
            OidcDiscoveryError,
            id="bad-metadata",
        ),
    ],
)
async def test_revoke_passes_errors_through(
    session: ClientSession,
    provider: FakeProvider,
    discovery: dict[str, Any],
    error: type[Exception],
) -> None:
    """Test metadata and client authentication errors pass through unchanged."""
    provider.serve_discovery(revocation_endpoint=provider.url("/revoke"), **discovery)
    client = make_rp(session, provider, client_secret="s3cret")

    with pytest.raises(error) as err:
        await client.revoke("rt")

    assert type(err.value) is error
    assert not provider.requests_to("/revoke")


# Everything outside %x21-7E: control characters, the space, DEL, non-ASCII.
REFUSED_TOKENS = {
    "empty": "",
    "space": "a b",
    "only-space": " ",
    "del": "a\x7fb",
    "nul": "a\x00b",
    "tab": "a\tb",
    "cr-lf": "a\r\nX-Injected: 1",
    "trailing-newline": "abc\n",
    "non-ascii": "t\u00f6k\u00e9n",
    "nbsp": "\u00a0x",
    "line-separator": "a\u2028b",
    **{f"U+{code:04X}": f"a{chr(code)}b" for code in range(0x20)},
}


@pytest.mark.parametrize("token", REFUSED_TOKENS.values(), ids=REFUSED_TOKENS.keys())
async def test_bearer_get_refuses_a_token_outside_vschar(
    session: ClientSession, provider: FakeProvider, token: str
) -> None:
    """Test an empty token, or one outside %x21-7E, is refused before any request."""
    provider.reply_json("GET", "/user", {"id": 1})

    with pytest.raises(OidcError, match="access token") as err:
        await bearer_get_json(provider.url("/user"), token, session=session)

    assert type(err.value) is OidcError
    assert "X-Injected" not in str(err.value)
    if token.strip():
        assert token not in str(err.value)
    assert not provider.requests


async def test_userinfo_refuses_a_token_outside_vschar(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test userinfo refuses an access token holding CR LF, sending nothing."""
    with pytest.raises(OidcError, match="access token") as err:
        await rp.userinfo("a\r\nX-Injected: 1", subject=SUBJECT)

    assert type(err.value) is OidcError
    assert not idp.requests_to("/userinfo")


@pytest.mark.parametrize(
    "token",
    ["!", "~", "!~", "".join(chr(code) for code in range(0x21, 0x7F))],
    ids=["x21", "x7E", "both-ends", "every-vschar"],
)
async def test_bearer_get_sends_every_visible_ascii_character(
    session: ClientSession, provider: FakeProvider, token: str
) -> None:
    """Test a token of %x21 to %x7E characters is sent as it is."""
    provider.reply_json("GET", "/user", {"id": 1})

    assert await bearer_get_json(provider.url("/user"), token, session=session) == {
        "id": 1
    }
    assert provider.requests_to("/user")[-1].headers["Authorization"] == (
        f"Bearer {token}"
    )


@pytest.mark.parametrize(
    ("revocation_methods", "basic"),
    [
        pytest.param(["client_secret_basic"], True, id="revocation-list-basic"),
        pytest.param(["client_secret_post"], False, id="revocation-list-post"),
        # RFC 8414 section 2: absent, the methods default to client_secret_basic.
        pytest.param(None, True, id="absent-is-basic"),
        pytest.param([], True, id="empty-is-basic"),
    ],
)
async def test_revocation_authenticates_by_its_own_list(
    session: ClientSession,
    provider: FakeProvider,
    revocation_methods: list[str] | None,
    *,
    basic: bool,
) -> None:
    """Test revocation chooses from its own methods, not the token endpoint's."""
    discovery: dict[str, Any] = {
        "revocation_endpoint": provider.url("/revoke"),
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    }
    if revocation_methods is not None:
        discovery["revocation_endpoint_auth_methods_supported"] = revocation_methods
    provider.serve_discovery(**discovery)
    provider.reply("POST", "/revoke", Reply())
    provider.reply_json(
        "POST", "/token", {"access_token": "at", "token_type": "Bearer"}
    )
    client = make_rp(session, provider, client_secret="s3cret")

    await client.revoke("rt")
    await client.refresh("rt")

    revocation = provider.requests_to("/revoke")[-1]
    assert ("Authorization" in revocation.headers) is basic
    assert ("client_secret" in revocation.form) is not basic
    # The token endpoint keeps its own list.
    assert provider.requests_to("/token")[-1].form["client_secret"] == "s3cret"


async def test_revocation_list_without_a_fitting_method(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a revocation list naming no usable method refuses before sending."""
    provider.serve_discovery(
        revocation_endpoint=provider.url("/revoke"),
        revocation_endpoint_auth_methods_supported=["private_key_jwt"],
    )
    client = make_rp(session, provider, client_secret="s3cret")

    with pytest.raises(OidcTokenError, match="authentication method"):
        await client.revoke("rt")

    assert not provider.requests_to("/revoke")


async def test_configured_post_is_used_for_revocation(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an explicit post is used where the provider advertises both methods."""
    both = ["client_secret_basic", "client_secret_post"]
    provider.serve_discovery(
        revocation_endpoint=provider.url("/revoke"),
        token_endpoint_auth_methods_supported=both,
        revocation_endpoint_auth_methods_supported=both,
    )
    provider.reply("POST", "/revoke", Reply())
    client = make_rp(
        session,
        provider,
        client_secret="s3cret",
        token_endpoint_auth_method=ClientAuthMethod.CLIENT_SECRET_POST,
    )

    assert await client.revoke("rt") is True

    request = provider.requests_to("/revoke")[-1]
    assert "Authorization" not in request.headers
    assert request.form == {
        "token": "rt",
        "token_type_hint": "refresh_token",
        "client_id": CLIENT_ID,
        "client_secret": "s3cret",
    }


async def test_revoke_hint_given_as_a_string(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a hint given as a plain string is sent as it is."""
    provider.serve_discovery(revocation_endpoint=provider.url("/revoke"))
    provider.reply("POST", "/revoke", Reply())
    client = make_rp(session, provider)
    hint: Any = "access_token"

    await client.revoke("at", token_type_hint=hint)

    assert provider.requests_to("/revoke")[-1].form["token_type_hint"] == (
        TokenTypeHint.ACCESS_TOKEN
    )
