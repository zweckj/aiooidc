"""Userinfo, revocation and bearer requests."""

import json
from typing import Any

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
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
        session,
        provider.url("/user"),
        "token",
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
            session, provider.url("/user"), "token", endpoint="profile"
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
            session, provider.url("/user"), "token", endpoint="profile"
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
        await bearer_get_json(session, provider.url("/user"), "token")

    assert type(err.value) is error


@pytest.mark.parametrize("body", [b"[1, 2]", b'"text"', b"null", b"1.5"])
async def test_bearer_get_returns_any_json(
    session: ClientSession, provider: FakeProvider, body: bytes
) -> None:
    """Test the decoded value of any JSON type is returned."""
    provider.reply("GET", "/user", Reply(body=body))

    result = await bearer_get_json(session, provider.url("/user"), "token")

    assert result == json.loads(body)


async def test_bearer_get_replaces_the_callers_authorization(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a caller's own Authorization header, in any case, is dropped."""
    provider.reply_json("GET", "/user", {})

    await bearer_get_json(
        session,
        provider.url("/user"),
        "token",
        headers={"authorization": "Basic x", "AUTHORIZATION": "y", "X-Other": "z"},
    )

    request = provider.requests_to("/user")[-1]
    assert request.headers.getall("Authorization") == ["Bearer token"]  # ty: ignore[missing-attribute]  # a CIMultiDictProxy at runtime
    assert request.headers["X-Other"] == "z"


async def test_bearer_get_refuses_plain_http(
    session: ClientSession, http_provider: FakeProvider
) -> None:
    """Test a plain HTTP URL is refused before any request."""
    with pytest.raises(OidcConfigurationError, match="url"):
        await bearer_get_json(session, http_provider.url("/user"), "token")

    assert not http_provider.requests


async def test_bearer_get_allows_plain_http_when_insecure(
    session: ClientSession, http_provider: FakeProvider
) -> None:
    """Test a plain HTTP URL is used when the policy allows it."""
    http_provider.reply_json("GET", "/user", {"id": 1})

    body = await bearer_get_json(
        session,
        http_provider.url("/user"),
        "token",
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

    assert err.value.reason == "userinfo_subject_mismatch"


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
        pytest.param(Reply(status=204), True, id="204"),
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

    await client.revoke("at", token_type_hint="access_token")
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
            {"token_endpoint_auth_methods_supported": ["private_key_jwt"]},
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


CONTROL_CHARACTERS = [chr(code) for code in range(0x20)] + ["\x7f"]


@pytest.mark.parametrize(
    "char", CONTROL_CHARACTERS, ids=[f"U+{ord(c):04X}" for c in CONTROL_CHARACTERS]
)
async def test_bearer_get_refuses_a_control_character_in_the_token(
    session: ClientSession, provider: FakeProvider, char: str
) -> None:
    """Test a token that would inject a header is refused before any request."""
    provider.reply_json("GET", "/user", {"id": 1})

    with pytest.raises(OidcError, match="control character") as err:
        await bearer_get_json(session, provider.url("/user"), f"a{char}X-Injected: 1")

    assert type(err.value) is OidcError
    assert "X-Injected" not in str(err.value)
    assert not provider.requests


async def test_userinfo_refuses_a_control_character_in_the_token(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test userinfo refuses an access token holding CR LF, sending nothing."""
    with pytest.raises(OidcError, match="control character") as err:
        await rp.userinfo("a\r\nX-Injected: 1", subject=SUBJECT)

    assert type(err.value) is OidcError
    assert not idp.requests_to("/userinfo")


@pytest.mark.parametrize(
    "token", ["a b", "tökén-ü", "\u00a0x"], ids=["space", "non-ascii", "nbsp"]
)
async def test_bearer_get_sends_spaces_and_non_ascii(
    session: ClientSession, provider: FakeProvider, token: str
) -> None:
    """Test a token with a space or non-ASCII characters is still sent."""
    provider.reply_json("GET", "/user", {"id": 1})

    assert await bearer_get_json(session, provider.url("/user"), token) == {"id": 1}
    assert len(provider.requests_to("/user")) == 1
