"""Construction, the authorization URL and the authorization response issuer."""

from typing import Any
from urllib.parse import parse_qsl, urlsplit

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
    OidcAuthorizationResponseError,
    OidcConfigurationError,
    OidcError,
    OidcTransientError,
    Policy,
    RelyingParty,
)
from tests.conftest import make_rp
from tests.provider import DISCOVERY_PATH, FakeProvider, Reply
from tests.tokens import CLIENT_ID

ISSUER = "https://idp.example.com"
REDIRECT_URI = "https://app.example.com/auth/login_callback"
CODE_VERIFIER = "v" * 43
# RFC 7636 appendix B.
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_oidc_client_requires_an_https_issuer(session: ClientSession) -> None:
    """Test the client refuses an issuer reached over plain HTTP."""
    with pytest.raises(OidcConfigurationError, match="issuer"):
        RelyingParty(
            session=session, issuer="http://idp.example.com", client_id=CLIENT_ID
        )


def test_oidc_client_uses_a_given_discovery_url(session: ClientSession) -> None:
    """Test a client may fetch discovery from elsewhere than its issuer."""
    client = RelyingParty(
        session=session,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        discovery_url="https://discovery.example.com/openid-configuration",
    )

    assert client.discovery_url == "https://discovery.example.com/openid-configuration"

    with pytest.raises(OidcConfigurationError, match="discovery_url"):
        RelyingParty(
            session=session,
            issuer=ISSUER,
            client_id=CLIENT_ID,
            discovery_url="http://discovery.example.com/openid-configuration",
        )


@pytest.mark.parametrize(
    ("supported", "iss"),
    [
        pytest.param(False, None, id="not-sent"),
        pytest.param(True, "ISSUER", id="sent"),
        pytest.param(False, "ISSUER", id="sent-unannounced"),
    ],
)
async def test_authorization_issuer_accepted(
    session: ClientSession, provider: FakeProvider, *, supported: bool, iss: str | None
) -> None:
    """Test a response naming this issuer, or none when it isn't announced, passes."""
    provider.serve_discovery(authorization_response_iss_parameter_supported=supported)
    client = make_rp(session, provider)

    await client.verify_authorization_response_issuer(
        provider.issuer if iss == "ISSUER" else iss
    )


@pytest.mark.parametrize(
    ("supported", "iss"),
    [
        pytest.param(True, None, id="missing"),
        pytest.param(False, "https://other-idp.example.com", id="other-issuer"),
    ],
)
async def test_authorization_issuer_refused(
    session: ClientSession, provider: FakeProvider, *, supported: bool, iss: str | None
) -> None:
    """Test a code that another identity provider sent back is refused (RFC 9207)."""
    provider.serve_discovery(authorization_response_iss_parameter_supported=supported)
    client = make_rp(session, provider)

    with pytest.raises(OidcAuthorizationResponseError):
        await client.verify_authorization_response_issuer(iss)


def test_attributes_keep_what_was_given(session: ClientSession) -> None:
    """Test the read-only attributes keep what was given, and repr hides the secret."""
    client = RelyingParty(
        session=session,
        issuer="HTTPS://Idp.example.com/a",
        client_id=CLIENT_ID,
        client_secret="s3cret",
        scopes=["openid", "email"],
        issuer_aliases=["idp.example.com"],
    )

    assert client.issuer == "HTTPS://Idp.example.com/a"
    assert client.client_id == CLIENT_ID
    assert client.discovery_url == (
        "HTTPS://Idp.example.com/a/.well-known/openid-configuration"
    )
    assert client.scopes == ("openid", "email")
    assert client.issuer_aliases == frozenset({"idp.example.com"})
    assert client.trusted_audiences == frozenset()
    assert client.token_endpoint_auth_method is None
    assert client.policy == Policy()
    assert "s3cret" not in repr(client)


async def test_construction_makes_no_request(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test building a relying party sends nothing to the provider."""
    make_rp(session, provider)

    assert not provider.requests


def test_attributes_are_read_only(session: ClientSession) -> None:
    """Test the public attributes cannot be set."""
    client = RelyingParty(session=session, issuer=ISSUER, client_id=CLIENT_ID)

    with pytest.raises(AttributeError):
        client.issuer = "https://evil.example.com"  # ty: ignore[invalid-assignment]  # the point of the test


@pytest.mark.parametrize("discovery_url", [None, ""])
def test_discovery_url_default(
    session: ClientSession, discovery_url: str | None
) -> None:
    """Test discovery_url defaults to the well-known path when None or empty."""
    client = RelyingParty(
        session=session,
        issuer=f"{ISSUER}/",
        client_id=CLIENT_ID,
        discovery_url=discovery_url,
    )

    assert client.discovery_url == f"{ISSUER}/.well-known/openid-configuration"


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        pytest.param({"issuer": "https://"}, "issuer", id="issuer-without-host"),
        pytest.param({"issuer": 1}, "issuer", id="issuer-not-a-string"),
        pytest.param(
            {"discovery_url": "https://idp.example.com/x#y"},
            "discovery_url",
            id="discovery-url-fragment",
        ),
        pytest.param({"scopes": ("email",)}, "openid", id="scopes-without-openid"),
        pytest.param({"scopes": "openid"}, "not a string", id="scopes-a-string"),
        pytest.param({"scopes": ("openid email",)}, "scope tokens", id="scope-space"),
        pytest.param({"scopes": ("openid", "")}, "scopes", id="scope-empty"),
        pytest.param({"scopes": ("openid", 1)}, "scopes", id="scope-number"),
        pytest.param({"issuer_aliases": ("",)}, "issuer_aliases", id="alias-empty"),
        pytest.param({"issuer_aliases": (1,)}, "issuer_aliases", id="alias-number"),
        pytest.param(
            {"issuer_aliases": "accounts.example.com"},
            "issuer_aliases",
            id="aliases-a-string",
        ),
        pytest.param(
            {"trusted_audiences": ("",)}, "trusted_audiences", id="audience-empty"
        ),
        pytest.param(
            {"trusted_audiences": (1,)}, "trusted_audiences", id="audience-number"
        ),
        pytest.param(
            {"trusted_audiences": "other-client"},
            "trusted_audiences",
            id="audiences-a-string",
        ),
        pytest.param(
            {"issuer": "https://idp.example.com?tenant=a"}, "query", id="issuer-query"
        ),
        pytest.param(
            {"issuer": "https://idp.example.com/a/?x"}, "query", id="issuer-path-query"
        ),
        pytest.param(
            {"token_endpoint_auth_method": "private_key_jwt"},
            "token_endpoint_auth_method",
            id="auth-method-unknown",
        ),
    ],
)
def test_construction_refuses_bad_arguments(
    session: ClientSession, kwargs: dict[str, Any], match: str
) -> None:
    """Test each bad constructor argument raises OidcConfigurationError."""
    arguments: dict[str, Any] = {"issuer": ISSUER, "client_id": CLIENT_ID} | kwargs

    with pytest.raises(OidcConfigurationError, match=match) as err:
        RelyingParty(session=session, **arguments)

    assert isinstance(err.value, ValueError)
    assert isinstance(err.value, OidcError)


def test_insecure_issuer_allowed_by_policy(session: ClientSession) -> None:
    """Test an http issuer is allowed with insecure transport."""
    client = RelyingParty(
        session=session,
        issuer="http://idp.example.com",
        client_id=CLIENT_ID,
        policy=Policy(allow_insecure_transport=True),
    )

    assert client.discovery_url == (
        "http://idp.example.com/.well-known/openid-configuration"
    )


def _query(url: str) -> list[tuple[str, str]]:
    """Return the query parameters of a URL in order."""
    return parse_qsl(urlsplit(url).query)


async def test_authorization_url(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test the parameters, their order, the scope, the nonce and the challenge."""
    url = await rp.authorization_url(
        redirect_uri=REDIRECT_URI,
        state="the-state",
        nonce="the-nonce",
        code_verifier=RFC_VERIFIER,
    )

    assert url.startswith(f"{idp.issuer}/authorize?")
    assert _query(url) == [
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("state", "the-state"),
        ("scope", "openid"),
        ("nonce", "the-nonce"),
        ("code_challenge", RFC_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]


async def test_authorization_url_scopes(
    session: ClientSession, idp: FakeProvider
) -> None:
    """Test the scopes are joined by a space."""
    client = make_rp(
        session,
        idp,
        scopes=("openid", "profile", "email"),
    )

    url = await client.authorization_url(
        redirect_uri=REDIRECT_URI, state="s", nonce="n", code_verifier=CODE_VERIFIER
    )

    assert dict(_query(url))["scope"] == "openid profile email"


async def test_authorization_url_keeps_the_endpoint_query(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a query on the endpoint is kept and a same-named parameter replaced."""
    provider.serve_discovery(
        authorization_endpoint=provider.url("/authorize?prompt=login&client_id=old")
    )
    client = make_rp(session, provider)

    url = await client.authorization_url(
        redirect_uri=REDIRECT_URI, state="s", nonce="n", code_verifier=CODE_VERIFIER
    )

    assert _query(url)[:3] == [
        ("prompt", "login"),
        ("client_id", CLIENT_ID),
        ("response_type", "code"),
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"code_verifier": "short"},
        {"state": ""},
        {"nonce": ""},
        {"max_age": -1},
        {"extra_params": {"nonce": "x"}},
    ],
    ids=["verifier", "state", "nonce", "max-age", "extra-params"],
)
async def test_authorization_url_checks_arguments_first(
    session: ClientSession, provider: FakeProvider, kwargs: dict[str, Any]
) -> None:
    """Test a bad argument is refused before the provider is asked for anything."""
    provider.reply("GET", DISCOVERY_PATH, Reply(status=503))
    client = make_rp(session, provider)
    arguments: dict[str, Any] = {
        "redirect_uri": REDIRECT_URI,
        "state": "s",
        "nonce": "n",
        "code_verifier": CODE_VERIFIER,
    } | kwargs

    with pytest.raises(OidcConfigurationError):
        await client.authorization_url(**arguments)

    assert not provider.requests


async def test_authorization_url_max_age_and_extra_params(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test max_age and the application's parameters come after ours."""
    del idp
    url = await rp.authorization_url(
        redirect_uri=REDIRECT_URI,
        state="s",
        nonce="n",
        code_verifier=CODE_VERIFIER,
        max_age=0,
        extra_params={"prompt": "login", "login_hint": "a@example.com"},
    )

    assert _query(url)[-3:] == [
        ("max_age", "0"),
        ("prompt", "login"),
        ("login_hint", "a@example.com"),
    ]


@pytest.mark.parametrize(
    "name",
    [
        "state",
        "nonce",
        "scope",
        "code_challenge",
        "code_challenge_method",
        "client_id",
        "redirect_uri",
        "response_type",
        # Reserved even when this URL does not set it.
        "max_age",
        "response_mode",
        "request",
        "request_uri",
    ],
)
async def test_extra_params_cannot_replace_ours(
    rp: RelyingParty, idp: FakeProvider, name: str
) -> None:
    """Test an extra parameter that would replace one of ours is refused."""
    del idp
    with pytest.raises(OidcConfigurationError, match=f"must not set {name}"):
        await rp.authorization_url(
            redirect_uri=REDIRECT_URI,
            state="s",
            nonce="n",
            code_verifier=CODE_VERIFIER,
            extra_params={name: "x"},
        )


async def test_extra_params_cannot_replace_max_age(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test max_age set here is not replaced by an extra parameter."""
    del idp
    with pytest.raises(OidcConfigurationError, match="max_age"):
        await rp.authorization_url(
            redirect_uri=REDIRECT_URI,
            state="s",
            nonce="n",
            code_verifier=CODE_VERIFIER,
            max_age=60,
            extra_params={"max_age": "999999"},
        )


@pytest.mark.parametrize("max_age", [-1, False, 1.0, "60"])
async def test_authorization_url_refuses_a_bad_max_age(
    rp: RelyingParty, idp: FakeProvider, max_age: Any
) -> None:
    """Test a max_age that is not a whole number of seconds is refused."""
    del idp
    with pytest.raises(OidcConfigurationError, match="max_age"):
        await rp.authorization_url(
            redirect_uri=REDIRECT_URI,
            state="s",
            nonce="n",
            code_verifier=CODE_VERIFIER,
            max_age=max_age,
        )


@pytest.mark.parametrize(
    ("state", "nonce", "name"),
    [("", "n", "state"), ("s", "", "nonce")],
)
async def test_authorization_url_refuses_empty_state_and_nonce(
    rp: RelyingParty, idp: FakeProvider, state: str, nonce: str, name: str
) -> None:
    """Test an empty state or nonce, which would check nothing, is refused."""
    del idp
    with pytest.raises(OidcConfigurationError, match=name):
        await rp.authorization_url(
            redirect_uri=REDIRECT_URI,
            state=state,
            nonce=nonce,
            code_verifier=CODE_VERIFIER,
        )


async def test_authorization_url_refuses_a_bad_verifier(rp: RelyingParty) -> None:
    """Test a verifier outside 43 to 128 characters is a configuration error."""
    with pytest.raises(OidcConfigurationError, match="43"):
        await rp.authorization_url(
            redirect_uri=REDIRECT_URI, state="s", nonce="n", code_verifier="short"
        )


async def test_authorization_issuer_alias_accepted(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an alias is accepted as the RFC 9207 iss, without a metadata fetch."""
    client = make_rp(
        session,
        provider,
        issuer_aliases=("accounts.example.com",),
    )

    await client.verify_authorization_response_issuer("accounts.example.com")

    assert not provider.requests


async def test_authorization_issuer_needs_metadata_when_missing(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a missing iss on an unreachable provider is the discovery error."""
    provider.reply("GET", DISCOVERY_PATH, Reply(status=503))
    client = make_rp(session, provider)

    with pytest.raises(OidcTransientError):
        await client.verify_authorization_response_issuer(None)


def test_trusted_audiences_are_kept(session: ClientSession) -> None:
    """Test the trusted audiences are kept as a frozenset."""
    client = RelyingParty(
        session=session,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        trusted_audiences=["a", "b", "a"],
    )

    assert client.trusted_audiences == frozenset({"a", "b"})


def test_discovery_url_may_have_a_query(session: ClientSession) -> None:
    """Test only the issuer is refused a query, not the discovery URL."""
    client = RelyingParty(
        session=session,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        discovery_url=f"{ISSUER}/.well-known/openid-configuration?tenant=a",
    )

    assert client.discovery_url.endswith("?tenant=a")


@pytest.mark.parametrize("verifier", ["v" * 42 + "+", "v" * 42 + " ", "é" * 43])
async def test_authorization_url_refuses_a_verifier_character(
    rp: RelyingParty, verifier: str
) -> None:
    """Test a verifier holding a character outside the unreserved set."""
    with pytest.raises(ValueError, match="43"):
        await rp.authorization_url(
            redirect_uri=REDIRECT_URI, state="s", nonce="n", code_verifier=verifier
        )
