"""Discovery through the relying party and discover()."""

import asyncio

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
    OidcDiscoveryError,
    OidcTransientError,
    Policy,
    RelyingParty,
    discover,
)
from tests.conftest import Clock, make_rp
from tests.provider import DISCOVERY_PATH, FakeProvider, Reply, json_reply
from tests.tokens import CLIENT_ID, discovery_document

INSECURE = Policy(allow_insecure_transport=True)


async def test_discovery_rejects_issuer_mismatch(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a discovery document served for another issuer is refused."""
    provider.serve_discovery(issuer="https://evil.example.com")

    with pytest.raises(OidcDiscoveryError, match="does not match"):
        await make_rp(session, provider).metadata()


async def test_discovery_rejects_trailing_slash_issuer_mismatch(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test issuer identifiers are compared exactly as OIDC requires."""
    provider.serve_discovery(issuer=f"{provider.issuer}/")

    with pytest.raises(OidcDiscoveryError, match="does not match"):
        await make_rp(session, provider).metadata()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("authorization_endpoint", "http://idp.example.com/authorize"),
        ("token_endpoint", "http://idp.example.com/token"),
        ("jwks_uri", "http://idp.example.com/jwks"),
        ("userinfo_endpoint", "http://idp.example.com/userinfo"),
        ("revocation_endpoint", "http://idp.example.com/revoke"),
    ],
)
async def test_discovery_requires_https(
    session: ClientSession, provider: FakeProvider, field: str, value: str
) -> None:
    """Test plain http endpoints are refused."""
    provider.serve_discovery(**{field: value})

    with pytest.raises(OidcDiscoveryError, match=field):
        await make_rp(session, provider).metadata()


@pytest.mark.parametrize(
    "field",
    [
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "userinfo_endpoint",
        "revocation_endpoint",
    ],
)
async def test_discovery_allows_http_when_insecure_transport_is_allowed(
    session: ClientSession, provider: FakeProvider, field: str
) -> None:
    """Test an administrator can let the provider use plain http endpoints."""
    value = f"http://idp.example.com/{field}"
    provider.serve_discovery(**{field: value})

    metadata = await make_rp(session, provider, policy=INSECURE).metadata()

    assert getattr(metadata, field) == value


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("token_endpoint", "http://user:password@idp.example.com/token"),
        ("jwks_uri", "http://idp.example.com/jwks#keys"),
        ("authorization_endpoint", "ftp://idp.example.com/authorize"),
    ],
    ids=["embedded-credentials", "fragment", "other-scheme"],
)
async def test_insecure_transport_keeps_the_other_endpoint_rules(
    session: ClientSession, provider: FakeProvider, field: str, value: str
) -> None:
    """Test allowing http does not let through anything else."""
    provider.serve_discovery(**{field: value})

    with pytest.raises(OidcDiscoveryError, match=field):
        await make_rp(session, provider, policy=INSECURE).metadata()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("token_endpoint", "https://user:password@idp.example.com/token"),
        ("jwks_uri", "https://idp.example.com/jwks#keys"),
        # A password without a user.
        ("token_endpoint", "https://:password@idp.example.com/token"),
    ],
    ids=["embedded-credentials", "fragment", "password-only"],
)
async def test_discovery_rejects_ambiguous_endpoints(
    session: ClientSession, provider: FakeProvider, field: str, value: str
) -> None:
    """Test endpoints cannot carry credentials or a client-side fragment."""
    provider.serve_discovery(**{field: value})

    with pytest.raises(OidcDiscoveryError, match="https"):
        await make_rp(session, provider).metadata()


async def test_discovery_requires_endpoints(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an incomplete discovery document is refused."""
    document = discovery_document(provider.issuer)
    del document["token_endpoint"]
    provider.reply_json("GET", DISCOVERY_PATH, document)

    with pytest.raises(OidcDiscoveryError, match="token_endpoint"):
        await make_rp(session, provider).metadata()


async def test_discovery_allows_an_issuer_with_a_trailing_slash(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test providers that end their issuer in a slash are usable."""
    issuer = f"{provider.issuer}/"
    provider.serve_discovery(issuer=issuer)
    client = RelyingParty(session=session, issuer=issuer, client_id=CLIENT_ID)

    metadata = await client.metadata()

    assert metadata.issuer == issuer


async def test_discovery_requires_s256_pkce_when_advertised(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a provider that only offers plain PKCE is refused."""
    provider.serve_discovery(code_challenge_methods_supported=["plain"])

    with pytest.raises(OidcDiscoveryError, match="S256"):
        await make_rp(session, provider).metadata()


async def test_discovery_rejects_malformed_string_arrays(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test malformed discovery arrays are not silently treated as absent."""
    provider.serve_discovery(
        token_endpoint_auth_methods_supported=["client_secret_basic", 1]
    )

    with pytest.raises(OidcDiscoveryError, match="auth_methods"):
        await make_rp(session, provider).metadata()


async def test_discovery_does_not_follow_redirects(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a redirect cannot move discovery off the URL that was checked."""
    provider.reply(
        "GET",
        DISCOVERY_PATH,
        Reply(status=302, headers={"Location": provider.url("/elsewhere")}),
    )

    with pytest.raises(OidcDiscoveryError, match="redirects"):
        await make_rp(session, provider).metadata()

    assert not provider.requests_to("/elsewhere")


async def test_async_discover_does_not_compare_issuer(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test standalone discovery validates metadata without issuer binding."""
    provider.serve_discovery(issuer="https://other.example.com")

    metadata = await discover(provider.url(DISCOVERY_PATH), session=session)

    assert metadata.issuer == "https://other.example.com"


async def test_oidc_metadata_refuses_redirects(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test OIDC discovery redirects are refused."""
    provider.reply(
        "GET",
        DISCOVERY_PATH,
        Reply(status=302, headers={"Location": "https://evil.example.com"}),
    )

    with pytest.raises(OidcDiscoveryError, match="redirects"):
        await make_rp(session, provider).metadata()


async def test_oidc_metadata_refuses_an_oversized_document(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a discovery document far larger than any real one is refused."""
    policy = Policy()
    provider.reply(
        "GET", DISCOVERY_PATH, Reply(body=b" " * (policy.max_response_bytes + 1))
    )

    with pytest.raises(OidcDiscoveryError, match="larger than"):
        await make_rp(session, provider).metadata()


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(Reply(drop=True), OidcTransientError, id="connection-error"),
        pytest.param(Reply(status=301), OidcDiscoveryError, id="redirect"),
        pytest.param(Reply(status=429), OidcTransientError, id="rate-limited"),
        pytest.param(Reply(status=500), OidcTransientError, id="server-error"),
        pytest.param(Reply(status=503), OidcTransientError, id="unavailable"),
        pytest.param(Reply(status=404), OidcDiscoveryError, id="not-found"),
        pytest.param(Reply(status=400), OidcDiscoveryError, id="bad-request"),
        pytest.param(Reply(body=b"<html>"), OidcDiscoveryError, id="not-json"),
        pytest.param(Reply(body=b"[]"), OidcDiscoveryError, id="not-an-object"),
    ],
)
async def test_discovery_failures(
    session: ClientSession,
    provider: FakeProvider,
    reply: Reply,
    error: type[Exception],
) -> None:
    """Test each failure to fetch the discovery document raises its class."""
    provider.reply("GET", DISCOVERY_PATH, reply)

    with pytest.raises(error) as err:
        await make_rp(session, provider).metadata()

    assert type(err.value) is error


async def test_discover_applies_the_url_rule(session: ClientSession) -> None:
    """Test discover() refuses a URL that fails the rule, before any request."""
    with pytest.raises(ValueError, match="discovery_url"):
        await discover("http://idp.example.com/.well-known/x", session=session)


async def test_discover_allows_http_when_insecure_transport_is_allowed(
    session: ClientSession, http_provider: FakeProvider
) -> None:
    """Test discover() fetches over plain HTTP when the policy allows it."""
    http_provider.serve_discovery()

    metadata = await discover(
        http_provider.url(DISCOVERY_PATH), session=session, policy=INSECURE
    )

    assert metadata.issuer == http_provider.issuer


async def test_discover_refuses_plain_s256(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test discover() applies the PKCE rule without the issuer check."""
    provider.serve_discovery(
        issuer="https://other.example.com", code_challenge_methods_supported=["plain"]
    )

    with pytest.raises(OidcDiscoveryError, match="S256"):
        await discover(provider.url(DISCOVERY_PATH), session=session)


async def test_discovery_url_defaults_to_the_well_known_path(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the document is read from the issuer's well-known path by default."""
    provider.serve_discovery()

    await make_rp(session, provider).metadata()

    assert len(provider.requests_to(DISCOVERY_PATH, "GET")) == 1


async def test_discovery_is_cached_until_the_ttl(
    session: ClientSession, provider: FakeProvider, clock: Clock
) -> None:
    """Test the metadata is fetched again exactly when it is discovery_ttl old."""
    provider.serve_discovery()
    client = make_rp(session, provider)

    await client.metadata()
    clock.tick(client.policy.discovery_ttl - 0.001)
    await client.metadata()
    assert len(provider.requests_to(DISCOVERY_PATH)) == 1

    clock.tick(0.001)
    await client.metadata()
    assert len(provider.requests_to(DISCOVERY_PATH)) == 2


async def test_discovery_failure_is_not_cached(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a failing discovery is fetched again on the next call."""
    provider.reply("GET", DISCOVERY_PATH, Reply(status=503))
    client = make_rp(session, provider)

    with pytest.raises(OidcTransientError):
        await client.metadata()
    provider.serve_discovery()
    metadata = await client.metadata()

    assert metadata.issuer == provider.issuer
    assert len(provider.requests_to(DISCOVERY_PATH)) == 2


async def test_concurrent_metadata_calls_make_one_request(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test several concurrent metadata() calls cause one request."""
    provider.reply(
        "GET",
        DISCOVERY_PATH,
        json_reply(discovery_document(provider.issuer), delay=0.05),
    )
    client = make_rp(session, provider)

    results = await asyncio.gather(*(client.metadata() for _ in range(5)))

    assert len({id(result) for result in results}) == 1
    assert len(provider.requests_to(DISCOVERY_PATH)) == 1


async def test_discovery_issuer_aliases_do_not_apply(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an alias is not accepted as the discovery document's issuer."""
    provider.serve_discovery(issuer="accounts.example.com")
    client = make_rp(session, provider, issuer_aliases=("accounts.example.com",))

    with pytest.raises(OidcDiscoveryError, match="does not match"):
        await client.metadata()


async def test_stale_discovery_is_used_while_the_provider_fails(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test expired metadata is used after a transient failure, up to max_stale."""
    metadata = await rp.metadata()
    clock.tick(rp.policy.discovery_ttl)
    idp.reply("GET", DISCOVERY_PATH, Reply(status=503))

    assert await rp.metadata() is metadata
    assert len(idp.requests_to(DISCOVERY_PATH)) == 2

    clock.tick(rp.policy.max_stale)
    with pytest.raises(OidcTransientError):
        await rp.metadata()
