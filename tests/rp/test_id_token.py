"""ID token verification through the relying party."""

import json
import logging
import time
from typing import Any
import warnings

from aiohttp import ClientSession
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from aiooidc.rp import (
    OidcDiscoveryError,
    OidcIdTokenError,
    OidcSubjectChangedError,
    OidcTransientError,
    Policy,
    RelyingParty,
)
from tests.conftest import Clock, make_rp
from tests.provider import DISCOVERY_PATH, FakeProvider, Reply
from tests.tokens import (
    ALGORITHMS,
    CLIENT_ID,
    KEY_ID,
    SUBJECT,
    at_hash,
    discovery_document,
    id_token_claims,
    jwk,
    make_id_token,
    other_rsa_key,
    private_jwk,
    public_jwk,
    raw_claims,
    sign_raw,
    signing_key,
    weak_rsa_key,
)


async def verify(
    client: RelyingParty,
    token: str,
    *,
    nonce: str | None = None,
    access_token: str | None = None,
    expected_subject: str | None = None,
) -> dict[str, Any]:
    """Verify an ID token, saying None for every optional check by default."""
    return await client.verify_id_token(
        token,
        nonce=nonce,
        access_token=access_token,
        expected_subject=expected_subject,
    )


def _client_with_jwk(
    session: ClientSession,
    provider: FakeProvider,
    *keys: dict[str, Any],
    **discovery: Any,
) -> RelyingParty:
    """Return a client whose provider publishes exactly these keys."""
    provider.serve_discovery(**discovery)
    provider.serve_keys(*keys)
    return make_rp(session, provider)


async def test_verify_id_token(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test a valid ID token is accepted."""
    claims = await verify(
        rp, make_id_token(idp.issuer, nonce="the-nonce"), nonce="the-nonce"
    )

    assert claims["sub"] == SUBJECT
    assert claims["preferred_username"] == "alice"


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"aud": "another-client"}, "invalid_audience"),
        ({"iss": "https://evil.example.com"}, "issuer_mismatch"),
        ({"exp": int(time.time()) - 3600}, "expired"),
        ({"sub": None}, "missing_claim"),
    ],
    ids=["wrong-audience", "wrong-issuer", "expired", "missing-subject"],
)
async def test_verify_id_token_rejects_bad_claims(
    rp: RelyingParty, idp: FakeProvider, overrides: dict[str, Any], reason: str
) -> None:
    """Test ID tokens with unusable registered claims are refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, **overrides))

    assert err.value.reason == reason


async def test_verify_id_token_rejects_foreign_signature(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an ID token signed by another key is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, key=other_rsa_key()))

    assert err.value.reason == "invalid_signature"


async def test_verify_id_token_rejects_symmetric_algorithm(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an ID token signed with the client secret is refused."""
    token = jwt.encode(
        id_token_claims(idp.issuer),
        "a-shared-secret-long-enough-for-hs256",
        algorithm="HS256",
        headers={"kid": KEY_ID},
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token)

    assert err.value.reason == "algorithm_not_accepted"


async def test_verify_id_token_rejects_unsigned_token(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an unsigned ID token is refused."""
    token = sign_raw({"alg": "none"}, json.dumps(id_token_claims(idp.issuer)).encode())
    token = token.rsplit(".", 1)[0] + "."

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token)

    assert err.value.reason == "algorithm_not_accepted"


async def test_verify_id_token_rejects_nonce_mismatch(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an ID token minted for another login attempt is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, nonce="other"), nonce="expected")

    assert err.value.reason == "nonce_mismatch"


async def test_verify_id_token_accepts_matching_at_hash(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an ID token bound to the access token it came with is accepted."""
    claims = await verify(
        rp,
        make_id_token(idp.issuer, at_hash=at_hash("the-access-token")),
        access_token="the-access-token",
    )

    assert claims["sub"] == SUBJECT


async def test_verify_id_token_rejects_foreign_at_hash(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an ID token issued for a different access token is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(
            rp,
            make_id_token(idp.issuer, at_hash=at_hash("another-token")),
            access_token="the-access-token",
        )

    assert err.value.reason == "at_hash_mismatch"


async def test_verify_id_token_rejects_non_ascii_access_token(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a non-ASCII access token fails the binding instead of crashing."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(
            rp,
            make_id_token(idp.issuer, at_hash="unused"),
            access_token="non-ascii-\u00e9",
        )

    assert err.value.reason == "at_hash_mismatch"


async def test_verify_id_token_without_at_hash(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test at_hash stays optional, as the code flow allows."""
    claims = await verify(
        rp, make_id_token(idp.issuer), access_token="the-access-token"
    )

    assert claims["sub"] == SUBJECT


async def test_verify_id_token_at_hash_needs_the_access_token(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test at_hash is skipped when there is no access token to compare with."""
    claims = await verify(
        rp, make_id_token(idp.issuer, at_hash=at_hash("the-access-token"))
    )

    assert claims["sub"] == SUBJECT


async def test_verify_id_token_rejects_foreign_authorized_party(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an ID token authorized for another client is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, azp="another-client"))

    assert err.value.reason == "azp_mismatch"


async def test_verify_id_token_requires_azp_for_multiple_audiences(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a multi audience ID token without an azp claim is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, aud=[CLIENT_ID, "another-client"]))

    assert err.value.reason == "azp_missing"


async def test_verify_id_token_refetches_rotated_keys(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an unknown key id makes the key set be fetched again."""
    provider.serve_discovery()
    provider.serve_keys(jwk(kid="retired-key"))
    client = make_rp(session, provider)
    await verify(client, make_id_token(provider.issuer, headers={"kid": "retired-key"}))

    provider.serve_keys(jwk())

    # Rotation right after a regular fetch still gets the new key.
    claims = await verify(client, make_id_token(provider.issuer))

    assert claims["sub"] == SUBJECT


async def test_verify_id_token_refuses_another_subject(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a refreshed ID token must keep the subject of the session."""
    token = make_id_token(idp.issuer, sub="someone-else")

    with pytest.raises(OidcSubjectChangedError) as err:
        await verify(rp, token, expected_subject=SUBJECT)
    assert err.value.reason == "subject_changed"
    assert (await verify(rp, token))["sub"] == "someone-else"


async def test_unknown_key_ids_refetch_once_per_window(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test bogus key ids can't make the relying party hammer the provider."""
    await verify(rp, make_id_token(idp.issuer))
    bogus = jwt.encode(
        {"iss": idp.issuer}, signing_key(), algorithm="RS256", headers={"kid": "bogus"}
    )

    for _ in range(3):
        with pytest.raises(OidcIdTokenError) as err:
            await verify(rp, bogus)
        assert err.value.reason == "unknown_key"
    assert len(idp.requests_to("/jwks")) == 2

    clock.tick(rp.policy.jwks_refetch_cooldown)
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, bogus)
    assert err.value.reason == "unknown_key"
    assert len(idp.requests_to("/jwks")) == 3


async def test_verify_id_token_rejects_malformed_jwks(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a non-object key set is reported as an ID token error."""
    provider.serve_discovery()
    provider.reply_json("GET", "/jwks", [])
    client = make_rp(session, provider)

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer))

    assert err.value.reason == "key_set_invalid"


@pytest.mark.parametrize(
    ("metadata", "reason"),
    [
        ({"use": "enc"}, "key_not_for_signatures"),
        ({"key_ops": ["encrypt"]}, "key_not_for_signatures"),
        # A malformed key is dropped when the key set loads.
        ({"key_ops": "verify"}, "key_set_invalid"),
        ({"use": 1}, "key_set_invalid"),
    ],
    ids=["encryption-use", "no-verify-operation", "malformed-ops", "malformed-use"],
)
async def test_verify_id_token_rejects_a_key_not_published_for_signing(
    session: ClientSession,
    provider: FakeProvider,
    metadata: dict[str, Any],
    reason: str,
) -> None:
    """Test a key the issuer did not publish for verifying is not trusted."""
    client = _client_with_jwk(session, provider, jwk(**metadata))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer))

    assert err.value.reason == reason


@pytest.mark.parametrize(
    "metadata",
    [{}, {"use": None}, {"key_ops": ["verify"]}, {"use": None, "key_ops": None}],
    ids=["declared-sig", "no-use", "verify-operation", "no-metadata"],
)
async def test_verify_id_token_accepts_a_signing_key(
    session: ClientSession, provider: FakeProvider, metadata: dict[str, Any]
) -> None:
    """Test optional JWK metadata staying absent keeps normal providers working."""
    client = _client_with_jwk(session, provider, jwk(**metadata))

    claims = await verify(client, make_id_token(provider.issuer))

    assert claims["sub"] == SUBJECT


async def test_verify_id_token_rejects_a_key_of_another_type(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a published key that can't verify the token's algorithm is refused."""
    ec_key = public_jwk(signing_key("ES256"))
    client = _client_with_jwk(session, provider, ec_key | {"kid": KEY_ID, "use": "sig"})

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer))

    assert err.value.reason == "key_type_mismatch"


async def test_verify_id_token_binds_the_algorithm_the_key_declares(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a key declaring one algorithm cannot verify another."""
    client = _client_with_jwk(
        session,
        provider,
        jwk(alg="RS256"),
        id_token_signing_alg_values_supported=["RS256", "RS512"],
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, algorithm="RS512"))

    assert err.value.reason == "invalid_signature"


async def test_verify_id_token_allows_any_advertised_algorithm_without_a_declaration(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a key that declares no algorithm is not pinned to a guessed one."""
    client = _client_with_jwk(
        session,
        provider,
        jwk(alg=None),
        id_token_signing_alg_values_supported=["RS256", "RS512"],
    )

    claims = await verify(client, make_id_token(provider.issuer, algorithm="RS512"))

    assert claims["sub"] == SUBJECT


@pytest.mark.parametrize("algorithm", ALGORITHMS)
async def test_every_algorithm_verifies(
    session: ClientSession, provider: FakeProvider, algorithm: str
) -> None:
    """Test a token signed with each allowed algorithm verifies."""
    client = _client_with_jwk(
        session,
        provider,
        jwk(algorithm),
        id_token_signing_alg_values_supported=[algorithm],
    )

    claims = await verify(client, make_id_token(provider.issuer, algorithm=algorithm))

    assert claims["sub"] == SUBJECT


@pytest.mark.parametrize("algorithm", ALGORITHMS)
async def test_every_algorithm_refuses_a_key_of_another_type(
    session: ClientSession, provider: FakeProvider, algorithm: str
) -> None:
    """Test the same token against a key of another type is refused."""
    other = "ES256" if algorithm.startswith(("RS", "PS")) else "RS256"
    client = _client_with_jwk(
        session,
        provider,
        jwk(other),
        id_token_signing_alg_values_supported=[algorithm],
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, algorithm=algorithm))

    assert err.value.reason == "key_type_mismatch"


async def test_rs256_is_assumed_when_discovery_is_silent(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test RS256 is accepted, and only it, without advertised algorithms."""
    client = _client_with_jwk(session, provider, jwk(alg=None))
    document = discovery_document(provider.issuer)
    del document["id_token_signing_alg_values_supported"]
    provider.reply_json("GET", DISCOVERY_PATH, document)

    assert (await verify(client, make_id_token(provider.issuer)))["sub"] == SUBJECT
    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, algorithm="RS384"))
    assert err.value.reason == "algorithm_not_accepted"


async def test_no_accepted_algorithm(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a provider that only advertises algorithms outside the allowlist."""
    client = _client_with_jwk(
        session, provider, jwk(), id_token_signing_alg_values_supported=["HS256"]
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer))

    assert err.value.reason == "no_accepted_algorithm"


async def test_policy_shrinks_the_allowlist(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an algorithm the policy leaves out is not accepted."""
    provider.serve_discovery(id_token_signing_alg_values_supported=["RS256", "ES256"])
    provider.serve_keys(jwk("ES256"))
    client = make_rp(
        session,
        provider,
        policy=Policy(allowed_algorithms=frozenset({"RS256"})),
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, algorithm="ES256"))

    assert err.value.reason == "algorithm_not_accepted"


async def test_hs256_signed_with_the_public_key_is_refused(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the HMAC key confusion attack stops at the algorithm check."""
    client = _client_with_jwk(
        session,
        provider,
        jwk(),
        id_token_signing_alg_values_supported=["RS256", "HS256"],
    )
    token = sign_raw(
        {"alg": "HS256", "kid": KEY_ID},
        json.dumps(id_token_claims(provider.issuer)).encode(),
        algorithm="HS256",
        key=json.dumps(jwk()).encode(),
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, token)

    assert err.value.reason == "algorithm_not_accepted"


@pytest.mark.parametrize(
    "alg", [["RS256"], {"RS256": True}, None, 1], ids=["list", "object", "null", "int"]
)
async def test_header_alg_of_another_type_is_refused(
    rp: RelyingParty, idp: FakeProvider, alg: Any
) -> None:
    """Test an alg that is not a string is refused, not looked up."""
    token = sign_raw(
        {"alg": alg, "kid": KEY_ID}, json.dumps(id_token_claims(idp.issuer)).encode()
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token)

    assert err.value.reason == "algorithm_not_accepted"


@pytest.mark.parametrize(
    "token",
    ["", "not-a-token", "a.b.c", "....", "\ud800.a.b"],
    ids=["empty", "garbage", "bad-segments", "dots", "lone-surrogate"],
)
async def test_malformed_token(rp: RelyingParty, idp: FakeProvider, token: str) -> None:
    """Test a token whose header cannot be read is malformed."""
    del idp
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token)

    assert err.value.reason == "malformed"


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        pytest.param({"nbf": int(time.time()) + 3600}, "not_yet_valid", id="nbf"),
        pytest.param({"iat": int(time.time()) + 3600}, "not_yet_valid", id="iat"),
        pytest.param({"iat": "yesterday"}, "invalid", id="iat-not-a-number"),
        pytest.param({"exp": None}, "missing_claim", id="no-exp"),
        pytest.param({"iat": None}, "missing_claim", id="no-iat"),
        pytest.param({"iss": None}, "missing_claim", id="no-iss"),
        pytest.param({"aud": None}, "missing_claim", id="no-aud"),
        pytest.param({"iss": [None]}, "issuer_mismatch", id="iss-list"),
        pytest.param({"iss": {"a": 1}}, "issuer_mismatch", id="iss-object"),
        pytest.param({"iss": 1}, "issuer_mismatch", id="iss-number"),
        pytest.param({"azp": ""}, "azp_mismatch", id="azp-empty"),
    ],
)
async def test_claim_failures(
    rp: RelyingParty, idp: FakeProvider, claims: dict[str, Any], reason: str
) -> None:
    """Test each claim failure names its reason."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, **claims))

    assert err.value.reason == reason


async def test_iss_list_is_refused_with_aliases(
    session: ClientSession, idp: FakeProvider
) -> None:
    """Test a list iss ends as issuer_mismatch, not TypeError, with aliases set."""
    client = make_rp(session, idp, issuer_aliases=("a", "b"))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(idp.issuer, iss=["a"]))

    assert err.value.reason == "issuer_mismatch"


async def test_issuer_alias_is_accepted(
    session: ClientSession, idp: FakeProvider
) -> None:
    """Test an alias of the issuer is accepted in the iss claim."""
    client = make_rp(
        session,
        idp,
        issuer_aliases=("accounts.example.com",),
    )

    claims = await verify(client, make_id_token(idp.issuer, iss="accounts.example.com"))

    assert claims["iss"] == "accounts.example.com"


@pytest.mark.parametrize(
    ("aud", "azp"),
    [
        pytest.param([CLIENT_ID], None, id="single-audience-list"),
        pytest.param([CLIENT_ID, "other"], CLIENT_ID, id="several-with-azp"),
        pytest.param(CLIENT_ID, CLIENT_ID, id="azp-for-one-audience"),
    ],
)
async def test_audiences_accepted(
    rp: RelyingParty, idp: FakeProvider, aud: Any, azp: str | None
) -> None:
    """Test the audience shapes that are accepted."""
    claims = await verify(rp, make_id_token(idp.issuer, aud=aud, azp=azp))

    assert claims["sub"] == SUBJECT


async def test_nonce_none_does_not_look_at_the_claim(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a refreshed ID token is verified without a nonce."""
    claims = await verify(rp, make_id_token(idp.issuer, nonce="whatever"))

    assert claims["nonce"] == "whatever"


async def test_nonce_required_when_given(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test a token without a nonce claim is refused when a nonce is expected."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer), nonce="expected")

    assert err.value.reason == "nonce_mismatch"


@pytest.mark.parametrize("algorithm", ["RS256", "RS384", "RS512", "ES256", "ES384"])
async def test_at_hash_for_each_digest_size(
    session: ClientSession, provider: FakeProvider, algorithm: str
) -> None:
    """Test at_hash uses the digest of the signing algorithm."""
    client = _client_with_jwk(
        session,
        provider,
        jwk(algorithm),
        id_token_signing_alg_values_supported=[algorithm],
    )
    matching = make_id_token(
        provider.issuer, algorithm=algorithm, at_hash=at_hash("at", algorithm)
    )
    # The SHA-256 hash, which only RS256 and ES256 use.
    sha256 = make_id_token(provider.issuer, algorithm=algorithm, at_hash=at_hash("at"))

    assert (await verify(client, matching, access_token="at"))["sub"] == SUBJECT
    if algorithm.endswith("256"):
        return
    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, sha256, access_token="at")
    assert err.value.reason == "at_hash_mismatch"


async def test_at_hash_null_is_not_checked(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test at_hash null counts as absent."""
    token = sign_raw(
        {"alg": "RS256", "kid": KEY_ID},
        json.dumps(id_token_claims(idp.issuer, at_hash=None)).encode(),
    )

    claims = await verify(rp, token, access_token="at")

    assert claims["at_hash"] is None


async def test_eddsa_at_hash_is_accepted_with_a_warning(
    session: ClientSession, provider: FakeProvider, caplog: pytest.LogCaptureFixture
) -> None:
    """Test EdDSA, which has no defined digest, accepts at_hash and warns."""
    client = _client_with_jwk(
        session, provider, jwk("EdDSA"), id_token_signing_alg_values_supported=["EdDSA"]
    )
    token = make_id_token(provider.issuer, algorithm="EdDSA", at_hash="anything")

    with caplog.at_level(logging.WARNING):
        claims = await verify(client, token, access_token="at")

    assert claims["sub"] == SUBJECT
    assert "binding is unverified" in caplog.text


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(Reply(status=503), OidcTransientError, id="unavailable"),
        pytest.param(Reply(drop=True), OidcTransientError, id="unreachable"),
        pytest.param(Reply(status=404), OidcDiscoveryError, id="not-found"),
        pytest.param(Reply(body=b"nope"), OidcDiscoveryError, id="not-json"),
    ],
)
async def test_key_set_fetch_failure_is_not_an_id_token_error(
    session: ClientSession,
    provider: FakeProvider,
    reply: Reply,
    error: type[Exception],
) -> None:
    """Test a failure to fetch the key set passes through as fetching errors."""
    provider.serve_discovery()
    provider.reply("GET", "/jwks", reply)
    client = make_rp(session, provider)

    with pytest.raises(error) as err:
        await verify(client, make_id_token(provider.issuer))

    assert type(err.value) is error


async def test_metadata_failure_passes_through(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a failure to fetch the metadata passes through unchanged."""
    provider.reply("GET", DISCOVERY_PATH, Reply(status=500))
    client = make_rp(session, provider)

    with pytest.raises(OidcTransientError):
        await verify(client, make_id_token(provider.issuer))


async def test_failed_key_set_fetch_keeps_the_cache(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test a failed refetch leaves the cached key set as it was."""
    await verify(rp, make_id_token(idp.issuer))
    clock.tick(rp.policy.jwks_ttl)
    idp.reply("GET", "/jwks", Reply(status=503))

    with pytest.raises(OidcTransientError):
        await verify(rp, make_id_token(idp.issuer))
    idp.serve_keys()
    clock.tick(1)

    assert (await verify(rp, make_id_token(idp.issuer)))["sub"] == SUBJECT


async def test_key_set_is_cached_until_the_ttl(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test the key set is fetched again exactly when it is jwks_ttl old."""
    await verify(rp, make_id_token(idp.issuer))
    clock.tick(rp.policy.jwks_ttl - 0.001)
    await verify(rp, make_id_token(idp.issuer))
    assert len(idp.requests_to("/jwks")) == 1

    clock.tick(0.001)
    await verify(rp, make_id_token(idp.issuer))
    assert len(idp.requests_to("/jwks")) == 2


async def test_token_without_kid_uses_the_only_key(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a key set with a single key does not have to label it."""
    client = _client_with_jwk(session, provider, jwk(kid=None))

    claims = await verify(client, make_id_token(provider.issuer, headers={}))

    assert claims["sub"] == SUBJECT


async def test_token_without_kid_and_several_keys(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a token without kid matches no key when the set holds several."""
    client = _client_with_jwk(session, provider, jwk(), jwk("ES256", kid="ec"))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, headers={}))

    assert err.value.reason == "unknown_key"


async def test_key_with_a_non_string_kid_is_kept(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a key whose kid is not a string still serves a token without kid."""
    client = _client_with_jwk(session, provider, jwk(kid=7))

    claims = await verify(client, make_id_token(provider.issuer, headers={}))

    assert claims["sub"] == SUBJECT


async def test_symmetric_key_is_refused_by_type(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an oct key in the key set is parsed, then refused by its type."""
    oct_key = {"kty": "oct", "k": "c2VjcmV0LXNlY3JldC1zZWNyZXQ", "kid": KEY_ID}
    client = _client_with_jwk(session, provider, oct_key)

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer))

    assert err.value.reason == "key_type_mismatch"


@pytest.mark.parametrize("algorithm", ["RS256", "ES256", "EdDSA"])
async def test_private_key_alone_is_ignored(
    session: ClientSession,
    provider: FakeProvider,
    caplog: pytest.LogCaptureFixture,
    algorithm: str,
) -> None:
    """Test a key set that only publishes a private key has no usable key."""
    key = private_jwk(signing_key(algorithm)) | {"kid": KEY_ID, "alg": algorithm}
    client = _client_with_jwk(
        session, provider, key, id_token_signing_alg_values_supported=[algorithm]
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, algorithm=algorithm))

    assert err.value.reason == "key_set_invalid"
    assert "private key" in caplog.text


@pytest.mark.parametrize("algorithm", ["RS256", "ES256", "EdDSA"])
async def test_private_key_next_to_a_good_key(
    session: ClientSession, provider: FakeProvider, algorithm: str
) -> None:
    """Test the good key still verifies when a private key is published."""
    leaked = private_jwk(signing_key(algorithm)) | {"kid": "leaked", "alg": algorithm}
    client = _client_with_jwk(
        session,
        provider,
        leaked,
        jwk(algorithm),
        id_token_signing_alg_values_supported=[algorithm],
    )

    assert (await verify(client, make_id_token(provider.issuer, algorithm=algorithm)))[
        "sub"
    ] == SUBJECT
    with pytest.raises(OidcIdTokenError) as err:
        await verify(
            client,
            make_id_token(
                provider.issuer, algorithm=algorithm, headers={"kid": "leaked"}
            ),
        )
    assert err.value.reason == "unknown_key"


MALFORMED_KEYS = {
    "not-an-object": ["RSA"],
    "use-null": jwk(use=None) | {"use": None},
    "key-ops-null": jwk() | {"key_ops": None},
    "key-ops-not-strings": jwk() | {"key_ops": [1]},
    "no-kty": {"n": "AQAB", "e": "AQAB"},
    "unknown-kty": {"kty": "XYZ"},
    "kty-list": {"kty": ["RSA"]},
    "alg-list": jwk() | {"alg": ["RS256"]},
    "alg-object": jwk() | {"alg": {"a": 1}},
    "alg-number": jwk() | {"alg": 1},
    "alg-none": jwk() | {"alg": "none"},
    "alg-unknown": jwk() | {"alg": "XYZ"},
    "n-number": {"kty": "RSA", "n": 1, "e": "AQAB"},
    "n-not-base64": {"kty": "RSA", "n": "!!!", "e": "AQAB"},
    "no-n": {"kty": "RSA", "e": "AQAB"},
    "ec-coordinates-numbers": {"kty": "EC", "crv": "P-256", "x": 1, "y": 2},
    "ec-not-on-curve": {"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA"},
    "ec-unknown-curve": {"kty": "EC", "crv": "P-1"},
    "okp-x-number": {"kty": "OKP", "crv": "Ed25519", "x": 1},
    "okp-x25519": {"kty": "OKP", "crv": "X25519", "x": "AAAA"},
    "oct-no-k": {"kty": "oct"},
    "oct-k-number": {"kty": "oct", "k": 1},
    "rsa-d-number": jwk() | {"d": 1},
    "rsa-d-partial": jwk() | {"d": "AQAB"},
}


@pytest.mark.parametrize("key", MALFORMED_KEYS.values(), ids=MALFORMED_KEYS.keys())
async def test_malformed_key_is_ignored(
    session: ClientSession, provider: FakeProvider, key: Any
) -> None:
    """Test one malformed key is ignored and does not take the set down."""
    alone = _client_with_jwk(session, provider, key)
    with pytest.raises(OidcIdTokenError) as err:
        await verify(alone, make_id_token(provider.issuer))
    assert err.value.reason == "key_set_invalid"

    with_good = _client_with_jwk(session, provider, key, jwk())
    assert (await verify(with_good, make_id_token(provider.issuer)))["sub"] == SUBJECT


HOSTILE_PAYLOADS = {
    "exp-infinite": b'"exp": 1e999',
    "iat-infinite": b'"iat": 1e999',
    "nbf-infinite": b'"nbf": 1e999',
    "exp-list": b'"exp": [1]',
    "iat-list": b'"iat": [1]',
    "deep": b'"x": ' + b"[" * 100000 + b"]" * 100000,
}


@pytest.mark.parametrize(
    "member", HOSTILE_PAYLOADS.values(), ids=HOSTILE_PAYLOADS.keys()
)
async def test_hostile_claims_are_refused(
    rp: RelyingParty, idp: FakeProvider, member: bytes
) -> None:
    """Test validly signed hostile claims end as an ID token error."""
    claims = json.dumps(id_token_claims(idp.issuer)).encode()
    name = member.split(b":", 1)[0]
    # Replace the member if the claims have it, else add it.
    kept = b", ".join(
        part for part in claims[1:-1].split(b", ") if not part.startswith(name + b":")
    )
    token = sign_raw(
        {"alg": "RS256", "kid": KEY_ID}, b"{" + kept + b", " + member + b"}"
    )

    with pytest.raises(OidcIdTokenError):
        await verify(rp, token)


async def test_decode_errors_of_older_pyjwt_are_refused(
    rp: RelyingParty, idp: FakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test an exception older PyJWT lets escape from decode ends as invalid."""

    def overflow(*_args: object, **_kwargs: object) -> None:
        raise OverflowError("cannot convert float infinity to integer")

    monkeypatch.setattr(jwt, "decode", overflow)

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer))

    assert err.value.reason == "invalid"


@pytest.mark.parametrize(
    "members",
    [
        pytest.param({"sub": '"\\ud800"'}, id="sub-lone-surrogate"),
        pytest.param({"name": '"x\\udc00"'}, id="claim-lone-surrogate"),
        pytest.param({"groups": '["a", ["\\ud83d"]]'}, id="nested-lone-surrogate"),
        pytest.param({"score": "NaN"}, id="nan"),
        pytest.param({"score": "Infinity"}, id="infinity"),
        pytest.param({"score": "-Infinity"}, id="minus-infinity"),
        pytest.param({"score": "1e999"}, id="overflow"),
    ],
)
async def test_claims_must_be_strict_json(
    rp: RelyingParty, idp: FakeProvider, members: dict[str, str]
) -> None:
    """Test a signed token whose claims are not strict JSON is refused."""
    token = sign_raw({"alg": "RS256", "kid": KEY_ID}, raw_claims(idp.issuer, **members))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token)

    assert err.value.reason == "invalid"


async def test_claims_with_a_surrogate_pair_are_accepted(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an escaped surrogate pair is a valid character, not a lone surrogate."""
    token = sign_raw(
        {"alg": "RS256", "kid": KEY_ID},
        raw_claims(idp.issuer, name='"\\ud83d\\ude00"'),
    )

    claims = await verify(rp, token)

    assert claims["name"] == "\U0001f600"


async def test_empty_subject_is_refused(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test sub must be a non-empty string."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, sub=""))

    assert err.value.reason == "missing_claim"


async def test_one_character_subject_is_accepted(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test the shortest non-empty subject passes."""
    assert (await verify(rp, make_id_token(idp.issuer, sub="a")))["sub"] == "a"


def _weak_jwk(kid: str = KEY_ID) -> dict[str, Any]:
    """Return the 1024-bit public key as a JWK."""
    return public_jwk(weak_rsa_key()) | {"kid": kid, "alg": "RS256", "use": "sig"}


def _weak_token(issuer: str, kid: str = KEY_ID) -> str:
    """Return a token signed with the 1024-bit key."""
    return sign_raw(
        {"alg": "RS256", "kid": kid},
        json.dumps(id_token_claims(issuer)).encode(),
        key=weak_rsa_key(),
    )


async def test_weak_rsa_key_alone_is_ignored(
    session: ClientSession, provider: FakeProvider, caplog: pytest.LogCaptureFixture
) -> None:
    """Test an RSA key below 2048 bits is ignored with a warning."""
    client = _client_with_jwk(session, provider, _weak_jwk())

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, _weak_token(provider.issuer))

    assert err.value.reason == "key_set_invalid"
    assert "1024 bits" in caplog.text


async def test_weak_rsa_key_next_to_a_good_key(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the good key verifies and a token of the weak key is unknown."""
    client = _client_with_jwk(session, provider, _weak_jwk("weak"), jwk())

    assert (await verify(client, make_id_token(provider.issuer)))["sub"] == SUBJECT
    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, _weak_token(provider.issuer, "weak"))
    assert err.value.reason == "unknown_key"


async def test_2048_bit_rsa_key_is_accepted_without_a_warning(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test 2048 bits pass, and no InsecureKeyLengthWarning can escape."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        claims = await verify(rp, make_id_token(idp.issuer))

    assert claims["sub"] == SUBJECT
    key = signing_key()
    assert isinstance(key, rsa.RSAPrivateKey)
    assert key.key_size == 2048


async def test_invalid_key_set_after_expiry_is_fetched_again(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test an unusable key set is not cached: the next call fetches again."""
    await verify(rp, make_id_token(idp.issuer))
    clock.tick(rp.policy.jwks_ttl)
    idp.reply_json("GET", "/jwks", {"keys": []})

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer))
    assert err.value.reason == "key_set_invalid"
    fetches = len(idp.requests_to("/jwks"))

    idp.serve_keys()
    assert (await verify(rp, make_id_token(idp.issuer)))["sub"] == SUBJECT
    assert len(idp.requests_to("/jwks")) == fetches + 1
