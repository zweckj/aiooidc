"""ID token verification through the relying party."""

import asyncio
import json
import logging
import time
from typing import Any
import warnings

from aiohttp import ClientSession
from cryptography.hazmat.primitives.asymmetric import ec, ed448, rsa
import jwt
import pytest

from aiooidc._core.decoding import MAX_JSON_DEPTH
from aiooidc.rp import (
    IdTokenErrorReason,
    OidcConfigurationError,
    OidcDiscoveryError,
    OidcIdTokenError,
    OidcSubjectChangedError,
    OidcTransientError,
    Policy,
    RelyingParty,
    SigningAlgorithm,
)
from tests.conftest import Clock, make_rp
from tests.provider import DISCOVERY_PATH, FakeProvider, Reply
from tests.tokens import (
    ALGORITHMS,
    CLIENT_ID,
    KEY_ID,
    NONCE,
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
    sign_ec_on_any_curve,
    sign_raw,
    signing_key,
    weak_rsa_key,
)


async def verify(
    client: RelyingParty,
    token: str,
    *,
    nonce: str = NONCE,
    access_token: str | None = None,
    max_age: int | None = None,
) -> dict[str, Any]:
    """Verify the ID token of a sign-in, with the test nonce by default."""
    return await client.verify_id_token(
        token, nonce=nonce, access_token=access_token, max_age=max_age
    )


async def refreshed(
    client: RelyingParty, token: str, original_claims: dict[str, Any]
) -> dict[str, Any]:
    """Verify an ID token returned by refresh against the claims of the sign-in."""
    return await client.verify_id_token(
        token, original_claims=original_claims, access_token=None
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
        ({"aud": "another-client"}, IdTokenErrorReason.INVALID_AUDIENCE),
        ({"iss": "https://evil.example.com"}, IdTokenErrorReason.ISSUER_MISMATCH),
        ({"exp": int(time.time()) - 3600}, IdTokenErrorReason.EXPIRED),
        ({"sub": None}, IdTokenErrorReason.MISSING_CLAIM),
    ],
    ids=["wrong-audience", "wrong-issuer", "expired", "missing-subject"],
)
async def test_verify_id_token_rejects_bad_claims(
    rp: RelyingParty,
    idp: FakeProvider,
    overrides: dict[str, Any],
    reason: IdTokenErrorReason,
) -> None:
    """Test ID tokens with unusable registered claims are refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, **overrides))

    assert err.value.reason is reason


async def test_verify_id_token_rejects_foreign_signature(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an ID token signed by another key is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, key=other_rsa_key()))

    assert err.value.reason is IdTokenErrorReason.INVALID_SIGNATURE
    # The token names its key, so the key set is not fetched again.
    assert len(idp.requests_to("/jwks")) == 1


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

    assert err.value.reason is IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED


async def test_verify_id_token_rejects_unsigned_token(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an unsigned ID token is refused."""
    token = sign_raw({"alg": "none"}, json.dumps(id_token_claims(idp.issuer)).encode())
    token = token.rsplit(".", 1)[0] + "."

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token)

    assert err.value.reason is IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED


async def test_verify_id_token_rejects_nonce_mismatch(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an ID token minted for another login attempt is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, nonce="other"), nonce="expected")

    assert err.value.reason is IdTokenErrorReason.NONCE_MISMATCH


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

    assert err.value.reason is IdTokenErrorReason.AT_HASH_MISMATCH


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

    assert err.value.reason is IdTokenErrorReason.AT_HASH_MISMATCH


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

    assert err.value.reason is IdTokenErrorReason.AZP_MISMATCH


async def test_verify_id_token_requires_azp_for_multiple_audiences(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a multi audience ID token without an azp claim is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, aud=[CLIENT_ID, "another-client"]))

    assert err.value.reason is IdTokenErrorReason.AZP_MISSING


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
    original = id_token_claims(idp.issuer)
    token = make_id_token(idp.issuer, sub="someone-else")

    with pytest.raises(OidcSubjectChangedError) as err:
        await refreshed(rp, token, original)
    assert err.value.reason is IdTokenErrorReason.SUBJECT_CHANGED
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
        assert err.value.reason is IdTokenErrorReason.UNKNOWN_KEY
    assert len(idp.requests_to("/jwks")) == 2

    clock.tick(rp.policy.refetch_cooldown)
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, bogus)
    assert err.value.reason is IdTokenErrorReason.UNKNOWN_KEY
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

    assert err.value.reason is IdTokenErrorReason.KEY_SET_INVALID


@pytest.mark.parametrize(
    ("metadata", "reason"),
    [
        ({"use": "enc"}, IdTokenErrorReason.KEY_NOT_FOR_SIGNATURES),
        ({"key_ops": ["encrypt"]}, IdTokenErrorReason.KEY_NOT_FOR_SIGNATURES),
        # A malformed key is dropped when the key set loads.
        ({"key_ops": "verify"}, IdTokenErrorReason.KEY_SET_INVALID),
        ({"use": 1}, IdTokenErrorReason.KEY_SET_INVALID),
    ],
    ids=["encryption-use", "no-verify-operation", "malformed-ops", "malformed-use"],
)
async def test_verify_id_token_rejects_a_key_not_published_for_signing(
    session: ClientSession,
    provider: FakeProvider,
    metadata: dict[str, Any],
    reason: IdTokenErrorReason,
) -> None:
    """Test a key the issuer did not publish for verifying is not trusted."""
    client = _client_with_jwk(session, provider, jwk(**metadata))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer))

    assert err.value.reason is reason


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

    assert err.value.reason is IdTokenErrorReason.KEY_TYPE_MISMATCH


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

    assert err.value.reason is IdTokenErrorReason.INVALID_SIGNATURE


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

    assert err.value.reason is IdTokenErrorReason.KEY_TYPE_MISMATCH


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
    assert err.value.reason is IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED


async def test_no_accepted_algorithm(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a provider that only advertises algorithms outside the allowlist."""
    client = _client_with_jwk(
        session, provider, jwk(), id_token_signing_alg_values_supported=["HS256"]
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer))

    assert err.value.reason is IdTokenErrorReason.NO_ACCEPTED_ALGORITHM


async def test_policy_shrinks_the_allowlist(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an algorithm the policy leaves out is not accepted."""
    provider.serve_discovery(id_token_signing_alg_values_supported=["RS256", "ES256"])
    provider.serve_keys(jwk("ES256"))
    client = make_rp(
        session,
        provider,
        policy=Policy(allowed_algorithms=frozenset({SigningAlgorithm.RS256})),
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, algorithm="ES256"))

    assert err.value.reason is IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED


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

    assert err.value.reason is IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED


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

    assert err.value.reason is IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED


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

    assert err.value.reason is IdTokenErrorReason.MALFORMED


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        pytest.param(
            {"nbf": int(time.time()) + 3600}, IdTokenErrorReason.NOT_YET_VALID, id="nbf"
        ),
        pytest.param(
            {"iat": int(time.time()) + 3600}, IdTokenErrorReason.NOT_YET_VALID, id="iat"
        ),
        pytest.param(
            {"iat": "yesterday"}, IdTokenErrorReason.INVALID, id="iat-not-a-number"
        ),
        pytest.param({"exp": None}, IdTokenErrorReason.MISSING_CLAIM, id="no-exp"),
        pytest.param({"iat": None}, IdTokenErrorReason.MISSING_CLAIM, id="no-iat"),
        pytest.param({"iss": None}, IdTokenErrorReason.MISSING_CLAIM, id="no-iss"),
        pytest.param({"aud": None}, IdTokenErrorReason.MISSING_CLAIM, id="no-aud"),
        pytest.param({"iss": [None]}, IdTokenErrorReason.INVALID, id="iss-list"),
        pytest.param({"iss": {"a": 1}}, IdTokenErrorReason.INVALID, id="iss-object"),
        pytest.param({"iss": 1}, IdTokenErrorReason.INVALID, id="iss-number"),
        pytest.param({"iss": "other"}, IdTokenErrorReason.ISSUER_MISMATCH, id="iss"),
        pytest.param({"azp": ""}, IdTokenErrorReason.AZP_MISMATCH, id="azp-empty"),
    ],
)
async def test_claim_failures(
    rp: RelyingParty,
    idp: FakeProvider,
    claims: dict[str, Any],
    reason: IdTokenErrorReason,
) -> None:
    """Test each claim failure names its reason."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer, **claims))

    assert err.value.reason is reason


async def test_iss_list_is_refused_with_aliases(
    session: ClientSession, idp: FakeProvider
) -> None:
    """Test a list iss is invalid, not a TypeError, with aliases set."""
    client = make_rp(session, idp, issuer_aliases=("a", "b"))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(idp.issuer, iss=["a"]))

    assert err.value.reason is IdTokenErrorReason.INVALID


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
        pytest.param(CLIENT_ID, CLIENT_ID, id="azp-for-one-audience"),
    ],
)
async def test_audiences_accepted(
    rp: RelyingParty, idp: FakeProvider, aud: Any, azp: str | None
) -> None:
    """Test the audience shapes that are accepted."""
    claims = await verify(rp, make_id_token(idp.issuer, aud=aud, azp=azp))

    assert claims["sub"] == SUBJECT


@pytest.mark.parametrize(
    ("nonce", "original_claims"),
    [(None, None), (NONCE, {"sub": SUBJECT})],
    ids=["neither", "both"],
)
async def test_nonce_or_original_claims(
    rp: RelyingParty,
    idp: FakeProvider,
    nonce: str | None,
    original_claims: dict[str, Any] | None,
) -> None:
    """Test exactly one of nonce and original_claims is required, before any I/O."""
    with pytest.raises(OidcConfigurationError, match="exactly one"):
        await rp.verify_id_token(  # ty: ignore[no-matching-overload]  # the point of the test
            make_id_token(idp.issuer),
            nonce=nonce,
            original_claims=original_claims,
            access_token=None,
        )

    assert not idp.requests


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"nonce": None},
        {"auth_time": None},
        {"iat": int(time.time()) + 5},
        {"aud": [CLIENT_ID]},
        {"at_hash": "not-checked-without-access-token"},
    ],
    ids=["same", "no-nonce", "no-auth-time", "new-iat", "aud-as-list", "at-hash"],
)
async def test_refreshed_token_accepted(
    rp: RelyingParty, idp: FakeProvider, changes: dict[str, Any]
) -> None:
    """Test a refreshed ID token that keeps what OpenID Connect Core 12.2 asks."""
    original = id_token_claims(idp.issuer, auth_time=1_700_000_000)
    members: dict[str, Any] = {"auth_time": 1_700_000_000} | changes
    token = make_id_token(idp.issuer, **members)

    assert (await refreshed(rp, token, original))["sub"] == SUBJECT


@pytest.mark.parametrize(
    ("original", "changes", "reason"),
    [
        pytest.param(
            {}, {"nonce": "other"}, IdTokenErrorReason.NONCE_MISMATCH, id="nonce"
        ),
        pytest.param(
            {"nonce": None}, {}, IdTokenErrorReason.NONCE_MISMATCH, id="nonce-added"
        ),
        pytest.param(
            {},
            {"auth_time": 1_700_000_001},
            IdTokenErrorReason.CHANGED_ON_REFRESH,
            id="auth-time",
        ),
        pytest.param(
            {},
            {"azp": CLIENT_ID},
            IdTokenErrorReason.CHANGED_ON_REFRESH,
            id="azp-added",
        ),
        pytest.param(
            {"azp": CLIENT_ID}, {}, IdTokenErrorReason.CHANGED_ON_REFRESH, id="azp-gone"
        ),
        pytest.param(
            {"aud": [CLIENT_ID, "other"], "azp": CLIENT_ID},
            {"azp": CLIENT_ID},
            IdTokenErrorReason.CHANGED_ON_REFRESH,
            id="aud",
        ),
        pytest.param(
            {"aud": 1}, {}, IdTokenErrorReason.CHANGED_ON_REFRESH, id="aud-unreadable"
        ),
        pytest.param(
            {"iss": "alias"}, {}, IdTokenErrorReason.CHANGED_ON_REFRESH, id="iss"
        ),
        pytest.param(
            {"sub": None}, {}, IdTokenErrorReason.SUBJECT_CHANGED, id="no-sub"
        ),
    ],
)
async def test_refreshed_token_refused(
    rp: RelyingParty,
    idp: FakeProvider,
    original: dict[str, Any],
    changes: dict[str, Any],
    reason: IdTokenErrorReason,
) -> None:
    """Test a refreshed ID token that changed what it has to keep."""
    claims = id_token_claims(idp.issuer, auth_time=1_700_000_000) | original
    members: dict[str, Any] = {"auth_time": 1_700_000_000} | changes
    token = make_id_token(idp.issuer, **members)

    with pytest.raises(OidcIdTokenError) as err:
        await refreshed(rp, token, claims)

    assert err.value.reason is reason


async def test_refreshed_token_names_every_change(
    session: ClientSession, idp: FakeProvider
) -> None:
    """Test the message lists every claim that changed."""
    client = make_rp(session, idp, trusted_audiences=("x",))
    original = id_token_claims(idp.issuer, auth_time=1)
    token = make_id_token(idp.issuer, auth_time=2, aud=[CLIENT_ID, "x"], azp=CLIENT_ID)

    with pytest.raises(OidcIdTokenError, match="changed azp, aud, auth_time"):
        await refreshed(client, token, original)


@pytest.mark.parametrize(
    ("auth_time", "max_age", "reason"),
    [
        (0, 3600, None),
        # The leeway of 30 seconds applies. Not closer to its edge: the test's
        # clock is cut to whole seconds and runs before the check's.
        (-3600 - 20, 3600, None),
        (-3600 - 31, 3600, IdTokenErrorReason.AUTH_TIME_TOO_OLD),
        (-1, 0, None),
        (-31, 0, IdTokenErrorReason.AUTH_TIME_TOO_OLD),
        (None, 3600, IdTokenErrorReason.MISSING_CLAIM),
        # Fractions are compared as they are.
        (-10.5, 0, None),
        # In the future, beyond the leeway, it would pass every later check.
        (29, 0, None),
        (31, 3600, IdTokenErrorReason.NOT_YET_VALID),
        # Huge values are compared, never added to, so nothing overflows.
        (10**400, 3600, IdTokenErrorReason.NOT_YET_VALID),
        (-(10**400), 2**31 - 1, IdTokenErrorReason.AUTH_TIME_TOO_OLD),
    ],
)
async def test_max_age_checks_auth_time(
    rp: RelyingParty,
    idp: FakeProvider,
    auth_time: float | None,
    max_age: int,
    reason: IdTokenErrorReason | None,
) -> None:
    """Test auth_time is required and recent enough when max_age was asked for."""
    now = int(time.time())
    token = make_id_token(
        idp.issuer, auth_time=None if auth_time is None else now + auth_time
    )

    if reason is None:
        assert (await verify(rp, token, max_age=max_age))["sub"] == SUBJECT
        return
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token, max_age=max_age)
    assert err.value.reason is reason


async def test_max_age_does_not_apply_to_a_refresh(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test max_age with original_claims is refused, as the overloads say."""
    with pytest.raises(OidcConfigurationError, match="max_age"):
        await rp.verify_id_token(
            make_id_token(idp.issuer),
            original_claims=id_token_claims(idp.issuer),
            access_token=None,
            max_age=60,  # ty: ignore[invalid-argument-type]  # the point of the test
        )

    assert not idp.requests


async def test_empty_nonce_is_refused(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test nonce="" is refused, rather than matched against an empty claim."""
    with pytest.raises(OidcConfigurationError, match="nonce"):
        await verify(rp, make_id_token(idp.issuer, nonce=""), nonce="")

    assert not idp.requests


async def test_auth_time_unchecked_without_max_age(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an old auth_time passes when no max_age was asked for."""
    assert (await verify(rp, make_id_token(idp.issuer, auth_time=1)))["auth_time"] == 1


@pytest.mark.parametrize("max_age", [-1, True, 1.5, "60", 2**31, 10**400])
async def test_max_age_must_be_seconds(
    rp: RelyingParty, idp: FakeProvider, max_age: Any
) -> None:
    """Test a max_age that is not a whole number of seconds is refused."""
    with pytest.raises(OidcConfigurationError, match="max_age"):
        await verify(rp, make_id_token(idp.issuer), max_age=max_age)

    assert not idp.requests


async def test_nonce_required_when_given(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test a token without a nonce claim is refused when a nonce is expected."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer), nonce="expected")

    assert err.value.reason is IdTokenErrorReason.NONCE_MISMATCH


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
    assert err.value.reason is IdTokenErrorReason.AT_HASH_MISMATCH


async def test_at_hash_null_is_not_checked(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test at_hash null counts as absent."""
    token = sign_raw(
        {"alg": "RS256", "kid": KEY_ID},
        json.dumps(id_token_claims(idp.issuer, at_hash=None)).encode(),
    )

    claims = await verify(rp, token, access_token="at")

    assert claims["at_hash"] is None


async def test_eddsa_at_hash_is_sha512(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test EdDSA on Ed25519 checks at_hash with SHA-512."""
    client = _client_with_jwk(
        session, provider, jwk("EdDSA"), id_token_signing_alg_values_supported=["EdDSA"]
    )
    matching = make_id_token(
        provider.issuer, algorithm="EdDSA", at_hash=at_hash("at", "EdDSA")
    )
    sha256 = make_id_token(provider.issuer, algorithm="EdDSA", at_hash=at_hash("at"))

    assert (await verify(client, matching, access_token="at"))["sub"] == SUBJECT
    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, sha256, access_token="at")
    assert err.value.reason is IdTokenErrorReason.AT_HASH_MISMATCH


async def test_eddsa_on_ed448_is_refused(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test an Ed448 key, whose at_hash has no settled hash, is refused for EdDSA."""
    key = ed448.Ed448PrivateKey.generate()
    public = json.loads(jwt.get_algorithm_by_name("EdDSA").to_jwk(key.public_key()))
    client = _client_with_jwk(
        session,
        provider,
        public | {"kid": KEY_ID, "alg": "EdDSA", "use": "sig"},
        id_token_signing_alg_values_supported=["EdDSA"],
    )
    token = sign_raw(
        {"alg": "EdDSA", "kid": KEY_ID},
        json.dumps(id_token_claims(provider.issuer)).encode(),
        algorithm="EdDSA",
        key=key,
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, token)

    assert err.value.reason is IdTokenErrorReason.KEY_TYPE_MISMATCH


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


async def test_stale_key_set_is_used_while_the_provider_fails(
    rp: RelyingParty,
    idp: FakeProvider,
    clock: Clock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test an expired key set is used after a transient failure, then retried."""
    await verify(rp, make_id_token(idp.issuer))
    clock.tick(rp.policy.jwks_ttl)
    idp.reply("GET", "/jwks", Reply(status=503))

    with caplog.at_level(logging.WARNING):
        assert (await verify(rp, make_id_token(idp.issuer)))["sub"] == SUBJECT
    assert "Could not refresh the key set" in caplog.text
    assert len(idp.requests_to("/jwks")) == 2

    # No new attempt until the retry interval has passed.
    clock.tick(rp.policy.refetch_cooldown - 1)
    await verify(rp, make_id_token(idp.issuer))
    assert len(idp.requests_to("/jwks")) == 2

    idp.serve_keys()
    clock.tick(1)
    await verify(rp, make_id_token(idp.issuer))
    assert len(idp.requests_to("/jwks")) == 3


async def test_stale_key_set_expires(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test a key set older than its TTL plus max_stale is not used."""
    await verify(rp, make_id_token(idp.issuer))
    clock.tick(rp.policy.jwks_ttl + rp.policy.max_stale)
    idp.reply("GET", "/jwks", Reply(status=503))

    with pytest.raises(OidcTransientError):
        await verify(rp, make_id_token(idp.issuer))


async def test_without_max_stale_nothing_stale_is_used(
    session: ClientSession, idp: FakeProvider, clock: Clock
) -> None:
    """Test max_stale=0 raises as soon as the TTL has passed."""
    client = make_rp(session, idp, policy=Policy(max_stale=0))
    await verify(client, make_id_token(idp.issuer))
    clock.tick(client.policy.jwks_ttl)
    idp.reply("GET", "/jwks", Reply(status=503))

    with pytest.raises(OidcTransientError):
        await verify(client, make_id_token(idp.issuer))


async def test_stale_is_only_for_transient_errors(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test a key set the provider now serves broken is not replaced by the old one."""
    await verify(rp, make_id_token(idp.issuer))
    clock.tick(rp.policy.jwks_ttl)
    idp.reply("GET", "/jwks", Reply(status=404))

    with pytest.raises(OidcDiscoveryError):
        await verify(rp, make_id_token(idp.issuer))


async def test_failed_refetch_for_an_unknown_key_starts_no_cooldown(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test a rotated key is found once the provider answers again."""
    await verify(rp, make_id_token(idp.issuer))
    rotated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    idp.reply("GET", "/jwks", Reply(status=503))
    token = make_id_token(idp.issuer, key=rotated, headers={"kid": "rotated"})

    # The refetch for an unknown key has to succeed: its failure is raised.
    with pytest.raises(OidcTransientError):
        await verify(rp, token)
    idp.serve_keys(jwk(), public_jwk(rotated) | {"kid": "rotated", "alg": "RS256"})
    clock.tick(1)

    assert (await verify(rp, token))["sub"] == SUBJECT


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


async def test_token_without_kid_uses_the_only_fitting_key(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test keys that do not fit the token's algorithm do not make it ambiguous."""
    client = _client_with_jwk(session, provider, jwk("ES256", kid=None), jwk(kid=None))

    claims = await verify(client, make_id_token(provider.issuer, headers={}))

    assert claims["sub"] == SUBJECT


async def test_token_without_kid_and_several_fitting_keys(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a token without kid is refused when several keys fit its algorithm."""
    client = _client_with_jwk(session, provider, jwk(), jwk(kid="other"))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, headers={}))

    assert err.value.reason is IdTokenErrorReason.UNKNOWN_KEY
    assert "no single key" in str(err.value)


def _rotated_jwk(**members: Any) -> dict[str, Any]:
    """Return the unlabelled RSA key a provider rotated to."""
    return public_jwk(other_rsa_key()) | members


def _rotated_token(issuer: str, **claims: Any) -> str:
    """Return a token without kid, signed with the key the provider rotated to."""
    return make_id_token(issuer, key=other_rsa_key(), headers={}, **claims)


@pytest.mark.parametrize(
    "others", [[], ["ES256"]], ids=["only-key", "only-fitting-key"]
)
async def test_token_without_kid_finds_a_rotated_key(
    session: ClientSession, provider: FakeProvider, others: list[str]
) -> None:
    """Test a rotated key is found for a token that does not name its key."""
    other_keys = [jwk(algorithm, kid=None) for algorithm in others]
    client = _client_with_jwk(session, provider, jwk(kid=None), *other_keys)
    await verify(client, make_id_token(provider.issuer, headers={}))
    provider.serve_keys(_rotated_jwk(), *other_keys)

    claims = await verify(client, _rotated_token(provider.issuer))

    assert claims["sub"] == SUBJECT
    assert len(provider.requests_to("/jwks")) == 2


async def test_token_without_kid_finds_a_rotated_key_of_another_type(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the only key of the set may be replaced by one of another type."""
    client = _client_with_jwk(
        session,
        provider,
        jwk(kid=None),
        id_token_signing_alg_values_supported=["RS256", "ES256"],
    )
    await verify(client, make_id_token(provider.issuer, headers={}))
    provider.serve_keys(jwk("ES256", kid=None))

    claims = await verify(
        client, make_id_token(provider.issuer, algorithm="ES256", headers={})
    )

    assert claims["sub"] == SUBJECT


async def test_bad_signatures_without_kid_refetch_once_per_window(
    session: ClientSession, provider: FakeProvider, clock: Clock
) -> None:
    """Test forged tokens without kid can't make the client hammer the provider."""
    client = _client_with_jwk(session, provider, jwk(kid=None))
    await verify(client, make_id_token(provider.issuer, headers={}))
    forged = _rotated_token(provider.issuer)

    for _ in range(3):
        with pytest.raises(OidcIdTokenError) as err:
            await verify(client, forged)
        assert err.value.reason is IdTokenErrorReason.INVALID_SIGNATURE
    assert len(provider.requests_to("/jwks")) == 2

    # An unknown key id is held to the same window.
    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(provider.issuer, headers={"kid": "bogus"}))
    assert err.value.reason is IdTokenErrorReason.UNKNOWN_KEY
    assert len(provider.requests_to("/jwks")) == 2

    clock.tick(client.policy.refetch_cooldown)
    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, forged)
    assert err.value.reason is IdTokenErrorReason.INVALID_SIGNATURE
    assert len(provider.requests_to("/jwks")) == 3


async def test_token_without_kid_refetches_only_for_its_key(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a token its key verifies does not make the key set be fetched again."""
    client = _client_with_jwk(session, provider, jwk(kid=None))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(
            client, make_id_token(provider.issuer, headers={}, nonce="another")
        )

    assert err.value.reason is IdTokenErrorReason.NONCE_MISMATCH
    assert len(provider.requests_to("/jwks")) == 1


async def test_token_without_kid_and_several_rotated_keys(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a refetched key set that still selects no single key changes nothing."""
    client = _client_with_jwk(session, provider, jwk(kid=None))
    await verify(client, make_id_token(provider.issuer, headers={}))
    provider.serve_keys(_rotated_jwk(), jwk(kid=None))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, _rotated_token(provider.issuer))

    assert err.value.reason is IdTokenErrorReason.INVALID_SIGNATURE


async def test_rotated_key_without_kid_is_verified_like_any_other(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the claims and the key use still count after a rotation."""
    client = _client_with_jwk(session, provider, jwk(kid=None))
    await verify(client, make_id_token(provider.issuer, headers={}))
    provider.serve_keys(_rotated_jwk())

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, _rotated_token(provider.issuer, nonce="another"))
    assert err.value.reason is IdTokenErrorReason.NONCE_MISMATCH


async def test_rotated_key_without_kid_must_be_for_signatures(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test a key rotated to is refused when it is not published for verifying."""
    client = _client_with_jwk(session, provider, jwk(kid=None))
    await verify(client, make_id_token(provider.issuer, headers={}))
    provider.serve_keys(_rotated_jwk(use="enc"))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, _rotated_token(provider.issuer))

    assert err.value.reason is IdTokenErrorReason.KEY_NOT_FOR_SIGNATURES


async def test_failed_refetch_for_a_rotated_key_without_kid(
    session: ClientSession, provider: FakeProvider, clock: Clock
) -> None:
    """Test a failed refetch is raised as it is and starts no cooldown."""
    client = _client_with_jwk(session, provider, jwk(kid=None))
    await verify(client, make_id_token(provider.issuer, headers={}))
    provider.reply("GET", "/jwks", Reply(status=503))
    token = _rotated_token(provider.issuer)

    with pytest.raises(OidcTransientError):
        await verify(client, token)
    provider.serve_keys(_rotated_jwk())
    clock.tick(1)

    assert (await verify(client, token))["sub"] == SUBJECT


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

    assert err.value.reason is IdTokenErrorReason.KEY_TYPE_MISMATCH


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

    assert err.value.reason is IdTokenErrorReason.KEY_SET_INVALID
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
    assert err.value.reason is IdTokenErrorReason.UNKNOWN_KEY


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
    "alg-null": jwk() | {"alg": None},
    "alg-false": jwk() | {"alg": False},
    "alg-zero": jwk() | {"alg": 0},
    "alg-empty": jwk() | {"alg": ""},
    "alg-empty-list": jwk() | {"alg": []},
    "alg-empty-object": jwk() | {"alg": {}},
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
    assert err.value.reason is IdTokenErrorReason.KEY_SET_INVALID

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


def _signed_with_member(issuer: str, member: bytes) -> str:
    """Return a signed ID token whose claims carry one extra raw member."""
    claims = json.dumps(id_token_claims(issuer)).encode()
    return sign_raw(
        {"alg": "RS256", "kid": KEY_ID}, claims[:-1] + b", " + member + b"}"
    )


async def test_claims_nested_up_to_the_limit_are_accepted(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test claims nesting MAX_JSON_DEPTH levels, the claims object included, pass."""
    depth = MAX_JSON_DEPTH - 1
    token = _signed_with_member(idp.issuer, b'"x": ' + b"[" * depth + b"]" * depth)

    assert (await verify(rp, token))["sub"] == SUBJECT


async def test_claims_nested_beyond_the_limit_are_refused(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test one level more than the limit is an invalid token, on any stack size."""
    depth = MAX_JSON_DEPTH
    token = _signed_with_member(idp.issuer, b'"x": ' + b"[" * depth + b"]" * depth)

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token)
    assert err.value.reason is IdTokenErrorReason.INVALID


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


@pytest.mark.parametrize(
    "error",
    [
        OverflowError("cannot convert float infinity to integer"),
        jwt.PyJWTError("not an InvalidTokenError"),
        jwt.InvalidKeyError("the key does not fit"),
    ],
    ids=["overflow", "pyjwt-error", "invalid-key"],
)
async def test_decode_errors_outside_invalid_token_error_are_refused(
    rp: RelyingParty,
    idp: FakeProvider,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
) -> None:
    """Test an exception that is no InvalidTokenError ends as invalid.

    Older PyJWT lets plain Python errors escape; newer raises InvalidKeyError,
    a PyJWTError but no InvalidTokenError, for a key that does not fit.
    """

    def fail(*_args: object, **_kwargs: object) -> None:
        raise error

    monkeypatch.setattr(jwt, "decode", fail)

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, make_id_token(idp.issuer))

    assert err.value.reason is IdTokenErrorReason.INVALID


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

    assert err.value.reason is IdTokenErrorReason.INVALID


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

    assert err.value.reason is IdTokenErrorReason.MISSING_CLAIM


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

    assert err.value.reason is IdTokenErrorReason.KEY_SET_INVALID
    assert "1024 bits" in caplog.text


async def test_weak_rsa_key_next_to_a_good_key(
    session: ClientSession, provider: FakeProvider
) -> None:
    """Test the good key verifies and a token of the weak key is unknown."""
    client = _client_with_jwk(session, provider, _weak_jwk("weak"), jwk())

    assert (await verify(client, make_id_token(provider.issuer)))["sub"] == SUBJECT
    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, _weak_token(provider.issuer, "weak"))
    assert err.value.reason is IdTokenErrorReason.UNKNOWN_KEY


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
    assert err.value.reason is IdTokenErrorReason.KEY_SET_INVALID
    fetches = len(idp.requests_to("/jwks"))

    idp.serve_keys()
    assert (await verify(rp, make_id_token(idp.issuer)))["sub"] == SUBJECT
    assert len(idp.requests_to("/jwks")) == fetches + 1


EC_ALGORITHMS = ("ES256", "ES384", "ES512")


@pytest.mark.parametrize(
    ("algorithm", "curve_of"),
    [(a, b) for a in EC_ALGORITHMS for b in EC_ALGORITHMS if a != b],
)
async def test_ec_key_on_another_curve_is_refused(
    session: ClientSession, provider: FakeProvider, algorithm: str, curve_of: str
) -> None:
    """Test an EC key must be on the curve of the header's algorithm.

    PyJWT 2.10 verifies such a token, and newer PyJWT raises InvalidKeyError.
    """
    client = _client_with_jwk(
        session,
        provider,
        jwk(curve_of, alg=None),
        id_token_signing_alg_values_supported=[algorithm],
    )
    key = signing_key(curve_of)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    token = sign_ec_on_any_curve(
        {"alg": algorithm, "kid": KEY_ID},
        json.dumps(id_token_claims(provider.issuer)).encode(),
        key,
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, token)

    assert err.value.reason is IdTokenErrorReason.KEY_TYPE_MISMATCH


@pytest.mark.parametrize("signed_with", ["RS256", "RS512"])
async def test_declared_algorithm_must_be_the_header_algorithm(
    session: ClientSession, provider: FakeProvider, signed_with: str
) -> None:
    """Test a key declaring RS256 does not verify a token whose header says RS512.

    Signed with RS256, PyJWT 2.10 verifies the token with the declared
    algorithm and accepts it.
    """
    client = _client_with_jwk(
        session,
        provider,
        jwk(alg="RS256"),
        id_token_signing_alg_values_supported=["RS256", "RS512"],
    )
    token = sign_raw(
        {"alg": "RS512", "kid": KEY_ID},
        json.dumps(id_token_claims(provider.issuer)).encode(),
        algorithm=signed_with,
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, token)

    assert err.value.reason is IdTokenErrorReason.INVALID_SIGNATURE


@pytest.mark.parametrize("crit", [["exp"], ["b64"]], ids=["unknown", "b64"])
async def test_crit_header_is_malformed(
    rp: RelyingParty, idp: FakeProvider, crit: list[str]
) -> None:
    """Test a token with a crit header is refused before its key is looked up."""
    token = sign_raw(
        {"alg": "RS256", "kid": KEY_ID, "crit": crit, "b64": True},
        json.dumps(id_token_claims(idp.issuer)).encode(),
    )

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, token)

    assert err.value.reason is IdTokenErrorReason.MALFORMED
    assert not idp.requests_to("/jwks")


@pytest.mark.parametrize(
    ("aud", "trusted"),
    [
        pytest.param([CLIENT_ID, "other"], (), id="untrusted"),
        pytest.param([CLIENT_ID, "other", "third"], ("other",), id="partly-trusted"),
        pytest.param(["other", CLIENT_ID], ("third",), id="other-trusted"),
    ],
)
async def test_untrusted_extra_audience_is_refused(
    session: ClientSession, idp: FakeProvider, aud: list[str], trusted: tuple[str, ...]
) -> None:
    """Test every audience besides this client must be trusted, even with azp."""
    client = make_rp(session, idp, trusted_audiences=trusted)

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(idp.issuer, aud=aud, azp=CLIENT_ID))

    assert err.value.reason is IdTokenErrorReason.INVALID_AUDIENCE


@pytest.mark.parametrize(
    ("aud", "azp", "trusted"),
    [
        pytest.param([CLIENT_ID, "other"], CLIENT_ID, ("other",), id="trusted"),
        pytest.param(
            ["a", CLIENT_ID, "b"], CLIENT_ID, ("a", "b", "c"), id="all-trusted"
        ),
        pytest.param(CLIENT_ID, None, (), id="string"),
        pytest.param([CLIENT_ID], None, (), id="list-of-one"),
        pytest.param([CLIENT_ID, CLIENT_ID], CLIENT_ID, (), id="client-twice"),
    ],
)
async def test_trusted_audiences_accepted(
    session: ClientSession,
    idp: FakeProvider,
    aud: Any,
    azp: str | None,
    trusted: tuple[str, ...],
) -> None:
    """Test trusted extra audiences pass, and a lone client_id needs none."""
    client = make_rp(session, idp, trusted_audiences=trusted)

    claims = await verify(client, make_id_token(idp.issuer, aud=aud, azp=azp))

    assert claims["aud"] == aud


async def test_trusted_extra_audience_still_needs_azp(
    session: ClientSession, idp: FakeProvider
) -> None:
    """Test the azp rules still apply to trusted audiences."""
    client = make_rp(session, idp, trusted_audiences=("other",))

    with pytest.raises(OidcIdTokenError) as err:
        await verify(client, make_id_token(idp.issuer, aud=[CLIENT_ID, "other"]))

    assert err.value.reason is IdTokenErrorReason.AZP_MISSING


def _time_claim_token(issuer: str, name: str, value: Any) -> str:
    """Return a signed token whose time claim has this JSON value, null included."""
    return sign_raw(
        {"alg": "RS256", "kid": KEY_ID},
        json.dumps(id_token_claims(issuer) | {name: value}).encode(),
    )


_NOW = int(time.time())
# A digit string PyJWT would read as a valid time, per claim.
_VALID_TIMES = {"exp": _NOW + 3600, "iat": _NOW, "nbf": _NOW - 10}


@pytest.mark.parametrize("name", list(_VALID_TIMES))
@pytest.mark.parametrize(
    "kind", ["digit-string", "float-string", "true", "false", "object", "list"]
)
async def test_time_claims_must_be_numbers(
    rp: RelyingParty, idp: FakeProvider, name: str, kind: str
) -> None:
    """Test exp, iat and nbf refuse a digit string and a bool (RFC 7519 4.1.4-6)."""
    value = {
        "digit-string": str(_VALID_TIMES[name]),
        "float-string": f"{_VALID_TIMES[name]}.0",
        "true": True,
        "false": False,
        "object": {"t": _VALID_TIMES[name]},
        "list": [_VALID_TIMES[name]],
    }[kind]

    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, _time_claim_token(idp.issuer, name, value))

    assert err.value.reason is IdTokenErrorReason.INVALID


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("exp", IdTokenErrorReason.MISSING_CLAIM),
        ("iat", IdTokenErrorReason.MISSING_CLAIM),
        ("nbf", IdTokenErrorReason.INVALID),
    ],
)
async def test_time_claim_null(
    rp: RelyingParty, idp: FakeProvider, name: str, reason: IdTokenErrorReason
) -> None:
    """Test a null exp or iat is missing, and a null nbf is invalid."""
    with pytest.raises(OidcIdTokenError) as err:
        await verify(rp, _time_claim_token(idp.issuer, name, None))

    assert err.value.reason is reason


@pytest.mark.parametrize("name", list(_VALID_TIMES))
@pytest.mark.parametrize("as_float", [False, True], ids=["int", "float"])
async def test_time_claims_accept_numbers(
    rp: RelyingParty, idp: FakeProvider, name: str, *, as_float: bool
) -> None:
    """Test an integer or a fraction is a valid NumericDate."""
    value = _VALID_TIMES[name] + (0.5 if as_float else 0)

    claims = await verify(rp, _time_claim_token(idp.issuer, name, value))

    assert claims[name] == value


async def test_concurrent_unknown_keys_share_one_refetch(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test callers waiting on the same refetch do not each fetch again."""
    await verify(rp, make_id_token(idp.issuer))
    rotated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    idp.serve_keys(jwk(), public_jwk(rotated) | {"kid": "rotated", "alg": "RS256"})
    token = make_id_token(idp.issuer, key=rotated, headers={"kid": "rotated"})

    results = await asyncio.gather(verify(rp, token), verify(rp, token))

    assert [claims["sub"] for claims in results] == [SUBJECT, SUBJECT]
    assert len(idp.requests_to("/jwks")) == 2


async def test_documents_are_asked_for_as_json(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test discovery and the key set are fetched with an Accept header."""
    await verify(rp, make_id_token(idp.issuer))

    assert idp.requests_to(DISCOVERY_PATH)[0].headers["Accept"] == "application/json"
    assert idp.requests_to("/jwks")[0].headers["Accept"] == (
        "application/jwk-set+json, application/json"
    )


async def test_cooldown_starts_when_the_refetch_ends(
    rp: RelyingParty, idp: FakeProvider, clock: Clock
) -> None:
    """Test a slow refetch for an unknown key still gives a full cooldown."""
    await verify(rp, make_id_token(idp.issuer))
    fetch = rp._jwks._fetch  # noqa: SLF001  # to make the fetch take time

    async def slow_fetch() -> Any:
        clock.tick(30)
        return await fetch()

    rp._jwks._fetch = slow_fetch  # noqa: SLF001  # to make the fetch take time
    bogus = make_id_token(idp.issuer, headers={"kid": "bogus"})

    with pytest.raises(OidcIdTokenError):
        await verify(rp, bogus)
    clock.tick(rp.policy.refetch_cooldown - 1)
    with pytest.raises(OidcIdTokenError):
        await verify(rp, bogus)

    assert len(idp.requests_to("/jwks")) == 2


async def test_refreshed_auth_time_is_compared_only_with_an_original(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a refreshed auth_time passes when the sign-in's token had none."""
    original = id_token_claims(idp.issuer)

    claims = await refreshed(rp, make_id_token(idp.issuer, auth_time=5), original)

    assert claims["auth_time"] == 5
