"""Key sets and ID token checks without I/O."""

import base64
import json
import logging
import time
from typing import Any

import jwt
import pytest

from aiooidc._core import id_token
from aiooidc._core.id_token import accepted_algorithms, read_header, verify_id_token
from aiooidc._core.jwks import SigningKey, check_key_use, parse_key_set, select_key
from aiooidc._core.policy import SigningAlgorithm
from aiooidc.rp import IdTokenErrorReason, OidcIdTokenError
from tests.tokens import (
    CLIENT_ID,
    KEY_ID,
    NONCE,
    SUBJECT,
    id_token_claims,
    jwk,
    make_id_token,
    other_rsa_key,
    private_jwk,
    sign_raw,
    signing_key,
)

ISSUER = "https://idp.example.com"


def _key(raw: dict[str, Any]) -> SigningKey:
    """Return a key as the key set holds it."""
    return SigningKey(raw, jwt.PyJWK(raw))


@pytest.mark.parametrize(
    "document",
    [[], {}, {"keys": None}, {"keys": {}}, {"keys": "x"}, "keys", None],
    ids=[
        "list",
        "no-keys",
        "keys-null",
        "keys-object",
        "keys-string",
        "string",
        "null",
    ],
)
def test_key_set_must_be_an_object_with_a_list(document: Any) -> None:
    """Test the document must be an object whose keys is a list."""
    with pytest.raises(OidcIdTokenError) as err:
        parse_key_set(document)

    assert err.value.reason is IdTokenErrorReason.KEY_SET_INVALID


def test_key_set_keeps_usable_keys_in_order() -> None:
    """Test usable keys are kept with their raw JWK, malformed ones dropped."""
    keys = parse_key_set(
        {"keys": [jwk(kid="a"), {"kty": "XYZ"}, jwk("ES256", kid="b")], "extra": 1}
    )

    assert [key.raw["kid"] for key in keys] == ["a", "b"]
    assert [key.jwk.key_type for key in keys] == ["RSA", "EC"]


def test_empty_key_set() -> None:
    """Test a key set without keys has no usable key."""
    with pytest.raises(OidcIdTokenError) as err:
        parse_key_set({"keys": []})

    assert err.value.reason is IdTokenErrorReason.KEY_SET_INVALID


def test_private_key_is_ignored_with_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test a JWK with a private key is ignored and warned about."""
    leaked = private_jwk(signing_key()) | {"kid": "leaked"}

    with caplog.at_level(logging.WARNING):
        keys = parse_key_set({"keys": [leaked, jwk()]})

    assert [key.raw["kid"] for key in keys] == [KEY_ID]
    assert "private key" in caplog.text
    assert leaked["d"] not in caplog.text


def test_malformed_key_is_logged_without_its_content(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test an ignored key is logged by position and error class only."""
    secret_looking = {"kty": "XYZ", "d": "do-not-log-me"}

    with caplog.at_level(logging.DEBUG):
        parse_key_set({"keys": [secret_looking, jwk()]})

    assert "index 0" in caplog.text
    assert "do-not-log-me" not in caplog.text


def test_select_key() -> None:
    """Test selection by kid."""
    first, second = _key(jwk(kid="a")), _key(jwk(kid="b"))

    rs256 = SigningAlgorithm.RS256
    assert select_key((first, second), "b", rs256) is second
    assert select_key((first, second), "c", rs256) is None
    assert select_key((first,), ["a"], rs256) is None
    assert select_key((_key(jwk(kid=1)),), "1", rs256) is None


def test_select_key_without_kid_takes_the_only_key() -> None:
    """Test the only key of a set is meant, even if a later check refuses it."""
    key = _key(jwk("ES256"))

    assert select_key((key,), None, SigningAlgorithm.RS256) is key


@pytest.mark.parametrize(
    "other",
    [
        jwk("ES256"),
        jwk("PS256"),
        jwk(use="enc", alg=None),
        jwk(use=None, alg=None, key_ops=["encrypt"]),
    ],
    ids=["key-type", "declared-algorithm", "use", "key-ops"],
)
@pytest.mark.parametrize("alg", ["RS256", None])
def test_select_key_without_kid_takes_the_only_fitting_key(
    other: dict[str, Any], alg: str | None
) -> None:
    """Test a key that cannot have signed the token does not make it ambiguous."""
    fitting, unfit = _key(jwk(kid=None, alg=alg)), _key(other)

    assert select_key((unfit, fitting), None, SigningAlgorithm.RS256) is fitting


def test_select_key_without_kid_looks_at_the_curve() -> None:
    """Test an EC key on another curve does not fit."""
    p256, p384 = _key(jwk("ES256", alg=None)), _key(jwk("ES384", alg=None))

    assert select_key((p256, p384), None, SigningAlgorithm.ES384) is p384


def test_select_key_without_kid_does_not_guess() -> None:
    """Test several fitting keys, or none, select no key."""
    first, second = _key(jwk(kid="a")), _key(jwk(kid="b"))

    assert select_key((first, second), None, SigningAlgorithm.RS256) is None
    assert select_key((first, second), None, SigningAlgorithm.ES256) is None


@pytest.mark.parametrize(
    ("members", "allowed"),
    [
        ({}, True),
        ({"use": "sig"}, True),
        ({"key_ops": ["verify"]}, True),
        ({"key_ops": ["sign", "verify"]}, True),
        ({"use": "enc"}, False),
        ({"use": "SIG"}, False),
        ({"key_ops": []}, False),
        ({"key_ops": ["encrypt"]}, False),
        ({"use": "sig", "key_ops": ["sign"]}, False),
    ],
)
def test_check_key_use(members: dict[str, Any], *, allowed: bool) -> None:
    """Test use and key_ops, when present, must allow verifying."""
    key = _key(jwk(use=None) | members)
    if allowed:
        check_key_use(key, KEY_ID)
        return
    with pytest.raises(OidcIdTokenError) as err:
        check_key_use(key, KEY_ID)
    assert err.value.reason is IdTokenErrorReason.KEY_NOT_FOR_SIGNATURES


@pytest.mark.parametrize(
    ("advertised", "allowed", "expected"),
    [
        ((), {"RS256", "ES256"}, [SigningAlgorithm.RS256]),
        (("ES256", "RS256", "HS256"), {"RS256", "ES256"}, ["ES256", "RS256"]),
        (("ES256", "ES256"), {"ES256"}, ["ES256"]),
        (("PS256",), {"PS256", "RS256"}, ["PS256"]),
    ],
)
def test_accepted_algorithms(
    advertised: tuple[str, ...], allowed: set[str], expected: list[str]
) -> None:
    """Test the advertised algorithms, or RS256, intersected with the allowlist."""
    assert accepted_algorithms(advertised, allowed) == expected


@pytest.mark.parametrize(
    ("advertised", "allowed"),
    [(("HS256", "none"), {"RS256"}), ((), {"ES256"}), (("RS256",), {"ES256"})],
)
def test_no_accepted_algorithm(advertised: tuple[str, ...], allowed: set[str]) -> None:
    """Test an empty intersection is refused."""
    with pytest.raises(OidcIdTokenError) as err:
        accepted_algorithms(advertised, allowed)

    assert err.value.reason is IdTokenErrorReason.NO_ACCEPTED_ALGORITHM


def test_read_header() -> None:
    """Test the algorithm and the key id are read before verification."""
    token = make_id_token(ISSUER, headers={"kid": ["not", "a", "string"]})

    assert read_header(make_id_token(ISSUER), [SigningAlgorithm.RS256]) == (
        "RS256",
        KEY_ID,
    )
    assert read_header(make_id_token(ISSUER, headers={}), [SigningAlgorithm.RS256]) == (
        "RS256",
        None,
    )
    with pytest.raises(OidcIdTokenError) as err:
        read_header(token, [SigningAlgorithm.RS256])
    # PyJWT refuses a kid that is not a string as a malformed header.
    assert err.value.reason is IdTokenErrorReason.MALFORMED


def _verify(token: str, key: SigningKey, **kwargs: Any) -> dict[str, Any]:
    """Verify a token with defaults for every input."""
    arguments: dict[str, Any] = {
        "algorithm": "RS256",
        "accepted": ["RS256"],
        "client_id": CLIENT_ID,
        "issuer": ISSUER,
        "issuer_aliases": frozenset(),
        "trusted_audiences": frozenset(),
        "leeway": 30,
        "nonce": NONCE,
        "original_claims": None,
        "access_token": None,
        "max_age": None,
    } | kwargs
    return verify_id_token(token, key=key, **arguments)


def test_verify_id_token_without_io() -> None:
    """Test verification given the selected key."""
    claims = _verify(make_id_token(ISSUER), _key(jwk()))

    assert claims["iss"] == ISSUER


def test_leeway_applies() -> None:
    """Test a token expired within the leeway passes, and fails without it."""
    token = make_id_token(ISSUER, exp=int(time.time()) - 10)

    assert _verify(token, _key(jwk()))["sub"]
    with pytest.raises(OidcIdTokenError) as err:
        _verify(token, _key(jwk()), leeway=0)
    assert err.value.reason is IdTokenErrorReason.EXPIRED


def test_payload_not_json_is_invalid() -> None:
    """Test a signed payload that is not JSON is an invalid token."""
    token = sign_raw({"alg": "RS256", "kid": KEY_ID}, b"not json")

    with pytest.raises(OidcIdTokenError) as err:
        _verify(token, _key(jwk()))
    assert err.value.reason is IdTokenErrorReason.INVALID


def _rsa_with_d(bits: int) -> dict[str, Any]:
    """Return the public RSA key with a "d" member of this many bits, and no primes."""
    d = (1 << bits) - 1
    encoded = base64.urlsafe_b64encode(d.to_bytes(bits // 8, "big")).rstrip(b"=")
    return jwk(kid="hostile") | {"d": encoded.decode("ascii")}


def test_key_with_d_is_ignored_before_pyjwk_runs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Test a key with only n, e and an oversized d never reaches PyJWK.

    PyJWK would spend seconds recovering the primes from such a d.
    """
    hostile = _rsa_with_d(131072)
    built: list[dict[str, Any]] = []
    real = jwt.PyJWK

    def spy(data: dict[str, Any], *args: Any) -> jwt.PyJWK:
        built.append(data)
        return real(data, *args)

    monkeypatch.setattr(jwt, "PyJWK", spy)
    started = time.perf_counter()
    with caplog.at_level(logging.WARNING):
        keys = parse_key_set({"keys": [hostile, jwk()]})

    assert time.perf_counter() - started < 1
    assert [key.raw["kid"] for key in keys] == [KEY_ID]
    assert hostile not in built
    assert "index 0" in caplog.text
    assert "private key" in caplog.text


@pytest.mark.parametrize(
    "crit",
    [["exp"], ["b64"], [], "exp", None],
    ids=["unknown", "b64", "empty", "string", "null"],
)
def test_read_header_refuses_crit(crit: Any) -> None:
    """Test any crit member in the header is malformed (RFC 7515 4.1.11)."""
    token = sign_raw(
        {"alg": "RS256", "kid": KEY_ID, "crit": crit, "b64": True},
        make_id_token(ISSUER).split(".")[1].encode(),
    )

    with pytest.raises(OidcIdTokenError) as err:
        read_header(token, [SigningAlgorithm.RS256])

    assert err.value.reason is IdTokenErrorReason.MALFORMED


@pytest.mark.parametrize("error", [jwt.PyJWTError, jwt.InvalidKeyError])
def test_read_header_maps_any_pyjwt_error(
    monkeypatch: pytest.MonkeyPatch, error: type[jwt.PyJWTError]
) -> None:
    """Test a PyJWT error that is not an InvalidTokenError ends as invalid."""

    def fail(*_args: object, **_kwargs: object) -> None:
        raise error("from PyJWT")

    monkeypatch.setattr(jwt, "get_unverified_header", fail)

    with pytest.raises(OidcIdTokenError) as err:
        read_header(make_id_token(ISSUER), [SigningAlgorithm.RS256])

    assert err.value.reason is IdTokenErrorReason.INVALID


def test_read_header_returns_a_member() -> None:
    """Test the algorithm read from the header is returned as a member."""
    algorithm, _ = read_header(make_id_token(ISSUER), [SigningAlgorithm.RS256])

    assert type(algorithm) is SigningAlgorithm


def test_time_claims_are_typed_before_pyjwt_reads_them() -> None:
    """Test a bool exp is invalid, where PyJWT alone would call it expired."""
    token = sign_raw(
        {"alg": "RS256", "kid": KEY_ID},
        json.dumps(id_token_claims(ISSUER, exp=True)).encode(),
    )

    with pytest.raises(OidcIdTokenError) as err:
        _verify(token, _key(jwk()))

    assert err.value.reason is IdTokenErrorReason.INVALID


def test_a_forged_token_is_an_invalid_signature_before_its_claims() -> None:
    """Test the signature is checked before the types of the time claims."""
    token = sign_raw(
        {"alg": "RS256", "kid": KEY_ID},
        json.dumps(id_token_claims(ISSUER, exp="soon")).encode(),
        key=other_rsa_key(),
    )

    with pytest.raises(OidcIdTokenError) as err:
        _verify(token, _key(jwk()))

    assert err.value.reason is IdTokenErrorReason.INVALID_SIGNATURE


# An instant clear of the real clock, so the claims around it are fixed.
_FROZEN = 2_000_000_000
_LEEWAY = 30


class _FrozenTime:
    """A time module whose time() is the frozen instant."""

    @staticmethod
    def time() -> float:
        """Return the frozen instant."""
        return _FROZEN


@pytest.fixture
def frozen_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Freeze the clock the time claims are checked against."""
    monkeypatch.setattr(id_token, "time", _FrozenTime)


def _frozen_token(**members: str | None) -> str:
    """Return a token valid at the frozen instant, with members as raw JSON.

    A member set to None is left out.
    """
    claims = {
        "iss": ISSUER,
        "sub": SUBJECT,
        "aud": CLIENT_ID,
        "exp": _FROZEN + 3600,
        "iat": _FROZEN,
        "nonce": NONCE,
    }
    raw = {name: json.dumps(value) for name, value in claims.items()} | members
    body = ", ".join(
        f"{json.dumps(name)}: {value}"
        for name, value in raw.items()
        if value is not None
    )
    return sign_raw({"alg": "RS256", "kid": KEY_ID}, ("{" + body + "}").encode())


@pytest.mark.usefixtures("frozen_clock")
@pytest.mark.parametrize(
    ("name", "value", "leeway", "reason"),
    [
        # exp is refused from exp + leeway on, as in PyJWT: exp <= now - leeway.
        ("exp", _FROZEN - _LEEWAY + 1, _LEEWAY, None),
        ("exp", _FROZEN - _LEEWAY, _LEEWAY, IdTokenErrorReason.EXPIRED),
        ("exp", _FROZEN - _LEEWAY - 1, _LEEWAY, IdTokenErrorReason.EXPIRED),
        ("exp", _FROZEN + 1, 0, None),
        ("exp", _FROZEN, 0, IdTokenErrorReason.EXPIRED),
        ("exp", _FROZEN, 0.5, None),
        ("exp", _FROZEN - 1, 0.5, IdTokenErrorReason.EXPIRED),
        # A fraction is compared as it is.
        ("exp", _FROZEN - _LEEWAY + 0.9, _LEEWAY, None),
        ("exp", _FROZEN - _LEEWAY + 0.0, _LEEWAY, IdTokenErrorReason.EXPIRED),
        # nbf and iat are refused only after now + leeway: value > now + leeway.
        ("nbf", _FROZEN + _LEEWAY - 1, _LEEWAY, None),
        ("nbf", _FROZEN + _LEEWAY, _LEEWAY, None),
        ("nbf", _FROZEN + _LEEWAY + 1, _LEEWAY, IdTokenErrorReason.NOT_YET_VALID),
        ("nbf", _FROZEN, 0, None),
        ("nbf", _FROZEN + 1, 0, IdTokenErrorReason.NOT_YET_VALID),
        ("nbf", _FROZEN + 1, 0.5, IdTokenErrorReason.NOT_YET_VALID),
        ("nbf", _FROZEN + _LEEWAY + 0.9, _LEEWAY, IdTokenErrorReason.NOT_YET_VALID),
        ("iat", _FROZEN + _LEEWAY - 1, _LEEWAY, None),
        ("iat", _FROZEN + _LEEWAY, _LEEWAY, None),
        ("iat", _FROZEN + _LEEWAY + 1, _LEEWAY, IdTokenErrorReason.NOT_YET_VALID),
        ("iat", _FROZEN, 0, None),
        ("iat", _FROZEN + 1, 0, IdTokenErrorReason.NOT_YET_VALID),
        ("iat", _FROZEN + 1, 0.5, IdTokenErrorReason.NOT_YET_VALID),
        ("iat", _FROZEN + _LEEWAY + 0.9, _LEEWAY, IdTokenErrorReason.NOT_YET_VALID),
        ("auth_time", _FROZEN + 3600, _LEEWAY, None),
    ],
)
def test_time_claim_boundaries(
    name: str, value: float, leeway: float, reason: IdTokenErrorReason | None
) -> None:
    """Test where exp, nbf and iat start to refuse a token, leeway included."""
    token = _frozen_token(**{name: json.dumps(value)})

    if reason is None:
        assert _verify(token, _key(jwk()), leeway=leeway)[name] == value
        return
    with pytest.raises(OidcIdTokenError) as err:
        _verify(token, _key(jwk()), leeway=leeway)
    assert err.value.reason is reason


_PAST = json.dumps(_FROZEN - 3600)
_FUTURE = json.dumps(_FROZEN + 3600)


@pytest.mark.usefixtures("frozen_clock")
@pytest.mark.parametrize(
    ("members", "reason"),
    [
        # Strict JSON comes first: NaN and the infinities are no JSON.
        ({"exp": "Infinity", "sub": None}, IdTokenErrorReason.INVALID),
        ({"iat": "NaN", "iss": None}, IdTokenErrorReason.INVALID),
        ({"nbf": "-Infinity"}, IdTokenErrorReason.INVALID),
        # Then the required claims: absent or null is missing.
        ({"exp": '"soon"', "sub": None}, IdTokenErrorReason.MISSING_CLAIM),
        ({"nbf": "true", "aud": None}, IdTokenErrorReason.MISSING_CLAIM),
        ({"iat": "[1]", "iss": None}, IdTokenErrorReason.MISSING_CLAIM),
        ({"exp": None, "iat": None}, IdTokenErrorReason.MISSING_CLAIM),
        ({"exp": "null"}, IdTokenErrorReason.MISSING_CLAIM),
        ({"sub": "null"}, IdTokenErrorReason.MISSING_CLAIM),
        # Then iss and sub are strings, and sub is not empty.
        ({"sub": "5", "exp": '"soon"'}, IdTokenErrorReason.INVALID),
        ({"sub": "[]"}, IdTokenErrorReason.INVALID),
        ({"sub": "false"}, IdTokenErrorReason.INVALID),
        ({"iss": "[1]"}, IdTokenErrorReason.INVALID),
        ({"sub": '""', "exp": '"soon"'}, IdTokenErrorReason.MISSING_CLAIM),
        # Then the time claims are numbers.
        ({"exp": '"soon"', "aud": "1"}, IdTokenErrorReason.INVALID),
        ({"nbf": "null"}, IdTokenErrorReason.INVALID),
        ({"nbf": "true"}, IdTokenErrorReason.INVALID),
        ({"auth_time": '"1"'}, IdTokenErrorReason.INVALID),
        # Then the audience is a string or a list of strings; empty is missing.
        ({"aud": '""', "exp": _PAST}, IdTokenErrorReason.MISSING_CLAIM),
        ({"aud": "[]"}, IdTokenErrorReason.MISSING_CLAIM),
        ({"aud": "{}"}, IdTokenErrorReason.MISSING_CLAIM),
        ({"aud": "0"}, IdTokenErrorReason.MISSING_CLAIM),
        ({"aud": "false"}, IdTokenErrorReason.MISSING_CLAIM),
        ({"aud": "1", "exp": _PAST}, IdTokenErrorReason.INVALID),
        ({"aud": "true"}, IdTokenErrorReason.INVALID),
        ({"aud": '{"a": 1}'}, IdTokenErrorReason.INVALID),
        ({"aud": f'["{CLIENT_ID}", 1]'}, IdTokenErrorReason.INVALID),
        ({"aud": f'["{CLIENT_ID}", null]'}, IdTokenErrorReason.INVALID),
        # Then iat, nbf and exp, in that order.
        ({"iat": _FUTURE, "exp": _PAST}, IdTokenErrorReason.NOT_YET_VALID),
        ({"nbf": _FUTURE, "exp": _PAST}, IdTokenErrorReason.NOT_YET_VALID),
        ({"iat": "1" + "0" * 400}, IdTokenErrorReason.NOT_YET_VALID),
        ({"exp": "-" + "1" * 400}, IdTokenErrorReason.EXPIRED),
        # Then the issuer, then the audience names us.
        ({"exp": _PAST, "aud": '"other"'}, IdTokenErrorReason.EXPIRED),
        ({"iss": '"other"', "aud": '"other"'}, IdTokenErrorReason.ISSUER_MISMATCH),
        ({"aud": '["other"]'}, IdTokenErrorReason.INVALID_AUDIENCE),
        ({"aud": '"other"', "nonce": '"other"'}, IdTokenErrorReason.INVALID_AUDIENCE),
        # Then the nonce.
        ({"nonce": '"other"'}, IdTokenErrorReason.NONCE_MISMATCH),
        ({"nonce": None}, IdTokenErrorReason.NONCE_MISMATCH),
    ],
)
def test_claim_rules_apply_in_order(
    members: dict[str, str | None], reason: IdTokenErrorReason
) -> None:
    """Test which reason a token that breaks several rules ends with."""
    with pytest.raises(OidcIdTokenError) as err:
        _verify(_frozen_token(**members), _key(jwk()))

    assert err.value.reason is reason


@pytest.mark.usefixtures("frozen_clock")
@pytest.mark.parametrize(
    "members",
    [
        {"jti": "1"},
        {"aud": f'["{CLIENT_ID}"]'},
        {"exp": "1" + "0" * 400},
        {"nbf": json.dumps(_FROZEN - 10.5)},
    ],
    ids=["jti-not-checked", "aud-list", "huge-exp", "nbf-fraction"],
)
def test_claims_that_pass(members: dict[str, str | None]) -> None:
    """Test claims PyJWT accepts are accepted."""
    assert _verify(_frozen_token(**members), _key(jwk()))["sub"] == SUBJECT
