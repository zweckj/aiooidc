"""Key sets and ID token checks without I/O."""

import logging
import time
from typing import Any

import jwt
import pytest

from aiooidc._core.id_token import accepted_algorithms, read_header, verify_id_token
from aiooidc._core.jwks import SigningKey, check_key_use, parse_key_set, select_key
from aiooidc.rp import OidcIdTokenError
from tests.tokens import (
    CLIENT_ID,
    KEY_ID,
    jwk,
    make_id_token,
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

    assert err.value.reason == "key_set_invalid"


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

    assert err.value.reason == "key_set_invalid"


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
    """Test selection by kid, and the single key for a token without kid."""
    first, second = _key(jwk(kid="a")), _key(jwk(kid="b"))

    assert select_key((first, second), "b") is second
    assert select_key((first, second), "c") is None
    assert select_key((first, second), None) is None
    assert select_key((first,), None) is first
    assert select_key((first,), ["a"]) is None
    assert select_key((_key(jwk(kid=1)),), "1") is None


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
    assert err.value.reason == "key_not_for_signatures"


@pytest.mark.parametrize(
    ("advertised", "allowed", "expected"),
    [
        ((), {"RS256", "ES256"}, ["RS256"]),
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

    assert err.value.reason == "no_accepted_algorithm"


def test_read_header() -> None:
    """Test the algorithm and the key id are read before verification."""
    token = make_id_token(ISSUER, headers={"kid": ["not", "a", "string"]})

    assert read_header(make_id_token(ISSUER), ["RS256"]) == ("RS256", KEY_ID)
    assert read_header(make_id_token(ISSUER, headers={}), ["RS256"]) == ("RS256", None)
    with pytest.raises(OidcIdTokenError) as err:
        read_header(token, ["RS256"])
    # PyJWT refuses a kid that is not a string as a malformed header.
    assert err.value.reason == "malformed"


def _verify(token: str, key: SigningKey, **kwargs: Any) -> dict[str, Any]:
    """Verify a token with defaults for every input."""
    arguments: dict[str, Any] = {
        "algorithm": "RS256",
        "accepted": ["RS256"],
        "client_id": CLIENT_ID,
        "issuer": ISSUER,
        "issuer_aliases": frozenset(),
        "leeway": 30,
        "nonce": None,
        "access_token": None,
        "expected_subject": None,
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
    assert err.value.reason == "expired"


def test_payload_not_json_is_invalid() -> None:
    """Test a signed payload that is not JSON is an invalid token."""
    token = sign_raw({"alg": "RS256", "kid": KEY_ID}, b"not json")

    with pytest.raises(OidcIdTokenError) as err:
        _verify(token, _key(jwk()))
    assert err.value.reason == "invalid"
