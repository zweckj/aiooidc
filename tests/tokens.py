"""Builders for keys, JWKs, discovery documents and ID tokens of every family."""

import base64
from functools import cache
import hashlib
import json
import time
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
import jwt
from jwt.algorithms import get_default_algorithms

KEY_ID = "test-key"
SUBJECT = "user-1234"
NONCE = "nonce-1234"
CLIENT_ID = "example-app"

# Every signing algorithm the library may accept. Written out here, not imported
# from the library, so a change to its allowlist has to be made in two places.
ALGORITHMS = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
)

type PrivateKey = (
    rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey
)

_CURVES = {"ES256": ec.SECP256R1, "ES384": ec.SECP384R1, "ES512": ec.SECP521R1}


@cache
def _generate(family: str) -> PrivateKey:
    """Return the one key of a family, generated on first use."""
    if family == "RSA":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if family in _CURVES:
        return ec.generate_private_key(_CURVES[family]())
    return ed25519.Ed25519PrivateKey.generate()


def signing_key(algorithm: str = "RS256") -> PrivateKey:
    """Return the key the fake provider signs ID tokens of an algorithm with.

    All RSA algorithms share one key; each curve has its own.
    """
    return _generate("RSA" if algorithm.startswith(("RS", "PS")) else algorithm)


@cache
def weak_rsa_key() -> rsa.RSAPrivateKey:
    """Return a 1024-bit RSA key, below the minimum the library accepts."""
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505  # the weak key under test


@cache
def other_rsa_key() -> rsa.RSAPrivateKey:
    """Return an RSA key that the provider does not publish."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _algorithm_for(key: PrivateKey) -> str:
    """Return an algorithm whose PyJWT implementation handles this key type."""
    if isinstance(key, rsa.RSAPrivateKey):
        return "RS256"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return "ES256"
    return "EdDSA"


def public_jwk(key: PrivateKey) -> dict[str, Any]:
    """Return the public part of a key as a JWK."""
    algorithm = get_default_algorithms()[_algorithm_for(key)]
    return json.loads(algorithm.to_jwk(key.public_key()))


def private_jwk(key: PrivateKey) -> dict[str, Any]:
    """Return a key with its private part as a JWK, as no provider should publish.

    PyJWT marks it key_ops ["sign"]; a leaked key would not say so, so that
    member is left out.
    """
    jwk_data = json.loads(get_default_algorithms()[_algorithm_for(key)].to_jwk(key))
    jwk_data.pop("key_ops", None)
    return jwk_data


def jwk(algorithm: str = "RS256", **overrides: Any) -> dict[str, Any]:
    """Return the public signing key as a JWK, leaving out members set to None."""
    key = public_jwk(signing_key(algorithm))
    key |= {"kid": KEY_ID, "alg": algorithm, "use": "sig"} | overrides
    return {name: value for name, value in key.items() if value is not None}


def discovery_document(base_url: str, **overrides: Any) -> dict[str, Any]:
    """Return the discovery document of a provider at this URL."""
    return {
        "issuer": base_url,
        "authorization_endpoint": f"{base_url}/authorize",
        "token_endpoint": f"{base_url}/token",
        "jwks_uri": f"{base_url}/jwks",
        "userinfo_endpoint": f"{base_url}/userinfo",
        "id_token_signing_alg_values_supported": ["RS256"],
    } | overrides


def id_token_claims(issuer: str, **overrides: Any) -> dict[str, Any]:
    """Return the claims of a valid ID token."""
    now = int(time.time())
    return {
        "iss": issuer,
        "sub": SUBJECT,
        "aud": CLIENT_ID,
        "exp": now + 3600,
        "iat": now,
        "nonce": NONCE,
    } | overrides


def raw_claims(issuer: str, **members: str) -> bytes:
    """Return a hand-written payload: valid claims plus raw JSON members.

    jwt.encode cannot produce a lone surrogate or NaN, so these are written
    as JSON text.
    """
    body = json.dumps(id_token_claims(issuer))[1:-1]
    extra = "".join(f', "{name}": {value}' for name, value in members.items())
    return ("{" + body + extra + "}").encode()


def padded_json(value: dict[str, Any], size: int) -> bytes:
    """Return a JSON object of exactly size bytes."""
    body = json.dumps(value | {"pad": ""}).encode()
    return json.dumps(value | {"pad": "x" * (size - len(body))}).encode()


def make_id_token(
    issuer: str,
    client_id: str = CLIENT_ID,
    *,
    key: Any = None,
    algorithm: str = "RS256",
    headers: dict[str, Any] | None = None,
    **claims: Any,
) -> str:
    """Return a signed ID token, leaving out claims set to None."""
    token_claims = (
        id_token_claims(issuer, aud=client_id, preferred_username="alice", name="Alice")
        | claims
    )
    # Signed by hand, since jwt.encode refuses some of the hostile claims.
    return sign_raw(
        {"alg": algorithm, "typ": "JWT"}
        | ({"kid": KEY_ID} if headers is None else headers),
        json.dumps(
            {name: value for name, value in token_claims.items() if value is not None}
        ).encode(),
        algorithm=algorithm,
        key=key,
    )


def _b64(data: bytes) -> str:
    """Return base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_raw(
    header: Any, payload: bytes, *, algorithm: str = "RS256", key: Any = None
) -> str:
    """Return a token with any header and any payload bytes, validly signed."""
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(payload)}"
    signature = jwt.get_algorithm_by_name(algorithm).sign(
        signing_input.encode(), signing_key(algorithm) if key is None else key
    )
    return f"{signing_input}.{_b64(signature)}"


def at_hash(access_token: str, algorithm: str = "RS256") -> str:
    """Return the at_hash an ID token should carry for an access token."""
    # Ed25519 hashes with SHA-512, as the OpenID Connect working group settled.
    digest_name = (
        "sha512"
        if algorithm == "EdDSA"
        else {"256": "sha256", "384": "sha384", "512": "sha512"}[algorithm[-3:]]
    )
    digest = hashlib.new(digest_name, access_token.encode()).digest()
    return _b64(digest[: len(digest) // 2])


_EC_HASHES = {"ES256": hashes.SHA256, "ES384": hashes.SHA384, "ES512": hashes.SHA512}


def sign_ec_on_any_curve(
    header: dict[str, Any], payload: bytes, key: ec.EllipticCurvePrivateKey
) -> str:
    """Return a token signed with the digest of the header's ES algorithm.

    The signature is encoded for the key's own curve, as older PyJWT encodes
    and verifies it, whatever curve the algorithm calls for.
    """
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(payload)}"
    der = key.sign(signing_input.encode(), ec.ECDSA(_EC_HASHES[header["alg"]]()))
    r, s = decode_dss_signature(der)
    size = (key.curve.key_size + 7) // 8
    signature = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    return f"{signing_input}.{_b64(signature)}"
