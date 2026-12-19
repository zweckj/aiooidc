"""ID token verification, given the provider metadata and the signing key."""

import base64
from collections.abc import Collection
import logging
from typing import Any

import jwt

from aiooidc._core.decoding import require_strict_json
from aiooidc._core.errors import OidcIdTokenError, OidcSubjectChangedError
from aiooidc._core.jwks import SigningKey
from aiooidc._core.policy import ALGORITHM_KEY_TYPES, DEFAULT_ID_TOKEN_ALGORITHM

_LOGGER = logging.getLogger(__name__)

# Older PyJWT lets these escape for hostile claims or headers (a number that
# overflows, a list where a number belongs, nesting too deep); PyJWT 2.15
# reports the same tokens as InvalidTokenError.
_MALFORMED_TOKEN_ERRORS = (ValueError, TypeError, OverflowError, RecursionError)

# PyJWT exception to reason; the first match wins, so subclasses come first.
_REASONS: tuple[tuple[type[jwt.InvalidTokenError], str], ...] = (
    (jwt.InvalidSignatureError, "invalid_signature"),
    # Raised instead of InvalidSignatureError by newer PyJWT for a key whose
    # declared algorithm differs from the header.
    (jwt.InvalidAlgorithmError, "invalid_signature"),
    (jwt.ExpiredSignatureError, "expired"),
    (jwt.ImmatureSignatureError, "not_yet_valid"),
    (jwt.InvalidAudienceError, "invalid_audience"),
    (jwt.MissingRequiredClaimError, "missing_claim"),
)


def accepted_algorithms(
    advertised: Collection[str], allowed: Collection[str]
) -> list[str]:
    """Return the signing algorithms accepted for ID tokens of this provider."""
    offered = set(advertised) or {DEFAULT_ID_TOKEN_ALGORITHM}
    if accepted := sorted(offered & set(allowed)):
        return accepted
    raise OidcIdTokenError(
        "The provider offers no ID token signing algorithm we accept",
        reason="no_accepted_algorithm",
    )


def is_issuer(value: object, issuer: str, aliases: frozenset[str]) -> bool:
    """Return if an iss value names this provider, or one of its aliases."""
    return isinstance(value, str) and (value == issuer or value in aliases)


def read_header(id_token: str, accepted: list[str]) -> tuple[str, Any]:
    """Return the algorithm and the key id of an ID token before it is verified."""
    try:
        header = jwt.get_unverified_header(id_token)
    except (jwt.InvalidTokenError, *_MALFORMED_TOKEN_ERRORS) as err:
        raise OidcIdTokenError(
            f"Malformed ID token: {err}", reason="malformed"
        ) from err

    # The header is attacker-controlled: alg may be a list or an object, so
    # its type is checked before it is looked up anywhere.
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in accepted:
        raise OidcIdTokenError(
            f"ID token uses unaccepted algorithm {algorithm!r}",
            reason="algorithm_not_accepted",
        )
    return algorithm, header.get("kid")


def _compute_at_hash(access_token: str, algorithm: str) -> str | None:
    """Return the at_hash an access token should have for a signing algorithm."""
    # The digest follows the signing algorithm; EdDSA has none, so it is unchecked.
    try:
        digest = jwt.get_algorithm_by_name(algorithm).compute_hash_digest(
            access_token.encode()
        )
    except NotImplementedError:
        return None
    # OpenID Connect hashes the token and keeps the left-most half.
    half = digest[: len(digest) // 2]
    return base64.urlsafe_b64encode(half).decode("ascii").rstrip("=")


def _verify_at_hash(
    claims: dict[str, Any], algorithm: str, access_token: str | None
) -> None:
    """Check the ID token was issued with this access token, if it says so."""
    if (at_hash := claims.get("at_hash")) is None or access_token is None:
        return

    if (expected := _compute_at_hash(access_token, algorithm)) is None:
        # Only EdDSA gets here; warn since an offered binding goes unchecked.
        _LOGGER.warning(
            "ID token carries an at_hash that cannot be checked for"
            " algorithm %s, the access token binding is unverified",
            algorithm,
        )
        return

    # at_hash is public, so there is no timing to protect.
    if at_hash != expected:
        raise OidcIdTokenError(
            "ID token at_hash does not match the access token it came with",
            reason="at_hash_mismatch",
        )


def _check_claims(claims: dict[str, Any]) -> None:
    """Hold the claims to the strict JSON rules and require a non-empty subject."""
    # PyJWT decodes leniently: a lone surrogate or NaN would crash later.
    try:
        require_strict_json(claims)
    except ValueError as err:
        raise OidcIdTokenError(
            "ID token claims are not strict JSON", reason="invalid"
        ) from err
    sub = claims["sub"]
    if not isinstance(sub, str) or not sub:
        raise OidcIdTokenError("ID token has an empty subject", reason="missing_claim")


def verify_id_token(
    id_token: str,
    *,
    algorithm: str,
    accepted: list[str],
    key: SigningKey,
    client_id: str,
    issuer: str,
    issuer_aliases: frozenset[str],
    leeway: float,
    nonce: str | None,
    access_token: str | None,
    expected_subject: str | None,
) -> dict[str, Any]:
    """Verify an ID token with its selected key and return its claims.

    The caller has fetched the metadata, read the
    header and selected the key.
    """
    # PyJWT would raise TypeError for a key of another type.
    if key.jwk.key_type != ALGORITHM_KEY_TYPES[algorithm]:
        raise OidcIdTokenError(
            f"ID token signing key of type {key.jwk.key_type!r} does not fit"
            f" algorithm {algorithm!r}",
            reason="key_type_mismatch",
        )

    # A JWK that declares its algorithm pins verification to it. One that
    # does not would get a key-type default that rejects valid RS384/RS512.
    verifying_key: Any = key.jwk if key.raw.get("alg") else key.jwk.key

    try:
        claims: dict[str, Any] = jwt.decode(
            id_token,
            verifying_key,
            algorithms=accepted,
            audience=client_id,
            leeway=leeway,
            options={
                "require": ["exp", "iat", "iss", "aud", "sub"],
                "verify_iss": False,
            },
        )
    except jwt.InvalidTokenError as err:
        reason = next(
            (reason for cls, reason in _REASONS if isinstance(err, cls)), "invalid"
        )
        raise OidcIdTokenError(f"ID token rejected: {err}", reason=reason) from err
    except _MALFORMED_TOKEN_ERRORS as err:
        raise OidcIdTokenError(f"ID token rejected: {err}") from err

    _check_claims(claims)

    if not is_issuer(claims["iss"], issuer, issuer_aliases):
        raise OidcIdTokenError(
            "The issuer does not match this provider", reason="issuer_mismatch"
        )

    # With several audiences, azp has to name us so another client's token
    # cannot be replayed here. PyJWT already checked that aud includes us.
    authorized_party = claims.get("azp")
    if not authorized_party and claims["aud"] not in (client_id, [client_id]):
        raise OidcIdTokenError(
            "ID token has multiple audiences but no azp claim", reason="azp_missing"
        )
    if authorized_party is not None and authorized_party != client_id:
        raise OidcIdTokenError(
            "ID token azp claim names a different client", reason="azp_mismatch"
        )

    if nonce is not None and claims.get("nonce") != nonce:
        raise OidcIdTokenError(
            "ID token nonce does not match the login attempt", reason="nonce_mismatch"
        )

    _verify_at_hash(claims, algorithm, access_token)

    if expected_subject is not None and claims["sub"] != expected_subject:
        raise OidcSubjectChangedError("Refreshed ID token names another subject")

    return claims
