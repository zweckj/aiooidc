"""ID token verification, given the provider metadata and the signing key."""

import base64
from collections.abc import Collection, Mapping
import hashlib
import time
from typing import Any

import jwt

from aiooidc._core.decoding import require_strict_json, string_list
from aiooidc._core.errors import (
    IdTokenErrorReason,
    OidcIdTokenError,
    OidcSubjectChangedError,
)
from aiooidc._core.jwks import SigningKey
from aiooidc._core.policy import (
    ALGORITHMS,
    DEFAULT_ID_TOKEN_ALGORITHM,
    SigningAlgorithm,
)

# Older PyJWT lets these escape for hostile claims or headers (a number that
# overflows, a list where a number belongs, nesting too deep); PyJWT 2.15
# reports the same tokens as InvalidTokenError.
_MALFORMED_TOKEN_ERRORS = (ValueError, TypeError, OverflowError, RecursionError)

# OpenID Connect Core section 2; a claim that is null counts as missing.
_REQUIRED_CLAIMS = ("iss", "sub", "aud", "exp", "iat")

# RFC 7519 section 2: NumericDate values, when present.
_TIME_CLAIMS = ("exp", "iat", "nbf", "auth_time")

# OpenID Connect Core section 12.2: what a refreshed ID token keeps.
_KEPT_ON_REFRESH = ("iss", "azp")


def offered_and_allowed(
    advertised: Collection[str], allowed: Collection[str]
) -> list[SigningAlgorithm]:
    """Return the signing algorithms both the provider and the policy accept.

    A provider that advertises none is taken to offer the default, RS256.
    """
    offered = set(advertised) or {DEFAULT_ID_TOKEN_ALGORITHM}
    return sorted(SigningAlgorithm(name) for name in offered & set(allowed))


def accepted_algorithms(
    advertised: Collection[str], allowed: Collection[str]
) -> list[SigningAlgorithm]:
    """Return the signing algorithms accepted for ID tokens; refuse none."""
    if accepted := offered_and_allowed(advertised, allowed):
        return accepted
    raise OidcIdTokenError(
        "The provider offers no ID token signing algorithm we accept",
        reason=IdTokenErrorReason.NO_ACCEPTED_ALGORITHM,
    )


def is_issuer(value: object, issuer: str, aliases: frozenset[str]) -> bool:
    """Return if an iss value names this provider, or one of its aliases."""
    return isinstance(value, str) and (value == issuer or value in aliases)


def read_header(
    id_token: str, accepted: list[SigningAlgorithm]
) -> tuple[SigningAlgorithm, Any]:
    """Return the algorithm and the key id of an ID token before it is verified."""
    try:
        header = jwt.get_unverified_header(id_token)
    except (jwt.InvalidTokenError, *_MALFORMED_TOKEN_ERRORS) as err:
        raise OidcIdTokenError(
            f"Malformed ID token: {str(err)!r}", reason=IdTokenErrorReason.MALFORMED
        ) from err
    except jwt.PyJWTError as err:
        raise OidcIdTokenError(f"ID token rejected: {str(err)!r}") from err

    # No extension is understood here, and RFC 7515 section 4.1.11 says a
    # token naming one that is not understood is invalid. Older PyJWT
    # ignores the member.
    if "crit" in header:
        raise OidcIdTokenError(
            "ID token header has a crit member", reason=IdTokenErrorReason.MALFORMED
        )

    # The header is attacker-controlled: alg may be a list or an object, so
    # its type is checked before it is looked up anywhere.
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in accepted:
        raise OidcIdTokenError(
            f"ID token uses unaccepted algorithm {algorithm!r}",
            reason=IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED,
        )
    return SigningAlgorithm(algorithm), header.get("kid")


def _invalid(message: str) -> OidcIdTokenError:
    """Return the error for a claim of the wrong type."""
    return OidcIdTokenError(message, reason=IdTokenErrorReason.INVALID)


def _is_number(value: Any) -> bool:
    """Return if a claim value is a JSON number; true is no number."""
    return isinstance(value, int | float) and not isinstance(value, bool)


def _audiences(audience: Any) -> list[str]:
    """Return the audience as a list of strings; empty is missing."""
    if not audience:
        raise OidcIdTokenError(
            "ID token has an empty audience", reason=IdTokenErrorReason.MISSING_CLAIM
        )
    if isinstance(audience, str):
        return [audience]
    if (entries := string_list(audience)) is None:
        raise _invalid("ID token claim aud is not a string or a list of strings")
    return list(entries)


def _check_types(claims: dict[str, Any]) -> list[str]:
    """Require every ID token claim, each of its type, and return the audiences.

    The time claims, when present, have to be numbers. NaN, the infinities
    and a lone surrogate are refused as not strict JSON.
    """
    try:
        require_strict_json(claims)
    except ValueError as err:
        raise _invalid("ID token claims are not strict JSON") from err
    for name in _REQUIRED_CLAIMS:
        if claims.get(name) is None:
            raise OidcIdTokenError(
                f"ID token is missing the {name} claim",
                reason=IdTokenErrorReason.MISSING_CLAIM,
            )
    for name in ("iss", "sub"):
        if not isinstance(claims[name], str):
            raise _invalid(f"ID token claim {name} is not a string")
    if not claims["sub"]:
        raise OidcIdTokenError(
            "ID token has an empty subject", reason=IdTokenErrorReason.MISSING_CLAIM
        )
    for name in _TIME_CLAIMS:
        if name in claims and not _is_number(claims[name]):
            raise _invalid(f"ID token claim {name} is not a number")
    return _audiences(claims["aud"])


def _check_times(claims: dict[str, Any], leeway: float, now: float) -> None:
    """Refuse a token issued or valid only in the future, or expired.

    iat and nbf may be up to the leeway ahead of now, and exp is refused
    from exp + leeway on.
    """
    if claims["iat"] > now + leeway or claims.get("nbf", now) > now + leeway:
        raise OidcIdTokenError(
            "ID token is not yet valid", reason=IdTokenErrorReason.NOT_YET_VALID
        )
    if claims["exp"] <= now - leeway:
        raise OidcIdTokenError(
            "ID token has expired", reason=IdTokenErrorReason.EXPIRED
        )


def _check_audience(
    claims: dict[str, Any],
    audiences: list[str],
    client_id: str,
    trusted_audiences: frozenset[str],
) -> None:
    """Require the audience to name this client, and any other one trusted.

    With several audiences, azp has to name this client, so another client's
    token cannot be replayed here (OpenID Connect Core 3.1.3.7 items 3 to 5).
    """
    if client_id not in audiences:
        raise OidcIdTokenError(
            "ID token audience does not name this client",
            reason=IdTokenErrorReason.INVALID_AUDIENCE,
        )
    authorized_party = claims.get("azp")
    if not authorized_party and audiences != [client_id]:
        raise OidcIdTokenError(
            "ID token has multiple audiences but no azp claim",
            reason=IdTokenErrorReason.AZP_MISSING,
        )
    if authorized_party is not None and authorized_party != client_id:
        raise OidcIdTokenError(
            "ID token azp claim names a different client",
            reason=IdTokenErrorReason.AZP_MISMATCH,
        )
    if any(
        entry != client_id and entry not in trusted_audiences for entry in audiences
    ):
        raise OidcIdTokenError(
            "ID token names an audience besides this client that is not trusted",
            reason=IdTokenErrorReason.INVALID_AUDIENCE,
        )


def _check_nonce(claims: dict[str, Any], nonce: Any) -> None:
    """Require the nonce of the token to be the one expected."""
    if claims.get("nonce") != nonce:
        raise OidcIdTokenError(
            "ID token nonce does not match the login attempt",
            reason=IdTokenErrorReason.NONCE_MISMATCH,
        )


def _audience_set(audience: Any) -> frozenset[str]:
    """Return the strings of an audience claim, which may be one or a list."""
    if isinstance(audience, str):
        return frozenset({audience})
    return frozenset(string_list(audience) or ())


def _check_refresh(
    claims: dict[str, Any], audiences: list[str], original: Mapping[str, Any]
) -> None:
    """Hold a refreshed ID token to the original (OpenID Connect Core 12.2).

    It names the same subject, issuer, audience and azp. A nonce or auth_time
    it carries is the original's; auth_time is compared when both have one.
    """
    if claims["sub"] != original.get("sub"):
        raise OidcSubjectChangedError("Refreshed ID token names another subject")
    if "nonce" in claims:
        _check_nonce(claims, original.get("nonce"))
    changed = [
        name for name in _KEPT_ON_REFRESH if claims.get(name) != original.get(name)
    ]
    if frozenset(audiences) != _audience_set(original.get("aud")):
        changed.append("aud")
    if (
        "auth_time" in claims
        and "auth_time" in original
        and claims["auth_time"] != original["auth_time"]
    ):
        changed.append("auth_time")
    if changed:
        raise OidcIdTokenError(
            f"Refreshed ID token changed {', '.join(changed)}",
            reason=IdTokenErrorReason.CHANGED_ON_REFRESH,
        )


def _check_max_age(
    claims: dict[str, Any], max_age: int, leeway: float, now: float
) -> None:
    """Require the user to have authenticated within max_age seconds.

    OpenID Connect Core 3.1.3.7 item 13: a client that asked for max_age
    checks auth_time, which the provider then has to send. An auth_time in
    the future would pass every later check, so it is refused like an iat
    in the future. The claim is only compared, never added to, so a huge
    or fractional value cannot overflow.
    """
    if "auth_time" not in claims:
        raise OidcIdTokenError(
            "ID token has no auth_time, though max_age was asked for",
            reason=IdTokenErrorReason.MISSING_CLAIM,
        )
    auth_time = claims["auth_time"]
    if auth_time > now + leeway:
        raise OidcIdTokenError(
            "ID token auth_time is in the future",
            reason=IdTokenErrorReason.NOT_YET_VALID,
        )
    if auth_time < now - leeway - max_age:
        raise OidcIdTokenError(
            "The user authenticated longer than max_age ago",
            reason=IdTokenErrorReason.AUTH_TIME_TOO_OLD,
        )


def compute_at_hash(access_token: str, algorithm: SigningAlgorithm) -> str:
    """Return the at_hash an access token should have for a signing algorithm.

    The token is hashed with the hash of the signing algorithm, and the
    left-most half of the digest is kept (OpenID Connect Core 3.1.3.6).
    """
    digest = hashlib.new(
        ALGORITHMS[algorithm].hash_name, access_token.encode()
    ).digest()
    half = digest[: len(digest) // 2]
    return base64.urlsafe_b64encode(half).decode("ascii").rstrip("=")


def _verify_at_hash(
    claims: dict[str, Any], algorithm: SigningAlgorithm, access_token: str | None
) -> None:
    """Check the ID token was issued with this access token, if it says so."""
    if (at_hash := claims.get("at_hash")) is None or access_token is None:
        return
    # at_hash is public, so there is no timing to protect.
    if at_hash != compute_at_hash(access_token, algorithm):
        raise OidcIdTokenError(
            "ID token at_hash does not match the access token it came with",
            reason=IdTokenErrorReason.AT_HASH_MISMATCH,
        )


def _check_key(key: SigningKey, algorithm: SigningAlgorithm) -> None:
    """Refuse a key that is not bound to the header's algorithm.

    The binding is checked here rather than left to PyJWT, whose checks
    differ between versions.
    """
    # PyJWT would raise TypeError for a key of another type.
    if key.jwk.key_type != ALGORITHMS[algorithm].key_type:
        raise OidcIdTokenError(
            f"ID token signing key of type {key.jwk.key_type!r} does not fit"
            f" algorithm {algorithm.value!r}",
            reason=IdTokenErrorReason.KEY_TYPE_MISMATCH,
        )
    # Older PyJWT verifies with a key on any curve, newer raises InvalidKeyError.
    # PyJWT builds the key on the curve its "crv" names.
    if (curve := ALGORITHMS[algorithm].curve) is not None and key.raw.get(
        "crv"
    ) != curve:
        raise OidcIdTokenError(
            f"ID token signing key is not on the curve of algorithm"
            f" {algorithm.value!r}",
            reason=IdTokenErrorReason.KEY_TYPE_MISMATCH,
        )
    if (declared := key.raw.get("alg")) and declared != algorithm:
        raise OidcIdTokenError(
            f"ID token signing key declares algorithm {declared!r}, not"
            f" {algorithm.value!r}",
            reason=IdTokenErrorReason.INVALID_SIGNATURE,
        )


def _decode(
    id_token: str, key: Any, accepted: list[SigningAlgorithm]
) -> dict[str, Any]:
    """Verify the signature and return the claims, mapping PyJWT's exceptions."""
    try:
        # Verify the signature and decode the payload, but leave every claim
        # alone: verify_id_token checks them.
        return jwt.decode(
            id_token,
            key,
            algorithms=accepted,
            options={
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
                "verify_aud": False,
                "verify_iss": False,
                "verify_sub": False,
                "verify_jti": False,
            },
        )
    # Newer PyJWT raises InvalidAlgorithmError instead of InvalidSignatureError
    # for a key whose declared algorithm differs from the header.
    except (jwt.InvalidSignatureError, jwt.InvalidAlgorithmError) as err:
        raise OidcIdTokenError(
            f"ID token rejected: {str(err)!r}",
            reason=IdTokenErrorReason.INVALID_SIGNATURE,
        ) from err
    except jwt.InvalidTokenError as err:
        raise OidcIdTokenError(f"ID token rejected: {str(err)!r}") from err
    except jwt.PyJWTError as err:
        # Such as InvalidKeyError, which is no InvalidTokenError.
        raise OidcIdTokenError(f"ID token rejected: {str(err)!r}") from err
    except _MALFORMED_TOKEN_ERRORS as err:
        raise OidcIdTokenError(f"ID token rejected: {str(err)!r}") from err


def verify_id_token(
    id_token: str,
    *,
    algorithm: SigningAlgorithm,
    accepted: list[SigningAlgorithm],
    key: SigningKey,
    client_id: str,
    issuer: str,
    issuer_aliases: frozenset[str],
    trusted_audiences: frozenset[str],
    leeway: float,
    nonce: str | None,
    original_claims: Mapping[str, Any] | None,
    access_token: str | None,
    max_age: int | None,
) -> dict[str, Any]:
    """Verify an ID token with its selected key and return its claims.

    The caller has fetched the metadata, read the header and selected the
    key. Without ``original_claims``, the token's nonce has to equal
    ``nonce``; with them, it is a refreshed token held to the original.
    """
    _check_key(key, algorithm)

    # A JWK that declares its algorithm pins verification to it. One that
    # does not would get a key-type default that rejects valid RS384/RS512.
    verifying_key: Any = key.jwk if key.raw.get("alg") else key.jwk.key

    # The signature is verified before any claim is looked at.
    claims = _decode(id_token, verifying_key, accepted)
    audiences = _check_types(claims)
    now = time.time()
    _check_times(claims, leeway, now)
    if not is_issuer(claims["iss"], issuer, issuer_aliases):
        raise OidcIdTokenError(
            "The issuer does not match this provider",
            reason=IdTokenErrorReason.ISSUER_MISMATCH,
        )
    _check_audience(claims, audiences, client_id, trusted_audiences)
    if original_claims is None:
        _check_nonce(claims, nonce)
    else:
        _check_refresh(claims, audiences, original_claims)
    if max_age is not None:
        _check_max_age(claims, max_age, leeway, now)
    _verify_at_hash(claims, algorithm, access_token)
    return claims
