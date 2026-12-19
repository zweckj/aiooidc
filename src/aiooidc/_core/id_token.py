"""ID token verification, given the provider metadata and the signing key."""

import base64
from collections.abc import Collection
from datetime import UTC, datetime
import logging
from typing import Any

import jwt

from aiooidc._core.decoding import require_depth, require_strict_json, string_list
from aiooidc._core.errors import (
    IdTokenErrorReason,
    OidcIdTokenError,
    OidcSubjectChangedError,
)
from aiooidc._core.jwks import SigningKey
from aiooidc._core.policy import (
    ALGORITHM_CURVES,
    ALGORITHM_KEY_TYPES,
    DEFAULT_ID_TOKEN_ALGORITHM,
    SigningAlgorithm,
)

_LOGGER = logging.getLogger(__name__)

# Older PyJWT lets these escape for hostile claims or headers (a number that
# overflows, a list where a number belongs, nesting too deep); PyJWT 2.15
# reports the same tokens as InvalidTokenError.
_MALFORMED_TOKEN_ERRORS = (ValueError, TypeError, OverflowError, RecursionError)

# RFC 7519 sections 4.1.4 to 4.1.6: NumericDate values.
_TIME_CLAIMS = ("exp", "iat", "nbf")

# A claim that is null counts as missing.
_REQUIRED_CLAIMS = ("exp", "iat", "iss", "aud", "sub")


def accepted_algorithms(
    advertised: Collection[str], allowed: Collection[str]
) -> list[SigningAlgorithm]:
    """Return the signing algorithms accepted for ID tokens of this provider."""
    offered = set(advertised) or {DEFAULT_ID_TOKEN_ALGORITHM}
    if accepted := sorted(SigningAlgorithm(name) for name in offered & set(allowed)):
        return accepted
    raise OidcIdTokenError(
        "The provider offers no ID token signing algorithm we accept",
        reason=IdTokenErrorReason.NO_ACCEPTED_ALGORITHM,
    )


def is_issuer(value: object, issuer: str, aliases: frozenset[str]) -> bool:
    """Return if an iss value names this provider, or one of its aliases."""
    match value:
        case str() if value == issuer or value in aliases:
            return True
        case _:
            return False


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
    match header.get("alg"):
        case str(algorithm) if algorithm in accepted:
            return SigningAlgorithm(algorithm), header.get("kid")
        case algorithm:
            raise OidcIdTokenError(
                f"ID token uses unaccepted algorithm {algorithm!r}",
                reason=IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED,
            )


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
            reason=IdTokenErrorReason.AT_HASH_MISMATCH,
        )


def _check_claims(claims: dict[str, Any]) -> None:
    """Hold the claims to the strict JSON rules and require a non-empty subject.

    The subject is a string by now.
    """
    # PyJWT decodes leniently: a lone surrogate or NaN would crash later.
    try:
        require_strict_json(claims)
    except ValueError as err:
        raise OidcIdTokenError(
            "ID token claims are not strict JSON", reason=IdTokenErrorReason.INVALID
        ) from err
    if not claims["sub"]:
        raise OidcIdTokenError(
            "ID token has an empty subject", reason=IdTokenErrorReason.MISSING_CLAIM
        )


def _check_depth(claims: dict[str, Any]) -> None:
    """Refuse claims nested deeper than the limit, right after decoding.

    Where PyJWT's decoder runs out of stack first, the outcome is the same:
    the token is refused as invalid at the decoding step.
    """
    try:
        require_depth(claims)
    except ValueError as err:
        raise OidcIdTokenError(
            "ID token claims are nested too deeply", reason=IdTokenErrorReason.INVALID
        ) from err


def _is_number_or_null(value: Any) -> bool:
    """Return if a claim value is a JSON number, or null."""
    match value:
        # bool is an int subclass, but true is not a number.
        case bool():
            return False
        case None | int() | float():
            return True
        case _:
            return False


def _check_time_claims(claims: dict[str, Any]) -> None:
    """Require exp, iat and nbf, when they have a value, to be JSON numbers.

    They are read with int(), which takes a digit string and a bool. One that
    is null is left to the next checks: exp and iat are missing, nbf invalid.
    """
    for name in _TIME_CLAIMS:
        if not _is_number_or_null(claims.get(name)):
            raise OidcIdTokenError(f"ID token claim {name} is not a number")


def _require_claims(claims: dict[str, Any]) -> None:
    """Require the claims every ID token has; one that is null is missing."""
    for name in _REQUIRED_CLAIMS:
        if claims.get(name) is None:
            raise OidcIdTokenError(
                f"ID token is missing the {name} claim",
                reason=IdTokenErrorReason.MISSING_CLAIM,
            )


def _seconds(claims: dict[str, Any], name: str) -> int:
    """Return a time claim in whole seconds, its fraction cut off as PyJWT does.

    A null nbf, NaN and the infinities are typed as numbers but are no time.
    """
    try:
        return int(claims[name])
    except (TypeError, ValueError, OverflowError) as err:
        raise OidcIdTokenError(f"ID token claim {name} is not a time") from err


def _check_times(claims: dict[str, Any], leeway: float) -> None:
    """Refuse a token issued or valid only in the future, or expired.

    The comparisons are PyJWT's, in its order: iat and nbf may be up to the
    leeway ahead of now, and exp is refused from exp + leeway on.
    """
    now = datetime.now(tz=UTC).timestamp()
    if _seconds(claims, "iat") > now + leeway:
        raise OidcIdTokenError(
            "ID token is not yet valid (iat)",
            reason=IdTokenErrorReason.NOT_YET_VALID,
        )
    if "nbf" in claims and _seconds(claims, "nbf") > now + leeway:
        raise OidcIdTokenError(
            "ID token is not yet valid (nbf)",
            reason=IdTokenErrorReason.NOT_YET_VALID,
        )
    if _seconds(claims, "exp") <= now - leeway:
        raise OidcIdTokenError(
            "ID token has expired", reason=IdTokenErrorReason.EXPIRED
        )


def _require_client_audience(audience: Any, client_id: str) -> None:
    """Require the audience to name this client, as PyJWT checks it.

    An empty audience is missing. Any other has to be a string or a list of
    strings, and one of them the client.
    """
    if not audience:
        raise OidcIdTokenError(
            "ID token has an empty audience", reason=IdTokenErrorReason.MISSING_CLAIM
        )
    match audience:
        case str():
            names_client = audience == client_id
        case _:
            names_client = client_id in (string_list(audience) or ())
    if not names_client:
        raise OidcIdTokenError(
            "ID token audience does not name this client",
            reason=IdTokenErrorReason.INVALID_AUDIENCE,
        )


def _check_identifiers(claims: dict[str, Any]) -> None:
    """Require sub, and jti when present, to be strings, as PyJWT does.

    A jti that is null is present, so it is refused.
    """
    match claims:
        case {"sub": str(), "jti": str()}:
            return
        case {"sub": str(), "jti": _}:
            name = "jti"
        case {"sub": str()}:
            return
        case _:
            name = "sub"
    raise OidcIdTokenError(f"ID token claim {name} is not a string")


def _check_key(key: SigningKey, algorithm: SigningAlgorithm) -> None:
    """Refuse a key that is not bound to the header's algorithm.

    The binding is checked here rather than left to PyJWT, whose checks
    differ between versions.
    """
    # PyJWT would raise TypeError for a key of another type.
    if key.jwk.key_type != ALGORITHM_KEY_TYPES[algorithm]:
        raise OidcIdTokenError(
            f"ID token signing key of type {key.jwk.key_type!r} does not fit"
            f" algorithm {algorithm.value!r}",
            reason=IdTokenErrorReason.KEY_TYPE_MISMATCH,
        )
    # Older PyJWT verifies with a key on any curve, newer raises InvalidKeyError.
    # PyJWT builds the key on the curve its "crv" names.
    if (curve := ALGORITHM_CURVES.get(algorithm)) is not None and key.raw.get(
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


def _is_trusted(entry: Any, client_id: str, trusted_audiences: frozenset[str]) -> bool:
    """Return if an audience entry is the client or a trusted audience."""
    match entry:
        case str() if entry == client_id or entry in trusted_audiences:
            return True
        case _:
            return False


def _check_audience(
    audience: Any, client_id: str, trusted_audiences: frozenset[str]
) -> None:
    """Refuse an audience besides the client that is not trusted.

    The audience has been checked to include the client and hold only
    strings; the shape is checked again before any lookup all the same.
    """
    match audience:
        case str():
            return
        case list(entries) if all(
            _is_trusted(entry, client_id, trusted_audiences) for entry in entries
        ):
            return
        case _:
            raise OidcIdTokenError(
                "ID token names an audience besides this client that is not trusted",
                reason=IdTokenErrorReason.INVALID_AUDIENCE,
            )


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
    access_token: str | None,
    expected_subject: str | None,
) -> dict[str, Any]:
    """Verify an ID token with its selected key and return its claims.

    The caller has fetched the metadata, read the
    header and selected the key.
    """
    _check_key(key, algorithm)

    # A JWK that declares its algorithm pins verification to it. One that
    # does not would get a key-type default that rejects valid RS384/RS512.
    verifying_key: Any = key.jwk if key.raw.get("alg") else key.jwk.key

    # The signature is verified once, before any claim is looked at. The
    # claims are then checked in the order PyJWT would check them, with the
    # time claims typed first, since int() reads a digit string or a bool.
    claims = _decode(id_token, verifying_key, accepted)
    _check_depth(claims)
    _check_time_claims(claims)
    _require_claims(claims)
    _check_times(claims, leeway)
    _require_client_audience(claims["aud"], client_id)
    _check_identifiers(claims)
    _check_claims(claims)

    if not is_issuer(claims["iss"], issuer, issuer_aliases):
        raise OidcIdTokenError(
            "The issuer does not match this provider",
            reason=IdTokenErrorReason.ISSUER_MISMATCH,
        )

    # With several audiences, azp has to name us so another client's token
    # cannot be replayed here. aud is known to include us.
    authorized_party = claims.get("azp")
    if not authorized_party and claims["aud"] not in (client_id, [client_id]):
        raise OidcIdTokenError(
            "ID token has multiple audiences but no azp claim",
            reason=IdTokenErrorReason.AZP_MISSING,
        )
    if authorized_party is not None and authorized_party != client_id:
        raise OidcIdTokenError(
            "ID token azp claim names a different client",
            reason=IdTokenErrorReason.AZP_MISMATCH,
        )
    # OpenID Connect Core 3.1.3.7 item 3: every other audience must be trusted.
    _check_audience(claims["aud"], client_id, trusted_audiences)

    if nonce is not None and claims.get("nonce") != nonce:
        raise OidcIdTokenError(
            "ID token nonce does not match the login attempt",
            reason=IdTokenErrorReason.NONCE_MISMATCH,
        )

    _verify_at_hash(claims, algorithm, access_token)

    if expected_subject is not None and claims["sub"] != expected_subject:
        raise OidcSubjectChangedError("Refreshed ID token names another subject")

    return claims
