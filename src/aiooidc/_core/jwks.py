"""Key sets: parsing, key selection and the key use check."""

from dataclasses import dataclass
import logging
from typing import Any

import jwt

from aiooidc._core.decoding import string_list
from aiooidc._core.errors import IdTokenErrorReason, OidcIdTokenError
from aiooidc._core.policy import ALGORITHMS, KeyType, SigningAlgorithm

_LOGGER = logging.getLogger(__name__)

# Shorter RSA keys can be factored with feasible effort; PyJWT only warns.
MIN_RSA_KEY_BITS = 2048

# What jwt.PyJWK raises for a malformed key. PyJWTError and ValueError are the
# documented ones; the others escape for some hostile members (an "alg" that is
# a list, an "oct" key without "k", "alg": "none", and on older PyJWT a member
# of the wrong type), and one bad key must not take the whole set down.
_MALFORMED_KEY_ERRORS = (
    jwt.PyJWTError,
    ValueError,
    TypeError,
    KeyError,
    NotImplementedError,
)


@dataclass(frozen=True, slots=True)
class SigningKey:
    """A key of the key set: the JWK as published, and the key PyJWT built from it."""

    raw: dict[str, Any]
    jwk: jwt.PyJWK


def _is_well_formed(key: Any) -> bool:
    """Return if a JWK is an object whose optional use, key_ops and alg are well formed.

    A member set to null is malformed, not absent. PyJWT takes an alg that is
    empty, false or null for an absent one, which would leave the key bound to
    no algorithm.
    """
    match key:
        case {"key_ops": key_ops} if string_list(key_ops) is None:
            return False
        case {"use": use} if not isinstance(use, str):
            return False
        case {"alg": alg} if not isinstance(alg, str) or not alg:
            return False
        case dict():
            return True
        case _:
            return False


def _parse_key(index: int, key: Any) -> SigningKey | None:
    """Return a key of the key set, or None to ignore it."""
    if not _is_well_formed(key):
        _LOGGER.debug("Ignoring malformed JWK at index %d", index)
        return None
    # "d" is the private member of every asymmetric key type, and PyJWK
    # builds a private key only from it. Checked before PyJWK runs, since
    # recovering the primes of an RSA key from a hostile "d" takes seconds
    # of blocking work.
    if "d" in key:
        _LOGGER.warning(
            "Ignoring JWK at index %d of the provider key set: it holds a"
            " private key, which a provider must never publish",
            index,
        )
        return None
    try:
        jwk = jwt.PyJWK(key)
    except _MALFORMED_KEY_ERRORS as err:
        # The error text may quote the key, so only its class is logged.
        _LOGGER.debug(
            "Ignoring unusable JWK at index %d: %s", index, type(err).__name__
        )
        return None
    if jwk.key_type == KeyType.RSA and jwk.key.key_size < MIN_RSA_KEY_BITS:
        _LOGGER.warning(
            "Ignoring JWK at index %d of the provider key set: its RSA key"
            " has %d bits, fewer than the %d required",
            index,
            jwk.key.key_size,
            MIN_RSA_KEY_BITS,
        )
        return None
    return SigningKey(key, jwk)


def parse_key_set(document: Any) -> tuple[SigningKey, ...]:
    """Return the usable keys of a key set, ignoring malformed keys one by one."""
    match document:
        case {"keys": list(keys)}:
            parsed = tuple(
                key
                for index, raw in enumerate(keys)
                if (key := _parse_key(index, raw)) is not None
            )
        case _:
            raise OidcIdTokenError(
                "Provider key set is not a JWKS object",
                reason=IdTokenErrorReason.KEY_SET_INVALID,
            )
    if not parsed:
        raise OidcIdTokenError(
            "Provider key set has no usable key",
            reason=IdTokenErrorReason.KEY_SET_INVALID,
        )
    _LOGGER.debug(
        "Key ids of the usable keys in the key set: %s",
        [key.jwk.key_id for key in parsed],
    )
    return parsed


def _is_for_signatures(key: SigningKey) -> bool:
    """Return if the provider published a key for verifying signatures."""
    match key.raw:
        case {"use": use} if use != "sig":
            return False
        case {"key_ops": key_ops} if "verify" not in key_ops:
            return False
        case _:
            return True


def check_key_algorithm(key: SigningKey, algorithm: SigningAlgorithm) -> None:
    """Refuse a key that is not bound to the header's algorithm.

    The binding is checked here rather than left to PyJWT, whose checks
    differ between versions.
    """
    spec = ALGORITHMS[algorithm]
    # PyJWT would raise TypeError for a key of another type.
    if key.jwk.key_type != spec.key_type:
        raise OidcIdTokenError(
            f"ID token signing key of type {key.jwk.key_type!r} does not fit"
            f" algorithm {algorithm.value!r}",
            reason=IdTokenErrorReason.KEY_TYPE_MISMATCH,
        )
    # Older PyJWT verifies with a key on any curve, newer raises InvalidKeyError.
    # PyJWT builds the key on the curve its "crv" names.
    if spec.curve is not None and key.raw.get("crv") != spec.curve:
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


def _fits(key: SigningKey, algorithm: SigningAlgorithm) -> bool:
    """Return if a key can have signed an ID token with an algorithm."""
    try:
        check_key_algorithm(key, algorithm)
    except OidcIdTokenError:
        return False
    return _is_for_signatures(key)


def select_key(
    keys: tuple[SigningKey, ...], kid: Any, algorithm: SigningAlgorithm
) -> SigningKey | None:
    """Return the key for a header kid.

    A token without one is only verified when a single key can be meant: the
    only key of the set, or the only one that fits the algorithm.
    """
    if kid is not None:
        return next((key for key in keys if key.jwk.key_id == kid), None)
    if len(keys) == 1:
        return keys[0]
    fitting = [key for key in keys if _fits(key, algorithm)]
    return fitting[0] if len(fitting) == 1 else None


def check_key_use(key: SigningKey, kid: Any) -> None:
    """Refuse a key the provider did not publish for verifying signatures."""
    if not _is_for_signatures(key):
        raise OidcIdTokenError(
            f"Key {kid!r} is not published for verifying signatures",
            reason=IdTokenErrorReason.KEY_NOT_FOR_SIGNATURES,
        )
