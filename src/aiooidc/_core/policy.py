"""The tunables of the relying party, and the fixed protocol constants."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

from aiooidc._core.errors import OidcConfigurationError

DISCOVERY_PATH: Final = "/.well-known/openid-configuration"

# The only PKCE challenge method worth having; "plain" offers no protection.
PKCE_CHALLENGE_METHOD: Final = "S256"


class SigningAlgorithm(StrEnum):
    """An ID token signing algorithm the library can accept.

    Only asymmetric signatures: HMAC would let anyone holding the client secret
    mint tokens, and "none" is unsigned entirely.
    """

    RS256 = "RS256"
    RS384 = "RS384"
    RS512 = "RS512"
    PS256 = "PS256"
    PS384 = "PS384"
    PS512 = "PS512"
    ES256 = "ES256"
    ES384 = "ES384"
    ES512 = "ES512"
    EDDSA = "EdDSA"


class KeyType(StrEnum):
    """A JWK key type ("kty") that verifies one of the signing algorithms."""

    RSA = "RSA"
    EC = "EC"
    OKP = "OKP"


class Curve(StrEnum):
    """A JWK curve ("crv") that an EC or EdDSA signing algorithm signs on."""

    P256 = "P-256"
    P384 = "P-384"
    P521 = "P-521"
    ED25519 = "Ed25519"


@dataclass(frozen=True, slots=True)
class AlgorithmSpec:
    """What a signing algorithm asks of its key, and the hash of its at_hash."""

    key_type: KeyType
    # hashlib's name of the algorithm's hash, which at_hash also uses.
    hash_name: str
    # The one curve the key has to be on, for EC and EdDSA.
    curve: Curve | None = None


# RFC 7518 section 3, OpenID Connect Core 3.1.3.6 for the hashes. EdDSA is held
# to Ed25519, whose at_hash uses SHA-512 (OpenID Connect Token Hash Algorithm
# Implementer's Guide); Ed448 would need SHAKE256, which is not supported.
ALGORITHMS: Final[dict[SigningAlgorithm, AlgorithmSpec]] = {
    SigningAlgorithm.RS256: AlgorithmSpec(KeyType.RSA, "sha256"),
    SigningAlgorithm.RS384: AlgorithmSpec(KeyType.RSA, "sha384"),
    SigningAlgorithm.RS512: AlgorithmSpec(KeyType.RSA, "sha512"),
    SigningAlgorithm.PS256: AlgorithmSpec(KeyType.RSA, "sha256"),
    SigningAlgorithm.PS384: AlgorithmSpec(KeyType.RSA, "sha384"),
    SigningAlgorithm.PS512: AlgorithmSpec(KeyType.RSA, "sha512"),
    SigningAlgorithm.ES256: AlgorithmSpec(KeyType.EC, "sha256", Curve.P256),
    SigningAlgorithm.ES384: AlgorithmSpec(KeyType.EC, "sha384", Curve.P384),
    SigningAlgorithm.ES512: AlgorithmSpec(KeyType.EC, "sha512", Curve.P521),
    SigningAlgorithm.EDDSA: AlgorithmSpec(KeyType.OKP, "sha512", Curve.ED25519),
}

# Mandatory to implement per OpenID Connect Core, assumed when discovery is silent.
DEFAULT_ID_TOKEN_ALGORITHM: Final = SigningAlgorithm.RS256

_MIB = 1024 * 1024


def _signing_algorithm(name: object) -> SigningAlgorithm | None:
    """Return the member of an algorithm name, or None for any other value."""
    if not isinstance(name, str):
        return None
    try:
        return SigningAlgorithm(name)
    except ValueError:
        return None


def _require_range(
    name: str, value: float, low: float, high: float, *, integer: bool = False
) -> None:
    """Refuse a numeric field of the wrong type or outside its inclusive bounds."""
    # bool is an int subclass, but True is not a number of seconds.
    if isinstance(value, bool) or not (
        isinstance(value, int) or (not integer and isinstance(value, float))
    ):
        raise OidcConfigurationError(
            f"{name} must be {'an integer' if integer else 'a number'}"
        )
    if not low <= value <= high:
        raise OidcConfigurationError(f"{name} must be between {low} and {high}")


@dataclass(frozen=True, kw_only=True, slots=True)
class Policy:
    """The tunables of the relying party.

    Every value is checked when the policy is built, and a value outside its
    bounds raises OidcConfigurationError. The annotations are the API; for
    compatibility, ``allowed_algorithms`` also takes any iterable of algorithm
    names at runtime, which type checkers do not accept.
    """

    # Can only shrink the built-in allowlist of asymmetric algorithms. Stored
    # as a frozenset of members, whatever iterable of names was given.
    allowed_algorithms: frozenset[SigningAlgorithm] = field(
        default=frozenset(SigningAlgorithm)
    )
    # Tolerance for clock drift with the identity provider, 0 to 300 seconds.
    leeway: float = 30
    # For one request and the read of its body, 1 to 120 seconds.
    http_timeout: float = 30
    # Discovery documents and key sets are a few KiB; 1 KiB to 8 MiB.
    max_response_bytes: int = 256 * 1024
    # How long the discovery document is cached, 60 to 86400 seconds.
    discovery_ttl: float = 3600
    # How long the key set is cached, 60 to 86400 seconds.
    jwks_ttl: float = 3600
    # Least time between two refetches for a key the cached key set does not
    # have, and between two attempts to refresh a cache the provider failed to
    # answer, 1 to 3600 seconds.
    refetch_cooldown: float = 60
    # How long past its TTL the discovery document or key set is still used
    # while the provider fails with a transient error, 0 to 604800 seconds; 0
    # never uses an expired one.
    max_stale: float = 86400
    # Only widens the scheme to http; the other URL rules stay.
    allow_insecure_transport: bool = False

    def __post_init__(self) -> None:
        """Refuse a value of the wrong type or outside its bounds."""
        try:
            names = tuple(self.allowed_algorithms)
        except TypeError:
            names = ()
        if not names:
            raise OidcConfigurationError(
                "allowed_algorithms must be a non-empty collection of algorithm names"
            )
        if unknown := sorted(
            repr(name) for name in names if _signing_algorithm(name) is None
        ):
            raise OidcConfigurationError(
                f"allowed_algorithms holds algorithms that are not allowed:"
                f" {', '.join(unknown)}"
            )
        object.__setattr__(
            self,
            "allowed_algorithms",
            frozenset(SigningAlgorithm(name) for name in names),
        )

        _require_range("leeway", self.leeway, 0, 300)
        _require_range("http_timeout", self.http_timeout, 1, 120)
        _require_range(
            "max_response_bytes", self.max_response_bytes, 1024, 8 * _MIB, integer=True
        )
        _require_range("discovery_ttl", self.discovery_ttl, 60, 86400)
        _require_range("jwks_ttl", self.jwks_ttl, 60, 86400)
        _require_range("refetch_cooldown", self.refetch_cooldown, 1, 3600)
        _require_range("max_stale", self.max_stale, 0, 7 * 86400)

        if not isinstance(self.allow_insecure_transport, bool):
            raise OidcConfigurationError("allow_insecure_transport must be a bool")


DEFAULT_POLICY: Final = Policy()
