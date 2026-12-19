"""The tunables of the relying party, and the fixed protocol constants."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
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


# Each algorithm maps to the key type it verifies with.
ALGORITHM_KEY_TYPES: Final[Mapping[SigningAlgorithm, KeyType]] = MappingProxyType(
    {
        SigningAlgorithm.RS256: KeyType.RSA,
        SigningAlgorithm.RS384: KeyType.RSA,
        SigningAlgorithm.RS512: KeyType.RSA,
        SigningAlgorithm.PS256: KeyType.RSA,
        SigningAlgorithm.PS384: KeyType.RSA,
        SigningAlgorithm.PS512: KeyType.RSA,
        SigningAlgorithm.ES256: KeyType.EC,
        SigningAlgorithm.ES384: KeyType.EC,
        SigningAlgorithm.ES512: KeyType.EC,
        SigningAlgorithm.EDDSA: KeyType.OKP,
    }
)


class Curve(StrEnum):
    """A JWK curve ("crv") that an EC signing algorithm signs on."""

    P256 = "P-256"
    P384 = "P-384"
    P521 = "P-521"


# RFC 7518 section 3.4: each EC algorithm signs on one curve.
ALGORITHM_CURVES: Final[Mapping[SigningAlgorithm, Curve]] = MappingProxyType(
    {
        SigningAlgorithm.ES256: Curve.P256,
        SigningAlgorithm.ES384: Curve.P384,
        SigningAlgorithm.ES512: Curve.P521,
    }
)

# Mandatory to implement per OpenID Connect Core, assumed when discovery is silent.
DEFAULT_ID_TOKEN_ALGORITHM: Final = SigningAlgorithm.RS256

_MIB = 1024 * 1024

# Inclusive bounds of the numeric fields.
_BOUNDS: Final[Mapping[str, tuple[float, float]]] = MappingProxyType(
    {
        "leeway": (0, 300),
        "http_timeout": (1, 120),
        "max_response_bytes": (1024, 8 * _MIB),
        "discovery_ttl": (60, 86400),
        "jwks_ttl": (60, 86400),
        "jwks_refetch_cooldown": (1, 3600),
    }
)


def _signing_algorithm(name: object) -> SigningAlgorithm | None:
    """Return the member of an algorithm name, or None for any other value."""
    try:
        return SigningAlgorithm(name)
    except ValueError:
        return None


def _is_number(value: object, *, integer: bool) -> bool:
    """Return if a value is an int, or unless integer is set a float."""
    match value:
        # bool is an int subclass, but True is not a number of seconds.
        case bool():
            return False
        case int():
            return True
        case float():
            return not integer
        case _:
            return False


@dataclass(frozen=True, kw_only=True, slots=True)
class Policy:
    """The tunables of the relying party.

    Every value is checked when the policy is built, and a value outside its
    bounds raises OidcConfigurationError.
    """

    # Can only shrink the built-in allowlist of asymmetric algorithms. Any
    # iterable of names is accepted and stored as a frozenset of members.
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
    # Least time between two refetches for an unknown key id, 1 to 3600 seconds.
    jwks_refetch_cooldown: float = 60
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

        for name, (low, high) in _BOUNDS.items():
            value = getattr(self, name)
            integer = name == "max_response_bytes"
            if not _is_number(value, integer=integer):
                kind = "an integer" if integer else "a number"
                raise OidcConfigurationError(f"{name} must be {kind}")
            if not low <= value <= high:
                raise OidcConfigurationError(f"{name} must be between {low} and {high}")

        if not isinstance(self.allow_insecure_transport, bool):
            raise OidcConfigurationError("allow_insecure_transport must be a bool")


DEFAULT_POLICY: Final = Policy()
