"""The tunables of the relying party, and the fixed protocol constants."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final

from aiooidc._core.errors import OidcConfigurationError

DISCOVERY_PATH: Final = "/.well-known/openid-configuration"

# The only PKCE challenge method worth having; "plain" offers no protection.
PKCE_CHALLENGE_METHOD: Final = "S256"

# Only asymmetric signatures are acceptable for ID tokens. HMAC would let anyone
# holding the client secret mint tokens, and "none" is unsigned entirely. Each
# algorithm maps to the key type (JWK "kty") it verifies with.
ALGORITHM_KEY_TYPES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "RS256": "RSA",
        "RS384": "RSA",
        "RS512": "RSA",
        "PS256": "RSA",
        "PS384": "RSA",
        "PS512": "RSA",
        "ES256": "EC",
        "ES384": "EC",
        "ES512": "EC",
        "EdDSA": "OKP",
    }
)

# Mandatory to implement per OpenID Connect Core, assumed when discovery is silent.
DEFAULT_ID_TOKEN_ALGORITHM: Final = "RS256"  # noqa: S105  # an algorithm name, not a secret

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


@dataclass(frozen=True, kw_only=True, slots=True)
class Policy:
    """The tunables of the relying party.

    Every value is checked when the policy is built, and a value outside its
    bounds raises OidcConfigurationError.
    """

    # Can only shrink the built-in allowlist of asymmetric algorithms.
    allowed_algorithms: frozenset[str] = field(default=frozenset(ALGORITHM_KEY_TYPES))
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
        algorithms = self.allowed_algorithms
        if not isinstance(algorithms, frozenset) or not algorithms:
            raise OidcConfigurationError(
                "allowed_algorithms must be a non-empty frozenset"
            )
        if unknown := sorted(
            repr(name) for name in algorithms if name not in ALGORITHM_KEY_TYPES
        ):
            raise OidcConfigurationError(
                f"allowed_algorithms holds algorithms that are not allowed:"
                f" {', '.join(unknown)}"
            )

        for name, (low, high) in _BOUNDS.items():
            value = getattr(self, name)
            integer = name == "max_response_bytes"
            # bool is an int subclass, but True is not a number of seconds.
            if isinstance(value, bool) or not isinstance(
                value, int if integer else (int, float)
            ):
                kind = "an integer" if integer else "a number"
                raise OidcConfigurationError(f"{name} must be {kind}")
            if not low <= value <= high:
                raise OidcConfigurationError(f"{name} must be between {low} and {high}")

        if not isinstance(self.allow_insecure_transport, bool):
            raise OidcConfigurationError("allow_insecure_transport must be a bool")


DEFAULT_POLICY: Final = Policy()
