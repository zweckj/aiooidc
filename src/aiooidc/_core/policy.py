"""The tunables of the relying party, and the fixed protocol constants."""

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
import re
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
    """A JWK curve ("crv") that an EC or EdDSA signing algorithm signs on."""

    P256 = "P-256"
    P384 = "P-384"
    P521 = "P-521"
    ED25519 = "Ed25519"


# RFC 7518 section 3.4: each EC algorithm signs on one curve. EdDSA is held to
# Ed25519, whose at_hash uses SHA-512 (OpenID Connect Token Hash Algorithm
# Implementer's Guide); Ed448 would need SHAKE256, which is not supported.
ALGORITHM_CURVES: Final[Mapping[SigningAlgorithm, Curve]] = MappingProxyType(
    {
        SigningAlgorithm.ES256: Curve.P256,
        SigningAlgorithm.ES384: Curve.P384,
        SigningAlgorithm.ES512: Curve.P521,
        SigningAlgorithm.EDDSA: Curve.ED25519,
    }
)

# The hash of at_hash: the one of the signing algorithm.
ALGORITHM_HASHES: Final[Mapping[SigningAlgorithm, str]] = MappingProxyType(
    {
        SigningAlgorithm.RS256: "sha256",
        SigningAlgorithm.RS384: "sha384",
        SigningAlgorithm.RS512: "sha512",
        SigningAlgorithm.PS256: "sha256",
        SigningAlgorithm.PS384: "sha384",
        SigningAlgorithm.PS512: "sha512",
        SigningAlgorithm.ES256: "sha256",
        SigningAlgorithm.ES384: "sha384",
        SigningAlgorithm.ES512: "sha512",
        SigningAlgorithm.EDDSA: "sha512",
    }
)

# RFC 6749 section 3.3: a scope token is printable ASCII but space, " and \.
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")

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
        "max_stale": (0, 7 * 86400),
    }
)


def require_strings(values: Collection[str], name: str) -> tuple[str, ...]:
    """Return an argument of non-empty strings, such as the issuer aliases."""
    # A bare string would make every one of its characters an entry.
    if isinstance(values, str | bytes):
        raise OidcConfigurationError(
            f"{name} must be a collection of strings, not a string"
        )
    entries = tuple(values)
    if not all(isinstance(entry, str) and entry for entry in entries):
        raise OidcConfigurationError(f"{name} must be non-empty strings")
    return entries


def require_scopes(values: Collection[str]) -> tuple[str, ...]:
    """Return the scopes argument: scope tokens, in the order given."""
    scopes = require_strings(values, "scopes")
    if not all(_SCOPE_TOKEN.fullmatch(scope) for scope in scopes):
        raise OidcConfigurationError(
            "scopes must be scope tokens, without spaces, quotes or backslashes"
        )
    return scopes


def _signing_algorithm(name: object) -> SigningAlgorithm | None:
    """Return the member of an algorithm name, or None for any other value."""
    if not isinstance(name, str):
        return None
    try:
        return SigningAlgorithm(name)
    except ValueError:
        return None


def _is_number(value: object, *, integer: bool) -> bool:
    """Return if a value is an int, or unless integer is set a float."""
    # bool is an int subclass, but True is not a number of seconds.
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (not integer and isinstance(value, float))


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
    # Least time between two refetches for an unknown key id, and between two
    # attempts to refresh a cache the provider failed to answer, 1 to 3600
    # seconds.
    jwks_refetch_cooldown: float = 60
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
