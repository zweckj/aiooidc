"""Policy."""

import dataclasses
from typing import Any

import pytest

from aiooidc.rp import DEFAULT_POLICY, OidcConfigurationError, Policy, SigningAlgorithm
from tests import tokens

ALGORITHMS = frozenset(tokens.ALGORITHMS)
RS256, ES256, EDDSA = (
    SigningAlgorithm.RS256,
    SigningAlgorithm.ES256,
    SigningAlgorithm.EDDSA,
)

BOUNDS = {
    "leeway": (0, 300),
    "http_timeout": (1, 120),
    "max_response_bytes": (1024, 8 * 1024 * 1024),
    "discovery_ttl": (60, 86400),
    "jwks_ttl": (60, 86400),
    "jwks_refetch_cooldown": (1, 3600),
    "max_stale": (0, 7 * 86400),
}


def test_documented_defaults() -> None:
    """Test the documented defaults."""
    assert Policy() == DEFAULT_POLICY
    assert dataclasses.asdict(DEFAULT_POLICY) == {
        "allowed_algorithms": ALGORITHMS,
        "leeway": 30,
        "http_timeout": 30,
        "max_response_bytes": 256 * 1024,
        "discovery_ttl": 3600,
        "jwks_ttl": 3600,
        "jwks_refetch_cooldown": 60,
        "max_stale": 86400,
        "allow_insecure_transport": False,
    }


def test_policy_is_frozen() -> None:
    """Test a policy cannot be changed after it was checked."""
    with pytest.raises(dataclasses.FrozenInstanceError):
        DEFAULT_POLICY.leeway = 1  # ty: ignore[invalid-assignment]  # the point of the test


@pytest.mark.parametrize(("name", "bounds"), BOUNDS.items())
def test_each_bound_is_inclusive(name: str, bounds: tuple[int, int]) -> None:
    """Test both bounds are accepted, as int and, where allowed, as float."""
    low, high = bounds
    for value in (low, high):
        arguments: dict[str, Any] = {name: value}
        assert getattr(Policy(**arguments), name) == value
    if name != "max_response_bytes":
        arguments = {name: float(low) + 0.5}
        assert getattr(Policy(**arguments), name) == low + 0.5


@pytest.mark.parametrize(("name", "bounds"), BOUNDS.items())
def test_each_bound_is_checked(name: str, bounds: tuple[int, int]) -> None:
    """Test a value just outside either bound is refused."""
    low, high = bounds
    for value in (low - 1, high + 1, low - 0.001, high + 0.001):
        arguments: dict[str, Any] = {name: value}
        with pytest.raises(OidcConfigurationError, match=name):
            Policy(**arguments)


@pytest.mark.parametrize("name", BOUNDS)
@pytest.mark.parametrize(
    "value", [True, False, "30", None, [30], float("nan")], ids=repr
)
def test_each_wrong_type_is_refused(name: str, value: Any) -> None:
    """Test a bool, a string, None, a list and NaN are not numbers here."""
    arguments: dict[str, Any] = {name: value}
    with pytest.raises(OidcConfigurationError, match=name):
        Policy(**arguments)


def test_max_response_bytes_is_an_int() -> None:
    """Test max_response_bytes refuses a float."""
    with pytest.raises(OidcConfigurationError, match="max_response_bytes"):
        Policy(max_response_bytes=2048.0)  # ty: ignore[invalid-argument-type]  # the point of the test


@pytest.mark.parametrize("value", [1, "yes", None, 0])
def test_allow_insecure_transport_is_a_bool(value: Any) -> None:
    """Test allow_insecure_transport only takes a bool."""
    with pytest.raises(OidcConfigurationError, match="allow_insecure_transport"):
        Policy(allow_insecure_transport=value)


@pytest.mark.parametrize(
    "algorithms",
    [
        frozenset({RS256}),
        frozenset({EDDSA, ES256}),
        frozenset(SigningAlgorithm),
    ],
)
def test_allowed_algorithms_may_shrink(
    algorithms: frozenset[SigningAlgorithm],
) -> None:
    """Test a non-empty subset of the table is accepted."""
    assert Policy(allowed_algorithms=algorithms).allowed_algorithms == algorithms


@pytest.mark.parametrize(
    "algorithms",
    [{"RS256"}, ["RS256", "RS256"], ("RS256",), iter(["RS256"]), {"RS256": 1}],
    ids=["set", "list", "tuple", "iterator", "dict"],
)
def test_allowed_algorithms_takes_any_iterable_of_names(algorithms: Any) -> None:
    """Test any iterable of names is stored as a frozenset of members."""
    policy = Policy(allowed_algorithms=algorithms)

    assert policy.allowed_algorithms == frozenset({SigningAlgorithm.RS256})
    assert type(policy.allowed_algorithms) is frozenset


@pytest.mark.parametrize(
    "algorithms",
    [
        frozenset(),
        frozenset({"none"}),
        frozenset({"HS256"}),
        frozenset({"RS256", "HS512"}),
        frozenset({"rs256"}),
        frozenset({"ES256K"}),
        frozenset({1}),
        [],
        "RS256",
        "",
        None,
        1,
    ],
    ids=repr,
)
def test_allowed_algorithms_cannot_grow(algorithms: Any) -> None:
    """Test none, HMAC, unknown names, nothing and a non-iterable are refused.

    A bare string is an iterable of one-letter names, none of them allowed.
    """
    with pytest.raises(OidcConfigurationError, match="allowed_algorithms"):
        Policy(allowed_algorithms=algorithms)
