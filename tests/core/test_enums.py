"""The public string enums: their values, and how configured values are checked."""

from enum import StrEnum
from typing import Any

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
    ClientAuthMethod,
    IdTokenErrorReason,
    OAuth2Client,
    OidcConfigurationError,
    Policy,
    RelyingParty,
    SigningAlgorithm,
    TokenTypeHint,
)
from tests import tokens

# Written out, not derived from the library, so a renamed value fails here.
VALUES: dict[type[StrEnum], list[str]] = {
    ClientAuthMethod: ["client_secret_basic", "client_secret_post"],
    IdTokenErrorReason: [
        "no_accepted_algorithm",
        "malformed",
        "algorithm_not_accepted",
        "key_set_invalid",
        "unknown_key",
        "key_not_for_signatures",
        "key_type_mismatch",
        "invalid_signature",
        "expired",
        "not_yet_valid",
        "invalid_audience",
        "missing_claim",
        "invalid",
        "issuer_mismatch",
        "azp_missing",
        "azp_mismatch",
        "nonce_mismatch",
        "at_hash_mismatch",
        "subject_changed",
        "userinfo_subject_mismatch",
        "changed_on_refresh",
        "auth_time_too_old",
    ],
    SigningAlgorithm: list(tokens.ALGORITHMS),
    TokenTypeHint: ["refresh_token", "access_token"],
}


@pytest.mark.parametrize("enum", VALUES, ids=lambda enum: enum.__name__)
def test_enum_values(enum: type[StrEnum]) -> None:
    """Test each enum holds exactly the documented values, in order."""
    assert [member.value for member in enum] == VALUES[enum]


@pytest.mark.parametrize("enum", VALUES, ids=lambda enum: enum.__name__)
def test_members_equal_their_strings(enum: type[StrEnum]) -> None:
    """Test a member equals, hashes and prints as its plain string."""
    for member, value in zip(enum, VALUES[enum], strict=True):
        assert member == value
        assert value == member
        assert hash(member) == hash(value)
        assert str(member) == value
        assert f"{member}" == value
        assert value in frozenset(enum)
        assert enum(value) is member


def test_member_names() -> None:
    """Test the member names are the values in upper case."""
    assert ClientAuthMethod.CLIENT_SECRET_BASIC == "client_secret_basic"
    assert SigningAlgorithm.RS256 == "RS256"
    assert SigningAlgorithm.EDDSA == "EdDSA"
    assert TokenTypeHint.REFRESH_TOKEN == "refresh_token"
    assert TokenTypeHint.ACCESS_TOKEN == "access_token"
    assert IdTokenErrorReason.KEY_TYPE_MISMATCH == "key_type_mismatch"
    for enum in VALUES:
        assert all(member.name == member.name.upper() for member in enum)


def test_policy_stores_members() -> None:
    """Test allowed_algorithms holds members, whether given as members or strings."""
    assert Policy().allowed_algorithms == frozenset(SigningAlgorithm)
    strings: Any = frozenset({"RS256", "EdDSA"})
    mixed: Any = frozenset([SigningAlgorithm.RS256, "EdDSA"])
    for policy in (
        Policy(allowed_algorithms=strings),
        Policy(allowed_algorithms=mixed),
    ):
        assert policy.allowed_algorithms == {"RS256", "EdDSA"}
        assert all(type(name) is SigningAlgorithm for name in policy.allowed_algorithms)


@pytest.mark.parametrize("value", ["client_secret_jwt", "CLIENT_SECRET_BASIC", 1, []])
def test_bad_auth_method_is_a_configuration_error(
    session: ClientSession, value: Any
) -> None:
    """Test a configured method that is no member raises OidcConfigurationError."""
    with pytest.raises(OidcConfigurationError, match="token_endpoint_auth_method"):
        OAuth2Client(
            session=session,
            authorization_endpoint="https://idp.example.com/a",
            token_endpoint="https://idp.example.com/t",
            client_id="c",
            token_endpoint_auth_method=value,
        )
    with pytest.raises(OidcConfigurationError, match="token_endpoint_auth_method"):
        RelyingParty(
            session=session,
            issuer="https://idp.example.com",
            client_id="c",
            token_endpoint_auth_method=value,
        )


@pytest.mark.parametrize(
    "method", [*ClientAuthMethod, "client_secret_basic", "client_secret_post"]
)
def test_auth_method_is_stored_as_a_member(session: ClientSession, method: Any) -> None:
    """Test a method given as a member or as its string is stored as the member."""
    oauth2 = OAuth2Client(
        session=session,
        authorization_endpoint="https://idp.example.com/a",
        token_endpoint="https://idp.example.com/t",
        client_id="c",
        token_endpoint_auth_method=method,
    )
    rp = RelyingParty(
        session=session,
        issuer="https://idp.example.com",
        client_id="c",
        token_endpoint_auth_method=method,
    )

    assert oauth2.token_endpoint_auth_method is ClientAuthMethod(method)
    assert rp.token_endpoint_auth_method is ClientAuthMethod(method)


@pytest.mark.parametrize("value", ["rs256", "HS256", "none", "EDDSA", 1])
def test_bad_algorithm_is_a_configuration_error(value: Any) -> None:
    """Test an algorithm that is no member raises OidcConfigurationError."""
    with pytest.raises(OidcConfigurationError, match="allowed_algorithms"):
        Policy(allowed_algorithms=frozenset({value}))
