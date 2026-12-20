"""The error classes."""

import pickle

import pytest

import aiooidc.rp
from aiooidc.rp import (
    IdTokenErrorReason,
    OidcAccessTokenRejectedError,
    OidcAuthorizationResponseError,
    OidcConfigurationError,
    OidcDiscoveryError,
    OidcError,
    OidcIdTokenError,
    OidcInvalidGrantError,
    OidcRevocationError,
    OidcSubjectChangedError,
    OidcTokenError,
    OidcTransientError,
)

ALL_ERRORS = [
    OidcError,
    OidcConfigurationError,
    OidcTransientError,
    OidcDiscoveryError,
    OidcAuthorizationResponseError,
    OidcTokenError,
    OidcInvalidGrantError,
    OidcAccessTokenRejectedError,
    OidcRevocationError,
    OidcIdTokenError,
    OidcSubjectChangedError,
]


@pytest.mark.parametrize("cls", ALL_ERRORS)
def test_every_error_is_built_with_a_message_only(cls: type[OidcError]) -> None:
    """Test each class can be built as Cls(message), as callers do in their tests."""
    err = cls("message")

    assert str(err) == "message"
    assert isinstance(err, OidcError)
    assert type(pickle.loads(pickle.dumps(err))) is cls  # noqa: S301  # our own data


def test_hierarchy() -> None:
    """Test the class hierarchy."""
    assert issubclass(OidcConfigurationError, ValueError)
    assert issubclass(OidcInvalidGrantError, OidcTokenError)
    assert issubclass(OidcSubjectChangedError, OidcIdTokenError)
    assert OidcError.__bases__ == (Exception,)
    for cls in ALL_ERRORS[1:]:
        assert issubclass(cls, OidcError)
    assert not issubclass(OidcAccessTokenRejectedError, OidcTokenError)


def test_default_attributes() -> None:
    """Test the extra attributes default when only a message is given."""
    token = OidcTokenError("m")
    assert (token.status, token.error, token.error_description) == (None, None, None)
    assert OidcRevocationError("m").status is None
    assert OidcIdTokenError("m").reason is IdTokenErrorReason.INVALID
    assert OidcSubjectChangedError("m").reason is IdTokenErrorReason.SUBJECT_CHANGED
    assert OidcInvalidGrantError("revoked").error is None


def test_keyword_attributes() -> None:
    """Test the extra attributes are keyword-only."""
    token = OidcInvalidGrantError(
        "m", status=400, error="invalid_grant", error_description="gone"
    )
    assert (token.status, token.error, token.error_description) == (
        400,
        "invalid_grant",
        "gone",
    )
    assert OidcRevocationError("m", status=403).status == 403
    assert (
        OidcIdTokenError("m", reason=IdTokenErrorReason.EXPIRED).reason
        is IdTokenErrorReason.EXPIRED
    )
    with pytest.raises(TypeError):
        OidcTokenError("m", 400)  # ty: ignore[too-many-positional-arguments]  # the point of the test


def test_public_names() -> None:
    """Test aiooidc.rp exports exactly its public API."""
    assert sorted(aiooidc.rp.__all__) == sorted(
        [
            "ClientAuthMethod",
            "DEFAULT_POLICY",
            "IdTokenErrorReason",
            "OAuth2Client",
            "Policy",
            "ProviderMetadata",
            "RelyingParty",
            "SignIn",
            "SigningAlgorithm",
            "OidcTokenResponse",
            "TokenResponse",
            "TokenTypeHint",
            "bearer_get_json",
            "discover",
            "generate_code_verifier",
            *(cls.__name__ for cls in ALL_ERRORS),
        ]
    )
    for name in aiooidc.rp.__all__:
        assert hasattr(aiooidc.rp, name)
