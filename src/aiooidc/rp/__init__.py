"""OpenID Connect relying party: sign users in with an external provider.

Everything public is importable from here and nowhere else.
"""

from aiooidc._core.client_auth import ClientAuthMethod
from aiooidc._core.errors import (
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
from aiooidc._core.metadata import ProviderMetadata
from aiooidc._core.pkce import generate_code_verifier
from aiooidc._core.policy import DEFAULT_POLICY, Policy
from aiooidc._core.tokens import TokenResponse
from aiooidc.rp._discovery import bearer_get_json, discover
from aiooidc.rp._oauth2 import OAuth2Client
from aiooidc.rp._relying_party import RelyingParty

__all__ = [
    "DEFAULT_POLICY",
    "ClientAuthMethod",
    "OAuth2Client",
    "OidcAccessTokenRejectedError",
    "OidcAuthorizationResponseError",
    "OidcConfigurationError",
    "OidcDiscoveryError",
    "OidcError",
    "OidcIdTokenError",
    "OidcInvalidGrantError",
    "OidcRevocationError",
    "OidcSubjectChangedError",
    "OidcTokenError",
    "OidcTransientError",
    "Policy",
    "ProviderMetadata",
    "RelyingParty",
    "TokenResponse",
    "bearer_get_json",
    "discover",
    "generate_code_verifier",
]
