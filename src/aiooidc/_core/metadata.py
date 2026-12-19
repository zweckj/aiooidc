"""Provider metadata: the parts of a discovery document that are used."""

from dataclasses import dataclass
from typing import Any

from aiooidc._core.errors import OidcDiscoveryError
from aiooidc._core.policy import PKCE_CHALLENGE_METHOD
from aiooidc._core.urls import URL_RULE, is_endpoint_url


@dataclass(frozen=True, kw_only=True, slots=True)
class ProviderMetadata:
    """The parts of the discovery document that are used."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str | None = None
    revocation_endpoint: str | None = None
    id_token_signing_alg_values_supported: tuple[str, ...] = ()
    token_endpoint_auth_methods_supported: tuple[str, ...] = ()
    revocation_endpoint_auth_methods_supported: tuple[str, ...] = ()
    scopes_supported: tuple[str, ...] = ()
    authorization_response_iss_parameter_supported: bool = False


_REQUIRED_ENDPOINTS = ("authorization_endpoint", "token_endpoint", "jwks_uri")
# Both carry tokens, so they are held to the same rule.
_OPTIONAL_ENDPOINTS = ("userinfo_endpoint", "revocation_endpoint")
_STRING_ARRAYS = (
    "id_token_signing_alg_values_supported",
    "token_endpoint_auth_methods_supported",
    "revocation_endpoint_auth_methods_supported",
    "scopes_supported",
    "code_challenge_methods_supported",
)


def _invalid(field: str, problem: str) -> OidcDiscoveryError:
    """Return the error for a field of the discovery document."""
    return OidcDiscoveryError(f"Discovery document is invalid: {field} {problem}")


def _endpoint(document: dict[str, Any], field: str, *, allow_http: bool) -> str:
    """Return an endpoint of the document that passes the URL rule."""
    value = document[field]
    if not isinstance(value, str):
        raise _invalid(field, "must be a string")
    if not is_endpoint_url(value, allow_http=allow_http):
        raise _invalid(field, URL_RULE)
    return value


def _strings(document: dict[str, Any], field: str) -> tuple[str, ...]:
    """Return an optional list of strings of the document; absent is empty."""
    if field not in document:
        return ()
    value = document[field]
    if not isinstance(value, list):
        raise _invalid(field, "must be a list of strings")
    strings = tuple(item for item in value if isinstance(item, str))
    if len(strings) != len(value):
        raise _invalid(field, "must be a list of strings")
    return strings


def parse_provider_metadata(
    document: Any, *, expected_issuer: str | None, allow_http: bool
) -> ProviderMetadata:
    """Validate and convert a discovery document.

    With an expected issuer, the document's issuer has to equal it exactly,
    trailing slash included, to keep issuer binding.
    """
    if not isinstance(document, dict):
        raise OidcDiscoveryError("Discovery document is invalid: not a JSON object")

    for field in ("issuer", *_REQUIRED_ENDPOINTS):
        if field not in document:
            raise _invalid(field, "is required")
    issuer = document["issuer"]
    # Only compared, so not held to the URL rule.
    if not isinstance(issuer, str):
        raise _invalid("issuer", "must be a string")

    endpoints = {
        field: _endpoint(document, field, allow_http=allow_http)
        for field in _REQUIRED_ENDPOINTS
    }
    optional: dict[str, str | None] = {
        field: None
        if document.get(field) is None
        else _endpoint(document, field, allow_http=allow_http)
        for field in _OPTIONAL_ENDPOINTS
    }

    arrays = {field: _strings(document, field) for field in _STRING_ARRAYS}

    iss_parameter = document.get(
        "authorization_response_iss_parameter_supported", False
    )
    if not isinstance(iss_parameter, bool):
        raise _invalid(
            "authorization_response_iss_parameter_supported", "must be a boolean"
        )

    if expected_issuer is not None and issuer != expected_issuer:
        raise OidcDiscoveryError(
            f"Discovery document issuer {issuer!r} does not"
            f" match the configured issuer {expected_issuer!r}"
        )

    challenge_methods = arrays["code_challenge_methods_supported"]
    if challenge_methods and PKCE_CHALLENGE_METHOD not in challenge_methods:
        raise OidcDiscoveryError(
            f"The provider does not offer the {PKCE_CHALLENGE_METHOD} PKCE"
            f" challenge method, it only offers"
            f" {', '.join(repr(method) for method in challenge_methods)}"
        )

    return ProviderMetadata(
        issuer=issuer,
        authorization_endpoint=endpoints["authorization_endpoint"],
        token_endpoint=endpoints["token_endpoint"],
        jwks_uri=endpoints["jwks_uri"],
        userinfo_endpoint=optional["userinfo_endpoint"],
        revocation_endpoint=optional["revocation_endpoint"],
        id_token_signing_alg_values_supported=arrays[
            "id_token_signing_alg_values_supported"
        ],
        token_endpoint_auth_methods_supported=arrays[
            "token_endpoint_auth_methods_supported"
        ],
        revocation_endpoint_auth_methods_supported=arrays[
            "revocation_endpoint_auth_methods_supported"
        ],
        scopes_supported=arrays["scopes_supported"],
        authorization_response_iss_parameter_supported=iss_parameter,
    )
