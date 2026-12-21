"""Provider metadata: the parts of a discovery document that are used."""

from dataclasses import dataclass
import logging
from typing import Any

from aiooidc._core.decoding import string_list
from aiooidc._core.errors import OidcDiscoveryError
from aiooidc._core.policy import PKCE_CHALLENGE_METHOD
from aiooidc._core.urls import URL_RULE, is_endpoint_url

_LOGGER = logging.getLogger(__name__)

# Checked for presence before any member is read.
_REQUIRED = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")


@dataclass(frozen=True, kw_only=True, slots=True)
class ProviderMetadata:
    """A useful subset of the discovery document, not a conformance check.

    The members the library relies on are checked strictly. ``scopes_supported``
    and ``response_types_supported`` are informational, for applications that
    call discover(): a value that is not a list of strings is read as (), so
    a quirk in it cannot fail discovery. Other members are not read.
    """

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str | None = None
    revocation_endpoint: str | None = None
    id_token_signing_alg_values_supported: tuple[str, ...] = ()
    token_endpoint_auth_methods_supported: tuple[str, ...] = ()
    revocation_endpoint_auth_methods_supported: tuple[str, ...] = ()
    code_challenge_methods_supported: tuple[str, ...] = ()
    authorization_response_iss_parameter_supported: bool = False
    scopes_supported: tuple[str, ...] = ()
    response_types_supported: tuple[str, ...] = ()


def _invalid(name: str, problem: str) -> OidcDiscoveryError:
    """Return the error for a member of the discovery document."""
    return OidcDiscoveryError(f"Discovery document is invalid: {name} {problem}")


def _endpoint(document: dict[str, Any], name: str, *, allow_http: bool) -> str:
    """Return a required endpoint, which has to pass the URL rule."""
    value = document[name]
    if not isinstance(value, str):
        raise _invalid(name, "must be a string")
    if not is_endpoint_url(value, allow_http=allow_http):
        raise _invalid(name, URL_RULE)
    return value


def _optional_endpoint(
    document: dict[str, Any], name: str, *, allow_http: bool
) -> str | None:
    """Return an endpoint that may be absent or null.

    Both optional endpoints carry tokens, so they are held to the same rule.
    """
    if document.get(name) is None:
        return None
    return _endpoint(document, name, allow_http=allow_http)


def _string_array(document: dict[str, Any], name: str) -> tuple[str, ...]:
    """Return a list of strings that may be absent."""
    if name not in document:
        return ()
    if (strings := string_list(document[name])) is None:
        raise _invalid(name, "must be a list of strings")
    return strings


def _informational_array(document: dict[str, Any], name: str) -> tuple[str, ...]:
    """Return a list of strings the library does not use; unreadable is ()."""
    if name not in document:
        return ()
    if (strings := string_list(document[name])) is None:
        _LOGGER.debug(
            "Ignoring %s of the discovery document: not a list of strings", name
        )
        return ()
    return strings


def _boolean(document: dict[str, Any], name: str) -> bool:
    """Return a boolean that may be absent; present, it is exactly a JSON boolean."""
    value = document.get(name, False)
    if not isinstance(value, bool):
        raise _invalid(name, "must be a boolean")
    return value


def _read_document(document: dict[str, Any], *, allow_http: bool) -> ProviderMetadata:
    """Return the metadata of a document, in the order of its fields."""
    for name in _REQUIRED:
        if name not in document:
            raise _invalid(name, "is required")
    # Only compared, so not held to the URL rule.
    if not isinstance(issuer := document["issuer"], str):
        raise _invalid("issuer", "must be a string")
    return ProviderMetadata(
        issuer=issuer,
        authorization_endpoint=_endpoint(
            document, "authorization_endpoint", allow_http=allow_http
        ),
        token_endpoint=_endpoint(document, "token_endpoint", allow_http=allow_http),
        jwks_uri=_endpoint(document, "jwks_uri", allow_http=allow_http),
        userinfo_endpoint=_optional_endpoint(
            document, "userinfo_endpoint", allow_http=allow_http
        ),
        revocation_endpoint=_optional_endpoint(
            document, "revocation_endpoint", allow_http=allow_http
        ),
        id_token_signing_alg_values_supported=_string_array(
            document, "id_token_signing_alg_values_supported"
        ),
        token_endpoint_auth_methods_supported=_string_array(
            document, "token_endpoint_auth_methods_supported"
        ),
        revocation_endpoint_auth_methods_supported=_string_array(
            document, "revocation_endpoint_auth_methods_supported"
        ),
        code_challenge_methods_supported=_string_array(
            document, "code_challenge_methods_supported"
        ),
        authorization_response_iss_parameter_supported=_boolean(
            document, "authorization_response_iss_parameter_supported"
        ),
        scopes_supported=_informational_array(document, "scopes_supported"),
        response_types_supported=_informational_array(
            document, "response_types_supported"
        ),
    )


def parse_provider_metadata(
    document: Any, *, expected_issuer: str | None, allow_http: bool
) -> ProviderMetadata:
    """Validate and convert a discovery document.

    With an expected issuer, the document's issuer has to equal it exactly,
    trailing slash included, to keep issuer binding.
    """
    if not isinstance(document, dict):
        raise OidcDiscoveryError("Discovery document is invalid: not a JSON object")
    metadata = _read_document(document, allow_http=allow_http)

    issuer = metadata.issuer
    if expected_issuer is not None and issuer != expected_issuer:
        raise OidcDiscoveryError(
            f"Discovery document issuer {issuer!r} does not"
            f" match the configured issuer {expected_issuer!r}"
        )

    challenge_methods = metadata.code_challenge_methods_supported
    if challenge_methods and PKCE_CHALLENGE_METHOD not in challenge_methods:
        raise OidcDiscoveryError(
            f"The provider does not offer the {PKCE_CHALLENGE_METHOD} PKCE"
            f" challenge method, it only offers"
            f" {', '.join(repr(method) for method in challenge_methods)}"
        )

    return metadata
