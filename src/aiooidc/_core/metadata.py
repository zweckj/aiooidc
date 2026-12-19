"""Provider metadata: the parts of a discovery document that are used."""

from dataclasses import dataclass, field, fields
from enum import StrEnum
from typing import Any

from aiooidc._core.decoding import string_list
from aiooidc._core.errors import OidcDiscoveryError
from aiooidc._core.policy import PKCE_CHALLENGE_METHOD
from aiooidc._core.urls import URL_RULE, is_endpoint_url


class _MemberKind(StrEnum):
    """How a member of the discovery document is read into its field."""

    # Required, a string that passes the URL rule.
    ENDPOINT = "endpoint"
    # Absent or null is None, else as an endpoint. Both optional endpoints
    # carry tokens, so they are held to the same rule.
    OPTIONAL_ENDPOINT = "optional_endpoint"
    # Absent is (), else a list of strings.
    STRING_ARRAY = "string_array"
    # Absent is False, else exactly a JSON boolean.
    BOOLEAN = "boolean"


# The key of a field's metadata that holds its member kind.
_KIND = "kind"

# A required field is declared with field() itself, so type checkers know
# it has no default; the other kinds bring their default along.
_ENDPOINT = {_KIND: _MemberKind.ENDPOINT}


def _optional_endpoint() -> str | None:
    """Return the field of an endpoint that may be absent or null."""
    return field(default=None, metadata={_KIND: _MemberKind.OPTIONAL_ENDPOINT})


def _string_array() -> tuple[str, ...]:
    """Return the field of a list of strings that may be absent."""
    return field(default=(), metadata={_KIND: _MemberKind.STRING_ARRAY})


def _boolean() -> bool:
    """Return the field of a boolean that may be absent."""
    return field(default=False, metadata={_KIND: _MemberKind.BOOLEAN})


@dataclass(frozen=True, kw_only=True, slots=True)
class ProviderMetadata:
    """The parts of the discovery document that are used.

    Each field but the issuer is read from the member of its name, by the
    kind its field declares, in the order of the fields.
    """

    issuer: str
    authorization_endpoint: str = field(metadata=_ENDPOINT)
    token_endpoint: str = field(metadata=_ENDPOINT)
    jwks_uri: str = field(metadata=_ENDPOINT)
    userinfo_endpoint: str | None = _optional_endpoint()
    revocation_endpoint: str | None = _optional_endpoint()
    id_token_signing_alg_values_supported: tuple[str, ...] = _string_array()
    token_endpoint_auth_methods_supported: tuple[str, ...] = _string_array()
    revocation_endpoint_auth_methods_supported: tuple[str, ...] = _string_array()
    scopes_supported: tuple[str, ...] = _string_array()
    code_challenge_methods_supported: tuple[str, ...] = _string_array()
    authorization_response_iss_parameter_supported: bool = _boolean()


def _invalid(name: str, problem: str) -> OidcDiscoveryError:
    """Return the error for a member of the discovery document."""
    return OidcDiscoveryError(f"Discovery document is invalid: {name} {problem}")


def _read_endpoint(name: str, value: Any, *, allow_http: bool) -> str:
    """Return an endpoint of the document that passes the URL rule."""
    match value:
        case str() if is_endpoint_url(value, allow_http=allow_http):
            return value
        case str():
            raise _invalid(name, URL_RULE)
        case _:
            raise _invalid(name, "must be a string")


def _read_member(kind: _MemberKind, name: str, value: Any, *, allow_http: bool) -> Any:
    """Return a member that is present in the document, read by its kind."""
    match kind, value:
        case _MemberKind.OPTIONAL_ENDPOINT, None:
            return None
        case _MemberKind.ENDPOINT | _MemberKind.OPTIONAL_ENDPOINT, _:
            return _read_endpoint(name, value, allow_http=allow_http)
        case _MemberKind.STRING_ARRAY, _:
            if (strings := string_list(value)) is None:
                raise _invalid(name, "must be a list of strings")
            return strings
        case _MemberKind.BOOLEAN, bool():
            return value
        case _:
            # Every other kind has returned: this is a boolean that is not one.
            raise _invalid(name, "must be a boolean")


def _read_issuer(value: Any) -> str:
    """Return the issuer of the document, which has to be a string."""
    match value:
        # Only compared, so not held to the URL rule.
        case str():
            return value
        case _:
            raise _invalid("issuer", "must be a string")


def _read_document(document: dict[str, Any], *, allow_http: bool) -> ProviderMetadata:
    """Return the metadata of a document, checking each member by its field.

    Every required member is checked for presence before any member is read.
    """
    kinds = {
        member.name: member.metadata[_KIND]
        for member in fields(ProviderMetadata)
        if _KIND in member.metadata
    }
    endpoints = [name for name, kind in kinds.items() if kind is _MemberKind.ENDPOINT]
    for name in ("issuer", *endpoints):
        if name not in document:
            raise _invalid(name, "is required")
    issuer = _read_issuer(document["issuer"])
    # An absent member is left out, so its field takes its default.
    return ProviderMetadata(
        issuer=issuer,
        **{
            name: _read_member(kind, name, document[name], allow_http=allow_http)
            for name, kind in kinds.items()
            if name in document
        },
    )


def parse_provider_metadata(
    document: Any, *, expected_issuer: str | None, allow_http: bool
) -> ProviderMetadata:
    """Validate and convert a discovery document.

    With an expected issuer, the document's issuer has to equal it exactly,
    trailing slash included, to keep issuer binding.
    """
    match document:
        case dict():
            metadata = _read_document(document, allow_http=allow_http)
        case _:
            raise OidcDiscoveryError("Discovery document is invalid: not a JSON object")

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
