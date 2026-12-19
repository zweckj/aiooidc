"""Token endpoint responses."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from aiooidc._core.decoding import decode_json
from aiooidc._core.errors import (
    OidcInvalidGrantError,
    OidcTokenError,
    OidcTransientError,
)
from aiooidc._core.responses import is_redirect, is_transient


class GrantType(StrEnum):
    """The grants the token endpoint is asked for."""

    AUTHORIZATION_CODE = "authorization_code"
    REFRESH_TOKEN = "refresh_token"  # noqa: S105  # a grant type, not a secret


class TokenTypeHint(StrEnum):
    """What kind of token is sent for revocation (RFC 7009)."""

    REFRESH_TOKEN = "refresh_token"  # noqa: S105  # a token type, not a secret
    ACCESS_TOKEN = "access_token"  # noqa: S105  # a token type, not a secret


@dataclass(frozen=True, kw_only=True, slots=True)
class TokenResponse:
    """A successful response from the token endpoint; the tokens stay out of repr."""

    access_token: str = field(repr=False)
    id_token: str | None = field(default=None, repr=False)
    refresh_token: str | None = field(default=None, repr=False)


def _string(value: Any) -> str | None:
    """Return a JSON value when it is a string, else None."""
    match value:
        case str():
            return value
        case _:
            return None


def _string_member(body: Any, name: str) -> str | None:
    """Return a member of a JSON object body when it is a string."""
    match body:
        case dict():
            return _string(body.get(name))
        case _:
            return None


def _invalid(problem: str, details: dict[str, Any]) -> OidcTokenError:
    """Return the error for a successful response that breaks a rule."""
    return OidcTokenError(f"Token endpoint response is invalid: {problem}", **details)


def _optional_token(
    body: dict[str, Any], name: str, details: dict[str, Any]
) -> str | None:
    """Return a token of the response that may be absent, null or a string."""
    match body.get(name):
        case None | str() as value:
            return value
        case _:
            raise _invalid(f"{name} must be a string", details)


def _parse_token_response(
    body: Any, details: dict[str, Any], *, require_id_token: bool
) -> TokenResponse:
    """Return the tokens of a successful response, or raise naming the field."""
    match body:
        # Sent to userinfo as a bearer, so any other token type is refused.
        case {"access_token": str(access_token), "token_type": str(token_type)} if (
            token_type.lower() == "bearer"
        ):
            pass
        case {"access_token": str()}:
            raise _invalid("token_type must be bearer", details)
        case dict():
            raise _invalid("access_token must be a string", details)
        case _:
            raise _invalid("not a JSON object", details)
    id_token = _optional_token(body, "id_token", details)
    refresh_token = _optional_token(body, "refresh_token", details)
    if require_id_token and id_token is None:
        raise _invalid("id_token is required", details)
    return TokenResponse(
        access_token=access_token, id_token=id_token, refresh_token=refresh_token
    )


def classify_token_response(
    status: int, body: bytes, *, max_bytes: int, require_id_token: bool = False
) -> TokenResponse:
    """Return the tokens of a token endpoint response, or raise.

    With ``require_id_token``, a successful response without an ID token is
    refused, as OpenID Connect requires of the authorization code grant.

    The order matters: only a revoked or expired grant ends sessions, while
    another error, such as invalid_client, is a configuration problem the
    provider may recover from.
    """
    if is_transient(status):
        raise OidcTransientError(f"Token endpoint returned status {status}")
    if is_redirect(status):
        raise OidcTokenError(
            "The token endpoint URL redirects elsewhere", status=status
        )
    if len(body) > max_bytes:
        raise OidcTokenError(
            f"Token endpoint returned more than {max_bytes} bytes", status=status
        )
    try:
        decoded = decode_json(body)
    except ValueError:
        decoded = None
    error = _string_member(decoded, "error")
    details: dict[str, Any] = {
        "status": status,
        "error": error,
        "error_description": _string_member(decoded, "error_description"),
    }

    if error == "invalid_grant" or (status >= 400 and error is None):
        raise OidcInvalidGrantError(
            f"The identity provider rejected the grant ({status})", **details
        )
    if status >= 400:
        raise OidcTokenError(
            f"The identity provider refused the request: {error!r}", **details
        )
    if decoded is None:
        raise OidcTokenError("Token endpoint returned invalid JSON", **details)
    # Also refuses a 200 that carries an error instead of tokens.
    return _parse_token_response(decoded, details, require_id_token=require_id_token)
