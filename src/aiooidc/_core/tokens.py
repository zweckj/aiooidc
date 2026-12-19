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


def _string_member(body: Any, name: str) -> str | None:
    """Return a member of a JSON object body when it is a string."""
    if isinstance(body, dict) and isinstance(value := body.get(name), str):
        return value
    return None


def _parse_token_response(
    body: Any, details: dict[str, Any], *, require_id_token: bool
) -> TokenResponse:
    """Return the tokens of a successful response, or raise naming the field."""
    if not isinstance(body, dict):
        raise OidcTokenError(
            "Token endpoint response is invalid: not a JSON object", **details
        )
    access_token = body.get("access_token")
    if not isinstance(access_token, str):
        raise OidcTokenError(
            "Token endpoint response is invalid: access_token must be a string",
            **details,
        )
    # Sent to userinfo as a bearer, so any other token type is refused.
    token_type = body.get("token_type")
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        raise OidcTokenError(
            "Token endpoint response is invalid: token_type must be bearer",
            **details,
        )
    tokens: dict[str, str | None] = {}
    for name in ("id_token", "refresh_token"):
        value = body.get(name)
        if value is not None and not isinstance(value, str):
            raise OidcTokenError(
                f"Token endpoint response is invalid: {name} must be a string",
                **details,
            )
        tokens[name] = value
    if require_id_token and tokens["id_token"] is None:
        raise OidcTokenError(
            "Token endpoint response is invalid: id_token is required", **details
        )
    return TokenResponse(
        access_token=access_token,
        id_token=tokens["id_token"],
        refresh_token=tokens["refresh_token"],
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
