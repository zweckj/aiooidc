"""Token endpoint responses."""

from dataclasses import dataclass, field
from enum import StrEnum
from http import HTTPStatus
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
    """A successful response from the token endpoint; the tokens stay out of repr.

    ``expires_in`` is the lifetime of the access token in seconds, and
    ``scope`` the scopes granted; each is None when the provider did not say,
    and a provider that leaves out scope granted the scopes asked for (RFC
    6749 section 5.1). Neither is used to decide anything here.
    """

    access_token: str = field(repr=False)
    id_token: str | None = field(default=None, repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    expires_in: int | None = None
    scope: tuple[str, ...] | None = None


def _string_member(body: Any, name: str) -> str | None:
    """Return a member of a JSON object body when it is a string."""
    value = body.get(name) if isinstance(body, dict) else None
    return value if isinstance(value, str) else None


# Enough for any lifetime: 10**18 seconds is longer than the universe is old.
_MAX_EXPIRES_IN_DIGITS = 18


def _expires_in(value: object) -> int | None:
    """Return the access token lifetime, or None when absent or unreadable.

    Advisory only, so a quirk does not fail the response: some providers send
    the number as a string of digits.
    """
    # Longer would be no lifetime, and int() refuses more than 4300 digits.
    if (
        isinstance(value, str)
        and value.isdecimal()
        and value.isascii()
        and len(value) <= _MAX_EXPIRES_IN_DIGITS
    ):
        return int(value)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _scope(value: object) -> tuple[str, ...] | None:
    """Return the granted scopes of a space-separated scope member."""
    return tuple(value.split()) if isinstance(value, str) else None


def _invalid(problem: str, details: dict[str, Any]) -> OidcTokenError:
    """Return the error for a successful response that breaks a rule."""
    return OidcTokenError(f"Token endpoint response is invalid: {problem}", **details)


def _optional_token(
    body: dict[str, Any], name: str, details: dict[str, Any]
) -> str | None:
    """Return a token of the response that may be absent, null or a string."""
    value = body.get(name)
    if value is not None and not isinstance(value, str):
        raise _invalid(f"{name} must be a string", details)
    return value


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
        access_token=access_token,
        id_token=id_token,
        refresh_token=refresh_token,
        expires_in=_expires_in(body.get("expires_in")),
        scope=_scope(body.get("scope")),
    )


def classify_token_response(
    status: int, body: bytes, *, max_bytes: int, require_id_token: bool = False
) -> TokenResponse:
    """Return the tokens of a token endpoint response, or raise.

    With ``require_id_token``, a successful response without an ID token is
    refused, as OpenID Connect requires of the authorization code grant.

    The order matters: only invalid_grant, a revoked or expired grant, ends
    sessions. Any other refusal, such as invalid_client or a 403 from a proxy
    without an OAuth error, is OidcTokenError: the provider may recover.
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

    if error == "invalid_grant":
        raise OidcInvalidGrantError(
            f"The identity provider rejected the grant ({status})", **details
        )
    if status >= 400:
        raise OidcTokenError(
            f"The identity provider refused the request ({status}): {error!r}",
            **details,
        )
    # RFC 6749 section 5.1: a successful response is a 200.
    if status != HTTPStatus.OK:
        raise OidcTokenError(
            f"Token endpoint returned status {status}, not 200", **details
        )
    if decoded is None:
        raise OidcTokenError("Token endpoint returned invalid JSON", **details)
    # Also refuses a 200 that carries an error instead of tokens.
    return _parse_token_response(decoded, details, require_id_token=require_id_token)
