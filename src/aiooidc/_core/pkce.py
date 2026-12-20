"""PKCE (RFC 7636), the authorization URL and the authorization code grant."""

import base64
from collections.abc import Mapping
import hashlib
import re
import secrets

from yarl import URL

from aiooidc._core.errors import OidcConfigurationError
from aiooidc._core.policy import PKCE_CHALLENGE_METHOD
from aiooidc._core.tokens import GrantType

# RFC 7636 section 4.1: 43 to 128 unreserved characters.
_CODE_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def generate_code_verifier(length: int = 128) -> str:
    """Return a random PKCE code verifier of 43 to 128 characters."""
    if not 43 <= length <= 128:
        raise OidcConfigurationError(
            "The code verifier length must be between 43 and 128"
        )
    return secrets.token_urlsafe(96)[:length]


def require_code_verifier(code_verifier: str) -> None:
    """Raise OidcConfigurationError unless a code verifier has the RFC 7636 form."""
    # fullmatch, since "$" would also match before a trailing newline.
    if not _CODE_VERIFIER.fullmatch(code_verifier):
        raise OidcConfigurationError(
            "The code verifier must be 43 to 128 characters from A-Z, a-z, 0-9 and -._~"
        )


def compute_code_challenge(code_verifier: str) -> str:
    """Return the S256 code challenge of a code verifier."""
    require_code_verifier(code_verifier)
    hashed = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(hashed).decode("ascii").replace("=", "")


def pkce_parameters(code_verifier: str) -> dict[str, str]:
    """Return the PKCE parameters of the authorization URL for a code verifier."""
    return {
        "code_challenge": compute_code_challenge(code_verifier),
        "code_challenge_method": PKCE_CHALLENGE_METHOD,
    }


def authorization_code_grant(
    *, code: str, redirect_uri: str, code_verifier: str
) -> dict[str, str]:
    """Return the token request form that redeems an authorization code.

    The code verifier is checked first, so a bad one is refused before
    anything is sent.
    """
    require_code_verifier(code_verifier)
    return {
        # The plain string: the form holds str values only.
        "grant_type": GrantType.AUTHORIZATION_CODE.value,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }


# Parameters extra_params may not set, whether or not they are set here:
# the library's own, and those that change how the response comes back or
# replace the request (OAuth 2.0 Multiple Response Types, OIDC Core 6).
_RESERVED_PARAMS = frozenset(
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "state",
        "scope",
        "nonce",
        "max_age",
        "code_challenge",
        "code_challenge_method",
        "response_mode",
        "request",
        "request_uri",
    }
)


def build_authorization_url(
    authorization_endpoint: str,
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    extra: Mapping[str, str],
    extra_params: Mapping[str, str] | None = None,
) -> str:
    """Return the URL that sends the user to the authorization endpoint.

    A parameter already on the endpoint is kept; one with the same name as ours
    is replaced in place. ``extra_params`` are the application's own, such as
    prompt or login_hint; one the library sets or relies on is refused, even
    when this URL does not set it.
    """
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        **extra,
    }
    if extra_params:
        if clashes := sorted((_RESERVED_PARAMS | params.keys()) & extra_params.keys()):
            raise OidcConfigurationError(
                f"extra_params must not set {', '.join(clashes)}"
            )
        params.update(extra_params)
    return str(URL(authorization_endpoint).update_query(params))
