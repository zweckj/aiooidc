"""The authorization request and its response, without I/O.

PKCE (RFC 7636), the authorization URL, the checks of the callback and the
authorization code grant.
"""

import base64
from collections.abc import Collection, Mapping
import hashlib
import hmac
import re
import secrets

from yarl import URL

from aiooidc._core.errors import (
    OidcAuthorizationResponseError,
    OidcConfigurationError,
)
from aiooidc._core.policy import PKCE_CHALLENGE_METHOD
from aiooidc._core.tokens import GrantType

# RFC 6749 section 3.3: a scope token is printable ASCII but space, " and \.
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")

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


def require_extra_params(extra_params: Mapping[str, str] | None) -> None:
    """Refuse extra parameters that would set one the library owns."""
    if extra_params and (clashes := sorted(_RESERVED_PARAMS & extra_params.keys())):
        raise OidcConfigurationError(f"extra_params must not set {', '.join(clashes)}")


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


# 2**31 - 1 seconds, some 68 years: more is no limit, and it keeps
# now - max_age a float that cannot overflow.
_MAX_MAX_AGE = 2**31 - 1


def require_max_age(max_age: int | None) -> None:
    """Refuse a max_age that is not a whole number of seconds in range."""
    if max_age is not None and (
        isinstance(max_age, bool)
        or not isinstance(max_age, int)
        or not 0 <= max_age <= _MAX_MAX_AGE
    ):
        raise OidcConfigurationError(
            f"max_age must be an int from 0 to {_MAX_MAX_AGE} seconds"
        )


# The parameters of the callback that complete_sign_in reads.
_CALLBACK_PARAMS = ("state", "iss", "error", "error_description", "code")


def read_callback(callback: Mapping[str, str]) -> dict[str, str]:
    """Return the parameters of the callback that are read, each one string.

    The callback is the browser's, so its values are checked whatever the
    annotation says. A parameter sent twice is refused (RFC 6749 section 3.1)
    when the mapping can tell, as a multidict such as aiohttp's
    ``request.query`` can.
    """
    untrusted: Mapping[str, object] = callback
    getall = getattr(callback, "getall", None)
    params: dict[str, str] = {}
    for name in _CALLBACK_PARAMS:
        if name not in untrusted:
            continue
        if getall is not None and len(getall(name)) > 1:
            raise OidcAuthorizationResponseError(
                f"The callback has the {name} parameter more than once"
            )
        if not isinstance(value := untrusted[name], str):
            raise OidcAuthorizationResponseError(
                f"The {name} parameter of the callback is not a string"
            )
        params[name] = value
    return params


def require_nonempty(value: str | None, name: str) -> None:
    """Refuse an empty or missing state or nonce, which would check nothing."""
    if not value:
        raise OidcConfigurationError(f"{name} must be a non-empty string")


def state_matches(received: str | None, expected: str) -> bool:
    """Return if the state of a callback is the stored one, in constant time."""
    return received is not None and hmac.compare_digest(
        received.encode("utf-8", "surrogatepass"),
        expected.encode("utf-8", "surrogatepass"),
    )


def require_strings(values: Collection[str], name: str) -> tuple[str, ...]:
    """Return an argument of non-empty strings, such as the issuer aliases."""
    # A bare string would make every one of its characters an entry.
    if isinstance(values, str | bytes):
        raise OidcConfigurationError(
            f"{name} must be a collection of strings, not a string"
        )
    entries = tuple(values)
    if not all(isinstance(entry, str) and entry for entry in entries):
        raise OidcConfigurationError(f"{name} must be non-empty strings")
    return entries


def require_scopes(values: Collection[str]) -> tuple[str, ...]:
    """Return the scopes argument: scope tokens, in the order given."""
    scopes = require_strings(values, "scopes")
    if not all(_SCOPE_TOKEN.fullmatch(scope) for scope in scopes):
        raise OidcConfigurationError(
            "scopes must be scope tokens, without spaces, quotes or backslashes"
        )
    return scopes
