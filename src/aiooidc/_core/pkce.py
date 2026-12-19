"""PKCE (RFC 7636), the authorization URL and the authorization code grant."""

import base64
from collections.abc import Mapping
import hashlib
import secrets

from yarl import URL

from aiooidc._core.policy import PKCE_CHALLENGE_METHOD


def generate_code_verifier(length: int = 128) -> str:
    """Return a random PKCE code verifier of 43 to 128 characters."""
    if not 43 <= length <= 128:
        raise ValueError("The code verifier length must be between 43 and 128")
    return secrets.token_urlsafe(96)[:length]


def compute_code_challenge(code_verifier: str) -> str:
    """Return the S256 code challenge of a code verifier."""
    if not 43 <= len(code_verifier) <= 128:
        raise ValueError("The code verifier must be 43 to 128 characters long")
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
    """Return the token request form that redeems an authorization code."""
    return {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }


def build_authorization_url(
    authorization_endpoint: str,
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    extra: Mapping[str, str],
) -> str:
    """Return the URL that sends the user to the authorization endpoint.

    A parameter already on the endpoint is kept; one with the same name as ours
    is replaced in place.
    """
    return str(
        URL(authorization_endpoint)
        .update_query(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "state": state,
            }
        )
        .update_query(extra)
    )
