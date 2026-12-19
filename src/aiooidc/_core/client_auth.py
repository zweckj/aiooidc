"""Client authentication at the token and revocation endpoints."""

import base64
from collections.abc import Collection, Mapping
from typing import Literal
from urllib.parse import quote_plus

from aiooidc._core.errors import OidcConfigurationError, OidcTokenError

type ClientAuthMethod = Literal["client_secret_basic", "client_secret_post"]

CLIENT_AUTH_METHODS: tuple[ClientAuthMethod, ...] = (
    "client_secret_basic",
    "client_secret_post",
)


def require_client_auth_method(value: object) -> ClientAuthMethod:
    """Return a configured authentication method, refusing any other value."""
    for method in CLIENT_AUTH_METHODS:
        if value == method:
            return method
    raise OidcConfigurationError(
        "token_endpoint_auth_method must be client_secret_basic or client_secret_post"
    )


def select_client_auth_method(
    supported: Collection[str], client_secret: str | None
) -> ClientAuthMethod:
    """Choose how to authenticate from the methods the provider advertises.

    Prefers client_secret_basic, the RFC 6749 default, and falls back to
    client_secret_post only when advertised or when there is no secret. An
    explicitly unsupported method fails before the secret is sent.
    """
    if not supported or "client_secret_basic" in supported:
        return "client_secret_basic"
    if "client_secret_post" in supported or client_secret is None:
        return "client_secret_post"
    raise OidcTokenError(
        "The provider offers no supported client authentication method"
    )


def client_auth(
    data: Mapping[str, str],
    client_id: str,
    client_secret: str | None,
    method: ClientAuthMethod,
) -> tuple[dict[str, str], dict[str, str]]:
    """Return the form and the headers that authenticate the client."""
    if method == "client_secret_basic" and client_secret is not None:
        # RFC 6749 section 2.3.1 requires form encoding before base64.
        credentials = (
            f"{quote_plus(client_id, safe='')}:{quote_plus(client_secret, safe='')}"
        )
        encoded = base64.b64encode(credentials.encode()).decode()
        return dict(data), {"Authorization": f"Basic {encoded}"}

    body = {**data, "client_id": client_id}
    if client_secret:
        body["client_secret"] = client_secret
    return body, {}
