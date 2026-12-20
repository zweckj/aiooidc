"""A plain OAuth 2.0 client for providers without OpenID Connect."""

from collections.abc import Mapping, Sequence

from aiohttp import ClientSession

from aiooidc._core.authorization import (
    authorization_code_grant,
    build_authorization_url,
    pkce_parameters,
    require_scopes,
)
from aiooidc._core.client_auth import (
    ClientAuthMethod,
    client_auth,
    require_client_auth_method,
)
from aiooidc._core.policy import DEFAULT_POLICY, Policy
from aiooidc._core.tokens import TokenResponse
from aiooidc._core.urls import require_url
from aiooidc.rp._http import post_token_request
from aiooidc.rp._session import SessionOwner


class OAuth2Client(SessionOwner):
    """Run the authorization code flow with PKCE at a plain OAuth 2.0 provider.

    Without a signed ID token, who signed in rests on what the access token
    unlocks, which is the application's to look up. Without a session, the
    client opens its own on the first request; close it with close() or by
    using the client with ``async with``.
    """

    def __init__(
        self,
        *,
        authorization_endpoint: str,
        token_endpoint: str,
        client_id: str,
        client_secret: str | None = None,
        scopes: Sequence[str] = (),
        token_endpoint_auth_method: ClientAuthMethod = (
            ClientAuthMethod.CLIENT_SECRET_BASIC
        ),
        policy: Policy = DEFAULT_POLICY,
        session: ClientSession | None = None,
    ) -> None:
        """Initialize the client, refusing a bad argument."""
        allow_http = policy.allow_insecure_transport
        self._authorization_endpoint = require_url(
            authorization_endpoint, "authorization_endpoint", allow_http=allow_http
        )
        self._token_endpoint = require_url(
            token_endpoint, "token_endpoint", allow_http=allow_http
        )
        self._token_endpoint_auth_method = require_client_auth_method(
            token_endpoint_auth_method
        )
        super().__init__(session)
        self._client_id = client_id
        self._client_secret = client_secret
        self._scopes = require_scopes(scopes)
        self._policy = policy

    @property
    def authorization_endpoint(self) -> str:
        """Return the authorization endpoint, as given."""
        return self._authorization_endpoint

    @property
    def token_endpoint(self) -> str:
        """Return the token endpoint, as given."""
        return self._token_endpoint

    @property
    def client_id(self) -> str:
        """Return the client ID."""
        return self._client_id

    @property
    def scopes(self) -> tuple[str, ...]:
        """Return the scopes asked for."""
        return self._scopes

    @property
    def token_endpoint_auth_method(self) -> ClientAuthMethod:
        """Return how the client authenticates at the token endpoint."""
        return self._token_endpoint_auth_method

    @property
    def policy(self) -> Policy:
        """Return the policy."""
        return self._policy

    def authorization_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_verifier: str,
        extra_params: Mapping[str, str] | None = None,
    ) -> str:
        """Return the URL to send the user to, with PKCE S256.

        ``extra_params`` are other parameters, such as prompt; one that
        clashes with a parameter set here is refused.
        """
        extra = pkce_parameters(code_verifier)
        if self._scopes:
            extra["scope"] = " ".join(self._scopes)
        return build_authorization_url(
            self._authorization_endpoint,
            client_id=self._client_id,
            redirect_uri=redirect_uri,
            state=state,
            extra=extra,
            extra_params=extra_params,
        )

    async def exchange_code(
        self, *, code: str, redirect_uri: str, code_verifier: str
    ) -> TokenResponse:
        """Exchange an authorization code for tokens.

        A bad code verifier is an OidcConfigurationError, raised before
        anything is sent.
        """
        form, headers = client_auth(
            authorization_code_grant(
                code=code, redirect_uri=redirect_uri, code_verifier=code_verifier
            ),
            self._client_id,
            self._client_secret,
            self._token_endpoint_auth_method,
        )
        return await post_token_request(
            self._client_session(),
            self._token_endpoint,
            form,
            headers=headers,
            policy=self._policy,
        )
