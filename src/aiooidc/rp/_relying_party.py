"""The OpenID Connect relying party: caches, locks and orchestration."""

import asyncio
from collections.abc import Collection, Sequence
import time
from typing import Any

from aiohttp import ClientSession

from aiooidc._core.client_auth import (
    ClientAuthMethod,
    client_auth,
    require_client_auth_method,
    select_client_auth_method,
)
from aiooidc._core.decoding import string_list
from aiooidc._core.errors import (
    IdTokenErrorReason,
    OidcAuthorizationResponseError,
    OidcConfigurationError,
    OidcError,
    OidcIdTokenError,
)
from aiooidc._core.id_token import (
    accepted_algorithms,
    is_issuer,
    read_header,
    verify_id_token,
)
from aiooidc._core.jwks import SigningKey, check_key_use, parse_key_set, select_key
from aiooidc._core.metadata import ProviderMetadata
from aiooidc._core.pkce import (
    authorization_code_grant,
    build_authorization_url,
    pkce_parameters,
)
from aiooidc._core.policy import DEFAULT_POLICY, DISCOVERY_PATH, Policy
from aiooidc._core.tokens import GrantType, TokenResponse, TokenTypeHint
from aiooidc._core.urls import require_issuer, require_url
from aiooidc.rp._discovery import fetch_provider_metadata
from aiooidc.rp._http import bearer_get, get_json, post_revocation, post_token_request
from aiooidc.rp._session import SessionOwner


def _require_strings(values: Collection[str], name: str) -> frozenset[str]:
    """Return an argument of non-empty strings, such as the issuer aliases."""
    match values:
        # A bare string would make every one of its characters an entry.
        case str() | bytes():
            raise OidcConfigurationError(
                f"{name} must be a collection of strings, not a string"
            )
        case _:
            entries = string_list(list(values))
    if entries is None or not all(entries):
        raise OidcConfigurationError(f"{name} must be non-empty strings")
    return frozenset(entries)


class RelyingParty(SessionOwner):
    """Sign users in at one OpenID Connect provider.

    A session the application passes in is never closed or reconfigured
    here. Without one, the relying party opens its own on the first request;
    close it with close() or by using the relying party with ``async with``.
    No request is made until a method needs the provider.
    """

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str | None = None,
        discovery_url: str | None = None,
        scopes: Sequence[str] = ("openid",),
        issuer_aliases: Collection[str] = (),
        trusted_audiences: Collection[str] = (),
        token_endpoint_auth_method: ClientAuthMethod | None = None,
        policy: Policy = DEFAULT_POLICY,
        session: ClientSession | None = None,
    ) -> None:
        """Initialize the relying party, refusing a bad argument.

        ``trusted_audiences`` are the other clients an ID token may name in
        its audience besides this one. ``token_endpoint_auth_method`` fixes
        how the client authenticates at the token and revocation endpoints;
        None chooses from the methods the provider advertises.
        """
        allow_http = policy.allow_insecure_transport
        require_issuer(issuer, allow_http=allow_http)
        self._discovery_url = require_url(
            discovery_url or f"{issuer.rstrip('/')}{DISCOVERY_PATH}",
            "discovery_url",
            allow_http=allow_http,
        )
        self._scopes = tuple(scopes)
        if "openid" not in self._scopes:
            raise OidcConfigurationError("scopes must include openid")
        self._issuer_aliases = _require_strings(issuer_aliases, "issuer_aliases")
        self._trusted_audiences = _require_strings(
            trusted_audiences, "trusted_audiences"
        )
        self._token_endpoint_auth_method = (
            None
            if token_endpoint_auth_method is None
            else require_client_auth_method(token_endpoint_auth_method)
        )

        super().__init__(session)
        self._issuer = issuer
        self._client_id = client_id
        self._client_secret = client_secret
        self._policy = policy

        self._metadata: ProviderMetadata | None = None
        self._metadata_fetched_at = 0.0
        self._metadata_lock = asyncio.Lock()

        self._jwks: tuple[SigningKey, ...] | None = None
        self._jwks_fetched_at = 0.0
        self._jwks_forced_at = 0.0
        self._jwks_lock = asyncio.Lock()

    @property
    def issuer(self) -> str:
        """Return the issuer, as given."""
        return self._issuer

    @property
    def client_id(self) -> str:
        """Return the client ID."""
        return self._client_id

    @property
    def discovery_url(self) -> str:
        """Return the URL of the discovery document."""
        return self._discovery_url

    @property
    def scopes(self) -> tuple[str, ...]:
        """Return the scopes asked for."""
        return self._scopes

    @property
    def issuer_aliases(self) -> frozenset[str]:
        """Return the other spellings of the issuer accepted in an iss value."""
        return self._issuer_aliases

    @property
    def trusted_audiences(self) -> frozenset[str]:
        """Return the other audiences an ID token may name besides this client."""
        return self._trusted_audiences

    @property
    def token_endpoint_auth_method(self) -> ClientAuthMethod | None:
        """Return the configured client authentication method, if any."""
        return self._token_endpoint_auth_method

    @property
    def policy(self) -> Policy:
        """Return the policy."""
        return self._policy

    async def metadata(self) -> ProviderMetadata:
        """Return the provider metadata, fetching it when the cache is cold.

        A failure is not cached: the next call fetches again.
        """
        async with self._metadata_lock:
            if (
                self._metadata is not None
                and time.time() - self._metadata_fetched_at < self._policy.discovery_ttl
            ):
                return self._metadata

            metadata = await fetch_provider_metadata(
                self._client_session(),
                self._discovery_url,
                expected_issuer=self._issuer,
                policy=self._policy,
            )
            self._metadata = metadata
            self._metadata_fetched_at = time.time()
            return metadata

    async def authorization_url(
        self, *, redirect_uri: str, state: str, nonce: str, code_verifier: str
    ) -> str:
        """Return the URL to send the user to, with PKCE S256."""
        metadata = await self.metadata()
        return build_authorization_url(
            metadata.authorization_endpoint,
            client_id=self._client_id,
            redirect_uri=redirect_uri,
            state=state,
            extra={
                "scope": " ".join(self._scopes),
                "nonce": nonce,
                **pkce_parameters(code_verifier),
            },
        )

    async def verify_authorization_response_issuer(self, iss: str | None) -> None:
        """Check who sent the browser back with the code (RFC 9207).

        When several providers share one redirect URI, a malicious one could
        otherwise get the code of another sent to it. A provider that announces
        the iss parameter has to send it.
        """
        if iss is None:
            if (await self.metadata()).authorization_response_iss_parameter_supported:
                raise OidcAuthorizationResponseError(
                    "The authorization response does not name its issuer"
                )
            return
        if not is_issuer(iss, self._issuer, self._issuer_aliases):
            raise OidcAuthorizationResponseError(
                "The authorization response comes from another issuer"
            )

    async def exchange_code(
        self, *, code: str, redirect_uri: str, code_verifier: str
    ) -> TokenResponse:
        """Exchange an authorization code for tokens.

        A response without an ID token is refused with OidcTokenError. A bad
        code verifier is a ValueError, raised before anything is sent.
        """
        return await self._token_request(
            authorization_code_grant(
                code=code, redirect_uri=redirect_uri, code_verifier=code_verifier
            ),
            require_id_token=True,
        )

    async def refresh(self, refresh_token: str) -> TokenResponse:
        """Exchange a refresh token for a fresh set of tokens."""
        return await self._token_request(
            {
                "grant_type": GrantType.REFRESH_TOKEN.value,
                "refresh_token": refresh_token,
            },
            require_id_token=False,
        )

    def _client_auth(
        self, data: dict[str, str], supported: tuple[str, ...]
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Return the form and headers that authenticate us as the client.

        A configured method is used as it is; otherwise one is chosen from
        the methods the endpoint supports.
        """
        method = self._token_endpoint_auth_method or select_client_auth_method(
            supported, self._client_secret
        )
        return client_auth(data, self._client_id, self._client_secret, method)

    async def _token_request(
        self, data: dict[str, str], *, require_id_token: bool
    ) -> TokenResponse:
        """Post to the token endpoint and parse the response."""
        metadata = await self.metadata()
        form, headers = self._client_auth(
            data, metadata.token_endpoint_auth_methods_supported
        )
        return await post_token_request(
            self._client_session(),
            metadata.token_endpoint,
            form,
            headers=headers,
            policy=self._policy,
            require_id_token=require_id_token,
        )

    async def userinfo(
        self, access_token: str, *, subject: str
    ) -> dict[str, Any] | None:
        """Return the userinfo of an access token; None without an endpoint.

        The response has to describe the subject of the ID token. The merge
        with the ID token claims is the caller's.
        """
        metadata = await self.metadata()
        if not metadata.userinfo_endpoint:
            return None

        body = await bearer_get(
            self._client_session(),
            metadata.userinfo_endpoint,
            access_token,
            headers=None,
            endpoint="userinfo",
            policy=self._policy,
        )
        match body:
            case {"sub": str(sub)} if sub == subject:
                return body
            case {"sub": str()}:
                raise OidcIdTokenError(
                    "Userinfo response describes a different subject",
                    reason=IdTokenErrorReason.USERINFO_SUBJECT_MISMATCH,
                )
            case _:
                raise OidcError("Userinfo response is invalid: sub must be a string")

    async def revoke(
        self,
        token: str,
        *,
        token_type_hint: TokenTypeHint | None = TokenTypeHint.REFRESH_TOKEN,
    ) -> bool:
        """Ask the provider to revoke a token (RFC 7009).

        Returns True when the endpoint accepted it and False when the provider
        has no revocation endpoint; raises otherwise. A token_type_hint of
        None is not sent.
        """
        metadata = await self.metadata()
        if not metadata.revocation_endpoint:
            return False

        data = {"token": token}
        if token_type_hint is not None:
            # The plain string: the form holds str values only.
            data["token_type_hint"] = str(token_type_hint)
        # RFC 8414 section 2: absent, the token endpoint's methods apply.
        form, headers = self._client_auth(
            data,
            metadata.revocation_endpoint_auth_methods_supported
            or metadata.token_endpoint_auth_methods_supported,
        )
        return await post_revocation(
            self._client_session(),
            metadata.revocation_endpoint,
            form,
            headers=headers,
            policy=self._policy,
        )

    async def verify_id_token(
        self,
        id_token: str,
        *,
        nonce: str | None,
        access_token: str | None,
        expected_subject: str | None,
    ) -> dict[str, Any]:
        """Verify an ID token and return its claims.

        Pass ``nonce=None`` for a refreshed ID token, which has none, and the
        subject of the session as ``expected_subject`` after a refresh. A
        failure to fetch the metadata or the key set is raised as it is
        (OidcTransientError or OidcDiscoveryError), not as an ID token error.
        """
        metadata = await self.metadata()
        accepted = accepted_algorithms(
            metadata.id_token_signing_alg_values_supported,
            self._policy.allowed_algorithms,
        )
        algorithm, kid = read_header(id_token, accepted)
        key = await self._signing_key(kid)
        return verify_id_token(
            id_token,
            algorithm=algorithm,
            accepted=accepted,
            key=key,
            client_id=self._client_id,
            issuer=self._issuer,
            issuer_aliases=self._issuer_aliases,
            trusted_audiences=self._trusted_audiences,
            leeway=self._policy.leeway,
            nonce=nonce,
            access_token=access_token,
            expected_subject=expected_subject,
        )

    async def _signing_key(self, kid: Any) -> SigningKey:
        """Return the key for a key id, refetching the key set if needed."""
        key = await self._lookup_key(kid)

        # An unknown key id usually means rotation, which may come right after a
        # regular fetch, so only refetches for unknown key ids are rate limited.
        if key is None and (
            time.time() - self._jwks_forced_at >= self._policy.jwks_refetch_cooldown
        ):
            self._jwks_forced_at = time.time()
            key = await self._lookup_key(kid, force_refresh=True)

        if key is None:
            raise OidcIdTokenError(
                f"No key {kid!r} in the provider key set",
                reason=IdTokenErrorReason.UNKNOWN_KEY,
            )
        check_key_use(key, kid)
        return key

    async def _lookup_key(
        self, kid: Any, *, force_refresh: bool = False
    ) -> SigningKey | None:
        """Return the matching key from the cached key set."""
        async with self._jwks_lock:
            if (
                force_refresh
                or self._jwks is None
                or time.time() - self._jwks_fetched_at >= self._policy.jwks_ttl
            ):
                metadata = await self.metadata()
                document = await get_json(
                    self._client_session(),
                    metadata.jwks_uri,
                    what="key set",
                    policy=self._policy,
                )
                self._jwks = parse_key_set(document)
                self._jwks_fetched_at = time.time()
            return select_key(self._jwks, kid)
