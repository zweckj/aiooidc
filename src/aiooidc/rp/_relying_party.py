"""The OpenID Connect relying party: caches, locks and orchestration."""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
import hmac
import time
from typing import Any

from aiohttp import ClientSession

from aiooidc._core.client_auth import (
    ClientAuthMethod,
    client_auth,
    require_client_auth_method,
    select_client_auth_method,
)
from aiooidc._core.errors import (
    IdTokenErrorReason,
    OidcAuthorizationResponseError,
    OidcConfigurationError,
    OidcError,
    OidcIdTokenError,
    OidcTokenError,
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
from aiooidc._core.policy import (
    DEFAULT_POLICY,
    DISCOVERY_PATH,
    Policy,
    require_scopes,
    require_strings,
)
from aiooidc._core.tokens import GrantType, TokenResponse, TokenTypeHint
from aiooidc._core.urls import require_issuer, require_url
from aiooidc.rp._cache import Cached
from aiooidc.rp._discovery import fetch_provider_metadata
from aiooidc.rp._http import bearer_get, get_json, post_revocation, post_token_request
from aiooidc.rp._session import SessionOwner


@dataclass(frozen=True, kw_only=True, slots=True)
class SignIn:
    """A completed sign-in: the tokens, and the verified claims of the ID token."""

    tokens: TokenResponse
    claims: dict[str, Any] = field(repr=False)


# 2**31 - 1 seconds, some 68 years: more is no limit, and it keeps
# now - max_age a float that cannot overflow.
_MAX_MAX_AGE = 2**31 - 1


def _require_max_age(max_age: int | None) -> None:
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


def _read_callback(callback: Mapping[str, str]) -> dict[str, str]:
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


def _require_nonempty(value: str | None, name: str) -> None:
    """Refuse an empty or missing state or nonce, which would check nothing."""
    if not value:
        raise OidcConfigurationError(f"{name} must be a non-empty string")


def _same(received: str | None, expected: str) -> bool:
    """Return if a callback parameter equals a stored value, in constant time."""
    return received is not None and hmac.compare_digest(
        received.encode("utf-8", "surrogatepass"),
        expected.encode("utf-8", "surrogatepass"),
    )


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
        self._scopes = require_scopes(scopes)
        if "openid" not in self._scopes:
            raise OidcConfigurationError("scopes must include openid")
        self._issuer_aliases = frozenset(
            require_strings(issuer_aliases, "issuer_aliases")
        )
        self._trusted_audiences = frozenset(
            require_strings(trusted_audiences, "trusted_audiences")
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

        self._metadata = Cached("discovery document", self._fetch_metadata)
        self._jwks = Cached("key set", self._fetch_jwks)
        # When the key set was last refetched for an unknown key id, on the
        # monotonic clock; None before the first time.
        self._jwks_refetched_at: float | None = None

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

        A failure is not cached: the next call fetches again. While the
        provider fails with a transient error, expired metadata is used for
        up to ``Policy.max_stale``.
        """
        metadata, _ = await self._metadata.get(
            ttl=self._policy.discovery_ttl,
            max_stale=self._policy.max_stale,
            retry_interval=self._policy.jwks_refetch_cooldown,
        )
        return metadata

    async def _fetch_metadata(self) -> ProviderMetadata:
        """Fetch and validate the discovery document."""
        return await fetch_provider_metadata(
            self._client_session(),
            self._discovery_url,
            expected_issuer=self._issuer,
            policy=self._policy,
        )

    async def authorization_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        nonce: str,
        code_verifier: str,
        max_age: int | None = None,
        extra_params: Mapping[str, str] | None = None,
    ) -> str:
        """Return the URL to send the user to, with PKCE S256.

        ``max_age`` asks the provider to authenticate the user again when
        the last authentication is older; pass the same value when the ID
        token is verified. ``extra_params`` are other parameters, such as
        prompt or login_hint; one that clashes with a parameter set here is
        refused.
        """
        metadata = await self.metadata()
        _require_nonempty(state, "state")
        _require_nonempty(nonce, "nonce")
        _require_max_age(max_age)
        extra = {
            "scope": " ".join(self._scopes),
            "nonce": nonce,
            **pkce_parameters(code_verifier),
        }
        if max_age is not None:
            extra["max_age"] = str(max_age)
        return build_authorization_url(
            metadata.authorization_endpoint,
            client_id=self._client_id,
            redirect_uri=redirect_uri,
            state=state,
            extra=extra,
            extra_params=extra_params,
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
        code verifier is an OidcConfigurationError, raised before anything is
        sent.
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
                userinfo: dict[str, Any] = body
                return userinfo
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
        # RFC 8414 section 2: absent, the methods default to
        # client_secret_basic, as they do for an empty list here.
        form, headers = self._client_auth(
            data, metadata.revocation_endpoint_auth_methods_supported
        )
        return await post_revocation(
            self._client_session(),
            metadata.revocation_endpoint,
            form,
            headers=headers,
            policy=self._policy,
        )

    async def complete_sign_in(
        self,
        callback: Mapping[str, str],
        *,
        state: str,
        nonce: str,
        code_verifier: str,
        redirect_uri: str,
        max_age: int | None = None,
    ) -> SignIn:
        """Check the callback, redeem its code and verify the ID token.

        ``callback`` holds the query parameters the browser came back with,
        such as aiohttp's ``request.query``. ``state``, ``nonce``,
        ``code_verifier``, ``redirect_uri`` and ``max_age`` are the values
        the authorization URL of this browser was built with.

        A callback whose state differs, that names another issuer, that
        carries an error or that has no code is refused with
        OidcAuthorizationResponseError before anything is sent.
        """
        _require_nonempty(state, "state")
        _require_nonempty(nonce, "nonce")
        _require_max_age(max_age)
        params = _read_callback(callback)
        if not _same(params.get("state"), state):
            raise OidcAuthorizationResponseError(
                "The state of the callback does not match this browser's"
            )
        await self.verify_authorization_response_issuer(params.get("iss"))
        if (error := params.get("error")) is not None:
            raise OidcAuthorizationResponseError(
                f"The identity provider refused the sign-in: {error!r}",
                error=error,
                error_description=params.get("error_description"),
            )
        if not (code := params.get("code")):
            raise OidcAuthorizationResponseError("The callback has no code")

        tokens = await self.exchange_code(
            code=code, redirect_uri=redirect_uri, code_verifier=code_verifier
        )
        if tokens.id_token is None:  # pragma: no cover  # exchange_code refuses it
            raise OidcTokenError("Token endpoint response has no ID token")
        claims = await self.verify_id_token(
            tokens.id_token,
            nonce=nonce,
            access_token=tokens.access_token,
            max_age=max_age,
        )
        return SignIn(tokens=tokens, claims=claims)

    async def verify_id_token(
        self,
        id_token: str,
        *,
        nonce: str | None = None,
        original_claims: Mapping[str, Any] | None = None,
        access_token: str | None,
        max_age: int | None = None,
    ) -> dict[str, Any]:
        """Verify an ID token and return its claims.

        Pass exactly one of ``nonce``, the one of the authorization URL, and
        ``original_claims``, the claims of the ID token of the sign-in, for
        an ID token returned by refresh (OpenID Connect Core 12.2). Pass the
        access token that came with the ID token to check its at_hash, and
        the ``max_age`` of the authorization URL to check auth_time.

        A failure to fetch the metadata or the key set is raised as it is
        (OidcTransientError or OidcDiscoveryError), not as an ID token error.
        """
        if (nonce is None) == (original_claims is None):
            raise OidcConfigurationError(
                "Pass exactly one of nonce and original_claims"
            )
        if nonce is not None:
            _require_nonempty(nonce, "nonce")
        _require_max_age(max_age)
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
            original_claims=original_claims,
            access_token=access_token,
            max_age=max_age,
        )

    async def _fetch_jwks(self) -> tuple[SigningKey, ...]:
        """Fetch and parse the key set."""
        metadata = await self.metadata()
        document = await get_json(
            self._client_session(),
            metadata.jwks_uri,
            what="key set",
            policy=self._policy,
            accept="application/jwk-set+json, application/json",
        )
        return parse_key_set(document)

    async def _keys(
        self, *, fetched_after: float | None = None
    ) -> tuple[SigningKey, ...]:
        """Return the cached key set, fetching it when needed."""
        keys, _ = await self._jwks.get(
            ttl=self._policy.jwks_ttl,
            max_stale=self._policy.max_stale,
            retry_interval=self._policy.jwks_refetch_cooldown,
            fetched_after=fetched_after,
        )
        return keys

    async def _signing_key(self, kid: Any) -> SigningKey:
        """Return the key for a key id, refetching the key set if needed."""
        key = select_key(await self._keys(), kid)

        # An unknown key id usually means rotation, which may come right after
        # a regular fetch, so only refetches for unknown key ids are rate
        # limited. The cooldown starts once a refetch succeeded, so a failed
        # one does not lock out the keys of a rotation.
        now = time.monotonic()
        if key is None and (
            self._jwks_refetched_at is None
            or now - self._jwks_refetched_at >= self._policy.jwks_refetch_cooldown
        ):
            key = select_key(await self._keys(fetched_after=now), kid)
            # From when the refetch ended, which may be long after it started.
            self._jwks_refetched_at = time.monotonic()

        if key is None:
            raise OidcIdTokenError(
                f"No key {kid!r} in the provider key set",
                reason=IdTokenErrorReason.UNKNOWN_KEY,
            )
        check_key_use(key, kid)
        return key
