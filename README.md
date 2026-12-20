# aiooidc

A strict, async OpenID Connect library built on aiohttp.

`aiooidc.rp` is a relying party: it signs users in with an external OpenID Connect
provider, using the authorization code flow with PKCE. Applications rely on it to decide
whether a sign-in is genuine, so it refuses rather than guesses.

The application may pass in its own aiohttp `ClientSession` as `session=`; the library
never closes or reconfigures a session it was given. Without one, `RelyingParty` and
`OAuth2Client` open their own session on their first request and close it in `close()` or
on leaving `async with`, and `discover` and `bearer_get_json` open one for the call and
close it before they return.

It also offers a plain OAuth 2.0 client (`OAuth2Client`) for providers without OpenID
Connect, standalone discovery (`discover`) and a bearer request helper
(`bearer_get_json`). Everything public is imported from `aiooidc.rp`.

## Usage

```python
import secrets
from typing import Any

from aiohttp import ClientSession

from aiooidc.rp import (
    ClientAuthMethod,
    IdTokenErrorReason,
    OidcAuthorizationResponseError,
    OidcError,
    OidcIdTokenError,
    Policy,
    RelyingParty,
    SigningAlgorithm,
    TokenTypeHint,
    generate_code_verifier,
)

REDIRECT_URI = "https://app.example.com/auth/callback"


async def sign_in(callback_query: dict[str, str]) -> None:
    # Without a session, the relying party opens its own and closes it on
    # leaving the block.
    async with RelyingParty(
        issuer="https://idp.example.com",
        client_id="my-app",
        client_secret="client-secret",
        scopes=("openid", "email"),
        # Optional: by default the method is chosen from what the provider
        # advertises.
        token_endpoint_auth_method=ClientAuthMethod.CLIENT_SECRET_BASIC,
        policy=Policy(
            allowed_algorithms=frozenset(
                {SigningAlgorithm.RS256, SigningAlgorithm.ES256}
            )
        ),
    ) as rp:
        # 1. Send the browser to the provider. Store state, nonce and verifier
        #    in the browser's session; each is used once.
        state = secrets.token_urlsafe()
        nonce = secrets.token_urlsafe()
        verifier = generate_code_verifier()
        url = await rp.authorization_url(
            redirect_uri=REDIRECT_URI,
            state=state,
            nonce=nonce,
            code_verifier=verifier,
            extra_params={"prompt": "select_account"},  # optional
        )

        # 2. On the callback, pass its query parameters (request.query in
        #    aiohttp) with the values stored for this browser. The state, the
        #    issuer (RFC 9207), an error response, the code exchange and the ID
        #    token are all checked here.
        try:
            result = await rp.complete_sign_in(
                callback_query,
                state=state,
                nonce=nonce,
                code_verifier=verifier,
                redirect_uri=REDIRECT_URI,
            )
        except OidcAuthorizationResponseError as err:
            if err.error == "access_denied":
                ...  # the user declined
            return
        except OidcIdTokenError as err:
            if err.reason is IdTokenErrorReason.EXPIRED:
                ...  # for example, check the server's clock
            raise
        except OidcError:
            return  # the sign-in failed: refuse it
        claims = result.claims  # keep these for the session

        # 3. Later, refresh. A returned ID token is held to the one of the sign-in.
        if result.tokens.refresh_token is not None:
            await refresh(rp, result.tokens.refresh_token, claims)

            # 4. On sign-out.
            await rp.revoke(
                result.tokens.refresh_token, token_type_hint=TokenTypeHint.REFRESH_TOKEN
            )


async def refresh(rp: RelyingParty, refresh_token: str, claims: dict[str, Any]) -> None:
    tokens = await rp.refresh(refresh_token)
    if tokens.id_token is not None:
        await rp.verify_id_token(
            tokens.id_token, original_claims=claims, access_token=tokens.access_token
        )


async def with_the_applications_session(session: ClientSession) -> RelyingParty:
    # A session the application passes in is used for every request and is
    # never closed by the library, not even by close() or async with.
    return RelyingParty(
        issuer="https://idp.example.com", client_id="my-app", session=session
    )
```

`complete_sign_in` is `authorization_url`'s other half. Its parts stay public:
`verify_authorization_response_issuer`, `exchange_code` and `verify_id_token`.
`verify_id_token` takes exactly one of `nonce` (a sign-in) and `original_claims` (a
refresh); with `original_claims` the refreshed token must keep the subject, issuer,
audience and `azp` of the sign-in, and an `auth_time` or `nonce` it carries must be the
original one (OpenID Connect Core 12.2). Pass the access token that came with the ID token
to check its `at_hash`, or `None`.

To ask for a recent authentication, pass the same `max_age` to `authorization_url` and to
`complete_sign_in` (or `verify_id_token`): the ID token must then carry an `auth_time`
no older than that, and not in the future. `extra_params` cannot set a parameter the
library sets or relies on (`state`, `nonce`, `scope`, `max_age`, the PKCE parameters,
`response_type`, `response_mode`, `request`, `request_uri` and the like), so pass
`max_age` as its own argument.

`TokenResponse` carries `expires_in` and the granted `scope` when the provider sends
them; neither is used to decide anything.

Which error says what is part of the API: `OidcTransientError` means try again later,
`OidcInvalidGrantError` (the `invalid_grant` error) means the grant is gone for good, any
other refusal of the token endpoint is an `OidcTokenError`, `OidcConfigurationError` (also a
`ValueError`) means a bad argument, `OidcAuthorizationResponseError` means the callback
was refused before its code was used, and `OidcIdTokenError.reason` is an
`IdTokenErrorReason`. The fixed sets of values (`ClientAuthMethod`, `IdTokenErrorReason`,
`SigningAlgorithm`, `TokenTypeHint`) are `StrEnum`s, so a member also equals its plain
string.

## What the application must do

The library checks what the provider sends. These parts of a safe sign-in are the
application's:

- Generate `state`, `nonce` and the code verifier with `secrets` (or
  `generate_code_verifier`), store them per browser session, and use each only once.
  Without `complete_sign_in`, compare the callback's `state` with the stored one first.
- Use a distinct redirect URI per provider. Only providers that support RFC 9207 send
  `iss` with the code, so a shared redirect URI cannot tell the others apart.
- After a refresh, store a returned `refresh_token` in place of the old one, and verify a
  returned ID token with the claims of the sign-in as `original_claims`.
- Only pass ID tokens to `verify_id_token` that came from the token endpoint, never one
  from the browser.
- Never disable TLS certificate checks on the session you pass in.
- `discover()` does not check the issuer: compare `metadata.issuer` with the issuer you
  expect before trusting the document.

## The rules

Each rule links to a test that proves it.

1. Every endpoint is an `https` URL with a host and without credentials or a fragment,
   including the ones from discovery; `Policy(allow_insecure_transport=True)` only widens
   the scheme to `http`. The configured issuer also has no query.
   [tests/core/test_urls.py](tests/core/test_urls.py) (also
   `test_issuer_with_a_query_is_refused`),
   `test_discovery_requires_https` in
   [tests/rp/test_discovery.py](tests/rp/test_discovery.py).
2. No request follows a redirect: it would defeat the URL rule, and a 307 from the token
   endpoint would replay the client secret. `test_token_endpoint_does_not_follow_redirects`
   in [tests/rp/test_token_endpoint.py](tests/rp/test_token_endpoint.py).
3. Every response is read whole and never past `max_response_bytes` (256 KiB by
   default), inside one timeout per request; a compressed body costs no more than the
   cap. `test_a_body_in_pieces_is_read_whole`, `test_one_byte_over_the_cap_is_refused`,
   `test_json_document_timeouts` and `test_a_compressed_bomb_costs_no_more_than_the_cap`
   in [tests/rp/test_transport.py](tests/rp/test_transport.py).
4. The connection is released on every path. `test_the_connection_is_released_on_every_path`
   in [tests/rp/test_transport.py](tests/rp/test_transport.py).
5. JSON is decoded strictly: not UTF-8, `NaN`, numbers that overflow, lone surrogates and
   nesting deeper than 64 levels are refused, the same on every machine.
   [tests/core/test_decoding.py](tests/core/test_decoding.py).
6. The discovery document's issuer must equal the configured issuer exactly, trailing
   slash included. `test_discovery_rejects_trailing_slash_issuer_mismatch` in
   [tests/rp/test_discovery.py](tests/rp/test_discovery.py).
7. PKCE is always `S256`; a provider that only offers `plain` is refused. A code verifier
   must be 43 to 128 characters from `A-Z a-z 0-9 - . _ ~` (RFC 7636), checked before
   anything is sent. `test_discovery_requires_s256_pkce_when_advertised` in
   [tests/rp/test_discovery.py](tests/rp/test_discovery.py), `test_rfc_7636_vector` and
   `test_code_verifier_characters` in
   [tests/core/test_pkce_client_auth.py](tests/core/test_pkce_client_auth.py),
   `test_exchange_code_refuses_a_bad_verifier_before_any_request` in
   [tests/rp/test_token_endpoint.py](tests/rp/test_token_endpoint.py).
8. The authorization response must name this issuer (RFC 9207), and must name one when
   the provider announces the parameter. `test_authorization_issuer_refused` in
   [tests/rp/test_authorization.py](tests/rp/test_authorization.py).
9. A token response must carry a `Bearer` access token; a 200 that carries an error is a
   failure. Success is a 200 at every endpoint, as the standards say; another 2xx is
   refused. [tests/core/test_tokens.py](tests/core/test_tokens.py),
   [tests/core/test_responses.py](tests/core/test_responses.py).
10. Only `invalid_grant` is a rejected grant (`OidcInvalidGrantError`); another error such
    as `invalid_client`, or a 4xx without an OAuth error code (a proxy's 403), is an
    `OidcTokenError`. `test_token_request_reports_a_rejected_grant` in
    [tests/rp/test_token_endpoint.py](tests/rp/test_token_endpoint.py).
11. A timeout, a connection error, a 429 and a 5xx are `OidcTransientError` at every
    endpoint. `test_discovery_failures` in
    [tests/rp/test_discovery.py](tests/rp/test_discovery.py), `test_bearer_get_rows` in
    [tests/rp/test_userinfo_revocation.py](tests/rp/test_userinfo_revocation.py).
12. ID token algorithms are the provider's intersected with an allowlist of asymmetric
    algorithms; `none` and the HMAC family are never accepted.
    `test_verify_id_token_rejects_unsigned_token` and
    `test_hs256_signed_with_the_public_key_is_refused` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py),
    `test_allowed_algorithms_cannot_grow` in
    [tests/core/test_policy.py](tests/core/test_policy.py).
13. A key is only used when it is published for verifying signatures and is bound to the
    header's algorithm by the library itself, whatever the PyJWT version: its key type
    fits, an EC key is on the algorithm's curve, an EdDSA key is on Ed25519, and a key
    that declares an algorithm
    declares that one. A token with a `crit` header is refused.
    `test_verify_id_token_rejects_a_key_not_published_for_signing`,
    `test_every_algorithm_refuses_a_key_of_another_type`,
    `test_ec_key_on_another_curve_is_refused`,
    `test_declared_algorithm_must_be_the_header_algorithm` and
    `test_crit_header_is_malformed` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
14. A key set entry that holds a private key (a `d` member), or an RSA key of fewer than
    2048 bits, is ignored, with a warning; a private key is ignored before PyJWT parses
    it. `test_private_key_alone_is_ignored`, `test_weak_rsa_key_alone_is_ignored` and
    `test_weak_rsa_key_next_to_a_good_key` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py),
    `test_key_with_d_is_ignored_before_pyjwk_runs` in
    [tests/core/test_jwks_id_token.py](tests/core/test_jwks_id_token.py).
15. `aud`, `azp`, `nonce`, `exp` and `iat` are verified with a small clock-skew leeway;
    `at_hash` is verified when present, with SHA-512 for EdDSA on Ed25519. With
    `max_age`, `auth_time` is required and checked. `test_claim_failures`,
    `test_at_hash_for_each_digest_size`, `test_eddsa_at_hash_is_sha512` and
    `test_max_age_checks_auth_time` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
16. An audience besides this client is refused unless it is in `trusted_audiences`.
    `test_untrusted_extra_audience_is_refused` and `test_trusted_audiences_accepted` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
17. ID token claims are held to the same strict JSON rules as every response (no lone
    surrogate, no `NaN` or infinity), `exp`, `iat`, `nbf` and `auth_time` must be JSON
    numbers (not a string or a boolean), and `iss` and `sub` must be strings, `sub` not
    empty.
    `test_claims_must_be_strict_json`, `test_time_claims_must_be_numbers` and
    `test_empty_subject_is_refused` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
18. Any error PyJWT raises while decoding ends as an `OidcIdTokenError`.
    `test_decode_errors_outside_invalid_token_error_are_refused` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
19. A code exchange must return an ID token. `test_exchange_code_requires_an_id_token` in
    [tests/rp/test_token_endpoint.py](tests/rp/test_token_endpoint.py).
20. A refreshed ID token must keep the subject, issuer, audience and `azp` of the sign-in,
    and an `auth_time` or `nonce` it carries must be the original one; userinfo must describe the subject of the ID token.
    `test_verify_id_token_refuses_another_subject` and `test_refreshed_token_refused` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py),
    `test_userinfo_for_another_subject` in
    [tests/rp/test_userinfo_revocation.py](tests/rp/test_userinfo_revocation.py).
21. An unknown key id triggers one key set refetch per cooldown window, so a forged `kid`
    cannot hammer the provider; the window starts once a refetch succeeded.
    `test_unknown_key_ids_refetch_once_per_window` and
    `test_failed_refetch_for_an_unknown_key_starts_no_cooldown` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
22. The discovery document and the key set are cached on the monotonic clock. While the
    provider fails with a transient error, an expired one is used for up to
    `Policy.max_stale` (a day by default, 0 to turn it off), with a warning.
    `test_stale_key_set_is_used_while_the_provider_fails` and
    `test_stale_is_only_for_transient_errors` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
23. `complete_sign_in` compares the callback's state in constant time, then checks the
    issuer, before an error response or the code is looked at.
    [tests/rp/test_sign_in.py](tests/rp/test_sign_in.py).
24. Client authentication prefers `client_secret_basic`, falls back to
    `client_secret_post` only when advertised, and fails before the secret is sent when
    neither is. Revocation chooses from the provider's revocation methods, which default
    to `client_secret_basic` (RFC 8414). A configured `token_endpoint_auth_method`
    is used at both endpoints as it is.
    `test_token_request_rejects_unsupported_client_auth` and
    `test_configured_auth_method_is_used_as_is` in
    [tests/rp/test_token_endpoint.py](tests/rp/test_token_endpoint.py),
    `test_revocation_authenticates_by_its_own_list` and
    `test_configured_post_is_used_for_revocation` in
    [tests/rp/test_userinfo_revocation.py](tests/rp/test_userinfo_revocation.py).
25. A bearer request refuses, before sending, an empty access token or one with a
    character outside `%x21-7E`. `test_bearer_get_refuses_a_token_outside_vschar` in
    [tests/rp/test_userinfo_revocation.py](tests/rp/test_userinfo_revocation.py).
26. Provider text in an error message is quoted, so it cannot forge a log line.
    `test_provider_error_code_is_quoted` in
    [tests/core/test_tokens.py](tests/core/test_tokens.py).
27. Tokens and the client secret appear in no `repr`. `test_repr_hides_the_tokens` in
    [tests/core/test_tokens.py](tests/core/test_tokens.py),
    `test_attributes_keep_what_was_given` in
    [tests/rp/test_authorization.py](tests/rp/test_authorization.py).
28. A session the application passes in is never closed; one the library opens keeps no
    cookies and is closed by `close()`, on leaving `async with`, or at the end of the call.
    `test_a_given_session_is_never_closed` and `test_async_with_closes_the_owned_session`
    in [tests/rp/test_session.py](tests/rp/test_session.py).
29. The library uses only a small, fixed part of aiohttp's session and response API, so
    applications can test their sign-in with a mock session.
    [tests/test_mock_contract.py](tests/test_mock_contract.py).

## Development

The project uses [uv](https://docs.astral.sh/uv/).

```sh
uv sync                  # create .venv with the development tools
uv run pytest            # tests; fails below 100% branch coverage
uv run ruff check .      # lint
uv run ruff format .     # format
uv run ty check          # type check
uv run mypy              # strict type check of src, as applications may run it
```

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.
