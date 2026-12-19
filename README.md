# aiooidc

A strict, async OpenID Connect library built on aiohttp.

`aiooidc.rp` is a relying party: it signs users in with an external OpenID Connect
provider, using the authorization code flow with PKCE. Applications rely on it to decide
whether a sign-in is genuine, so it refuses rather than guesses. The application passes in
its own aiohttp `ClientSession`; the library never creates, closes or reconfigures it.

It also offers a plain OAuth 2.0 client (`OAuth2Client`) for providers without OpenID
Connect, standalone discovery (`discover`) and a bearer request helper
(`bearer_get_json`). Everything public is imported from `aiooidc.rp`.

## Usage

```python
import secrets

from aiohttp import ClientSession

from aiooidc.rp import OidcError, RelyingParty, generate_code_verifier

REDIRECT_URI = "https://app.example.com/auth/callback"


async def sign_in(session: ClientSession) -> None:
    rp = RelyingParty(
        session,
        issuer="https://idp.example.com",
        client_id="my-app",
        client_secret="client-secret",
        scopes=("openid", "email"),
    )

    # 1. Send the browser to the provider; keep state, nonce and verifier.
    state = secrets.token_urlsafe()
    nonce = secrets.token_urlsafe()
    verifier = generate_code_verifier()
    url = await rp.authorization_url(
        redirect_uri=REDIRECT_URI, state=state, nonce=nonce, code_verifier=verifier
    )

    # 2. On the callback, once the application has checked state:
    query = {"code": "...", "iss": "https://idp.example.com"}  # from the request
    try:
        await rp.verify_authorization_response_issuer(query.get("iss"))
        tokens = await rp.exchange_code(
            code=query["code"], redirect_uri=REDIRECT_URI, code_verifier=verifier
        )
        if tokens.id_token is None:
            raise OidcError("The provider returned no ID token")
        claims = await rp.verify_id_token(
            tokens.id_token,
            nonce=nonce,
            access_token=tokens.access_token,
            expected_subject=None,  # the subject of the session after a refresh
        )
    except OidcError:
        ...  # the sign-in failed: refuse it
```

`verify_id_token` takes `nonce`, `access_token` and `expected_subject` without defaults,
so every caller decides about each check. After `refresh`, pass `nonce=None` and the
subject of the session as `expected_subject`.

Which error says what is part of the API: `OidcTransientError` means try again later,
`OidcInvalidGrantError` means the grant is gone for good, `OidcConfigurationError` (also a
`ValueError`) means a bad argument, and `OidcIdTokenError.reason` is a stable code.

## The rules

Each rule links to a test that proves it.

1. Every endpoint is an `https` URL with a host and without credentials or a fragment,
   including the ones from discovery; `Policy(allow_insecure_transport=True)` only widens
   the scheme to `http`.
   [tests/core/test_urls.py](tests/core/test_urls.py),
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
   deep nesting are refused. [tests/core/test_decoding.py](tests/core/test_decoding.py).
6. The discovery document's issuer must equal the configured issuer exactly, trailing
   slash included. `test_discovery_rejects_trailing_slash_issuer_mismatch` in
   [tests/rp/test_discovery.py](tests/rp/test_discovery.py).
7. PKCE is always `S256`; a provider that only offers `plain` is refused.
   `test_discovery_requires_s256_pkce_when_advertised` in
   [tests/rp/test_discovery.py](tests/rp/test_discovery.py), `test_rfc_7636_vector` in
   [tests/core/test_pkce_client_auth.py](tests/core/test_pkce_client_auth.py).
8. The authorization response must name this issuer (RFC 9207), and must name one when
   the provider announces the parameter. `test_authorization_issuer_refused` in
   [tests/rp/test_authorization.py](tests/rp/test_authorization.py).
9. A token response must carry a `Bearer` access token; a 200 that carries an error is a
   failure. [tests/core/test_tokens.py](tests/core/test_tokens.py).
10. Only `invalid_grant`, or a 4xx without an OAuth error code, is a rejected grant
    (`OidcInvalidGrantError`); another error such as `invalid_client` is an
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
13. A key is only used when it is published for verifying signatures, has the key type of
    the algorithm, and verifies only the algorithm it declares.
    `test_verify_id_token_rejects_a_key_not_published_for_signing`,
    `test_every_algorithm_refuses_a_key_of_another_type` and
    `test_verify_id_token_binds_the_algorithm_the_key_declares` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
14. A key set entry that holds a private key, or an RSA key of fewer than 2048 bits, is
    ignored, with a warning. `test_private_key_alone_is_ignored`,
    `test_weak_rsa_key_alone_is_ignored` and `test_weak_rsa_key_next_to_a_good_key` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
15. `aud`, `azp`, `nonce`, `exp` and `iat` are verified with a small clock-skew leeway;
    `at_hash` is verified when present (EdDSA defines no hash for it, so it is logged).
    `test_claim_failures` and `test_at_hash_for_each_digest_size` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
16. ID token claims are held to the same strict JSON rules as every response (no lone
    surrogate, no `NaN` or infinity), and `sub` must be a non-empty string.
    `test_claims_must_be_strict_json` and `test_empty_subject_is_refused` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
17. A refreshed ID token must name the subject of the session, and userinfo must describe
    the subject of the ID token. `test_verify_id_token_refuses_another_subject` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py),
    `test_userinfo_for_another_subject` in
    [tests/rp/test_userinfo_revocation.py](tests/rp/test_userinfo_revocation.py).
18. An unknown key id triggers one key set refetch per cooldown window, so a forged `kid`
    cannot hammer the provider. `test_unknown_key_ids_refetch_once_per_window` in
    [tests/rp/test_id_token.py](tests/rp/test_id_token.py).
19. Client authentication prefers `client_secret_basic`, falls back to
    `client_secret_post` only when advertised, and fails before the secret is sent when
    neither is. `test_token_request_rejects_unsupported_client_auth` in
    [tests/rp/test_token_endpoint.py](tests/rp/test_token_endpoint.py).
20. Tokens and the client secret appear in no `repr`. `test_repr_hides_the_tokens` in
    [tests/core/test_tokens.py](tests/core/test_tokens.py),
    `test_attributes_keep_what_was_given` in
    [tests/rp/test_authorization.py](tests/rp/test_authorization.py).
21. The library uses only a small, fixed part of aiohttp's session and response API, so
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
```

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.
