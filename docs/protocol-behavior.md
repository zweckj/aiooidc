# Protocol behavior

What `aiooidc.rp` accepts and refuses, and why. Each rule names the tests that prove it.

## Three kinds of strictness

The library is strict, but not every refusal comes from a standard. Each behavior is one of
three kinds:

| Kind | Meaning | Examples |
| --- | --- | --- |
| Specification requirement | A MUST of OpenID Connect, OAuth 2.0 or a JOSE RFC | an authorization code exchange returns an ID token (Core 3.1.3.3); a refreshed ID token keeps `iss`, `sub` and `aud` (Core 12.2); revocation authenticates with `client_secret_basic` by default (RFC 8414) |
| Library policy | Stricter than the standards, on purpose | PKCE `S256` only; asymmetric signing algorithms only; RSA keys of 2048 bits or more; EdDSA on Ed25519 only; a refreshed ID token keeps `azp`; JSON nested at most 64 levels; extra authorization parameters cannot set `response_mode`, `request` or `request_uri` |
| Provider compatibility | More lenient than the standards, where nothing is decided by it | `expires_in` as a string of digits; the granted `scope` split on any whitespace; `scopes_supported` and `response_types_supported` read as empty when unreadable; discovery members the library does not use are not read |

Discovery parses a useful subset of the provider metadata: it checks what the library
relies on and is not a conformance check of the provider's document.

## The rules

1. Every endpoint is an `https` URL with a host and without credentials or a fragment,
   including the ones from discovery; `Policy(allow_insecure_transport=True)` only widens
   the scheme to `http`. The configured issuer also has no query.
   [tests/core/test_urls.py](../tests/core/test_urls.py) (also
   `test_issuer_with_a_query_is_refused`),
   `test_discovery_requires_https` in
   [tests/rp/test_discovery.py](../tests/rp/test_discovery.py).
2. No request follows a redirect: it would defeat the URL rule, and a 307 from the token
   endpoint would replay the client secret. `test_token_endpoint_does_not_follow_redirects`
   in [tests/rp/test_token_endpoint.py](../tests/rp/test_token_endpoint.py).
3. Every response is read whole and never past `max_response_bytes` (256 KiB by
   default), inside one timeout per request; a compressed body costs no more than the
   cap. `test_a_body_in_pieces_is_read_whole`, `test_one_byte_over_the_cap_is_refused`,
   `test_json_document_timeouts` and `test_a_compressed_bomb_costs_no_more_than_the_cap`
   in [tests/rp/test_transport.py](../tests/rp/test_transport.py).
4. The connection is released on every path. `test_the_connection_is_released_on_every_path`
   in [tests/rp/test_transport.py](../tests/rp/test_transport.py).
5. JSON is decoded strictly: not UTF-8, `NaN`, numbers that overflow, lone surrogates and
   nesting deeper than 64 levels are refused, the same on every machine.
   [tests/core/test_decoding.py](../tests/core/test_decoding.py).
6. The discovery document's issuer must equal the configured issuer exactly, trailing
   slash included. `test_discovery_rejects_trailing_slash_issuer_mismatch` in
   [tests/rp/test_discovery.py](../tests/rp/test_discovery.py).
7. PKCE is always `S256`; a provider that only offers `plain` is refused. A code verifier
   must be 43 to 128 characters from `A-Z a-z 0-9 - . _ ~` (RFC 7636), checked before
   anything is sent. `test_discovery_requires_s256_pkce_when_advertised` in
   [tests/rp/test_discovery.py](../tests/rp/test_discovery.py), `test_rfc_7636_vector` and
   `test_code_verifier_characters` in
   [tests/core/test_pkce_client_auth.py](../tests/core/test_pkce_client_auth.py),
   `test_exchange_code_refuses_a_bad_verifier_before_any_request` in
   [tests/rp/test_token_endpoint.py](../tests/rp/test_token_endpoint.py).
8. The authorization response must name this issuer (RFC 9207), and must name one when
   the provider announces the parameter. `test_authorization_issuer_refused` in
   [tests/rp/test_authorization.py](../tests/rp/test_authorization.py).
9. A token response must carry a `Bearer` access token; a 200 that carries an error is a
   failure. Success is a 200 at every endpoint, as the standards say; another 2xx is
   refused. [tests/core/test_tokens.py](../tests/core/test_tokens.py),
   [tests/core/test_responses.py](../tests/core/test_responses.py).
10. Only `invalid_grant` is a rejected grant (`OidcInvalidGrantError`); another error such
    as `invalid_client`, or a 4xx without an OAuth error code (a proxy's 403), is an
    `OidcTokenError`. `test_token_request_reports_a_rejected_grant` in
    [tests/rp/test_token_endpoint.py](../tests/rp/test_token_endpoint.py).
11. A timeout, a connection error, a 429 and a 5xx are `OidcTransientError` at every
    endpoint. `test_discovery_failures` in
    [tests/rp/test_discovery.py](../tests/rp/test_discovery.py), `test_bearer_get_rows` in
    [tests/rp/test_userinfo_revocation.py](../tests/rp/test_userinfo_revocation.py).
12. ID token algorithms are the provider's intersected with an allowlist of asymmetric
    algorithms; `none` and the HMAC family are never accepted.
    `test_verify_id_token_rejects_unsigned_token` and
    `test_hs256_signed_with_the_public_key_is_refused` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py),
    `test_allowed_algorithms_cannot_grow` in
    [tests/core/test_policy.py](../tests/core/test_policy.py).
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
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py).
14. A key set entry that holds a private key (a `d` member), or an RSA key of fewer than
    2048 bits, is ignored, with a warning; a private key is ignored before PyJWT parses
    it. `test_private_key_alone_is_ignored`, `test_weak_rsa_key_alone_is_ignored` and
    `test_weak_rsa_key_next_to_a_good_key` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py),
    `test_key_with_d_is_ignored_before_pyjwk_runs` in
    [tests/core/test_jwks_id_token.py](../tests/core/test_jwks_id_token.py).
15. `aud`, `azp`, `nonce`, `exp` and `iat` are verified with a small clock-skew leeway;
    `at_hash` is verified when present, with SHA-512 for EdDSA on Ed25519. With
    `max_age`, `auth_time` is required and checked. `test_claim_failures`,
    `test_at_hash_for_each_digest_size`, `test_eddsa_at_hash_is_sha512` and
    `test_max_age_checks_auth_time` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py).
16. An audience besides this client is refused unless it is in `trusted_audiences`.
    `test_untrusted_extra_audience_is_refused` and `test_trusted_audiences_accepted` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py).
17. ID token claims are held to the same strict JSON rules as every response (no lone
    surrogate, no `NaN` or infinity), `exp`, `iat`, `nbf` and `auth_time` must be JSON
    numbers (not a string or a boolean), and `iss` and `sub` must be strings, `sub` not
    empty.
    `test_claims_must_be_strict_json`, `test_time_claims_must_be_numbers` and
    `test_empty_subject_is_refused` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py).
18. Any error PyJWT raises while decoding ends as an `OidcIdTokenError`.
    `test_decode_errors_outside_invalid_token_error_are_refused` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py).
19. A code exchange must return an ID token. `test_exchange_code_requires_an_id_token` in
    [tests/rp/test_token_endpoint.py](../tests/rp/test_token_endpoint.py).
20. A refreshed ID token must keep the subject, issuer and audience of the sign-in, and an
    `auth_time` or `nonce` it carries must be the original one (OpenID Connect Core 12.2).
    It must also keep `azp`, a library policy. Userinfo must describe the subject of the ID
    token.
    `test_verify_id_token_refuses_another_subject` and `test_refreshed_token_refused` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py),
    `test_userinfo_for_another_subject` in
    [tests/rp/test_userinfo_revocation.py](../tests/rp/test_userinfo_revocation.py).
21. An unknown key id triggers one key set refetch per cooldown window, so a forged `kid`
    cannot hammer the provider; the window starts once a refetch succeeded.
    `test_unknown_key_ids_refetch_once_per_window` and
    `test_failed_refetch_for_an_unknown_key_starts_no_cooldown` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py).
22. The discovery document and the key set are cached on the monotonic clock. While the
    provider fails with a transient error, an expired one is used for up to
    `Policy.max_stale` (a day by default, 0 to turn it off), with a warning.
    `test_stale_key_set_is_used_while_the_provider_fails` and
    `test_stale_is_only_for_transient_errors` in
    [tests/rp/test_id_token.py](../tests/rp/test_id_token.py).
23. `complete_sign_in` compares the callback's state in constant time, then checks the
    issuer, before an error response or the code is looked at.
    [tests/rp/test_sign_in.py](../tests/rp/test_sign_in.py).
24. Client authentication prefers `client_secret_basic`, falls back to
    `client_secret_post` only when advertised, and fails before the secret is sent when
    neither is. Revocation chooses from the provider's revocation methods, which default
    to `client_secret_basic` (RFC 8414). A configured `token_endpoint_auth_method`
    is used at both endpoints as it is.
    `test_token_request_rejects_unsupported_client_auth` and
    `test_configured_auth_method_is_used_as_is` in
    [tests/rp/test_token_endpoint.py](../tests/rp/test_token_endpoint.py),
    `test_revocation_authenticates_by_its_own_list` and
    `test_configured_post_is_used_for_revocation` in
    [tests/rp/test_userinfo_revocation.py](../tests/rp/test_userinfo_revocation.py).
25. A bearer request that gets 401 or 403 raises `OidcAccessTokenRejectedError` with that
    `status`. By RFC 6750 section 3.1 a 401 typically means an invalid or expired token
    and a 403 an insufficient scope; the status alone does not prove which. `test_rejected_token_carries_the_status` in
    [tests/rp/test_userinfo_revocation.py](../tests/rp/test_userinfo_revocation.py).
    A bearer request refuses, before sending, an empty access token or one with a
    character outside `%x21-7E`. `test_bearer_get_refuses_a_token_outside_vschar` in
    [tests/rp/test_userinfo_revocation.py](../tests/rp/test_userinfo_revocation.py).
26. Provider text in an error message is quoted, so it cannot forge a log line.
    `test_provider_error_code_is_quoted` in
    [tests/core/test_tokens.py](../tests/core/test_tokens.py).
27. Tokens and the client secret appear in no `repr`. `test_repr_hides_the_tokens` in
    [tests/core/test_tokens.py](../tests/core/test_tokens.py),
    `test_attributes_keep_what_was_given` in
    [tests/rp/test_authorization.py](../tests/rp/test_authorization.py).
28. A session the application passes in is never closed; one the library opens keeps no
    cookies and is closed by `close()`, on leaving `async with`, or at the end of the call.
    `test_a_given_session_is_never_closed` and `test_async_with_closes_the_owned_session`
    in [tests/rp/test_session.py](../tests/rp/test_session.py).
29. The library uses only a small, fixed part of aiohttp's session and response API, so
    applications can test their sign-in with a mock session.
    [tests/test_mock_contract.py](../tests/test_mock_contract.py).
