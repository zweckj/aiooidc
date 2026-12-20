# Changelog

Until the relying party is complete, releases are pre-releases of 0.0.1, and any of them
may break the API of the one before. Each entry lists what a caller has to change.

## Unreleased

- The license is MIT. Earlier releases stay under Apache-2.0.

## 0.0.1a2 (2026-12-20)

### Breaking changes, with what to change

- `verify_id_token`: `expected_subject` is gone. Pass exactly one of `nonce` (the ID
  token of a sign-in) and `original_claims` (one returned by `refresh`, given the claims
  of the sign-in). Passing both or neither raises `OidcConfigurationError`, and so does
  `max_age` together with `original_claims`.
- `Policy.jwks_refetch_cooldown` is now `Policy.refetch_cooldown`.
- A 4xx from the token endpoint without `error=invalid_grant` raises `OidcTokenError`, not
  `OidcInvalidGrantError`. Only `invalid_grant` means the grant is gone for good.
- Success is a 200 at every endpoint; another 2xx is refused. A revocation endpoint that
  answers 204 now raises `OidcRevocationError`.
- Revocation authenticates by the provider's `revocation_endpoint_auth_methods_supported`,
  which defaults to `client_secret_basic` (RFC 8414); it no longer falls back to the token
  endpoint's methods.
- EdDSA ID tokens need an Ed25519 key; an Ed448 key is refused (`key_type_mismatch`).
- `scopes` must be scope tokens; a bare string such as `"openid email"` is refused.
- A bad code verifier raises `OidcConfigurationError`, which is still a `ValueError`.
- An empty `state` or `nonce` is refused.

### Added

- `RelyingParty.complete_sign_in(...)`, returning `SignIn(tokens, claims)`: checks the
  callback (state, issuer, error, code), exchanges the code and verifies the ID token.
- `authorization_url(..., max_age=None, extra_params=None)`; `max_age` is then checked
  against `auth_time`.
- `exchange_code` returns `OidcTokenResponse`, whose `id_token` is a `str`.
- `TokenResponse.expires_in` and `TokenResponse.scope`.
- `OidcAccessTokenRejectedError.status`, and `error` and `error_description` on
  `OidcAuthorizationResponseError`.
- `ProviderMetadata.response_types_supported`; `scopes_supported` is now informational.
- `Policy.max_stale`: after a transient failure, an expired discovery document or key set
  is used for up to this long (a day by default).
- `IdTokenErrorReason.CHANGED_ON_REFRESH` and `IdTokenErrorReason.AUTH_TIME_TOO_OLD`.

## 0.0.1a1 (2026-12-19)

The first release of the relying party.

## 0.0.1a0 (2026-12-18)

A placeholder that registered the name on PyPI.
