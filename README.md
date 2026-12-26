# aiooidc

[![OpenID conformance](https://github.com/zweckj/aiooidc/actions/workflows/conformance.yaml/badge.svg?branch=main)](https://github.com/zweckj/aiooidc/actions/workflows/conformance.yaml?query=branch%3Amain)
[![Coverage](https://codecov.io/gh/zweckj/aiooidc/branch/main/graph/badge.svg)](https://codecov.io/gh/zweckj/aiooidc)

An async OpenID Connect client library built on aiohttp.

`aiooidc.rp` is a relying party: it signs users in with an external OpenID Connect
provider using the authorization code flow with PKCE. Applications rely on it to decide
whether a sign-in is genuine, so it refuses rather than guesses. Everything public is
imported from `aiooidc.rp`.

## Installation

```sh
pip install aiooidc
```

- Python 3.12 or newer.
- Runtime dependencies: `aiohttp`, `cryptography`, `PyJWT[crypto]` and `yarl`.
- Typed (`py.typed`), checked with mypy `--strict` and ty.
- Pre-releases may break the API without notice; see the
  [releases](https://github.com/zweckj/aiooidc/releases).

## What it supports

| Feature | Support |
| --- | --- |
| Authorization code flow with PKCE `S256` | Yes |
| Discovery | Yes, with the issuer bound to the configured one |
| ID token verification | RS256/384/512, PS256/384/512, ES256/384/512, EdDSA (Ed25519) |
| Client authentication | `client_secret_basic`, `client_secret_post`, or a public client |
| UserInfo | Yes, plain JSON responses |
| Refresh | Yes, with the refreshed ID token held to the original |
| Token revocation (RFC 7009) | Yes |
| Authorization response issuer (RFC 9207) | Yes |
| Plain OAuth 2.0 (`OAuth2Client`) | Yes, authorization code flow with PKCE |
| Implicit or hybrid flow | No |
| Signed or encrypted UserInfo, encrypted ID tokens | No |
| `private_key_jwt`, `client_secret_jwt`, mTLS | No |
| RP-initiated logout, dynamic client registration | No |

## Quick start

```python
import secrets
from collections.abc import Mapping

from aiooidc.rp import OidcError, RelyingParty, SignIn, generate_code_verifier

REDIRECT_URI = "https://app.example.com/auth/callback"

# One relying party per provider, shared by the functions here and below. Without
# session=, it opens its own aiohttp session on its first request; close it with
# `await rp.close()`, or use `async with RelyingParty(...)`.
rp = RelyingParty(
    issuer="https://idp.example.com",
    client_id="my-app",
    client_secret="client-secret",
    scopes=("openid", "email"),
)


async def start_sign_in(browser: dict[str, str]) -> str:
    """Return the URL to send the browser to; browser is its session storage."""
    browser["state"] = secrets.token_urlsafe()
    browser["nonce"] = secrets.token_urlsafe()
    browser["verifier"] = generate_code_verifier()
    return await rp.authorization_url(
        redirect_uri=REDIRECT_URI,
        state=browser["state"],
        nonce=browser["nonce"],
        code_verifier=browser["verifier"],
    )


async def finish_sign_in(
    browser: dict[str, str], query: Mapping[str, str]
) -> SignIn | None:
    """Complete the sign-in from the callback's query, such as request.query."""
    try:
        # Checks the state, the issuer and an error response, exchanges the
        # code and verifies the ID token. Each stored value is used once.
        result = await rp.complete_sign_in(
            query,
            state=browser.pop("state"),
            nonce=browser.pop("nonce"),
            code_verifier=browser.pop("verifier"),
            redirect_uri=REDIRECT_URI,
        )
    except OidcError:
        return None  # the sign-in failed: refuse it
    return result  # result.claims are the verified ID token claims
```

`complete_sign_in` is the other half of `authorization_url`. Its parts stay public:
`verify_authorization_response_issuer`, `exchange_code` and `verify_id_token`.

- `verify_id_token` takes `nonce` for the ID token of a sign-in, or `original_claims` for
  one returned by `refresh`, never both; type checkers see this through its overloads.
- Pass the access token that came with the ID token to check its `at_hash`, or `None`.
- To ask for a recent authentication, pass the same `max_age` to `authorization_url` and
  to `complete_sign_in`: the ID token must then carry an `auth_time` no older than that.
  `max_age` does not apply to a refreshed ID token, whose `auth_time` is the sign-in's.
- Arguments are checked before the provider is asked for anything, and a bad one raises
  `OidcConfigurationError`.
- `extra_params` takes parameters such as `prompt`, `login_hint`, `ui_locales` or
  `acr_values`, for example `extra_params={"prompt": "select_account"}`. It cannot set a
  parameter the library sets or relies on.
- `exchange_code` returns an `OidcTokenResponse`, whose `id_token` is always a string.
  `TokenResponse` also carries `expires_in` and the granted `scope` when the provider sends
  them; neither is used to decide anything.

## Token lifecycle

Keep the claims of the sign-in and its refresh token: build a `UserSession` from the
`SignIn` that `finish_sign_in` returns, and pass the same `rp`. After a refresh, a
returned refresh token replaces the old one (RFC 6749 section 6), and a returned ID token
is held to the one of the sign-in.

```python
from dataclasses import dataclass
from typing import Any

from aiooidc.rp import OidcInvalidGrantError, RelyingParty, SignIn, TokenTypeHint


@dataclass
class UserSession:
    """What the application keeps for a signed-in user."""

    claims: dict[str, Any]  # of the ID token of the sign-in
    refresh_token: str | None

    @classmethod
    def from_sign_in(cls, result: SignIn) -> "UserSession":
        return cls(claims=result.claims, refresh_token=result.tokens.refresh_token)


async def access_token(rp: RelyingParty, user: UserSession) -> str | None:
    """Return a fresh access token, or None when the user has to sign in again."""
    if user.refresh_token is None:
        return None
    try:
        tokens = await rp.refresh(user.refresh_token)
        if tokens.id_token is not None:
            await rp.verify_id_token(
                tokens.id_token,
                original_claims=user.claims,
                access_token=tokens.access_token,
            )
    except OidcInvalidGrantError:
        user.refresh_token = None  # the grant is gone for good
        return None
    if tokens.refresh_token is not None:
        user.refresh_token = tokens.refresh_token
    return tokens.access_token


async def sign_out(rp: RelyingParty, user: UserSession) -> None:
    """End the application's session, and revoke its refresh token."""
    if user.refresh_token is not None:
        await rp.revoke(user.refresh_token, token_type_hint=TokenTypeHint.REFRESH_TOKEN)
        user.refresh_token = None
```

Revocation (RFC 7009) only invalidates the token. It does not end the user's session at
the provider: RP-initiated logout is not supported.

## Sessions

The application may pass in its own aiohttp `ClientSession` as `session=`; the library
never closes or reconfigures a session it was given. Without one, `RelyingParty` and
`OAuth2Client` open their own session, which keeps no cookies, on their first request and
close it in `close()` or on leaving `async with`. `discover` and `bearer_get_json` open one
for the call and close it before they return.

## Errors

Which error says what is part of the API:

| Error | Meaning |
| --- | --- |
| `OidcTransientError` | Timeout, connection error, 429 or 5xx: try again later |
| `OidcConfigurationError` | A bad argument; also a `ValueError` |
| `OidcDiscoveryError` | The discovery document or key set is unusable |
| `OidcAuthorizationResponseError` | The callback was refused before its code was used; `error` and `error_description` for an error response |
| `OidcInvalidGrantError` | The token endpoint answered `invalid_grant`: the grant is gone for good |
| `OidcTokenError` | Any other refusal by the token endpoint; `status`, `error`, `error_description` |
| `OidcIdTokenError` | The ID token was refused; `reason` is an `IdTokenErrorReason` |
| `OidcSubjectChangedError` | A refreshed ID token names another user |
| `OidcAccessTokenRejectedError` | A bearer request got 401 (typically an invalid or expired token) or 403 (typically an insufficient scope); see `status` |
| `OidcRevocationError` | The revocation endpoint refused the request |

All of them derive from `OidcError`. The fixed sets of values (`ClientAuthMethod`,
`IdTokenErrorReason`, `SigningAlgorithm`, `TokenTypeHint`) are `StrEnum`s, so a member
also equals its plain string.

`finish_sign_in` from the quick start, telling the failures apart:

```python
from collections.abc import Mapping

from aiooidc.rp import (
    IdTokenErrorReason,
    OidcAuthorizationResponseError,
    OidcError,
    OidcIdTokenError,
    OidcTransientError,
    RelyingParty,
    SignIn,
)

REDIRECT_URI = "https://app.example.com/auth/callback"
rp = RelyingParty(issuer="https://idp.example.com", client_id="my-app")


async def finish_sign_in(
    browser: dict[str, str], query: Mapping[str, str]
) -> SignIn | None:
    """Complete the sign-in from the callback's query, such as request.query."""
    try:
        return await rp.complete_sign_in(
            query,
            state=browser.pop("state"),
            nonce=browser.pop("nonce"),
            code_verifier=browser.pop("verifier"),
            redirect_uri=REDIRECT_URI,
        )
    except OidcAuthorizationResponseError as err:
        if err.error == "access_denied":
            ...  # the user declined at the provider
        return None
    except OidcIdTokenError as err:
        if err.reason is IdTokenErrorReason.EXPIRED:
            ...  # for example, check the server's clock
        return None
    except OidcTransientError:
        ...  # the provider is unreachable: ask the user to try again later
        return None
    except OidcError:
        return None  # any other failure: refuse the sign-in
```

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

## Protocol behavior

The library separates what the standards require, what it refuses on purpose beyond them,
and where it is lenient for compatibility. [docs/protocol-behavior.md](https://github.com/zweckj/aiooidc/blob/main/docs/protocol-behavior.md)
lists every rule with the tests that prove it.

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

See [SECURITY.md](https://github.com/zweckj/aiooidc/blob/main/SECURITY.md) for how to report a vulnerability.
