"""The sign-in in one call: the callback, the code exchange and the ID token."""

import time
from typing import Any

from aiohttp import ClientSession
import pytest

from aiooidc.rp import (
    IdTokenErrorReason,
    OidcAuthorizationResponseError,
    OidcConfigurationError,
    OidcIdTokenError,
    OidcInvalidGrantError,
    RelyingParty,
    SignIn,
)
from tests.conftest import make_rp
from tests.provider import FakeProvider
from tests.tokens import NONCE, SUBJECT, at_hash, make_id_token

REDIRECT_URI = "https://app.example.com/auth/callback"
STATE = "state-1234"
VERIFIER = "v" * 43


def _serve_tokens(idp: FakeProvider, **claims: Any) -> None:
    """Answer the code exchange with an access token and a matching ID token."""
    members: dict[str, Any] = {"at_hash": at_hash("at")} | claims
    idp.reply_json(
        "POST",
        "/token",
        {
            "access_token": "at",
            "token_type": "Bearer",
            "id_token": make_id_token(idp.issuer, **members),
            "refresh_token": "rt",
        },
    )


async def _sign_in(client: RelyingParty, callback: Any, **kwargs: Any) -> SignIn:
    """Complete a sign-in with the values the authorization URL was built with."""
    arguments: dict[str, Any] = {
        "state": STATE,
        "nonce": NONCE,
        "code_verifier": VERIFIER,
        "redirect_uri": REDIRECT_URI,
    } | kwargs
    return await client.complete_sign_in(callback, **arguments)


async def test_complete_sign_in(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test a good callback returns the tokens and the verified claims."""
    _serve_tokens(idp)

    result = await _sign_in(rp, {"code": "the-code", "state": STATE})

    assert result.claims["sub"] == SUBJECT
    assert result.tokens.access_token == "at"
    assert result.tokens.refresh_token == "rt"
    assert idp.requests_to("/token")[-1].form["code"] == "the-code"
    assert "claims" not in repr(result)


async def test_complete_sign_in_checks_max_age(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test max_age is passed on to the ID token check."""
    _serve_tokens(idp, auth_time=int(time.time()) - 7200)

    with pytest.raises(OidcIdTokenError) as err:
        await _sign_in(rp, {"code": "c", "state": STATE}, max_age=3600)

    assert err.value.reason is IdTokenErrorReason.AUTH_TIME_TOO_OLD


@pytest.mark.parametrize(
    "callback",
    [
        {"code": "c"},
        {"code": "c", "state": "other"},
        {"code": "c", "state": STATE + "x"},
        {"code": "c", "state": ""},
        {"code": "c", "state": "\ud800"},
        {"error": "access_denied", "state": "forged"},
    ],
    ids=["no-state", "other", "longer", "empty", "lone-surrogate", "forged-error"],
)
async def test_state_is_checked_first(
    rp: RelyingParty, idp: FakeProvider, callback: dict[str, str]
) -> None:
    """Test a callback of another browser is refused before anything is sent."""
    with pytest.raises(OidcAuthorizationResponseError, match="state") as err:
        await _sign_in(rp, callback)

    assert err.value.error is None
    assert not idp.requests


async def test_state_is_checked_before_the_issuer(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a callback of another browser is a state error, whatever its iss."""
    callback = {"code": "c", "state": "other", "iss": "https://evil.test"}

    with pytest.raises(OidcAuthorizationResponseError, match="state"):
        await _sign_in(rp, callback)

    assert not idp.requests


@pytest.mark.parametrize(
    "callback",
    [
        {"state": [STATE], "code": "c"},
        {"state": STATE, "code": ["c"]},
        {"state": STATE, "iss": None, "code": "c"},
        {"state": STATE, "error": 1},
        {"state": STATE, "error": "e", "error_description": b"x"},
    ],
    ids=["state-list", "code-list", "iss-null", "error-number", "description-bytes"],
)
async def test_callback_values_must_be_strings(
    rp: RelyingParty, idp: FakeProvider, callback: dict[str, Any]
) -> None:
    """Test a value that is not a string, as parse_qs gives, is refused up front."""
    with pytest.raises(OidcAuthorizationResponseError, match="not a string"):
        await _sign_in(rp, callback)

    assert not idp.requests


class _Query(dict[str, str]):
    """A query that knows every value of a name, as a multidict does."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        """Keep the first value of each name, and all of them for getall."""
        super().__init__(reversed(pairs))
        self._pairs = pairs

    def getall(self, name: str) -> list[str]:
        """Return every value of a name."""
        return [value for key, value in self._pairs if key == name]


@pytest.mark.parametrize("name", ["state", "code", "iss"])
async def test_repeated_parameter_is_refused(
    rp: RelyingParty, idp: FakeProvider, name: str
) -> None:
    """Test a parameter sent twice is refused (RFC 6749 section 3.1)."""
    pairs = [("state", STATE), ("code", "c"), ("iss", idp.issuer), (name, "evil")]

    with pytest.raises(OidcAuthorizationResponseError, match="more than once"):
        await _sign_in(rp, _Query(pairs))

    assert not idp.requests


async def test_a_multidict_with_single_values_passes(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a query that can list values passes when each is there once."""
    _serve_tokens(idp)
    query = _Query([("state", STATE), ("code", "c"), ("iss", idp.issuer)])

    assert (await _sign_in(rp, query)).claims["sub"] == SUBJECT


async def test_provider_error_is_reported(rp: RelyingParty, idp: FakeProvider) -> None:
    """Test an error response is raised with its code and description."""
    callback = {
        "error": "access_denied",
        "error_description": "The user said no",
        "state": STATE,
    }

    with pytest.raises(OidcAuthorizationResponseError, match="access_denied") as err:
        await _sign_in(rp, callback)

    assert err.value.error == "access_denied"
    assert err.value.error_description == "The user said no"
    assert not idp.requests_to("/token")


async def test_issuer_is_checked_before_the_error(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test an error response from another issuer is refused as such (RFC 9207)."""
    callback = {"error": "access_denied", "state": STATE, "iss": "https://evil.test"}

    with pytest.raises(OidcAuthorizationResponseError, match="another issuer") as err:
        await _sign_in(rp, callback)

    assert err.value.error is None
    assert not idp.requests_to("/token")


@pytest.mark.parametrize("callback", [{"state": STATE}, {"state": STATE, "code": ""}])
async def test_code_is_required(
    rp: RelyingParty, idp: FakeProvider, callback: dict[str, str]
) -> None:
    """Test a callback without a code is refused before the exchange."""
    with pytest.raises(OidcAuthorizationResponseError, match="no code"):
        await _sign_in(rp, callback)

    assert not idp.requests_to("/token")


async def test_exchange_errors_pass_through(
    rp: RelyingParty, idp: FakeProvider
) -> None:
    """Test a rejected code is raised as the token endpoint's error."""
    idp.reply_json("POST", "/token", {"error": "invalid_grant"}, status=400)

    with pytest.raises(OidcInvalidGrantError):
        await _sign_in(rp, {"code": "c", "state": STATE})


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"nonce": "other"}, IdTokenErrorReason.NONCE_MISMATCH),
        ({"at_hash": "wrong"}, IdTokenErrorReason.AT_HASH_MISMATCH),
    ],
    ids=["nonce", "at-hash"],
)
async def test_id_token_is_verified(
    rp: RelyingParty,
    idp: FakeProvider,
    claims: dict[str, Any],
    reason: IdTokenErrorReason,
) -> None:
    """Test the ID token is held to the nonce and to the access token."""
    _serve_tokens(idp, **claims)

    with pytest.raises(OidcIdTokenError) as err:
        await _sign_in(rp, {"code": "c", "state": STATE})

    assert err.value.reason is reason


@pytest.mark.parametrize(
    "kwargs",
    [{"state": ""}, {"nonce": ""}, {"nonce": None}, {"max_age": -1}],
    ids=["empty-state", "empty-nonce", "no-nonce", "negative-max-age"],
)
async def test_bad_arguments(
    session: ClientSession, idp: FakeProvider, kwargs: dict[str, Any]
) -> None:
    """Test a bad argument is refused before anything is sent."""
    client = make_rp(session, idp)

    with pytest.raises(OidcConfigurationError):
        await _sign_in(client, {"code": "c", "state": ""}, **kwargs)

    assert not idp.requests
