"""The token endpoint classification, one case per row in order."""

import json
from typing import Any

import pytest

from aiooidc._core.tokens import classify_token_response, require_id_token
from aiooidc.rp import (
    OidcError,
    OidcInvalidGrantError,
    OidcTokenError,
    OidcTokenResponse,
    OidcTransientError,
    TokenResponse,
)
from tests.tokens import padded_json

CAP = 1024
OK = {"access_token": "at", "token_type": "Bearer"}


def _body(value: Any) -> bytes:
    """Return a JSON body."""
    return json.dumps(value).encode()


ROWS = [
    # 2: 429 or >= 500, whatever the body.
    pytest.param(429, _body(OK), OidcTransientError, id="2-rate-limited"),
    pytest.param(500, b"", OidcTransientError, id="2-server-error"),
    pytest.param(
        503, _body({"error": "invalid_grant"}), OidcTransientError, id="2-503-grant"
    ),
    # Order: 5xx with an oversized body is still transient.
    pytest.param(502, b"x" * (CAP + 1), OidcTransientError, id="2-before-4"),
    # 3: 3xx.
    pytest.param(302, b"", OidcTokenError, id="3-redirect"),
    pytest.param(
        307, _body({"error": "invalid_grant"}), OidcTokenError, id="3-before-5"
    ),
    pytest.param(308, b"x" * (CAP + 1), OidcTokenError, id="3-before-4"),
    # 4: larger than the cap.
    pytest.param(200, b"x" * (CAP + 1), OidcTokenError, id="4-oversized"),
    pytest.param(400, b" " * (CAP + 1), OidcTokenError, id="4-before-6"),
    # 5: invalid_grant at any status, 200 included.
    pytest.param(
        400, _body({"error": "invalid_grant"}), OidcInvalidGrantError, id="5-400"
    ),
    pytest.param(
        200, _body({"error": "invalid_grant"}), OidcInvalidGrantError, id="5-200"
    ),
    pytest.param(
        200,
        _body(OK | {"error": "invalid_grant"}),
        OidcInvalidGrantError,
        id="5-200-tokens",
    ),
    # 6: status >= 400 and no string error: the grant may still be good.
    pytest.param(400, b"<html>", OidcTokenError, id="6-not-json"),
    pytest.param(401, _body({}), OidcTokenError, id="6-no-error"),
    pytest.param(400, _body(["error"]), OidcTokenError, id="6-not-an-object"),
    pytest.param(403, _body({"error": 1}), OidcTokenError, id="6-error-number"),
    pytest.param(400, _body({"error": None}), OidcTokenError, id="6-error-null"),
    pytest.param(404, b"", OidcTokenError, id="6-empty"),
    # 7: status >= 400 with another string error.
    pytest.param(
        400, _body({"error": "invalid_client"}), OidcTokenError, id="7-client"
    ),
    pytest.param(401, _body({"error": ""}), OidcTokenError, id="7-empty-error"),
    pytest.param(
        400, _body({"error": "Invalid_Grant"}), OidcTokenError, id="7-case-matters"
    ),
    # 8: a success that is not a 200.
    pytest.param(201, _body(OK), OidcTokenError, id="8-201"),
    pytest.param(204, b"", OidcTokenError, id="8-204"),
    # 9: not JSON.
    pytest.param(200, b"<html>", OidcTokenError, id="8-not-json"),
    pytest.param(200, b"null", OidcTokenError, id="8-null"),
    pytest.param(200, b'{"access_token": NaN}', OidcTokenError, id="8-nan"),
    # 9: the response rules.
    pytest.param(
        200, _body({"error": "bad_verification_code"}), OidcTokenError, id="9-error-200"
    ),
    pytest.param(200, _body([OK]), OidcTokenError, id="9-not-an-object"),
    pytest.param(
        200, _body({"token_type": "Bearer"}), OidcTokenError, id="9-no-access-token"
    ),
    pytest.param(
        200, _body(OK | {"access_token": 1}), OidcTokenError, id="9-access-token-number"
    ),
    pytest.param(
        200,
        _body(OK | {"access_token": None}),
        OidcTokenError,
        id="9-access-token-null",
    ),
    pytest.param(
        200, _body({"access_token": "at"}), OidcTokenError, id="9-no-token-type"
    ),
    pytest.param(200, _body(OK | {"token_type": "mac"}), OidcTokenError, id="9-mac"),
    pytest.param(
        200, _body(OK | {"token_type": 1}), OidcTokenError, id="9-token-type-number"
    ),
    pytest.param(
        200, _body(OK | {"id_token": 1}), OidcTokenError, id="9-id-token-number"
    ),
    pytest.param(
        200, _body(OK | {"refresh_token": ["x"]}), OidcTokenError, id="9-refresh-list"
    ),
]


@pytest.mark.parametrize(("status", "body", "error"), ROWS)
def test_token_response_rows(status: int, body: bytes, error: type[OidcError]) -> None:
    """Test each row of the table raises exactly its class."""
    with pytest.raises(error) as err:
        classify_token_response(status, body, max_bytes=CAP)

    assert type(err.value) is error


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (OK, TokenResponse(access_token="at")),
        (OK | {"token_type": "bearer"}, TokenResponse(access_token="at")),
        (OK | {"token_type": "BEARER"}, TokenResponse(access_token="at")),
        # An empty access token passes; only its type is checked.
        (OK | {"access_token": ""}, TokenResponse(access_token="")),
        (
            OK | {"id_token": "id", "refresh_token": "rt", "scope": "openid", "x": [1]},
            TokenResponse(
                access_token="at", id_token="id", refresh_token="rt", scope=("openid",)
            ),
        ),
        (
            OK | {"expires_in": 3600, "scope": " openid  email "},
            TokenResponse(
                access_token="at", expires_in=3600, scope=("openid", "email")
            ),
        ),
        (
            OK | {"expires_in": "3599"},
            TokenResponse(access_token="at", expires_in=3599),
        ),
        (
            OK | {"expires_in": "9" * 18},
            TokenResponse(access_token="at", expires_in=int("9" * 18)),
        ),
        (
            OK | {"expires_in": 0, "scope": ""},
            TokenResponse(access_token="at", expires_in=0, scope=()),
        ),
        *(
            (
                OK | {"expires_in": value, "scope": scope},
                TokenResponse(access_token="at"),
            )
            for value, scope in (
                (-1, None),
                (True, 1),
                (1.5, ["openid"]),
                ("1e3", {}),
                ("-1", None),
                ("\u0661", None),
                ("1" * 19, None),
                (None, None),
            )
        ),
        (
            OK | {"id_token": None, "refresh_token": None},
            TokenResponse(access_token="at"),
        ),
    ],
    ids=[
        "bearer",
        "lower",
        "upper",
        "empty-access-token",
        "all",
        "expiry-and-scope",
        "expiry-string",
        "expiry-18-digits",
        "zero-and-empty",
        "negative",
        "bool",
        "fraction",
        "exponent",
        "negative-string",
        "arabic-digit",
        "19-digits",
        "nulls-advisory",
        "nulls",
    ],
)
def test_token_response_row_10(body: dict[str, Any], expected: TokenResponse) -> None:
    """Test a valid response returns the tokens, the lifetime and the scopes.

    An unreadable expires_in or scope is None: they are advisory.
    """
    assert classify_token_response(200, _body(body), max_bytes=CAP) == expected


def test_expires_in_past_the_int_limit_is_unreadable() -> None:
    """Test a digit string longer than int() reads is None, not a ValueError."""
    body = _body(OK | {"expires_in": "1" * 5000})

    tokens = classify_token_response(200, body, max_bytes=len(body))

    assert tokens == TokenResponse(access_token="at")


def test_exactly_the_cap_passes() -> None:
    """Test a body of exactly the cap is read as a response."""
    body = padded_json(OK, CAP)
    assert len(body) == CAP

    assert classify_token_response(200, body, max_bytes=CAP).access_token == "at"


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (
            400,
            {"error": "invalid_client", "error_description": "expired"},
            ("invalid_client", "expired"),
        ),
        (
            400,
            {"error": "invalid_grant", "error_description": 1},
            ("invalid_grant", None),
        ),
        (401, {"error": 1, "error_description": "x"}, (None, "x")),
        (200, {"error": "slow_down"}, ("slow_down", None)),
    ],
)
def test_error_attributes(
    status: int, body: dict[str, Any], expected: tuple[str | None, str | None]
) -> None:
    """Test error and error_description are the members when they are strings."""
    with pytest.raises(OidcTokenError) as err:
        classify_token_response(status, _body(body), max_bytes=CAP)

    assert (err.value.error, err.value.error_description) == expected
    assert err.value.status == status


def test_repr_hides_the_tokens() -> None:
    """Test no token appears in the repr of a token response."""
    tokens = TokenResponse(
        access_token="secret-at", id_token="secret-id", refresh_token="secret-rt"
    )

    assert "secret" not in repr(tokens)


@pytest.mark.parametrize(
    "body",
    [OK, OK | {"id_token": None}],
    ids=["absent", "null"],
)
def test_id_token_required(body: dict[str, Any]) -> None:
    """Test a required ID token that is absent or null is a token error."""
    tokens = classify_token_response(200, _body(body), max_bytes=CAP)

    with pytest.raises(OidcTokenError, match="id_token") as err:
        require_id_token(tokens)

    assert type(err.value) is OidcTokenError
    assert err.value.status == 200
    assert "at" not in str(err.value).split()


def test_id_token_not_required_by_default() -> None:
    """Test the ID token stays optional unless required, and is typed when it is."""
    assert classify_token_response(200, _body(OK), max_bytes=CAP) == TokenResponse(
        access_token="at"
    )
    body = OK | {"id_token": "id", "refresh_token": "rt", "expires_in": 5, "scope": "a"}
    required = require_id_token(
        classify_token_response(200, _body(body), max_bytes=CAP)
    )

    assert required == OidcTokenResponse(
        access_token="at", id_token="id", refresh_token="rt", expires_in=5, scope=("a",)
    )
    assert isinstance(required, TokenResponse)
    assert "id" not in repr(required).replace("OidcTokenResponse", "")


def test_provider_error_code_is_quoted() -> None:
    """Test the provider's error code appears quoted in the message."""
    with pytest.raises(OidcTokenError) as err:
        classify_token_response(
            400, _body({"error": "invalid_client\nforged log line"}), max_bytes=CAP
        )

    assert "'invalid_client\\nforged log line'" in str(err.value)
    assert "\n" not in str(err.value)
