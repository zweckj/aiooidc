"""PKCE, the authorization URL and client authentication."""

import base64
from typing import Any
from urllib.parse import parse_qsl, quote_plus, unquote_plus, urlsplit

import pytest

from aiooidc._core.authorization import (
    authorization_code_grant,
    build_authorization_url,
    compute_code_challenge,
)
from aiooidc._core.client_auth import (
    client_auth,
    require_client_auth_method,
    select_client_auth_method,
)
from aiooidc.rp import (
    ClientAuthMethod,
    OidcConfigurationError,
    OidcTokenError,
    generate_code_verifier,
)

# RFC 7636 appendix B.
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_rfc_7636_vector() -> None:
    """Test the code challenge of RFC 7636 appendix B."""
    assert compute_code_challenge(RFC_VERIFIER) == RFC_CHALLENGE


@pytest.mark.parametrize("length", [43, 64, 128])
def test_generate_code_verifier(length: int) -> None:
    """Test verifiers of every allowed length are URL safe and random."""
    verifier = generate_code_verifier(length)

    assert len(verifier) == length
    assert set(verifier) <= set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    )
    assert verifier != generate_code_verifier(length)
    compute_code_challenge(verifier)


def test_generate_code_verifier_default() -> None:
    """Test the default length is 128."""
    assert len(generate_code_verifier()) == 128


@pytest.mark.parametrize("length", [42, 129, 0, -1])
def test_generate_code_verifier_bounds(length: int) -> None:
    """Test a length outside 43 to 128 is a ValueError."""
    with pytest.raises(ValueError, match="43"):
        generate_code_verifier(length)


UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
# Every other ASCII character, and some beyond ASCII.
FORBIDDEN = [chr(code) for code in range(0x80) if chr(code) not in UNRESERVED] + [
    "\u00e9",
    "\u00a0",
    "\u2028",
    "\U0001f600",
]


def _grant(code_verifier: str) -> dict[str, str]:
    """Return the authorization code grant for a verifier."""
    return authorization_code_grant(
        code="c", redirect_uri="https://app.example.com/cb", code_verifier=code_verifier
    )


@pytest.mark.parametrize("check", [compute_code_challenge, _grant])
@pytest.mark.parametrize(
    "verifier", ["v" * 42, "v" * 129, "", "v" * 43 + "\n"], ids=repr
)
def test_code_verifier_bounds(check: Any, verifier: str) -> None:
    """Test a verifier outside 43 to 128 characters is a ValueError."""
    with pytest.raises(ValueError, match="43"):
        check(verifier)


@pytest.mark.parametrize("check", [compute_code_challenge, _grant])
@pytest.mark.parametrize("char", FORBIDDEN, ids=lambda char: f"U+{ord(char):04X}")
def test_code_verifier_characters(check: Any, char: str) -> None:
    """Test each character outside the unreserved set is a ValueError."""
    with pytest.raises(ValueError, match="43"):
        check("v" * 42 + char)
    with pytest.raises(ValueError, match="43"):
        check(char + "v" * 127)


@pytest.mark.parametrize("verifier", ["v" * 43, "v" * 128, (UNRESERVED * 2)[:128]])
def test_code_verifier_accepted(verifier: str) -> None:
    """Test the boundary lengths and every unreserved character pass."""
    assert compute_code_challenge(verifier)
    assert _grant(verifier)["code_verifier"] == verifier


def test_code_challenge_has_no_padding() -> None:
    """Test the challenge is base64url without padding."""
    challenge = compute_code_challenge("v" * 43)

    assert "=" not in challenge
    assert len(challenge) == 43


def test_build_authorization_url() -> None:
    """Test our parameters follow the endpoint's, same names replaced in place."""
    url = build_authorization_url(
        "https://idp.example.com/authorize?prompt=login&client_id=old&state=x",
        client_id="new",
        redirect_uri="https://app.example.com/cb?a=1&b=2",
        state="s t",
        extra={"scope": "openid email", "prompt": "consent"},
    )

    assert parse_qsl(urlsplit(url).query) == [
        ("prompt", "consent"),
        ("client_id", "new"),
        ("state", "s t"),
        ("response_type", "code"),
        ("redirect_uri", "https://app.example.com/cb?a=1&b=2"),
        ("scope", "openid email"),
    ]


BASIC = ClientAuthMethod.CLIENT_SECRET_BASIC
POST = ClientAuthMethod.CLIENT_SECRET_POST


@pytest.mark.parametrize(
    ("supported", "secret", "method"),
    [
        ((), "s", BASIC),
        ((), None, BASIC),
        (("client_secret_basic",), "s", BASIC),
        (("client_secret_post", "client_secret_basic"), "s", BASIC),
        (("client_secret_post",), "s", POST),
        (("client_secret_post",), None, POST),
        (("private_key_jwt",), None, POST),
        (("none",), None, POST),
    ],
)
def test_select_client_auth_method(
    supported: tuple[str, ...], secret: str | None, method: ClientAuthMethod
) -> None:
    """Test rules 1 and 2 of choosing the method."""
    assert select_client_auth_method(supported, secret) is method


@pytest.mark.parametrize("secret", ["s", ""])
def test_select_client_auth_method_refuses(secret: str) -> None:
    """Test rule 3: no method fits a client with a secret, empty included."""
    with pytest.raises(OidcTokenError, match="authentication method") as err:
        select_client_auth_method(("private_key_jwt",), secret)

    assert err.value.status is None


@pytest.mark.parametrize(
    ("client_id", "secret"),
    [
        ("client:id", "se:cret"),
        ("100%", "50%"),
        ("a+b", "c+d"),
        ("a b", "c d"),
        ("ünïcode", "ß€"),
        ("plain", "plain"),
    ],
)
def test_basic_auth_encoding(client_id: str, secret: str) -> None:
    """Test basic credentials are form encoded before base64 (RFC 6749 2.3.1)."""
    form, headers = client_auth({"a": "b"}, client_id, secret, BASIC)

    assert form == {"a": "b"}
    scheme, encoded = headers["Authorization"].split(" ")
    assert scheme == "Basic"
    user, password = base64.b64decode(encoded).decode().split(":")
    assert user == quote_plus(client_id, safe="")
    assert password == quote_plus(secret, safe="")
    assert (unquote_plus(user), unquote_plus(password)) == (client_id, secret)


@pytest.mark.parametrize(
    ("method", "secret", "form", "headers"),
    [
        (
            BASIC,
            "",
            {"a": "b"},
            {"Authorization": f"Basic {base64.b64encode(b'id:').decode()}"},
        ),
        (BASIC, None, {"a": "b", "client_id": "id"}, {}),
        (POST, "", {"a": "b", "client_id": "id"}, {}),
        (POST, None, {"a": "b", "client_id": "id"}, {}),
        (
            POST,
            "s",
            {"a": "b", "client_id": "id", "client_secret": "s"},
            {},
        ),
    ],
    ids=["basic-empty", "basic-none", "post-empty", "post-none", "post-secret"],
)
def test_client_auth(
    method: ClientAuthMethod,
    secret: str | None,
    form: dict[str, str],
    headers: dict[str, str],
) -> None:
    """Test an empty secret with basic and post, and no secret."""
    assert client_auth(
        {"a": "b"},
        "id",
        secret,
        require_client_auth_method(method),
    ) == (form, headers)


@pytest.mark.parametrize(
    "value", ["none", "private_key_jwt", "", None, 1, ["client_secret_basic"]]
)
def test_require_client_auth_method(value: object) -> None:
    """Test only the members, or their values, are accepted as a configured method."""
    with pytest.raises(OidcConfigurationError):
        require_client_auth_method(value)


@pytest.mark.parametrize(
    "value", [*ClientAuthMethod, *(method.value for method in ClientAuthMethod)]
)
def test_require_client_auth_method_returns_a_member(value: object) -> None:
    """Test a member or its value comes back as the member."""
    assert type(require_client_auth_method(value)) is ClientAuthMethod
