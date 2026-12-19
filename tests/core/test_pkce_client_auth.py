"""PKCE, the authorization URL and client authentication."""

import base64
from urllib.parse import parse_qsl, quote_plus, unquote_plus, urlsplit

import pytest

from aiooidc._core.client_auth import (
    client_auth,
    require_client_auth_method,
    select_client_auth_method,
)
from aiooidc._core.pkce import build_authorization_url, compute_code_challenge
from aiooidc.rp import OidcConfigurationError, OidcTokenError, generate_code_verifier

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


@pytest.mark.parametrize("verifier", ["v" * 42, "v" * 129, ""])
def test_code_challenge_bounds(verifier: str) -> None:
    """Test a verifier outside 43 to 128 characters is a ValueError."""
    with pytest.raises(ValueError, match="43"):
        compute_code_challenge(verifier)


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


@pytest.mark.parametrize(
    ("supported", "secret", "method"),
    [
        ((), "s", "client_secret_basic"),
        ((), None, "client_secret_basic"),
        (("client_secret_basic",), "s", "client_secret_basic"),
        (("client_secret_post", "client_secret_basic"), "s", "client_secret_basic"),
        (("client_secret_post",), "s", "client_secret_post"),
        (("client_secret_post",), None, "client_secret_post"),
        (("private_key_jwt",), None, "client_secret_post"),
        (("none",), None, "client_secret_post"),
    ],
)
def test_select_client_auth_method(
    supported: tuple[str, ...], secret: str | None, method: str
) -> None:
    """Test rules 1 and 2 of choosing the method."""
    assert select_client_auth_method(supported, secret) == method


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
    form, headers = client_auth({"a": "b"}, client_id, secret, "client_secret_basic")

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
            "client_secret_basic",
            "",
            {"a": "b"},
            {"Authorization": f"Basic {base64.b64encode(b'id:').decode()}"},
        ),
        ("client_secret_basic", None, {"a": "b", "client_id": "id"}, {}),
        ("client_secret_post", "", {"a": "b", "client_id": "id"}, {}),
        ("client_secret_post", None, {"a": "b", "client_id": "id"}, {}),
        (
            "client_secret_post",
            "s",
            {"a": "b", "client_id": "id", "client_secret": "s"},
            {},
        ),
    ],
    ids=["basic-empty", "basic-none", "post-empty", "post-none", "post-secret"],
)
def test_client_auth(
    method: str,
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


@pytest.mark.parametrize("value", ["none", "private_key_jwt", "", None, 1])
def test_require_client_auth_method(value: object) -> None:
    """Test only the two literals are accepted as a configured method."""
    with pytest.raises(OidcConfigurationError):
        require_client_auth_method(value)
