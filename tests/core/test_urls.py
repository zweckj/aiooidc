"""The endpoint URL rule."""

import pytest

from aiooidc._core.urls import is_endpoint_url, require_issuer, require_url
from aiooidc.rp import OidcConfigurationError


@pytest.mark.parametrize(
    "value",
    [
        "https://idp.example.com",
        "https://idp.example.com/a/b",
        # Unusual but unambiguous, so accepted as written.
        "HTTPS://Idp.example.com/a",
        "https://idp.example.com/t?x=1&y=2",
        "https://idp.example.com/t#",
        "https://127.0.0.1:8443/x",
        "https://[::1]/x",
        "https://idp.example.com:443/",
    ],
)
def test_accepted(value: str) -> None:
    """Test URLs that pass the rule."""
    assert is_endpoint_url(value, allow_http=False)
    assert is_endpoint_url(value, allow_http=True)


@pytest.mark.parametrize(
    "value",
    [
        "http://idp.example.com/a",
        "ftp://idp.example.com/a",
        "idp.example.com",
        "/relative",
        "",
        "https://",
        "https:///path",
        "https://user@idp.example.com/a",
        "https://user:password@idp.example.com/a",
        "https://user:@idp.example.com/a",
        # A password without a user.
        "https://:password@idp.example.com/a",
        "https://idp.example.com/a#fragment",
        "https://idp.example.com:99999/a",
        "https://idp.example.com:port/a",
        "https://[::1/a",
        "https://xn--a.com/",
    ],
)
def test_refused(value: str) -> None:
    """Test URLs that fail the rule."""
    assert not is_endpoint_url(value, allow_http=False)


@pytest.mark.parametrize(
    ("value", "accepted"),
    [
        ("http://idp.example.com/a", True),
        ("HTTP://idp.example.com/a", True),
        ("http://user:pw@idp.example.com/a", False),
        ("http://:pw@idp.example.com/a", False),
        ("http://idp.example.com/a#x", False),
        ("http://", False),
        ("ftp://idp.example.com/a", False),
        ("ws://idp.example.com/a", False),
    ],
)
def test_insecure_transport_only_widens_the_scheme(
    value: str, *, accepted: bool
) -> None:
    """Test allow_http only adds the http scheme."""
    assert is_endpoint_url(value, allow_http=True) is accepted


@pytest.mark.parametrize("value", [None, 1, b"https://idp.example.com", ["x"]])
def test_non_strings_are_refused(value: object) -> None:
    """Test a value that is not a string fails the rule."""
    assert not is_endpoint_url(value, allow_http=True)


def test_require_url_names_the_argument() -> None:
    """Test a failing argument raises OidcConfigurationError naming it."""
    assert require_url("https://a.example.com", "issuer", allow_http=False) == (
        "https://a.example.com"
    )
    with pytest.raises(OidcConfigurationError, match=r"^token_endpoint must be"):
        require_url("http://a.example.com", "token_endpoint", allow_http=False)


def test_url_is_not_rewritten() -> None:
    """Test the value is returned exactly as given."""
    value = "HTTPS://Idp.example.com/a/../b?q=%41"
    assert require_url(value, "issuer", allow_http=False) is value


@pytest.mark.parametrize(
    "value",
    ["https://idp.example.com?x=1", "https://idp.example.com/a?x", "https://a.b/?%41"],
)
def test_issuer_with_a_query_is_refused(value: str) -> None:
    """Test an issuer may not have a query (OpenID Connect Discovery 3)."""
    with pytest.raises(OidcConfigurationError, match="issuer must not have a query"):
        require_issuer(value, allow_http=False)


@pytest.mark.parametrize(
    "value", ["https://idp.example.com", "https://idp.example.com/a", "https://a.b/?"]
)
def test_issuer_without_a_query_is_accepted(value: str) -> None:
    """Test an issuer without a query, or with an empty one, passes as written."""
    assert require_issuer(value, allow_http=False) is value


def test_issuer_is_held_to_the_url_rule() -> None:
    """Test the issuer check also applies the URL rule."""
    with pytest.raises(OidcConfigurationError, match=r"^issuer must be"):
        require_issuer("http://idp.example.com", allow_http=False)
