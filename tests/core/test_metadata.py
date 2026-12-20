"""The discovery document rules, one case per row."""

from typing import Any

import pytest

from aiooidc._core.metadata import parse_provider_metadata
from aiooidc.rp import OidcDiscoveryError, ProviderMetadata
from tests.tokens import discovery_document

BASE = "https://idp.example.com"
MISSING = object()


def _parse(
    document: Any, *, expected_issuer: str | None = BASE, allow_http: bool = False
) -> ProviderMetadata:
    """Parse a document with the defaults of a relying party for BASE."""
    return parse_provider_metadata(
        document, expected_issuer=expected_issuer, allow_http=allow_http
    )


def _document(**overrides: Any) -> dict[str, Any]:
    """Return the default document, with MISSING members removed."""
    document = discovery_document(BASE, **overrides)
    return {name: value for name, value in document.items() if value is not MISSING}


def test_parsed() -> None:
    """Test a full document converts, and unknown members are dropped."""
    metadata = _parse(
        _document(
            revocation_endpoint=f"{BASE}/revoke",
            token_endpoint_auth_methods_supported=["client_secret_post"],
            revocation_endpoint_auth_methods_supported=["client_secret_basic"],
            scopes_supported=["openid", "email"],
            response_types_supported=["code"],
            code_challenge_methods_supported=["plain", "S256"],
            authorization_response_iss_parameter_supported=True,
            end_session_endpoint="http://not-checked.example.com",
        )
    )

    assert metadata == ProviderMetadata(
        issuer=BASE,
        authorization_endpoint=f"{BASE}/authorize",
        token_endpoint=f"{BASE}/token",
        jwks_uri=f"{BASE}/jwks",
        userinfo_endpoint=f"{BASE}/userinfo",
        revocation_endpoint=f"{BASE}/revoke",
        id_token_signing_alg_values_supported=("RS256",),
        token_endpoint_auth_methods_supported=("client_secret_post",),
        revocation_endpoint_auth_methods_supported=("client_secret_basic",),
        code_challenge_methods_supported=("plain", "S256"),
        authorization_response_iss_parameter_supported=True,
        scopes_supported=("openid", "email"),
        response_types_supported=("code",),
    )


def test_minimal() -> None:
    """Test absent optional members take their defaults."""
    metadata = _parse(
        {
            "issuer": BASE,
            "authorization_endpoint": f"{BASE}/a",
            "token_endpoint": f"{BASE}/t",
            "jwks_uri": f"{BASE}/j",
        }
    )

    assert metadata.userinfo_endpoint is None
    assert metadata.revocation_endpoint is None
    assert metadata.id_token_signing_alg_values_supported == ()
    assert metadata.token_endpoint_auth_methods_supported == ()
    assert metadata.revocation_endpoint_auth_methods_supported == ()
    assert metadata.code_challenge_methods_supported == ()
    assert metadata.authorization_response_iss_parameter_supported is False


@pytest.mark.parametrize("value", [None, "openid", ["openid", 1], {"a": "b"}])
@pytest.mark.parametrize("name", ["scopes_supported", "response_types_supported"])
def test_informational_members_never_fail_discovery(name: str, value: Any) -> None:
    """Test an unreadable informational member is read as an empty tuple."""
    assert getattr(_parse(_document(**{name: value})), name) == ()


@pytest.mark.parametrize("document", [[], "x", None, 1, True])
def test_document_must_be_an_object(document: Any) -> None:
    """Test a document that is not a JSON object is refused."""
    with pytest.raises(OidcDiscoveryError):
        _parse(document)


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"issuer": MISSING}, "issuer"),
        ({"issuer": None}, "issuer"),
        ({"issuer": 1}, "issuer"),
        ({"issuer": [BASE]}, "issuer"),
        *(
            (override, name)
            for name in ("authorization_endpoint", "token_endpoint", "jwks_uri")
            for override in (
                {name: MISSING},
                {name: None},
                {name: 1},
                {name: ""},
                {name: "http://idp.example.com/x"},
                {name: "https://idp.example.com/x#f"},
                {name: "https://u:p@idp.example.com/x"},
                {name: "https://:p@idp.example.com/x"},
            )
        ),
        *(
            (override, name)
            for name in ("userinfo_endpoint", "revocation_endpoint")
            for override in (
                {name: ""},
                {name: 1},
                {name: False},
                {name: "http://idp.example.com/x"},
                {name: "https://idp.example.com/x#f"},
            )
        ),
        *(
            (override, name)
            for name in (
                "id_token_signing_alg_values_supported",
                "token_endpoint_auth_methods_supported",
                "revocation_endpoint_auth_methods_supported",
                "code_challenge_methods_supported",
            )
            for override in (
                {name: None},
                {name: "S256"},
                {name: ["S256", 1]},
                {name: [None]},
                {name: {"a": "b"}},
            )
        ),
        *(
            ({"authorization_response_iss_parameter_supported": value}, "iss_parameter")
            for value in (None, 1, 0, "true")
        ),
    ],
)
def test_field_rules(overrides: dict[str, Any], field: str) -> None:
    """Test each field rule, naming the field in the message."""
    with pytest.raises(OidcDiscoveryError, match=field):
        _parse(_document(**overrides))


@pytest.mark.parametrize(
    "issuer", ["", "http://idp.example.com", "accounts.example.com"]
)
def test_document_issuer_is_only_compared(issuer: str) -> None:
    """Test the document's issuer is not held to the URL rule."""
    assert _parse(_document(issuer=issuer), expected_issuer=None).issuer == issuer


@pytest.mark.parametrize("name", ["userinfo_endpoint", "revocation_endpoint"])
def test_optional_endpoint_null_is_absent(name: str) -> None:
    """Test null for an optional endpoint means absent."""
    assert getattr(_parse(_document(**{name: None})), name) is None


@pytest.mark.parametrize(
    "name",
    [
        "id_token_signing_alg_values_supported",
        "token_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_methods_supported",
    ],
)
def test_empty_arrays_pass(name: str) -> None:
    """Test an empty list is accepted."""
    assert getattr(_parse(_document(**{name: []})), name) == ()


@pytest.mark.parametrize(
    "issuer", [f"{BASE}/", "https://IDP.example.com", "https://evil.example.com"]
)
def test_issuer_must_match_exactly(issuer: str) -> None:
    """Test the issuer check is exact, trailing slash included."""
    with pytest.raises(OidcDiscoveryError, match="does not match"):
        _parse(_document(issuer=issuer))


def test_discover_skips_the_issuer_check() -> None:
    """Test there is no issuer check without an expected issuer."""
    assert _parse(_document(issuer="other"), expected_issuer=None).issuer == "other"


def test_issuer_check_comes_before_pkce() -> None:
    """Test the issuer is checked before the PKCE methods."""
    with pytest.raises(OidcDiscoveryError, match="does not match"):
        _parse(_document(issuer="other", code_challenge_methods_supported=["plain"]))


@pytest.mark.parametrize(
    ("methods", "accepted"),
    [([], True), (["S256"], True), (["plain", "S256"], True), (["plain"], False)],
)
def test_pkce_methods(methods: list[str], *, accepted: bool) -> None:
    """Test a non-empty list without S256 is refused."""
    document = _document(code_challenge_methods_supported=methods)
    if accepted:
        _parse(document)
        return
    with pytest.raises(OidcDiscoveryError, match="S256"):
        _parse(document)


def test_offered_pkce_methods_are_quoted() -> None:
    """Test the provider's PKCE methods appear quoted in the message."""
    with pytest.raises(OidcDiscoveryError) as err:
        _parse(_document(code_challenge_methods_supported=["plain", "a\nb"]))

    assert "'plain', 'a\\nb'" in str(err.value)


def test_http_endpoints_with_insecure_transport() -> None:
    """Test http endpoints pass with insecure transport, an https issuer included."""
    document = _document(
        token_endpoint="http://idp.example.com/token",
        jwks_uri="http://idp.example.com/jwks",
    )

    assert _parse(document, allow_http=True).token_endpoint == (
        "http://idp.example.com/token"
    )
