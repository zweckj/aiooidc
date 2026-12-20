"""Classifying JSON document, bearer and revocation responses."""

import pytest

from aiooidc._core.responses import (
    bearer_reads_body,
    classify_bearer_response,
    classify_json_document,
    classify_revocation_status,
    json_document_reads_body,
)
from aiooidc.rp import (
    OidcAccessTokenRejectedError,
    OidcDiscoveryError,
    OidcError,
    OidcRevocationError,
    OidcTransientError,
)

CAP = 1024
BIG = b"x" * (CAP + 1)

JSON_DOCUMENT_ROWS = [
    # Rows 1 and 2, timeouts and connection errors, are I/O (tests/rp).
    pytest.param(301, b"{}", OidcDiscoveryError, id="3-redirect"),
    pytest.param(399, b"{}", OidcDiscoveryError, id="3-redirect-399"),
    pytest.param(429, b"{}", OidcTransientError, id="4-rate-limited"),
    pytest.param(500, b"{}", OidcTransientError, id="4-server-error"),
    pytest.param(599, BIG, OidcTransientError, id="4-before-6"),
    pytest.param(400, b"{}", OidcDiscoveryError, id="5-400"),
    pytest.param(404, BIG, OidcDiscoveryError, id="5-before-6"),
    pytest.param(428, b"{}", OidcDiscoveryError, id="5-428"),
    pytest.param(204, b"", OidcDiscoveryError, id="5-204"),
    pytest.param(200, BIG, OidcDiscoveryError, id="6-oversized"),
    pytest.param(200, b"<html>", OidcDiscoveryError, id="7-not-json"),
    pytest.param(200, b"NaN", OidcDiscoveryError, id="7-nan"),
]


@pytest.mark.parametrize(("status", "body", "error"), JSON_DOCUMENT_ROWS)
def test_json_document_rows(status: int, body: bytes, error: type[OidcError]) -> None:
    """Test each failure of a JSON document raises exactly its class."""
    with pytest.raises(error) as err:
        classify_json_document(status, body, what="key set", max_bytes=CAP)

    assert type(err.value) is error
    assert "key set" in str(err.value)


@pytest.mark.parametrize(
    ("body", "value"),
    [(b"{}", {}), (b"[1]", [1]), (b'"' + b"a" * (CAP - 2) + b'"', "a" * (CAP - 2))],
    ids=["object", "list", "exactly-the-cap"],
)
def test_json_document_decodes(body: bytes, value: object) -> None:
    """Test a 2xx body is decoded; its shape is checked by the caller."""
    assert classify_json_document(200, body, what="x", max_bytes=CAP) == value


@pytest.mark.parametrize(
    ("status", "reads"),
    [(200, True), (204, False), (299, False), (300, False), (404, False), (500, False)],
)
def test_json_document_reads_body(status: int, *, reads: bool) -> None:
    """Test the body is read only for a 200."""
    assert json_document_reads_body(status) is reads


BEARER_ROWS = [
    pytest.param(302, b"{}", OidcError, id="2-redirect"),
    pytest.param(301, BIG, OidcError, id="2-before-6"),
    pytest.param(401, b"{}", OidcAccessTokenRejectedError, id="3-401"),
    pytest.param(403, BIG, OidcAccessTokenRejectedError, id="3-403-before-6"),
    pytest.param(429, b"{}", OidcTransientError, id="4-429"),
    pytest.param(500, BIG, OidcTransientError, id="4-500-before-6"),
    pytest.param(404, b"{}", OidcError, id="5-404"),
    pytest.param(400, b"nope", OidcError, id="5-before-7"),
    pytest.param(204, b"", OidcError, id="5-204"),
    pytest.param(201, b"{}", OidcError, id="5-201"),
    pytest.param(200, BIG, OidcError, id="6-oversized"),
    pytest.param(200, b"nope", OidcError, id="7-not-json"),
]


def _bearer(status: int, body: bytes, *, endpoint: str = "userinfo") -> object:
    """Classify a bearer response of media type JSON."""
    return classify_bearer_response(
        status,
        body,
        content_type="application/json",
        endpoint=endpoint,
        max_bytes=CAP,
    )


@pytest.mark.parametrize(("status", "body", "error"), BEARER_ROWS)
def test_bearer_rows(status: int, body: bytes, error: type[OidcError]) -> None:
    """Test each failure of a bearer request raises exactly its class."""
    with pytest.raises(error) as err:
        _bearer(status, body)

    assert type(err.value) is error


@pytest.mark.parametrize("body", [b"{}", b"[]", b'"x"', b"null", b"1"])
def test_bearer_row_8(body: bytes) -> None:
    """Test the decoded value of any JSON type is returned."""
    _bearer(200, body)


def test_signed_userinfo_is_refused_by_name() -> None:
    """Test a signed JWT response says so, rather than not being JSON."""
    with pytest.raises(OidcError, match="signed JWT, which is not supported") as err:
        classify_bearer_response(
            200,
            b"eyJ.eyJ.sig",
            content_type="application/jwt",
            endpoint="userinfo",
            max_bytes=CAP,
        )

    assert type(err.value) is OidcError


@pytest.mark.parametrize(
    ("status", "reads"),
    [(200, True), (301, False), (399, False), (401, True), (503, True)],
)
def test_bearer_reads_body(status: int, *, reads: bool) -> None:
    """Test the body is read for every status but a redirect."""
    assert bearer_reads_body(status) is reads


def test_bearer_label() -> None:
    """Test the endpoint label names the endpoint in messages."""
    with pytest.raises(
        OidcError, match=r"^Profile endpoint returned status 404, not 200$"
    ):
        _bearer(404, b"", endpoint="profile")
    with pytest.raises(OidcError, match="The profile endpoint URL redirects"):
        _bearer(302, b"", endpoint="profile")


def test_revocation_accepted() -> None:
    """Test a 200 is a revocation the endpoint accepted."""
    assert classify_revocation_status(200) is True


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (429, OidcTransientError),
        (500, OidcTransientError),
        (503, OidcTransientError),
        (301, OidcRevocationError),
        (307, OidcRevocationError),
        (400, OidcRevocationError),
        (401, OidcRevocationError),
        (404, OidcRevocationError),
        (100, OidcRevocationError),
        (201, OidcRevocationError),
        (204, OidcRevocationError),
    ],
)
def test_revocation_refused(status: int, error: type[OidcError]) -> None:
    """Test the other revocation statuses."""
    with pytest.raises(error) as err:
        classify_revocation_status(status)

    assert type(err.value) is error
    if isinstance(err.value, OidcRevocationError):
        assert err.value.status == status
