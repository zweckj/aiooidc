"""Classify the response to a JSON document, bearer or revocation request.

Each request shape decides some statuses before the body is read; the I/O layer
asks ``*_reads_body`` and passes ``b""`` for a body it did not read. Timeouts and
connection errors are handled by the I/O layer, not here.
"""

from http import HTTPStatus
from typing import Any

from aiooidc._core.decoding import decode_json
from aiooidc._core.errors import (
    OidcAccessTokenRejectedError,
    OidcDiscoveryError,
    OidcError,
    OidcRevocationError,
    OidcTransientError,
)


def is_redirect(status: int) -> bool:
    """Return if a status is a redirect, which is never followed."""
    return 300 <= status < 400


def is_transient(status: int) -> bool:
    """Return if a status asks to retry later."""
    return status == HTTPStatus.TOO_MANY_REQUESTS or status >= 500


def json_document_reads_body(status: int) -> bool:
    """Return if the body of a discovery document or key set response is read."""
    return status == HTTPStatus.OK


def classify_json_document(
    status: int, body: bytes, *, what: str, max_bytes: int
) -> Any:
    """Return the decoded discovery document or key set of a response."""
    if is_redirect(status):
        raise OidcDiscoveryError(f"The {what} URL redirects elsewhere")
    if is_transient(status):
        raise OidcTransientError(f"Got status {status} fetching the {what}")
    # OpenID Connect Discovery section 4.2: a successful response is a 200.
    if status != HTTPStatus.OK:
        raise OidcDiscoveryError(f"Got status {status} fetching the {what}")
    if len(body) > max_bytes:
        raise OidcDiscoveryError(f"The {what} is larger than {max_bytes} bytes")
    try:
        return decode_json(body)
    except ValueError as err:
        raise OidcDiscoveryError(f"The {what} is not valid JSON") from err


def bearer_reads_body(status: int) -> bool:
    """Return if the body of a bearer request's response is read."""
    return not is_redirect(status)


def classify_bearer_response(
    status: int, body: bytes, *, content_type: str, endpoint: str, max_bytes: int
) -> Any:
    """Return the decoded body of a bearer request's response.

    A signed response (application/jwt, as userinfo may send) is refused by
    name: its signature cannot be checked here.
    """
    label = endpoint.capitalize()
    if is_redirect(status):
        raise OidcError(f"The {endpoint} endpoint URL redirects elsewhere")
    if status in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN):
        raise OidcAccessTokenRejectedError(
            f"The identity provider rejected the token ({status})", status=status
        )
    if is_transient(status):
        raise OidcTransientError(f"{label} endpoint returned status {status}")
    if status != HTTPStatus.OK:
        raise OidcError(f"{label} endpoint returned status {status}, not 200")
    if len(body) > max_bytes:
        raise OidcError(f"{label} endpoint returned more than {max_bytes} bytes")
    if content_type == "application/jwt":
        raise OidcError(
            f"{label} endpoint returned a signed JWT, which is not supported:"
            " register the client for a plain JSON response"
        )
    try:
        return decode_json(body)
    except ValueError as err:
        raise OidcError(f"{label} endpoint returned invalid JSON") from err


def classify_revocation_status(status: int) -> bool:
    """Return True for a revocation the endpoint accepted.

    The body of a revocation response is never read. RFC 7009 section 2.2
    answers a revocation with a 200.
    """
    if status == HTTPStatus.OK:
        return True
    if is_transient(status):
        raise OidcTransientError(f"Revocation endpoint returned status {status}")
    if is_redirect(status):
        raise OidcRevocationError(
            "The revocation endpoint URL redirects elsewhere", status=status
        )
    raise OidcRevocationError(
        f"Revocation endpoint returned status {status}", status=status
    )
