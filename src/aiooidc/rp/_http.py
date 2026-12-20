"""The request shapes: GET a JSON document, POST a form, GET with a bearer token.

Every request refuses redirects, runs with its body read inside one timeout,
and reads at most one byte more than the cap. Timeouts and connection errors
become OidcTransientError here; the status and the body are classified by
``aiooidc._core``.
"""

import asyncio
from collections.abc import Callable, Mapping
from http import HTTPMethod
import re
from typing import Any, NamedTuple

from aiohttp import ClientError, ClientSession, StreamReader

from aiooidc._core.errors import OidcError, OidcTransientError
from aiooidc._core.policy import Policy
from aiooidc._core.responses import (
    bearer_reads_body,
    classify_bearer_response,
    classify_json_document,
    classify_revocation_status,
    json_document_reads_body,
)
from aiooidc._core.tokens import TokenResponse, classify_token_response

# RFC 6749 appendix A.12: an access token is one or more of %x20-7E, and
# RFC 6750 section 2.1 leaves the space out of a bearer credential.
_BEARER_TOKEN = re.compile(r"[\x21-\x7e]+")


class _Response(NamedTuple):
    """The parts of a response that are classified."""

    status: int
    # The media type, lower case and without parameters.
    content_type: str
    # b"" when the body was not read.
    body: bytes


def _never(_status: int) -> bool:
    """Return False: the body of the response is not read."""
    return False


def _always(_status: int) -> bool:
    """Return True: the body of the response is always read."""
    return True


async def _read_capped(content: StreamReader, max_bytes: int) -> bytes:
    """Read a body to its end, or until it is larger than the cap.

    StreamReader.read returns as soon as some data is buffered, so a body that
    arrives in pieces needs the loop. At most max_bytes + 1 bytes are returned,
    which keeps the "larger than the cap" check exact.
    """
    chunks: list[bytes] = []
    size = 0
    while size <= max_bytes:
        chunk = await content.read(max_bytes + 1 - size)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


async def _send(
    session: ClientSession,
    method: HTTPMethod,
    url: str,
    *,
    policy: Policy,
    what: str,
    reads_body: Callable[[int], bool],
    headers: Mapping[str, str] | None = None,
    data: dict[str, str] | None = None,
) -> _Response:
    """Send a request and return its status, media type and capped body.

    The body is b"" when ``reads_body`` says the status is decided without it.
    A timeout or connection error becomes OidcTransientError naming ``what``.
    """
    try:
        async with asyncio.timeout(policy.http_timeout):
            # Per request, so a session made with raise_for_status=True still
            # lets the status reach the classification.
            if method == HTTPMethod.GET:
                request = session.get(
                    url, headers=headers, allow_redirects=False, raise_for_status=False
                )
            else:
                request = session.post(
                    url,
                    data=data,
                    headers=headers,
                    allow_redirects=False,
                    raise_for_status=False,
                )
            async with request as response:
                status = response.status
                # Read from the header, not response.content_type, which a
                # stand-in response may not offer.
                content_type = (
                    response.headers.get("Content-Type", "")
                    .partition(";")[0]
                    .strip()
                    .lower()
                )
                if not reads_body(status):
                    return _Response(status, content_type, b"")
                # Taken once: a mock may build a new stream on every access.
                content = response.content
                return _Response(
                    status,
                    content_type,
                    await _read_capped(content, policy.max_response_bytes),
                )
    except TimeoutError as err:
        raise OidcTransientError(
            f"Could not reach the {what} endpoint"
            if method == HTTPMethod.POST
            else f"Timeout fetching the {what}"
        ) from err
    except ClientError as err:
        raise OidcTransientError(
            f"Could not reach the {what} endpoint"
            if method == HTTPMethod.POST
            else f"Error fetching the {what}: {str(err)!r}"
        ) from err


async def get_json(
    session: ClientSession,
    url: str,
    *,
    what: str,
    policy: Policy,
    accept: str = "application/json",
) -> Any:
    """Fetch and decode a discovery document or key set."""
    response = await _send(
        session,
        HTTPMethod.GET,
        url,
        policy=policy,
        what=what,
        reads_body=json_document_reads_body,
        headers={"Accept": accept},
    )
    return classify_json_document(
        response.status,
        response.body,
        what=what,
        max_bytes=policy.max_response_bytes,
    )


async def post_token_request(
    session: ClientSession,
    url: str,
    data: dict[str, str],
    *,
    headers: Mapping[str, str],
    policy: Policy,
    require_id_token: bool = False,
) -> TokenResponse:
    """Post to a token endpoint and parse the token response."""
    response = await _send(
        session,
        HTTPMethod.POST,
        url,
        policy=policy,
        what="token",
        reads_body=_always,
        # A 307 or 308 would replay the client secret, hence no redirects.
        headers={"Accept": "application/json", **headers},
        data=data,
    )
    return classify_token_response(
        response.status,
        response.body,
        max_bytes=policy.max_response_bytes,
        require_id_token=require_id_token,
    )


async def bearer_get(
    session: ClientSession,
    url: str,
    access_token: str,
    *,
    headers: Mapping[str, str] | None,
    endpoint: str,
    policy: Policy,
) -> Any:
    """Fetch a JSON document with a bearer token.

    The caller's own Authorization header, in any letter case, is replaced;
    without an Accept header of the caller's, JSON is asked for.
    """
    # The token comes from the provider; a control character in it would
    # inject a header, and aiohttp would raise a bare ValueError. fullmatch,
    # since "$" would also match before a trailing newline.
    if not _BEARER_TOKEN.fullmatch(access_token):
        raise OidcError(
            f"The access token for the {endpoint} endpoint is empty or holds a"
            " character other than %x21-7E"
        )
    request_headers = {
        name: value
        for name, value in (headers or {}).items()
        if name.lower() != "authorization"
    }
    if not any(name.lower() == "accept" for name in request_headers):
        request_headers["Accept"] = "application/json"
    request_headers["Authorization"] = f"Bearer {access_token}"
    response = await _send(
        session,
        HTTPMethod.GET,
        url,
        policy=policy,
        what=endpoint,
        reads_body=bearer_reads_body,
        headers=request_headers,
    )
    return classify_bearer_response(
        response.status,
        response.body,
        content_type=response.content_type,
        endpoint=endpoint,
        max_bytes=policy.max_response_bytes,
    )


async def post_revocation(
    session: ClientSession,
    url: str,
    data: dict[str, str],
    *,
    headers: Mapping[str, str],
    policy: Policy,
) -> bool:
    """Ask a revocation endpoint to revoke a token; the body is not read."""
    response = await _send(
        session,
        HTTPMethod.POST,
        url,
        policy=policy,
        what="revocation",
        reads_body=_never,
        headers=headers,
        data=data,
    )
    return classify_revocation_status(response.status)
