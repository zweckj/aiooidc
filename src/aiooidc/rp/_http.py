"""The request shapes: GET a JSON document, POST a form, GET with a bearer token.

Every request refuses redirects, runs with its body read inside one timeout,
and reads at most one byte more than the cap. Each request decides itself
which statuses have their body read. Timeouts and connection errors become
OidcTransientError here; the status and the body are classified by
``aiooidc._core``.
"""

import asyncio
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from http import HTTPMethod, HTTPStatus
import logging
import re
from typing import Any

from aiohttp import ClientError, ClientResponse, ClientSession

from aiooidc._core.errors import OidcError, OidcTransientError
from aiooidc._core.policy import Policy
from aiooidc._core.responses import (
    classify_bearer_response,
    classify_json_document,
    classify_revocation_status,
    is_redirect,
)
from aiooidc._core.tokens import TokenResponse, classify_token_response

# RFC 6749 appendix A.12: an access token is one or more of %x20-7E, and
# RFC 6750 section 2.1 leaves the space out of a bearer credential.
_BEARER_TOKEN = re.compile(r"[\x21-\x7e]+")

_LOGGER = logging.getLogger(__name__)


async def _read(response: ClientResponse, max_bytes: int) -> bytes:
    """Read a body to its end, or until it is larger than the cap.

    StreamReader.read returns as soon as some data is buffered, so a body that
    arrives in pieces needs the loop. At most max_bytes + 1 bytes are returned,
    which keeps the "larger than the cap" check exact.
    """
    # Bound once: a mocked response may build a new stream on every access.
    content = response.content
    chunks: list[bytes] = []
    size = 0
    while size <= max_bytes:
        chunk = await content.read(max_bytes + 1 - size)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


@asynccontextmanager
async def _request(
    session: ClientSession,
    method: HTTPMethod,
    url: str,
    *,
    policy: Policy,
    what: str,
    headers: Mapping[str, str] | None = None,
    data: dict[str, str] | None = None,
) -> AsyncGenerator[ClientResponse]:
    """Send a request and yield its response, for the caller to read.

    The response and the reading of its body share one timeout. A timeout or
    connection error, also while the body is read, becomes OidcTransientError
    naming ``what``.
    """
    try:
        async with asyncio.timeout(policy.http_timeout):
            # raise_for_status per request, so a session made with it set
            # still lets the status reach the classification.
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
                _LOGGER.debug("%s %s: %d", method, url, response.status)
                yield response
    except TimeoutError as err:
        _LOGGER.debug("%s %s: timeout", method, url)
        raise OidcTransientError(
            f"Could not reach the {what} endpoint"
            if method == HTTPMethod.POST
            else f"Timeout fetching the {what}"
        ) from err
    except ClientError as err:
        # The class only: the text of a POST error is kept out of its message.
        _LOGGER.debug("%s %s: %s", method, url, type(err).__name__)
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
    """Fetch and decode a discovery document or key set.

    Only a 200 has its body read: any other status is refused without it.
    """
    async with _request(
        session,
        HTTPMethod.GET,
        url,
        policy=policy,
        what=what,
        headers={"Accept": accept},
    ) as response:
        status = response.status
        body = (
            await _read(response, policy.max_response_bytes)
            if status == HTTPStatus.OK
            else b""
        )
    return classify_json_document(
        status, body, what=what, max_bytes=policy.max_response_bytes
    )


async def post_token_request(
    session: ClientSession,
    url: str,
    data: dict[str, str],
    *,
    headers: Mapping[str, str],
    policy: Policy,
) -> TokenResponse:
    """Post to a token endpoint and parse the token response.

    The body is always read: an error response carries its OAuth error code.
    """
    async with _request(
        session,
        HTTPMethod.POST,
        url,
        policy=policy,
        what="token",
        # A 307 or 308 would replay the client secret, hence no redirects.
        headers={"Accept": "application/json", **headers},
        data=data,
    ) as response:
        status = response.status
        body = await _read(response, policy.max_response_bytes)
    return classify_token_response(status, body, max_bytes=policy.max_response_bytes)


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
    without an Accept header of the caller's, JSON is asked for. The body is
    read for every status but a redirect.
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
    async with _request(
        session,
        HTTPMethod.GET,
        url,
        policy=policy,
        what=endpoint,
        headers=request_headers,
    ) as response:
        status = response.status
        # From the header: response.content_type is not part of the mock
        # contract (docs/protocol-behavior.md).
        content_type = (
            response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
        )
        body = (
            b""
            if is_redirect(status)
            else await _read(response, policy.max_response_bytes)
        )
    return classify_bearer_response(
        status,
        body,
        content_type=content_type,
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
    async with _request(
        session,
        HTTPMethod.POST,
        url,
        policy=policy,
        what="revocation",
        headers=headers,
        data=data,
    ) as response:
        status = response.status
    return classify_revocation_status(status)
