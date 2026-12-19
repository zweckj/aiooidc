"""The request shapes: GET a JSON document, POST a form, GET with a bearer token.

Every request refuses redirects, runs with its body read inside one timeout,
and reads at most one byte more than the cap. Timeouts and connection errors
become OidcTransientError here; the status and the body are classified by
``aiooidc._core``.
"""

import asyncio
from collections.abc import Callable, Mapping
import re
from typing import Any, Literal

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

_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")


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
    method: Literal["GET", "POST"],
    url: str,
    *,
    policy: Policy,
    what: str,
    reads_body: Callable[[int], bool],
    headers: Mapping[str, str] | None = None,
    data: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    """Send a request and return its status and capped body.

    The body is b"" when ``reads_body`` says the status is decided without it.
    A timeout or connection error becomes OidcTransientError naming ``what``.
    """
    try:
        async with asyncio.timeout(policy.http_timeout):
            # Per request, so a session made with raise_for_status=True still
            # lets the status reach the classification.
            if method == "GET":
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
                if not reads_body(status):
                    return status, b""
                # Taken once: a mock may build a new stream on every access.
                content = response.content
                return status, await _read_capped(content, policy.max_response_bytes)
    except (TimeoutError, ClientError) as err:
        if method == "POST":
            raise OidcTransientError(f"Could not reach the {what} endpoint") from err
        if isinstance(err, TimeoutError):
            raise OidcTransientError(f"Timeout fetching the {what}") from err
        raise OidcTransientError(f"Error fetching the {what}: {err}") from err


async def get_json(
    session: ClientSession, url: str, *, what: str, policy: Policy
) -> Any:
    """Fetch and decode a discovery document or key set."""
    status, body = await _send(
        session,
        "GET",
        url,
        policy=policy,
        what=what,
        reads_body=json_document_reads_body,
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
    """Post to a token endpoint and parse the token response."""
    status, body = await _send(
        session,
        "POST",
        url,
        policy=policy,
        what="token",
        reads_body=_always,
        # A 307 or 308 would replay the client secret, hence no redirects.
        headers={"Accept": "application/json", **headers},
        data=data,
    )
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

    The caller's own Authorization header, in any letter case, is replaced.
    """
    # The token comes from the provider; a control character in it would
    # inject a header, and aiohttp would raise a bare ValueError.
    if _CONTROL_CHARACTER.search(access_token):
        raise OidcError(
            f"The access token for the {endpoint} endpoint holds a control character"
        )
    request_headers = {
        name: value
        for name, value in (headers or {}).items()
        if name.lower() != "authorization"
    }
    request_headers["Authorization"] = f"Bearer {access_token}"
    status, body = await _send(
        session,
        "GET",
        url,
        policy=policy,
        what=endpoint,
        reads_body=bearer_reads_body,
        headers=request_headers,
    )
    return classify_bearer_response(
        status, body, endpoint=endpoint, max_bytes=policy.max_response_bytes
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
    status, _ = await _send(
        session,
        "POST",
        url,
        policy=policy,
        what="revocation",
        reads_body=_never,
        headers=headers,
        data=data,
    )
    return classify_revocation_status(status)
