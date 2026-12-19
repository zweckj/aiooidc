"""A fake OpenID provider: a real aiohttp application on 127.0.0.1.

Tests choose each response (status, body, headers, a delay, a body sent in
pieces, a stalled body, a dropped connection) and read back what was requested.
Not shipped and not public.
"""

import asyncio
from collections.abc import Mapping
import contextlib
from dataclasses import dataclass, field
import json
import ssl
from typing import Any

from aiohttp import web

from tests.tokens import discovery_document, jwk

DISCOVERY_PATH = "/.well-known/openid-configuration"


@dataclass(frozen=True, kw_only=True)
class Reply:
    """How the provider answers one request."""

    status: int = 200
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)
    # Seconds to wait before the status line is sent.
    delay: float = 0.0
    # The body is written in this many pieces, piece_delay seconds apart.
    pieces: int = 1
    piece_delay: float = 0.0
    # Send the status line and part of the body, then never finish.
    stall_body: bool = False
    # Send the status line and part of the body, then close the connection.
    cut_body: bool = False
    # Close the connection without answering.
    drop: bool = False


def json_reply(value: Any, *, status: int = 200, **kwargs: Any) -> Reply:
    """Return a reply with a JSON body."""
    return Reply(
        status=status,
        body=json.dumps(value).encode(),
        headers={"Content-Type": "application/json"},
        **kwargs,
    )


@dataclass(frozen=True, kw_only=True)
class Recorded:
    """A request the provider received."""

    method: str
    path: str
    query: Mapping[str, str]
    headers: Mapping[str, str]
    form: Mapping[str, str]


class FakeProvider:
    """Serve discovery, the key set, the token endpoint, userinfo and revocation."""

    def __init__(self) -> None:
        """Initialize the provider; start() binds it to a port."""
        self.base_url = ""
        self.replies: dict[tuple[str, str], Reply] = {}
        self.requests: list[Recorded] = []
        self._closing = asyncio.Event()
        self._runner: web.AppRunner | None = None

    @property
    def issuer(self) -> str:
        """Return the issuer, which is the base URL."""
        return self.base_url

    def url(self, path: str) -> str:
        """Return the URL of a path at the provider."""
        return f"{self.base_url}{path}"

    async def start(self, ssl_context: ssl.SSLContext | None) -> None:
        """Start serving on a free port."""
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self._handle)
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0, ssl_context=ssl_context)
        await site.start()
        port = self._runner.addresses[0][1]
        scheme = "http" if ssl_context is None else "https"
        self.base_url = f"{scheme}://127.0.0.1:{port}"

    async def close(self) -> None:
        """Stop serving; requests that stall are let go first."""
        self._closing.set()
        if self._runner is not None:
            await self._runner.cleanup()

    def reply(self, method: str, path: str, reply: Reply) -> None:
        """Answer requests to a path with this reply."""
        self.replies[method, path] = reply

    def reply_json(self, method: str, path: str, value: Any, **kwargs: Any) -> None:
        """Answer requests to a path with a JSON body."""
        self.reply(method, path, json_reply(value, **kwargs))

    def serve_discovery(self, **overrides: Any) -> None:
        """Serve a discovery document for this provider."""
        self.reply_json(
            "GET", DISCOVERY_PATH, discovery_document(self.base_url, **overrides)
        )

    def serve_keys(self, *keys: dict[str, Any]) -> None:
        """Serve a key set with these JWKs, or the default signing key."""
        self.reply_json("GET", "/jwks", {"keys": list(keys) or [jwk()]})

    def serve_openid(self, **overrides: Any) -> None:
        """Serve the default discovery document and key set."""
        self.serve_discovery(**overrides)
        self.serve_keys()

    def requests_to(self, path: str, method: str | None = None) -> list[Recorded]:
        """Return the requests received for a path."""
        return [
            request
            for request in self.requests
            if request.path == path and method in (None, request.method)
        ]

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        """Record a request and answer it with the configured reply."""
        form = await request.post() if request.method == "POST" else {}
        self.requests.append(
            Recorded(
                method=request.method,
                path=request.path,
                query=dict(request.query),
                headers=request.headers,
                form={name: str(value) for name, value in form.items()},
            )
        )
        reply = self.replies.get((request.method, request.path))
        if reply is None:
            return web.Response(status=404)
        if reply.delay:
            await self._wait(reply.delay)
        if reply.drop:
            assert request.transport is not None
            request.transport.close()
            await self._wait(None)
            return web.Response()

        response = web.StreamResponse(status=reply.status, headers=reply.headers)
        body = reply.body
        if reply.stall_body or reply.cut_body:
            # Announce more than is ever sent.
            response.content_length = len(body) + 1
            await response.prepare(request)
            await response.write(body)
            if reply.cut_body:
                assert request.transport is not None
                request.transport.close()
            await self._wait(None)
            return response

        response.content_length = len(body)
        await response.prepare(request)
        size = -(-len(body) // reply.pieces) if body else 0
        for start in range(0, len(body), size or 1):
            if start and reply.piece_delay:
                await self._wait(reply.piece_delay)
            await response.write(body[start : start + size])
        await response.write_eof()
        return response

    async def _wait(self, seconds: float | None) -> None:
        """Wait some seconds, or until the provider closes, whichever comes first."""
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._closing.wait(), seconds)
