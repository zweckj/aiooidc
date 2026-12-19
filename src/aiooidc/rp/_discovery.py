"""Standalone discovery and bearer requests."""

from collections.abc import Mapping
from typing import Any

from aiohttp import ClientSession

from aiooidc._core.metadata import ProviderMetadata, parse_provider_metadata
from aiooidc._core.policy import DEFAULT_POLICY, Policy
from aiooidc._core.urls import require_url
from aiooidc.rp._http import bearer_get, get_json


async def discover(
    session: ClientSession, discovery_url: str, *, policy: Policy = DEFAULT_POLICY
) -> ProviderMetadata:
    """Fetch and validate provider metadata without binding it to an issuer."""
    discovery_url = require_url(
        discovery_url, "discovery_url", allow_http=policy.allow_insecure_transport
    )
    return await fetch_provider_metadata(
        session, discovery_url, expected_issuer=None, policy=policy
    )


async def fetch_provider_metadata(
    session: ClientSession,
    discovery_url: str,
    *,
    expected_issuer: str | None,
    policy: Policy,
) -> ProviderMetadata:
    """Fetch and validate the discovery document at an already checked URL."""
    document = await get_json(
        session, discovery_url, what="discovery document", policy=policy
    )
    return parse_provider_metadata(
        document,
        expected_issuer=expected_issuer,
        allow_http=policy.allow_insecure_transport,
    )


async def bearer_get_json(
    session: ClientSession,
    url: str,
    access_token: str,
    *,
    headers: Mapping[str, str] | None = None,
    endpoint: str = "resource",
    policy: Policy = DEFAULT_POLICY,
) -> Any:
    """Fetch a JSON document with a bearer token, refusing redirects.

    ``endpoint`` names the endpoint in error messages. A caller's own
    Authorization header is replaced by the bearer token.
    """
    url = require_url(url, "url", allow_http=policy.allow_insecure_transport)
    return await bearer_get(
        session,
        url,
        access_token,
        headers=headers,
        endpoint=endpoint,
        policy=policy,
    )
