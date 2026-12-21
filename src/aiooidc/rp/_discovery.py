"""Standalone discovery and bearer requests."""

from collections.abc import Mapping
import logging
from typing import Any

from aiohttp import ClientSession

from aiooidc._core.id_token import offered_and_allowed
from aiooidc._core.metadata import ProviderMetadata, parse_provider_metadata
from aiooidc._core.policy import DEFAULT_POLICY, Policy
from aiooidc._core.urls import require_url
from aiooidc.rp._http import bearer_get, get_json
from aiooidc.rp._session import session_for_call

_LOGGER = logging.getLogger(__name__)


async def discover(
    discovery_url: str,
    *,
    session: ClientSession | None = None,
    policy: Policy = DEFAULT_POLICY,
) -> ProviderMetadata:
    """Fetch and validate provider metadata without binding it to an issuer.

    The issuer is not checked: compare ``issuer`` with the one expected. Without
    a session, one is opened for this call and closed before it returns.
    """
    discovery_url = require_url(
        discovery_url, "discovery_url", allow_http=policy.allow_insecure_transport
    )
    async with session_for_call(session) as client_session:
        return await fetch_provider_metadata(
            client_session, discovery_url, expected_issuer=None, policy=policy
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
    metadata = parse_provider_metadata(
        document,
        expected_issuer=expected_issuer,
        allow_http=policy.allow_insecure_transport,
    )
    # What changes the library's behaviour later without an error now.
    _LOGGER.debug(
        "Discovered %s: signing algorithms %s, of which the policy allows %s;"
        " userinfo endpoint %s; revocation endpoint %s; iss in the callback %s",
        metadata.issuer,
        list(metadata.id_token_signing_alg_values_supported),
        [
            str(algorithm)
            for algorithm in offered_and_allowed(
                metadata.id_token_signing_alg_values_supported,
                policy.allowed_algorithms,
            )
        ],
        "yes" if metadata.userinfo_endpoint else "no",
        "yes" if metadata.revocation_endpoint else "no",
        "required"
        if metadata.authorization_response_iss_parameter_supported
        else "optional",
    )
    return metadata


async def bearer_get_json(
    url: str,
    access_token: str,
    *,
    session: ClientSession | None = None,
    headers: Mapping[str, str] | None = None,
    endpoint: str = "resource",
    policy: Policy = DEFAULT_POLICY,
) -> Any:
    """Fetch a JSON document with a bearer token, refusing redirects.

    ``endpoint`` names the endpoint in error messages. A caller's own
    Authorization header is replaced by the bearer token. Without a session,
    one is opened for this call and closed before it returns.
    """
    url = require_url(url, "url", allow_http=policy.allow_insecure_transport)
    async with session_for_call(session) as client_session:
        return await bearer_get(
            client_session,
            url,
            access_token,
            headers=headers,
            endpoint=endpoint,
            policy=policy,
        )
