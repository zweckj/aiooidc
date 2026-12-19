"""The endpoint URL rule."""

from yarl import URL

from aiooidc._core.errors import OidcConfigurationError

URL_RULE = "must be an https URL without credentials or a fragment"


def is_endpoint_url(value: object, *, allow_http: bool) -> bool:
    """Return if a value is an unambiguous HTTPS (or allowed HTTP) endpoint URL.

    The URL is only checked, never rewritten: the caller keeps the value as given.
    """
    if not isinstance(value, str):
        return False
    schemes = ("https", "http") if allow_http else ("https",)
    try:
        # yarl decodes some parts lazily, so the checks stay inside the try.
        url = URL(value)
        return (
            url.scheme in schemes
            and bool(url.host)
            and url.user is None
            and url.password is None
            and not url.fragment
        )
    except ValueError:
        return False


def require_url(value: str, name: str, *, allow_http: bool) -> str:
    """Return a URL argument that passes the rule, naming the argument if not."""
    if not is_endpoint_url(value, allow_http=allow_http):
        raise OidcConfigurationError(f"{name} {URL_RULE}")
    return value


def require_issuer(value: str, *, allow_http: bool) -> str:
    """Return an issuer argument: an endpoint URL without a query.

    OpenID Connect Discovery section 3 forbids a query in an issuer, so it
    could never equal the iss of a conforming provider.
    """
    require_url(value, "issuer", allow_http=allow_http)
    # The raw query, so nothing is decoded; an empty "?" is no query.
    if URL(value).raw_query_string:
        raise OidcConfigurationError("issuer must not have a query")
    return value
