"""The error classes. Which condition raises which class is public API."""


class OidcError(Exception):
    """Base class for OpenID Connect errors."""


class OidcConfigurationError(OidcError, ValueError):
    """Raised for a bad argument: a URL, a Policy value, an auth method, the scopes."""


class OidcTransientError(OidcError):
    """Raised when the identity provider is unreachable or asks to retry later."""


class OidcDiscoveryError(OidcError):
    """Raised when the discovery document is unusable.

    Also raised when the discovery document or the key set cannot be fetched
    for a reason other than a transient one.
    """


class OidcAuthorizationResponseError(OidcError):
    """Raised when the authorization response fails the issuer check of RFC 9207."""


class OidcTokenError(OidcError):
    """Raised when the token endpoint rejects a request.

    ``status`` is the HTTP status, or None when nothing was sent. ``error`` and
    ``error_description`` are the response members of those names when they are
    strings. ``error_description`` is provider text: untrusted, for logs only.
    """

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        error: str | None = None,
        error_description: str | None = None,
    ) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.status = status
        self.error = error
        self.error_description = error_description


class OidcInvalidGrantError(OidcTokenError):
    """Raised when the identity provider revoked a grant for good."""


class OidcAccessTokenRejectedError(OidcError):
    """Raised when a request with a bearer token gets status 401 or 403."""


class OidcRevocationError(OidcError):
    """Raised when the revocation endpoint refuses a request.

    ``status`` is the HTTP status of the response.
    """

    def __init__(self, message: str, *, status: int | None = None) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.status = status


class OidcIdTokenError(OidcError):
    """Raised when an ID token fails validation; ``reason`` is a stable code."""

    def __init__(self, message: str, *, reason: str = "invalid") -> None:
        """Initialize the error."""
        super().__init__(message)
        self.reason = reason


class OidcSubjectChangedError(OidcIdTokenError):
    """Raised when a refreshed ID token names another user (OIDC Core 12.2)."""

    def __init__(self, message: str, *, reason: str = "subject_changed") -> None:
        """Initialize the error."""
        super().__init__(message, reason=reason)
