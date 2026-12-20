"""The error classes. Which condition raises which class is public API."""

from enum import StrEnum


class IdTokenErrorReason(StrEnum):
    """Why an ID token, the key set or a userinfo response was refused.

    The values are stable codes; compare with the members.
    """

    NO_ACCEPTED_ALGORITHM = "no_accepted_algorithm"
    MALFORMED = "malformed"
    ALGORITHM_NOT_ACCEPTED = "algorithm_not_accepted"
    KEY_SET_INVALID = "key_set_invalid"
    UNKNOWN_KEY = "unknown_key"
    KEY_NOT_FOR_SIGNATURES = "key_not_for_signatures"
    KEY_TYPE_MISMATCH = "key_type_mismatch"
    INVALID_SIGNATURE = "invalid_signature"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    INVALID_AUDIENCE = "invalid_audience"
    MISSING_CLAIM = "missing_claim"
    INVALID = "invalid"
    ISSUER_MISMATCH = "issuer_mismatch"
    AZP_MISSING = "azp_missing"
    AZP_MISMATCH = "azp_mismatch"
    NONCE_MISMATCH = "nonce_mismatch"
    AT_HASH_MISMATCH = "at_hash_mismatch"
    SUBJECT_CHANGED = "subject_changed"
    USERINFO_SUBJECT_MISMATCH = "userinfo_subject_mismatch"
    CHANGED_ON_REFRESH = "changed_on_refresh"
    AUTH_TIME_TOO_OLD = "auth_time_too_old"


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
    """Raised when the authorization response is refused before the code is used.

    Its state differs, it names another issuer (RFC 9207), it has no code, or
    the provider sent an error. ``error`` and ``error_description`` are the
    parameters of that name of an error response; ``error_description`` is
    provider text: untrusted, for logs only.
    """

    def __init__(
        self,
        message: str,
        *,
        error: str | None = None,
        error_description: str | None = None,
    ) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.error = error
        self.error_description = error_description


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
    """Raised for the error invalid_grant: the grant is gone for good."""


class OidcAccessTokenRejectedError(OidcError):
    """Raised when a request with a bearer token gets status 401 or 403.

    ``status`` tells them apart. By RFC 6750 section 3.1, a 401 typically
    means the token is invalid or expired, which a refresh may cure, and a
    403 that it lacks the scope, which needs another authorization; the status
    alone does not prove which.
    """

    def __init__(self, message: str, *, status: int | None = None) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.status = status


class OidcRevocationError(OidcError):
    """Raised when the revocation endpoint refuses a request.

    ``status`` is the HTTP status of the response.
    """

    def __init__(self, message: str, *, status: int | None = None) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.status = status


class OidcIdTokenError(OidcError):
    """Raised when an ID token fails validation; ``reason`` says why."""

    def __init__(
        self, message: str, *, reason: IdTokenErrorReason = IdTokenErrorReason.INVALID
    ) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.reason = reason


class OidcSubjectChangedError(OidcIdTokenError):
    """Raised when a refreshed ID token names another user (OIDC Core 12.2)."""

    def __init__(
        self,
        message: str,
        *,
        reason: IdTokenErrorReason = IdTokenErrorReason.SUBJECT_CHANGED,
    ) -> None:
        """Initialize the error."""
        super().__init__(message, reason=reason)
