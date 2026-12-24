class WazuhTerminalError(Exception):
    """Base error shown to the CLI user."""


class ConfigurationError(WazuhTerminalError):
    """Local configuration is missing or invalid."""


class AuthenticationError(WazuhTerminalError):
    """Credentials were rejected."""


class PermissionDeniedError(WazuhTerminalError):
    """Credentials are valid but lack permission."""


class NetworkError(WazuhTerminalError):
    """The remote service could not be reached."""


class TLSVerificationError(WazuhTerminalError):
    """TLS certificate validation failed."""


class APIError(WazuhTerminalError):
    """A remote API returned an unexpected response."""


class ValidationError(WazuhTerminalError):
    """A command or query option is unsafe or incompatible."""
