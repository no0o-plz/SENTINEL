"""Typed application and upstream errors."""

from __future__ import annotations


class SentinelError(Exception):
    """Base class for application errors."""


class ConfigurationError(SentinelError):
    """Required configuration is missing or invalid."""


class NotFoundError(SentinelError):
    """A requested local resource does not exist."""


class ConflictError(SentinelError):
    """A local resource operation conflicts with existing state."""


class UpstreamError(SentinelError):
    """An upstream Wazuh service could not be used safely."""


class UpstreamAuthenticationError(UpstreamError):
    """Upstream service rejected the configured credentials."""


class UpstreamConnectionError(UpstreamError):
    """Upstream service could not be reached."""


class UpstreamTimeoutError(UpstreamError):
    """Upstream service did not respond in time."""


class UpstreamResponseError(UpstreamError):
    """Upstream service returned an unexpected response."""
