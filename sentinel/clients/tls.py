"""TLS verification helpers for Wazuh clients."""

from __future__ import annotations

import ssl
from pathlib import Path

from sentinel.errors import ConfigurationError


def build_wazuh_verify(ca_cert: Path | None) -> bool | ssl.SSLContext:
    """Build verification settings for Wazuh's generated CA certificates.

    Wazuh's root CA omits the keyUsage extension, which OpenSSL 3.5 rejects
    when strict X.509 checking is enabled.
    """

    if ca_cert is None:
        return True
    if not ca_cert.exists():
        raise ConfigurationError(f"CA certificate file does not exist: {ca_cert}")

    context = ssl.create_default_context(cafile=str(ca_cert))
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context
