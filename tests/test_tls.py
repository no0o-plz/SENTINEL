from __future__ import annotations

import ssl
from pathlib import Path

import pytest

from sentinel.clients.tls import build_wazuh_verify
from sentinel.errors import ConfigurationError


class _FakeContext:
    def __init__(self, verify_flags: int) -> None:
        self.verify_flags = verify_flags


def test_missing_ca_certificate_is_rejected_for_wazuh_tls(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="CA certificate file does not exist"):
        build_wazuh_verify(tmp_path / "missing-ca.pem")


def test_no_ca_uses_default_system_trust() -> None:
    assert build_wazuh_verify(None) is True


def test_wazuh_tls_context_disables_only_strict_x509(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    ca_cert = tmp_path / "ca.pem"
    ca_cert.write_text("test certificate")
    context = _FakeContext(
        ssl.VERIFY_X509_STRICT
        | ssl.VERIFY_X509_PARTIAL_CHAIN
        | ssl.VERIFY_X509_TRUSTED_FIRST
    )

    def fake_create_default_context(*, cafile: str) -> _FakeContext:
        assert cafile == str(ca_cert)
        return context

    monkeypatch.setattr(ssl, "create_default_context", fake_create_default_context)

    result = build_wazuh_verify(ca_cert)

    assert result is context
    assert context.verify_flags & ssl.VERIFY_X509_STRICT == 0
    assert context.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN
    assert context.verify_flags & ssl.VERIFY_X509_TRUSTED_FIRST
