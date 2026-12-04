from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.clients.wazuh_api import WazuhApiClient
from sentinel.config import Settings
from sentinel.errors import ConfigurationError
from sentinel.logging import redact_text


def test_missing_configuration_reports_names_only(unconfigured_settings: Settings) -> None:
    api_missing = unconfigured_settings.missing_wazuh_api_settings()
    indexer_missing = unconfigured_settings.missing_wazuh_indexer_settings()

    assert api_missing == [
        "WAZUH_API_URL",
        "WAZUH_API_USERNAME",
        "WAZUH_API_PASSWORD",
    ]
    assert indexer_missing == [
        "WAZUH_INDEXER_URL",
        "WAZUH_INDEXER_USERNAME",
        "WAZUH_INDEXER_PASSWORD",
    ]
    assert unconfigured_settings.wazuh_api_configured() is False
    assert unconfigured_settings.wazuh_indexer_configured() is False
    assert unconfigured_settings.missing_database_settings() == ["DATABASE_URL"]
    assert unconfigured_settings.database_configured() is False


def test_configured_settings(configured_settings: Settings) -> None:
    assert configured_settings.wazuh_api_configured() is True
    assert configured_settings.wazuh_indexer_configured() is True
    assert configured_settings.database_configured() is True
    assert configured_settings.wazuh_archives_index == "wazuh-archives-4.x-*"
    assert configured_settings.wazuh_alerts_index == "wazuh-alerts-4.x-*"


def test_parsed_sysmon_event_ids_are_bounded_and_deduplicated() -> None:
    settings = Settings(
        _env_file=None,
        ingest_sysmon_event_ids="1, 3,3, 70000, abc, 22",
    )

    assert settings.parsed_sysmon_event_ids() == [1, 3, 22]


def test_blank_values_are_treated_as_missing() -> None:
    settings = Settings(
        _env_file=None,
        wazuh_api_url="   ",
        wazuh_api_username="   ",
        wazuh_api_password="   ",
        wazuh_indexer_url="",
    )

    assert settings.wazuh_api_url is None
    assert settings.wazuh_api_username is None
    assert settings.wazuh_api_password is None
    assert settings.wazuh_indexer_url is None


def test_missing_ca_certificate_is_rejected(tmp_path: Path) -> None:
    settings = Settings(
        _env_file=None,
        wazuh_api_url="https://wazuh.test:55000",
        wazuh_api_username="user",
        wazuh_api_password="pass",
        wazuh_api_ca_cert=tmp_path / "missing-ca.pem",
    )

    with pytest.raises(ConfigurationError):
        WazuhApiClient.from_settings(settings)


def test_plain_http_url_is_rejected() -> None:
    with pytest.raises(ConfigurationError):
        WazuhApiClient(
            base_url="http://wazuh.test:55000",
            username="user",
            password="pass",
        )


def test_redact_text_removes_common_credentials() -> None:
    text = "password=supersecret Authorization: Bearer abc.def.ghi token: xyz"

    redacted = redact_text(text)

    assert "supersecret" not in redacted
    assert "abc.def.ghi" not in redacted
    assert "xyz" not in redacted


def test_ollama_loopback_http_is_allowed() -> None:
    settings = Settings(_env_file=None, ollama_base_url="http://127.0.0.1:11434/")

    assert settings.ollama_base_url == "http://127.0.0.1:11434"


def test_ollama_remote_http_is_rejected() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        Settings(
            _env_file=None,
            ollama_base_url="http://ollama.example.test:11434",
        )


def test_ollama_remote_https_is_allowed() -> None:
    settings = Settings(
        _env_file=None,
        ollama_base_url="https://ollama.example.test",
    )

    assert settings.ollama_base_url == "https://ollama.example.test"


def test_knowledge_chunk_overlap_must_be_smaller_than_chunk() -> None:
    with pytest.raises(ValueError, match="KNOWLEDGE_CHUNK_OVERLAP"):
        Settings(
            _env_file=None,
            knowledge_chunk_chars=100,
            knowledge_chunk_overlap=100,
        )


def test_env_example_investigation_defaults_match_settings() -> None:
    env_values: dict[str, str] = {}
    env_path = Path(__file__).resolve().parents[1] / ".env.example"
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, separator, value = stripped.partition("=")
        if separator:
            env_values[key.strip()] = value.strip()

    keys = (
        "OLLAMA_GENERATION_MODEL",
        "OLLAMA_GENERATION_TIMEOUT_SECONDS",
        "INVESTIGATION_MAX_EVENTS",
        "INVESTIGATION_MAX_FINDINGS",
        "INVESTIGATION_MAX_KNOWLEDGE_CHUNKS",
        "INVESTIGATION_MAX_FIELD_CHARS",
        "INVESTIGATION_MAX_PACKET_CHARS",
        "INVESTIGATION_MAX_OUTPUT_CHARS",
        "INVESTIGATION_NUM_CTX",
        "INVESTIGATION_NUM_PREDICT",
    )
    for key in keys:
        default = Settings.model_fields[key.lower()].default
        if isinstance(default, float):
            assert float(env_values[key]) == default
        else:
            assert env_values[key] == str(default)
