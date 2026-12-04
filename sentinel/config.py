"""Typed application settings loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from sentinel.enums import KNOWLEDGE_EMBEDDING_DIMENSION

DEFAULT_ARCHIVES_INDEX = "wazuh-archives-4.x-*"
DEFAULT_ALERTS_INDEX = "wazuh-alerts-4.x-*"


def _blank_to_none(value: object) -> object:
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return value


class Settings(BaseSettings):
    """Application configuration.

    Wazuh credentials are optional so the health endpoint can start without
    them. Routes that require an upstream service return a clear configuration
    error when the corresponding settings are missing.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "SENTINEL AI"
    app_version: str = "0.1.0"
    app_env: str = "development"
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    log_level: str = "INFO"

    database_url: SecretStr | None = None
    database_echo: bool = False
    event_retention_days: int = Field(default=90, ge=1, le=3650)
    ingest_max_events: int = Field(default=10000, ge=1, le=10000)
    ingest_default_window_hours: int = Field(default=24, ge=1, le=168)
    ingest_sysmon_event_ids: str = "1,3,7,8,10,11,12,13,22"
    correlation_window_minutes: int = Field(default=30, ge=1, le=1440)
    correlation_max_events: int = Field(default=500, ge=1, le=10000)
    case_max_evidence: int = Field(default=1000, ge=1, le=10000)

    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_embedding_model: str = "nomic-embed-text"
    ollama_generation_model: str = "qwen2.5:3b"
    ollama_timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    ollama_generation_timeout_seconds: float = Field(
        default=600.0, gt=0, le=600
    )
    investigation_max_events: int = Field(default=30, ge=1, le=1000)
    investigation_max_findings: int = Field(default=15, ge=1, le=200)
    investigation_max_knowledge_chunks: int = Field(default=4, ge=0, le=20)
    investigation_max_field_chars: int = Field(default=1000, ge=100, le=10000)
    investigation_max_packet_chars: int = Field(
        default=8000, ge=1000, le=500000
    )
    investigation_max_output_chars: int = Field(
        default=12000, ge=1000, le=100000
    )
    investigation_num_ctx: int = Field(default=8192, ge=512, le=32768)
    investigation_num_predict: int = Field(default=1200, ge=64, le=8192)
    knowledge_embedding_dim: int = Field(default=768, ge=1, le=4096)
    knowledge_embed_batch_size: int = Field(default=16, ge=1, le=128)
    knowledge_chunk_chars: int = Field(default=1200, ge=100, le=8000)
    knowledge_chunk_overlap: int = Field(default=200, ge=0, le=4000)
    knowledge_max_document_bytes: int = Field(
        default=2_000_000, ge=1, le=50_000_000
    )
    knowledge_max_chunks_per_document: int = Field(
        default=500, ge=1, le=10000
    )
    knowledge_max_manifest_entries: int = Field(default=1000, ge=1, le=10000)
    knowledge_search_top_k: int = Field(default=5, ge=1, le=20)
    knowledge_max_search_chunks: int = Field(default=10000, ge=1, le=100000)
    knowledge_max_page_size: int = Field(default=100, ge=1, le=1000)

    wazuh_api_url: str | None = None
    wazuh_api_username: SecretStr | None = None
    wazuh_api_password: SecretStr | None = None
    wazuh_api_ca_cert: Path | None = None

    wazuh_indexer_url: str | None = None
    wazuh_indexer_username: SecretStr | None = None
    wazuh_indexer_password: SecretStr | None = None
    wazuh_indexer_ca_cert: Path | None = None

    wazuh_archives_index: str = DEFAULT_ARCHIVES_INDEX
    wazuh_alerts_index: str = DEFAULT_ALERTS_INDEX

    wazuh_http_timeout_seconds: float = 10.0
    wazuh_max_page_size: int = 500
    wazuh_default_time_window_hours: int = 24
    wazuh_max_time_window_hours: int = 168

    @field_validator("wazuh_api_url", "wazuh_indexer_url", mode="before")
    @classmethod
    def _empty_url_to_none(cls, value: object) -> object:
        return _blank_to_none(value)

    @field_validator(
        "database_url",
        "wazuh_api_username",
        "wazuh_api_password",
        "wazuh_indexer_username",
        "wazuh_indexer_password",
        mode="before",
    )
    @classmethod
    def _empty_secret_to_none(cls, value: object) -> object:
        return _blank_to_none(value)

    @field_validator("wazuh_api_ca_cert", "wazuh_indexer_ca_cert", mode="before")
    @classmethod
    def _empty_path_to_none(cls, value: object) -> object:
        return _blank_to_none(value)

    @field_validator("wazuh_archives_index", mode="before")
    @classmethod
    def _archives_index_default(cls, value: object) -> object:
        if isinstance(value, str) and value.strip():
            return value.strip()
        return DEFAULT_ARCHIVES_INDEX

    @field_validator("wazuh_alerts_index", mode="before")
    @classmethod
    def _alerts_index_default(cls, value: object) -> object:
        if isinstance(value, str) and value.strip():
            return value.strip()
        return DEFAULT_ALERTS_INDEX

    @field_validator("ollama_base_url", mode="before")
    @classmethod
    def _ollama_url(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("OLLAMA_BASE_URL must be a URL")
        normalized = value.strip().rstrip("/")
        parsed = urlparse(normalized)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("OLLAMA_BASE_URL must use http or https")
        if parsed.scheme == "http" and parsed.hostname not in {
            "127.0.0.1",
            "localhost",
            "::1",
        }:
            raise ValueError(
                "OLLAMA_BASE_URL must use HTTPS unless it is a loopback address"
            )
        return normalized

    @field_validator("ollama_embedding_model", mode="before")
    @classmethod
    def _embedding_model_not_blank(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("OLLAMA_EMBEDDING_MODEL must not be blank")
        return value.strip()

    @field_validator("ollama_generation_model", mode="before")
    @classmethod
    def _generation_model_not_blank(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("OLLAMA_GENERATION_MODEL must not be blank")
        return value.strip()

    @model_validator(mode="after")
    def _knowledge_chunk_settings(self) -> Settings:
        if self.knowledge_chunk_overlap >= self.knowledge_chunk_chars:
            raise ValueError(
                "KNOWLEDGE_CHUNK_OVERLAP must be smaller than "
                "KNOWLEDGE_CHUNK_CHARS"
            )
        if self.knowledge_embedding_dim != KNOWLEDGE_EMBEDDING_DIMENSION:
            raise ValueError(
                "KNOWLEDGE_EMBEDDING_DIM must match the vector column "
                f"dimension ({KNOWLEDGE_EMBEDDING_DIMENSION}); changing it "
                "requires a database migration"
            )
        return self

    @staticmethod
    def _has_secret(value: SecretStr | None) -> bool:
        return value is not None and bool(value.get_secret_value().strip())

    def missing_wazuh_api_settings(self) -> list[str]:
        missing: list[str] = []
        if not self.wazuh_api_url:
            missing.append("WAZUH_API_URL")
        if not self._has_secret(self.wazuh_api_username):
            missing.append("WAZUH_API_USERNAME")
        if not self._has_secret(self.wazuh_api_password):
            missing.append("WAZUH_API_PASSWORD")
        return missing

    def missing_wazuh_indexer_settings(self) -> list[str]:
        missing: list[str] = []
        if not self.wazuh_indexer_url:
            missing.append("WAZUH_INDEXER_URL")
        if not self._has_secret(self.wazuh_indexer_username):
            missing.append("WAZUH_INDEXER_USERNAME")
        if not self._has_secret(self.wazuh_indexer_password):
            missing.append("WAZUH_INDEXER_PASSWORD")
        return missing

    def wazuh_api_configured(self) -> bool:
        return not self.missing_wazuh_api_settings()

    def wazuh_indexer_configured(self) -> bool:
        return not self.missing_wazuh_indexer_settings()

    def missing_database_settings(self) -> list[str]:
        missing: list[str] = []
        if not self._has_secret(self.database_url):
            missing.append("DATABASE_URL")
        return missing

    def database_configured(self) -> bool:
        return not self.missing_database_settings()

    def parsed_sysmon_event_ids(self) -> list[int]:
        """Parse the configured comma-separated Sysmon event selection."""

        event_ids: list[int] = []
        seen: set[int] = set()
        for raw_part in self.ingest_sysmon_event_ids.split(","):
            part = raw_part.strip()
            if not part:
                continue
            try:
                event_id = int(part)
            except ValueError:
                continue
            if 1 <= event_id <= 65535 and event_id not in seen:
                seen.add(event_id)
                event_ids.append(event_id)
        return event_ids


@lru_cache
def get_settings() -> Settings:
    return Settings()
