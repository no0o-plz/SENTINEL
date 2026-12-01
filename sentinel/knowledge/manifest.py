"""Validation and loading for local knowledge manifests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel.domain.knowledge import KnowledgeSourceType


class ManifestEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_key: str = Field(
        min_length=1,
        max_length=255,
        pattern=r"^[A-Za-z0-9_.:-]+$",
    )
    path: str = Field(min_length=1, max_length=2048)
    title: str = Field(min_length=1, max_length=512)
    source_url: str | None = Field(default=None, max_length=2048)
    publisher: str = Field(min_length=1, max_length=255)
    source_type: KnowledgeSourceType
    version_label: str | None = Field(default=None, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_key", "path", "title", "publisher")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("value must not be blank")
        return stripped

    @field_validator("source_url", "version_label")
    @classmethod
    def _optional_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class KnowledgeManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    documents: list[ManifestEntry] = Field(min_length=1)


def load_manifest(path: Path, *, max_entries: int) -> list[ManifestEntry]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("knowledge manifest could not be read") from exc

    manifest = KnowledgeManifest.model_validate(payload)
    if len(manifest.documents) > max_entries:
        raise ValueError(
            f"knowledge manifest exceeds the maximum of {max_entries} entries"
        )
    return manifest.documents
