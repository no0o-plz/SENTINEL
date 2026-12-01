"""Local knowledge manifest validation and versioned ingestion."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel.enums import KnowledgeSourceType
from sentinel.models import (
    KnowledgeChunk,
    KnowledgeChunkEmbedding,
    KnowledgeDocument,
    KnowledgeDocumentVersion,
)
from sentinel.services.knowledge_vectors import (
    OllamaEmbeddingClient,
    chunk_text,
    content_hash,
    get_or_create_active_set,
)

_ALLOWED_SUFFIXES = {".md", ".txt", ".json"}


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


@dataclass(frozen=True)
class KnowledgeIngestionResult:
    manifest_entries: int
    documents_ingested: int
    documents_skipped: int
    versions_created: int
    chunks_created: int
    embeddings_created: int


def _validate_manifest_entry(
    entry: ManifestEntry,
    *,
    root: Path,
    max_document_bytes: int,
) -> Path:
    candidate = (root / entry.path).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError(f"knowledge path escapes manifest directory: {entry.path}")
    if candidate.suffix.lower() not in _ALLOWED_SUFFIXES:
        raise ValueError(f"unsupported knowledge file type: {entry.path}")
    if not candidate.is_file():
        raise ValueError(f"knowledge file does not exist: {entry.path}")
    if candidate.stat().st_size > max_document_bytes:
        raise ValueError(f"knowledge file exceeds size limit: {entry.path}")
    return candidate


def _read_document(path: Path, *, max_document_bytes: int) -> str:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"knowledge file could not be read: {path.name}") from exc
    if len(raw) > max_document_bytes:
        raise ValueError(f"knowledge file exceeds size limit: {path.name}")
    if b"\x00" in raw:
        raise ValueError(f"knowledge file contains binary data: {path.name}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"knowledge file is not valid UTF-8: {path.name}") from exc
    if not text.strip():
        raise ValueError(f"knowledge file is empty: {path.name}")
    return text


async def _ingest_entry(
    session: AsyncSession,
    *,
    entry: ManifestEntry,
    text: str,
    embedder: OllamaEmbeddingClient,
    chunk_chars: int,
    chunk_overlap: int,
    max_chunks: int,
) -> tuple[bool, int, int]:
    document = (
        await session.execute(
            select(KnowledgeDocument).where(
                KnowledgeDocument.source_key == entry.source_key
            )
        )
    ).scalar_one_or_none()
    if document is None:
        document = KnowledgeDocument(
            source_key=entry.source_key,
            publisher=entry.publisher,
            source_type=entry.source_type.value,
            canonical_url=entry.source_url,
        )
        session.add(document)
        await session.flush()
    else:
        document.publisher = entry.publisher
        document.source_type = entry.source_type.value
        document.canonical_url = entry.source_url

    digest = content_hash(text)
    existing = await session.scalar(
        select(KnowledgeDocumentVersion.id).where(
            KnowledgeDocumentVersion.document_id == document.id,
            KnowledgeDocumentVersion.content_hash == digest,
        )
    )
    if existing is not None:
        return False, 0, 0

    next_version = (
        await session.scalar(
            select(func.max(KnowledgeDocumentVersion.version_number)).where(
                KnowledgeDocumentVersion.document_id == document.id
            )
        )
        or 0
    ) + 1
    await session.execute(
        update(KnowledgeDocumentVersion)
        .where(
            KnowledgeDocumentVersion.document_id == document.id,
            KnowledgeDocumentVersion.is_current.is_(True),
        )
        .values(is_current=False)
    )
    version = KnowledgeDocumentVersion(
        document_id=document.id,
        version_number=next_version,
        version_label=entry.version_label,
        title=entry.title,
        source_url=entry.source_url,
        content_hash=digest,
        metadata_json=dict(entry.metadata),
        is_current=True,
    )
    session.add(version)
    await session.flush()

    chunks = chunk_text(
        text,
        chunk_chars=chunk_chars,
        overlap=chunk_overlap,
        max_chunks=max_chunks,
    )
    vectors = await embedder.embed_texts([chunk.content for chunk in chunks])
    if len(vectors) != len(chunks):
        raise ValueError("embedding count does not match chunk count")

    active = await get_or_create_active_set(session, embedder.spec)
    chunk_records: list[KnowledgeChunk] = []
    for chunk in chunks:
        chunk_record = KnowledgeChunk(
            version_id=version.id,
            chunk_index=chunk.index,
            content=chunk.content,
            metadata_json={},
        )
        session.add(chunk_record)
        chunk_records.append(chunk_record)
    await session.flush()
    for chunk_record, vector in zip(chunk_records, vectors, strict=True):
        session.add(
            KnowledgeChunkEmbedding(
                chunk_id=chunk_record.id,
                embedding_set_id=active.id,
                embedding=vector,
            )
        )
    await session.flush()
    return True, len(chunks), len(vectors)


async def ingest_manifest(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    embedder: OllamaEmbeddingClient,
    manifest_path: Path,
    chunk_chars: int,
    chunk_overlap: int,
    max_document_bytes: int,
    max_chunks_per_document: int,
    max_manifest_entries: int,
) -> KnowledgeIngestionResult:
    entries = load_manifest(manifest_path, max_entries=max_manifest_entries)
    root = manifest_path.resolve().parent
    resolved: list[tuple[ManifestEntry, Path]] = []
    for entry in entries:
        resolved.append(
            (
                entry,
                _validate_manifest_entry(
                    entry,
                    root=root,
                    max_document_bytes=max_document_bytes,
                ),
            )
        )

    documents_ingested = 0
    documents_skipped = 0
    versions_created = 0
    chunks_created = 0
    embeddings_created = 0
    for entry, path in resolved:
        text = _read_document(path, max_document_bytes=max_document_bytes)
        async with session_factory() as session:
            ingested, chunks, embeddings = await _ingest_entry(
                session,
                entry=entry,
                text=text,
                embedder=embedder,
                chunk_chars=chunk_chars,
                chunk_overlap=chunk_overlap,
                max_chunks=max_chunks_per_document,
            )
            await session.commit()
        if ingested:
            documents_ingested += 1
            versions_created += 1
            chunks_created += chunks
            embeddings_created += embeddings
        else:
            documents_skipped += 1

    return KnowledgeIngestionResult(
        manifest_entries=len(entries),
        documents_ingested=documents_ingested,
        documents_skipped=documents_skipped,
        versions_created=versions_created,
        chunks_created=chunks_created,
        embeddings_created=embeddings_created,
    )
