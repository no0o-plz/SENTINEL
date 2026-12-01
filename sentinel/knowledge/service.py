"""Versioned knowledge ingestion, search, reindexing, and lifecycle services."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from sentinel.core.errors import NotFoundError
from sentinel.db.models import (
    KnowledgeChunk,
    KnowledgeChunkEmbedding,
    KnowledgeDocument,
    KnowledgeDocumentVersion,
    KnowledgeEmbeddingSet,
)
from sentinel.domain.knowledge import EmbeddingSetStatus, KnowledgeSourceType
from sentinel.knowledge.chunking import chunk_text, content_hash
from sentinel.knowledge.embeddings import (
    EmbeddingSpec,
    OllamaEmbeddingClient,
    cosine_similarity,
)
from sentinel.knowledge.manifest import ManifestEntry, load_manifest

_ALLOWED_SUFFIXES = {".md", ".txt", ".json"}


@dataclass(frozen=True)
class KnowledgeIngestionResult:
    manifest_entries: int
    documents_ingested: int
    documents_skipped: int
    versions_created: int
    chunks_created: int
    embeddings_created: int


@dataclass(frozen=True)
class KnowledgeDocumentSummary:
    id: uuid.UUID
    source_key: str
    title: str
    publisher: str
    source_type: str
    source_url: str | None
    version_number: int
    version_label: str | None
    content_hash: str
    ingested_at: datetime
    version_count: int
    chunk_count: int


@dataclass(frozen=True)
class KnowledgeVersionSummary:
    document_id: uuid.UUID
    source_key: str
    version_id: uuid.UUID
    version_number: int
    version_label: str | None
    title: str
    content_hash: str
    is_current: bool
    ingested_at: datetime
    chunk_count: int


@dataclass(frozen=True)
class KnowledgeDeleteResult:
    document_id: uuid.UUID
    source_key: str
    document_deleted: bool
    versions_deleted: int
    chunks_deleted: int


@dataclass(frozen=True)
class KnowledgeReindexResult:
    embedding_set_id: uuid.UUID
    embedding_model: str
    embedding_dim: int
    chunks_targeted: int
    chunks_embedded: int
    skipped: bool
    previous_active_set_id: uuid.UUID | None


@dataclass(frozen=True)
class KnowledgeSearchHit:
    document_id: uuid.UUID
    source_key: str
    version_id: uuid.UUID
    version_number: int
    version_label: str | None
    chunk_id: uuid.UUID
    chunk_index: int
    title: str
    source_url: str | None
    publisher: str
    source_type: str
    content: str
    similarity: float


@dataclass(frozen=True)
class KnowledgeSearchResult:
    items: list[KnowledgeSearchHit]
    embedding_model: str
    embedding_dim: int
    active_embedding_set_id: uuid.UUID | None
    scanned_chunks: int


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


async def _active_set(
    session: AsyncSession,
    spec: EmbeddingSpec,
) -> KnowledgeEmbeddingSet | None:
    statement = select(KnowledgeEmbeddingSet).where(
        KnowledgeEmbeddingSet.embedding_model == spec.model,
        KnowledgeEmbeddingSet.embedding_dim == spec.dimension,
        KnowledgeEmbeddingSet.status == EmbeddingSetStatus.ACTIVE.value,
    )
    return (await session.execute(statement)).scalar_one_or_none()


async def _get_or_create_active_set(
    session: AsyncSession,
    spec: EmbeddingSpec,
) -> KnowledgeEmbeddingSet:
    active = await _active_set(session, spec)
    if active is not None:
        return active
    active = KnowledgeEmbeddingSet(
        embedding_model=spec.model,
        embedding_dim=spec.dimension,
        status=EmbeddingSetStatus.ACTIVE.value,
        completed_at=datetime.now(UTC),
    )
    session.add(active)
    await session.flush()
    return active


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

    active = await _get_or_create_active_set(session, embedder.spec)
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


def _search_filters(
    source_type: KnowledgeSourceType | None,
    publisher: str | None,
) -> list[Any]:
    filters: list[Any] = []
    if source_type is not None:
        filters.append(KnowledgeDocument.source_type == source_type.value)
    if publisher is not None:
        filters.append(KnowledgeDocument.publisher == publisher)
    return filters


def _hit_from_row(
    *,
    document: KnowledgeDocument,
    version: KnowledgeDocumentVersion,
    chunk: KnowledgeChunk,
    similarity: float,
) -> KnowledgeSearchHit:
    return KnowledgeSearchHit(
        document_id=document.id,
        source_key=document.source_key,
        version_id=version.id,
        version_number=version.version_number,
        version_label=version.version_label,
        chunk_id=chunk.id,
        chunk_index=chunk.chunk_index,
        title=version.title,
        source_url=version.source_url,
        publisher=document.publisher,
        source_type=document.source_type,
        content=chunk.content,
        similarity=similarity,
    )


async def _search_postgres(
    session: AsyncSession,
    *,
    active: KnowledgeEmbeddingSet,
    query_vector: list[float],
    limit: int,
    min_similarity: float | None,
    filters: list[Any],
) -> tuple[list[KnowledgeSearchHit], int]:
    distance = KnowledgeChunkEmbedding.embedding.cosine_distance(query_vector)
    statement = (
        select(
            KnowledgeChunkEmbedding,
            KnowledgeChunk,
            KnowledgeDocumentVersion,
            KnowledgeDocument,
            distance.label("distance"),
        )
        .join(KnowledgeChunk, KnowledgeChunkEmbedding.chunk_id == KnowledgeChunk.id)
        .join(
            KnowledgeDocumentVersion,
            KnowledgeChunk.version_id == KnowledgeDocumentVersion.id,
        )
        .join(
            KnowledgeDocument,
            KnowledgeDocumentVersion.document_id == KnowledgeDocument.id,
        )
        .where(
            KnowledgeChunkEmbedding.embedding_set_id == active.id,
            KnowledgeDocumentVersion.is_current.is_(True),
            *filters,
        )
    )
    if min_similarity is not None:
        statement = statement.where(distance <= 1.0 - min_similarity)
    statement = statement.order_by(
        distance.asc(),
        KnowledgeDocument.source_key.asc(),
        KnowledgeDocumentVersion.version_number.asc(),
        KnowledgeChunk.chunk_index.asc(),
        KnowledgeChunk.id.asc(),
    ).limit(limit)
    rows = (await session.execute(statement)).all()
    hits = [
        _hit_from_row(
            document=document,
            version=version,
            chunk=chunk,
            similarity=1.0 - float(distance_value),
        )
        for _, chunk, version, document, distance_value in rows
    ]
    return hits, len(rows)


async def _search_fallback(
    session: AsyncSession,
    *,
    active: KnowledgeEmbeddingSet,
    query_vector: list[float],
    limit: int,
    min_similarity: float | None,
    filters: list[Any],
    max_scan_chunks: int,
) -> tuple[list[KnowledgeSearchHit], int]:
    statement = (
        select(
            KnowledgeChunkEmbedding,
            KnowledgeChunk,
            KnowledgeDocumentVersion,
            KnowledgeDocument,
        )
        .join(KnowledgeChunk, KnowledgeChunkEmbedding.chunk_id == KnowledgeChunk.id)
        .join(
            KnowledgeDocumentVersion,
            KnowledgeChunk.version_id == KnowledgeDocumentVersion.id,
        )
        .join(
            KnowledgeDocument,
            KnowledgeDocumentVersion.document_id == KnowledgeDocument.id,
        )
        .where(
            KnowledgeChunkEmbedding.embedding_set_id == active.id,
            KnowledgeDocumentVersion.is_current.is_(True),
            *filters,
        )
        .order_by(
            KnowledgeDocument.source_key.asc(),
            KnowledgeDocumentVersion.version_number.asc(),
            KnowledgeChunk.chunk_index.asc(),
            KnowledgeChunk.id.asc(),
        )
        .limit(max_scan_chunks)
    )
    rows = (await session.execute(statement)).all()
    candidates: list[
        tuple[float, KnowledgeChunk, KnowledgeDocumentVersion, KnowledgeDocument]
    ] = []
    for embedding, chunk, version, document in rows:
        vector = embedding.embedding
        if not isinstance(vector, list):
            continue
        similarity = cosine_similarity(
            query_vector,
            [float(value) for value in vector],
        )
        if min_similarity is not None and similarity < min_similarity:
            continue
        candidates.append((similarity, chunk, version, document))
    candidates.sort(
        key=lambda item: (
            -item[0],
            item[3].source_key,
            item[2].version_number,
            item[1].chunk_index,
            str(item[1].id),
        )
    )
    selected = candidates[:limit]
    hits = [
        _hit_from_row(
            document=document,
            version=version,
            chunk=chunk,
            similarity=similarity,
        )
        for similarity, chunk, version, document in selected
    ]
    return hits, len(rows)


async def search_knowledge(
    session: AsyncSession,
    *,
    query: str,
    embedder: OllamaEmbeddingClient,
    limit: int,
    min_similarity: float | None = None,
    source_type: KnowledgeSourceType | None = None,
    publisher: str | None = None,
    max_scan_chunks: int = 10000,
) -> KnowledgeSearchResult:
    normalized_query = query.strip()
    if not normalized_query:
        raise ValueError("query must not be blank")
    if len(normalized_query) > 512:
        raise ValueError("query must not exceed 512 characters")
    if limit < 1 or limit > 20:
        raise ValueError("limit must be between 1 and 20")
    if min_similarity is not None and not -1.0 <= min_similarity <= 1.0:
        raise ValueError("min_similarity must be between -1 and 1")

    spec = embedder.spec
    active = await _active_set(session, spec)
    if active is None:
        return KnowledgeSearchResult(
            items=[],
            embedding_model=spec.model,
            embedding_dim=spec.dimension,
            active_embedding_set_id=None,
            scanned_chunks=0,
        )

    query_vector = await embedder.embed_text(normalized_query)
    filters = _search_filters(source_type, publisher)
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        hits, scanned = await _search_postgres(
            session,
            active=active,
            query_vector=query_vector,
            limit=limit,
            min_similarity=min_similarity,
            filters=filters,
        )
    else:
        hits, scanned = await _search_fallback(
            session,
            active=active,
            query_vector=query_vector,
            limit=limit,
            min_similarity=min_similarity,
            filters=filters,
            max_scan_chunks=max_scan_chunks,
        )
    return KnowledgeSearchResult(
        items=hits,
        embedding_model=spec.model,
        embedding_dim=spec.dimension,
        active_embedding_set_id=active.id,
        scanned_chunks=scanned,
    )


async def list_knowledge_documents(
    session: AsyncSession,
    *,
    limit: int,
    offset: int,
    source_type: KnowledgeSourceType | None = None,
    publisher: str | None = None,
) -> tuple[list[KnowledgeDocumentSummary], int]:
    filters = _search_filters(source_type, publisher)
    total = (
        await session.scalar(
            select(func.count()).select_from(KnowledgeDocument).where(*filters)
        )
        or 0
    )
    statement = (
        select(KnowledgeDocument)
        .where(*filters)
        .options(selectinload(KnowledgeDocument.versions))
        .order_by(KnowledgeDocument.source_key.asc())
        .limit(limit)
        .offset(offset)
    )
    documents = list((await session.execute(statement)).scalars().all())
    summaries: list[KnowledgeDocumentSummary] = []
    for document in documents:
        current = next(
            (version for version in document.versions if version.is_current),
            None,
        )
        if current is None:
            continue
        chunk_count = (
            await session.scalar(
                select(func.count())
                .select_from(KnowledgeChunk)
                .where(KnowledgeChunk.version_id == current.id)
            )
            or 0
        )
        summaries.append(
            KnowledgeDocumentSummary(
                id=document.id,
                source_key=document.source_key,
                title=current.title,
                publisher=document.publisher,
                source_type=document.source_type,
                source_url=current.source_url,
                version_number=current.version_number,
                version_label=current.version_label,
                content_hash=current.content_hash,
                ingested_at=current.ingested_at,
                version_count=len(document.versions),
                chunk_count=chunk_count,
            )
        )
    return summaries, total


async def list_knowledge_versions(
    session: AsyncSession,
    *,
    source_key: str,
    include_superseded: bool,
    limit: int,
    offset: int,
) -> tuple[list[KnowledgeVersionSummary], int]:
    filters: list[Any] = [KnowledgeDocument.source_key == source_key]
    if not include_superseded:
        filters.append(KnowledgeDocumentVersion.is_current.is_(True))
    total = (
        await session.scalar(
            select(func.count())
            .select_from(KnowledgeDocumentVersion)
            .join(
                KnowledgeDocument,
                KnowledgeDocumentVersion.document_id == KnowledgeDocument.id,
            )
            .where(*filters)
        )
        or 0
    )
    statement = (
        select(KnowledgeDocumentVersion, KnowledgeDocument)
        .join(
            KnowledgeDocument,
            KnowledgeDocumentVersion.document_id == KnowledgeDocument.id,
        )
        .where(*filters)
        .order_by(
            KnowledgeDocumentVersion.version_number.desc(),
            KnowledgeDocumentVersion.id.asc(),
        )
        .limit(limit)
        .offset(offset)
    )
    rows = (await session.execute(statement)).all()
    summaries: list[KnowledgeVersionSummary] = []
    for version, document in rows:
        chunk_count = (
            await session.scalar(
                select(func.count())
                .select_from(KnowledgeChunk)
                .where(KnowledgeChunk.version_id == version.id)
            )
            or 0
        )
        summaries.append(
            KnowledgeVersionSummary(
                document_id=document.id,
                source_key=document.source_key,
                version_id=version.id,
                version_number=version.version_number,
                version_label=version.version_label,
                title=version.title,
                content_hash=version.content_hash,
                is_current=version.is_current,
                ingested_at=version.ingested_at,
                chunk_count=chunk_count,
            )
        )
    return summaries, total


async def delete_knowledge(
    session: AsyncSession,
    *,
    source_key: str,
    version_number: int | None = None,
) -> KnowledgeDeleteResult:
    document = (
        await session.execute(
            select(KnowledgeDocument)
            .where(KnowledgeDocument.source_key == source_key)
            .options(selectinload(KnowledgeDocument.versions))
        )
    ).scalar_one_or_none()
    if document is None:
        raise NotFoundError("Knowledge document not found")

    document_id = document.id
    document_source_key = document.source_key
    if version_number is None:
        versions_deleted = len(document.versions)
        chunks_deleted = (
            await session.scalar(
                select(func.count())
                .select_from(KnowledgeChunk)
                .join(
                    KnowledgeDocumentVersion,
                    KnowledgeChunk.version_id == KnowledgeDocumentVersion.id,
                )
                .where(KnowledgeDocumentVersion.document_id == document_id)
            )
            or 0
        )
        await session.delete(document)
        await session.commit()
        return KnowledgeDeleteResult(
            document_id=document_id,
            source_key=document_source_key,
            document_deleted=True,
            versions_deleted=versions_deleted,
            chunks_deleted=chunks_deleted,
        )

    version = next(
        (
            item
            for item in document.versions
            if item.version_number == version_number
        ),
        None,
    )
    if version is None:
        raise NotFoundError("Knowledge document version not found")

    chunks_deleted = (
        await session.scalar(
            select(func.count())
            .select_from(KnowledgeChunk)
            .where(KnowledgeChunk.version_id == version.id)
        )
        or 0
    )
    remaining = sorted(
        (item for item in document.versions if item.id != version.id),
        key=lambda item: item.version_number,
        reverse=True,
    )
    was_current = version.is_current
    await session.delete(version)
    await session.flush()
    if was_current and remaining:
        remaining[0].is_current = True
    elif was_current and not remaining:
        await session.delete(document)
        await session.commit()
        return KnowledgeDeleteResult(
            document_id=document_id,
            source_key=document_source_key,
            document_deleted=True,
            versions_deleted=1,
            chunks_deleted=chunks_deleted,
        )

    await session.commit()
    return KnowledgeDeleteResult(
        document_id=document_id,
        source_key=document_source_key,
        document_deleted=False,
        versions_deleted=1,
        chunks_deleted=chunks_deleted,
    )


async def _target_chunks(
    session: AsyncSession,
    *,
    source_key: str | None,
    include_superseded: bool,
) -> list[KnowledgeChunk]:
    filters: list[Any] = []
    if source_key is not None:
        filters.append(KnowledgeDocument.source_key == source_key)
    if not include_superseded:
        filters.append(KnowledgeDocumentVersion.is_current.is_(True))
    statement = (
        select(KnowledgeChunk)
        .join(
            KnowledgeDocumentVersion,
            KnowledgeChunk.version_id == KnowledgeDocumentVersion.id,
        )
        .join(
            KnowledgeDocument,
            KnowledgeDocumentVersion.document_id == KnowledgeDocument.id,
        )
        .where(*filters)
        .order_by(
            KnowledgeDocument.source_key.asc(),
            KnowledgeDocumentVersion.version_number.asc(),
            KnowledgeChunk.chunk_index.asc(),
            KnowledgeChunk.id.asc(),
        )
    )
    return list((await session.execute(statement)).scalars().all())


async def _mark_reindex_failed(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    embedding_set_id: uuid.UUID,
) -> None:
    async with session_factory() as session:
        await session.execute(
            delete(KnowledgeChunkEmbedding).where(
                KnowledgeChunkEmbedding.embedding_set_id == embedding_set_id
            )
        )
        await session.execute(
            update(KnowledgeEmbeddingSet)
            .where(KnowledgeEmbeddingSet.id == embedding_set_id)
            .values(
                status=EmbeddingSetStatus.FAILED.value,
                error_summary=(
                    "Reindex failed; the previous active embedding set was preserved."
                ),
            )
        )
        await session.commit()


async def reindex_knowledge(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    embedder: OllamaEmbeddingClient,
    source_key: str | None = None,
    include_superseded: bool = False,
    force: bool = False,
    batch_size: int = 32,
    max_chunks: int = 10000,
) -> KnowledgeReindexResult:
    spec = embedder.spec
    async with session_factory() as session:
        chunks = await _target_chunks(
            session,
            source_key=source_key,
            include_superseded=include_superseded,
        )
        active = await _active_set(session, spec)
        if not chunks:
            raise ValueError("no knowledge chunks available for reindexing")
        if len(chunks) > max_chunks:
            raise ValueError(
                f"reindex exceeds the maximum of {max_chunks} chunks"
            )
        if active is not None and not force:
            embedded_count = (
                await session.scalar(
                    select(func.count())
                    .select_from(KnowledgeChunkEmbedding)
                    .where(
                        KnowledgeChunkEmbedding.embedding_set_id == active.id,
                        KnowledgeChunkEmbedding.chunk_id.in_(
                            [chunk.id for chunk in chunks]
                        ),
                    )
                )
                or 0
            )
            if embedded_count == len(chunks):
                return KnowledgeReindexResult(
                    embedding_set_id=active.id,
                    embedding_model=spec.model,
                    embedding_dim=spec.dimension,
                    chunks_targeted=len(chunks),
                    chunks_embedded=0,
                    skipped=True,
                    previous_active_set_id=active.id,
                )

    async with session_factory() as session:
        building = KnowledgeEmbeddingSet(
            embedding_model=spec.model,
            embedding_dim=spec.dimension,
            status=EmbeddingSetStatus.BUILDING.value,
        )
        session.add(building)
        await session.commit()
        building_id = building.id

    chunks_embedded = 0
    try:
        for start in range(0, len(chunks), batch_size):
            batch = chunks[start : start + batch_size]
            vectors = await embedder.embed_texts([chunk.content for chunk in batch])
            if len(vectors) != len(batch):
                raise ValueError("embedding count does not match chunk count")
            async with session_factory() as session:
                for chunk, vector in zip(batch, vectors, strict=True):
                    session.add(
                        KnowledgeChunkEmbedding(
                            chunk_id=chunk.id,
                            embedding_set_id=building_id,
                            embedding=vector,
                        )
                    )
                await session.commit()
            chunks_embedded += len(batch)
    except Exception:
        await _mark_reindex_failed(
            session_factory,
            embedding_set_id=building_id,
        )
        raise

    async with session_factory() as session:
        embedded_count = (
            await session.scalar(
                select(func.count())
                .select_from(KnowledgeChunkEmbedding)
                .where(
                    KnowledgeChunkEmbedding.embedding_set_id == building_id
                )
            )
            or 0
        )
        if embedded_count != len(chunks):
            await _mark_reindex_failed(
                session_factory,
                embedding_set_id=building_id,
            )
            raise ValueError("reindex did not embed every targeted chunk")
        await session.execute(
            update(KnowledgeEmbeddingSet)
            .where(
                KnowledgeEmbeddingSet.embedding_model == spec.model,
                KnowledgeEmbeddingSet.embedding_dim == spec.dimension,
                KnowledgeEmbeddingSet.status == EmbeddingSetStatus.ACTIVE.value,
                KnowledgeEmbeddingSet.id != building_id,
            )
            .values(status=EmbeddingSetStatus.RETIRED.value)
        )
        building = await session.get(KnowledgeEmbeddingSet, building_id)
        assert building is not None
        building.status = EmbeddingSetStatus.ACTIVE.value
        building.completed_at = datetime.now(UTC)
        building.error_summary = None
        await session.commit()

    return KnowledgeReindexResult(
        embedding_set_id=building_id,
        embedding_model=spec.model,
        embedding_dim=spec.dimension,
        chunks_targeted=len(chunks),
        chunks_embedded=chunks_embedded,
        skipped=False,
        previous_active_set_id=active.id if active is not None else None,
    )
