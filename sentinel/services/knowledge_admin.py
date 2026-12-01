"""Knowledge document listing, version history, deletion, and reindexing."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from sentinel.enums import EmbeddingSetStatus, KnowledgeSourceType
from sentinel.errors import NotFoundError
from sentinel.models import (
    KnowledgeChunk,
    KnowledgeChunkEmbedding,
    KnowledgeDocument,
    KnowledgeDocumentVersion,
    KnowledgeEmbeddingSet,
)
from sentinel.services.knowledge_vectors import OllamaEmbeddingClient, active_set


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


def _document_filters(
    source_type: KnowledgeSourceType | None,
    publisher: str | None,
) -> list[Any]:
    filters: list[Any] = []
    if source_type is not None:
        filters.append(KnowledgeDocument.source_type == source_type.value)
    if publisher is not None:
        filters.append(KnowledgeDocument.publisher == publisher)
    return filters


async def list_knowledge_documents(
    session: AsyncSession,
    *,
    limit: int,
    offset: int,
    source_type: KnowledgeSourceType | None = None,
    publisher: str | None = None,
) -> tuple[list[KnowledgeDocumentSummary], int]:
    filters = _document_filters(source_type, publisher)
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
        active = await active_set(session, spec)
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
