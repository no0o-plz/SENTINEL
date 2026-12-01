"""Bounded semantic knowledge search."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.enums import KnowledgeSourceType
from sentinel.models import (
    KnowledgeChunk,
    KnowledgeChunkEmbedding,
    KnowledgeDocument,
    KnowledgeDocumentVersion,
    KnowledgeEmbeddingSet,
)
from sentinel.services.knowledge_vectors import (
    OllamaEmbeddingClient,
    active_set,
    cosine_similarity,
)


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
    active = await active_set(session, spec)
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
