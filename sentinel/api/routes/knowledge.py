"""Bounded knowledge search and document listing routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from sentinel.api.deps import (
    DatabaseSessionDep,
    EmbeddingClientDep,
    SettingsDep,
)
from sentinel.api.params import (
    KnowledgeQueryParam,
    KnowledgeSourceTypeParam,
    LimitParam,
    MinSimilarityParam,
    OffsetParam,
    PublisherParam,
)
from sentinel.knowledge.service import (
    list_knowledge_documents,
    search_knowledge,
)
from sentinel.schemas.common import Pagination
from sentinel.schemas.knowledge import (
    KnowledgeDocumentListResponse,
    KnowledgeDocumentRead,
    KnowledgeSearchItem,
    KnowledgeSearchResponse,
)

router = APIRouter(tags=["knowledge"])


@router.get("/knowledge/search", response_model=KnowledgeSearchResponse)
async def search_knowledge_route(
    settings: SettingsDep,
    session: DatabaseSessionDep,
    embedder: EmbeddingClientDep,
    q: KnowledgeQueryParam,
    limit: LimitParam = 5,
    min_similarity: MinSimilarityParam = None,
    source_type: KnowledgeSourceTypeParam = None,
    publisher: PublisherParam = None,
) -> KnowledgeSearchResponse:
    if limit > 20:
        raise HTTPException(status_code=422, detail="limit must not exceed 20")

    result = await search_knowledge(
        session,
        query=q,
        embedder=embedder,
        limit=limit,
        min_similarity=min_similarity,
        source_type=source_type,
        publisher=publisher,
        max_scan_chunks=settings.knowledge_max_search_chunks,
    )
    return KnowledgeSearchResponse(
        items=[
            KnowledgeSearchItem.model_validate(item) for item in result.items
        ],
        embedding_model=result.embedding_model,
        embedding_dim=result.embedding_dim,
        active_embedding_set_id=result.active_embedding_set_id,
        scanned_chunks=result.scanned_chunks,
        limit=limit,
        returned=len(result.items),
    )


@router.get(
    "/knowledge/documents",
    response_model=KnowledgeDocumentListResponse,
)
async def list_knowledge_documents_route(
    settings: SettingsDep,
    session: DatabaseSessionDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    source_type: KnowledgeSourceTypeParam = None,
    publisher: PublisherParam = None,
) -> KnowledgeDocumentListResponse:
    if limit > settings.knowledge_max_page_size:
        raise HTTPException(
            status_code=422,
            detail=(
                "limit must not exceed "
                f"{settings.knowledge_max_page_size}"
            ),
        )

    documents, total = await list_knowledge_documents(
        session,
        limit=limit,
        offset=offset,
        source_type=source_type,
        publisher=publisher,
    )
    return KnowledgeDocumentListResponse(
        items=[
            KnowledgeDocumentRead.model_validate(document)
            for document in documents
        ],
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=total,
            returned=len(documents),
        ),
    )
