"""Knowledge search and document listing API schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from sentinel.domain.knowledge import KnowledgeSourceType
from sentinel.schemas.common import Pagination


class KnowledgeSearchItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    document_id: uuid.UUID
    source_key: str
    version_id: uuid.UUID
    version_number: int
    version_label: str | None = None
    chunk_id: uuid.UUID
    chunk_index: int
    title: str
    source_url: str | None = None
    publisher: str
    source_type: KnowledgeSourceType
    content: str
    similarity: float


class KnowledgeSearchResponse(BaseModel):
    items: list[KnowledgeSearchItem]
    embedding_model: str
    embedding_dim: int
    active_embedding_set_id: uuid.UUID | None = None
    scanned_chunks: int
    limit: int
    returned: int


class KnowledgeDocumentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_key: str
    title: str
    publisher: str
    source_type: KnowledgeSourceType
    source_url: str | None = None
    version_number: int
    version_label: str | None = None
    content_hash: str
    ingested_at: datetime
    version_count: int
    chunk_count: int


class KnowledgeDocumentListResponse(BaseModel):
    items: list[KnowledgeDocumentRead]
    pagination: Pagination
