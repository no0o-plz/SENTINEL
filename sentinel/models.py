"""Persistent endpoint and canonical event models."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    false,
    func,
    text,
)
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
)
from sqlalchemy.orm import (
    relationship as orm_relationship,
)

from sentinel.db import Base
from sentinel.enums import (
    KNOWLEDGE_EMBEDDING_DIMENSION,
    CaseSeverity,
    CaseStatus,
    EmbeddingSetStatus,
    FindingConfidence,
    KnowledgeSourceType,
    ReportValidationStatus,
)

_KNOWLEDGE_SOURCE_TYPE_SQL = ", ".join(
    f"'{item.value}'" for item in KnowledgeSourceType
)
_EMBEDDING_SET_STATUS_SQL = ", ".join(
    f"'{item.value}'" for item in EmbeddingSetStatus
)


class Endpoint(Base):
    __tablename__ = "endpoints"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    wazuh_agent_id: Mapped[str] = mapped_column(
        String(32), unique=True, nullable=False
    )
    hostname: Mapped[str | None] = mapped_column(String(255))
    platform: Mapped[str | None] = mapped_column(String(64))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    events: Mapped[list[Event]] = orm_relationship(back_populates="endpoint")


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint(
            "source_system",
            "source_event_id",
            name="uq_events_source",
        ),
        Index("ix_events_endpoint_process_guid", "endpoint_id", "process_guid"),
        Index(
            "ix_events_endpoint_parent_process_guid",
            "endpoint_id",
            "parent_process_guid",
        ),
        Index("ix_events_endpoint_event_time", "endpoint_id", "event_time"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    source_system: Mapped[str] = mapped_column(String(32), nullable=False)
    source_event_id: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    source_index: Mapped[str] = mapped_column(String(255), nullable=False)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("endpoints.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    event_kind: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_code: Mapped[str | None] = mapped_column(String(64))
    username: Mapped[str | None] = mapped_column(String(255))
    process_name: Mapped[str | None] = mapped_column(String(255))
    process_id: Mapped[int | None] = mapped_column(Integer)
    process_guid: Mapped[str | None] = mapped_column(String(64))
    parent_process: Mapped[str | None] = mapped_column(String(255))
    parent_process_guid: Mapped[str | None] = mapped_column(String(64))
    parent_process_id: Mapped[int | None] = mapped_column(Integer)
    command_line: Mapped[str | None] = mapped_column(Text)
    hashes_json: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    raw_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    endpoint: Mapped[Endpoint] = orm_relationship(back_populates="events")
    evidence_links: Mapped[list[CaseEvidence]] = orm_relationship(back_populates="event")
    findings: Mapped[list[CaseFinding]] = orm_relationship(back_populates="anchor_event")


class Case(Base):
    __tablename__ = "cases"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open','investigating','closed')",
            name="ck_cases_status",
        ),
        CheckConstraint(
            "severity IN ('low','medium','high','critical')",
            name="ck_cases_severity",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=CaseStatus.OPEN.value,
        server_default=CaseStatus.OPEN.value,
    )
    severity: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=CaseSeverity.MEDIUM.value,
        server_default=CaseSeverity.MEDIUM.value,
    )
    analyst_summary: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    evidence_links: Mapped[list[CaseEvidence]] = orm_relationship(
        back_populates="case",
        cascade="all, delete-orphan",
    )
    findings: Mapped[list[CaseFinding]] = orm_relationship(
        back_populates="case",
        cascade="all, delete-orphan",
    )
    reports: Mapped[list[CaseReport]] = orm_relationship(
        back_populates="case",
        cascade="all, delete-orphan",
    )


class CaseEvidence(Base):
    __tablename__ = "case_evidence"
    __table_args__ = (
        UniqueConstraint(
            "case_id",
            "event_id",
            name="uq_case_evidence_case_event",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    case_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("events.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    relationship: Mapped[str] = mapped_column(String(64), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    case: Mapped[Case] = orm_relationship(back_populates="evidence_links")
    event: Mapped[Event] = orm_relationship(back_populates="evidence_links")


class CaseFinding(Base):
    __tablename__ = "case_findings"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    case_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1", server_default="1"
    )
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=FindingConfidence.HIGH.value,
        server_default=FindingConfidence.HIGH.value,
    )
    anchor_event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("events.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    matched_event_ids: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    case: Mapped[Case] = orm_relationship(back_populates="findings")
    anchor_event: Mapped[Event] = orm_relationship(back_populates="findings")


class CaseReport(Base):
    __tablename__ = "case_reports"
    __table_args__ = (
        CheckConstraint(
            "validation_status IN ('validated','rejected','failed')",
            name="ck_case_reports_validation_status",
        ),
        CheckConstraint(
            "analyst_verdict IS NULL OR analyst_verdict IN ('confirmed','disputed','inconclusive')",
            name="ck_case_reports_analyst_verdict",
        ),
        Index("ix_case_reports_case_generated", "case_id", "generated_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    case_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    prompt_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1", server_default="1"
    )
    packet_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    validation_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ReportValidationStatus.VALIDATED.value,
        server_default=ReportValidationStatus.VALIDATED.value,
    )
    report_json: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    error_summary: Mapped[str | None] = mapped_column(String(255))
    analyst_verdict: Mapped[str | None] = mapped_column(String(32))
    analyst_note: Mapped[str | None] = mapped_column(String(1000))

    case: Mapped[Case] = orm_relationship(back_populates="reports")


class KnowledgeDocument(Base):
    __tablename__ = "knowledge_documents"
    __table_args__ = (
        CheckConstraint(
            f"source_type IN ({_KNOWLEDGE_SOURCE_TYPE_SQL})",
            name="ck_knowledge_documents_source_type",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    source_key: Mapped[str] = mapped_column(
        String(255), nullable=False, unique=True
    )
    publisher: Mapped[str] = mapped_column(String(255), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    canonical_url: Mapped[str | None] = mapped_column(String(2048))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    versions: Mapped[list[KnowledgeDocumentVersion]] = orm_relationship(
        back_populates="document",
        cascade="all, delete-orphan",
    )


class KnowledgeDocumentVersion(Base):
    __tablename__ = "knowledge_document_versions"
    __table_args__ = (
        UniqueConstraint(
            "document_id",
            "version_number",
            name="uq_knowledge_versions_document_number",
        ),
        UniqueConstraint(
            "document_id",
            "content_hash",
            name="uq_knowledge_versions_document_hash",
        ),
        Index(
            "uq_knowledge_versions_current",
            "document_id",
            unique=True,
            sqlite_where=text("is_current = 1"),
            postgresql_where=text("is_current"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("knowledge_documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    version_label: Mapped[str | None] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(2048))
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    is_current: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    document: Mapped[KnowledgeDocument] = orm_relationship(
        back_populates="versions"
    )
    chunks: Mapped[list[KnowledgeChunk]] = orm_relationship(
        back_populates="version",
        cascade="all, delete-orphan",
    )


class KnowledgeChunk(Base):
    __tablename__ = "knowledge_chunks"
    __table_args__ = (
        UniqueConstraint(
            "version_id",
            "chunk_index",
            name="uq_knowledge_chunks_version_index",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    version_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("knowledge_document_versions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    version: Mapped[KnowledgeDocumentVersion] = orm_relationship(
        back_populates="chunks"
    )
    embeddings: Mapped[list[KnowledgeChunkEmbedding]] = orm_relationship(
        back_populates="chunk",
        cascade="all, delete-orphan",
    )


class KnowledgeEmbeddingSet(Base):
    __tablename__ = "knowledge_embedding_sets"
    __table_args__ = (
        CheckConstraint(
            f"status IN ({_EMBEDDING_SET_STATUS_SQL})",
            name="ck_knowledge_embedding_sets_status",
        ),
        Index(
            "uq_knowledge_embedding_sets_active",
            "embedding_model",
            "embedding_dim",
            unique=True,
            sqlite_where=text("status = 'active'"),
            postgresql_where=text("status = 'active'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    embedding_model: Mapped[str] = mapped_column(String(128), nullable=False)
    embedding_dim: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=EmbeddingSetStatus.BUILDING.value,
        server_default=EmbeddingSetStatus.BUILDING.value,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    error_summary: Mapped[str | None] = mapped_column(Text)

    embeddings: Mapped[list[KnowledgeChunkEmbedding]] = orm_relationship(
        back_populates="embedding_set",
        cascade="all, delete-orphan",
    )


class KnowledgeChunkEmbedding(Base):
    __tablename__ = "knowledge_chunk_embeddings"
    __table_args__ = (
        UniqueConstraint(
            "chunk_id",
            "embedding_set_id",
            name="uq_knowledge_chunk_embeddings_chunk_set",
        ),
        Index(
            "ix_knowledge_chunk_embeddings_embedding",
            "embedding",
            postgresql_using="hnsw",
            postgresql_ops={"embedding": "vector_cosine_ops"},
        ),
        Index(
            "ix_knowledge_chunk_embeddings_set_id",
            "embedding_set_id",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    chunk_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("knowledge_chunks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    embedding_set_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("knowledge_embedding_sets.id", ondelete="CASCADE"),
        nullable=False,
    )
    embedding: Mapped[list[float]] = mapped_column(
        Vector(KNOWLEDGE_EMBEDDING_DIMENSION).with_variant(JSON, "sqlite"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    chunk: Mapped[KnowledgeChunk] = orm_relationship(back_populates="embeddings")
    embedding_set: Mapped[KnowledgeEmbeddingSet] = orm_relationship(
        back_populates="embeddings"
    )
