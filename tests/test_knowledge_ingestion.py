from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import func, select

from sentinel.models import (
    KnowledgeChunk,
    KnowledgeChunkEmbedding,
    KnowledgeDocument,
    KnowledgeDocumentVersion,
    KnowledgeEmbeddingSet,
)
from sentinel.services.knowledge_admin import (
    list_knowledge_documents,
    list_knowledge_versions,
)
from sentinel.services.knowledge_ingest import ingest_manifest
from tests.fakes import FakeEmbeddingClient


def _write_manifest(
    root: Path,
    *,
    path: str = "doc.md",
    source_key: str = "test:doc",
    title: str = "Test document",
    publisher: str = "Test Publisher",
    source_type: str = "other",
) -> Path:
    manifest = {
        "documents": [
            {
                "source_key": source_key,
                "path": path,
                "title": title,
                "source_url": "https://example.test/doc",
                "publisher": publisher,
                "source_type": source_type,
                "version_label": "v1",
            }
        ]
    }
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path


async def _ingest(
    factory,
    manifest_path: Path,
    embedder: FakeEmbeddingClient,
):
    return await ingest_manifest(
        factory,
        embedder=embedder,
        manifest_path=manifest_path,
        chunk_chars=100,
        chunk_overlap=10,
        max_document_bytes=10000,
        max_chunks_per_document=20,
        max_manifest_entries=20,
    )


async def test_ingest_creates_versioned_document_and_embeddings(
    knowledge_session_factory,
    tmp_path,
) -> None:
    (tmp_path / "doc.md").write_text(
        "Sysmon Event ID 1 records process creation.",
        encoding="utf-8",
    )
    manifest = _write_manifest(tmp_path)
    embedder = FakeEmbeddingClient(dimension=4, default=[1.0, 0.0, 0.0, 0.0])

    result = await _ingest(knowledge_session_factory, manifest, embedder)

    assert result.documents_ingested == 1
    assert result.versions_created == 1
    assert result.chunks_created == 1
    assert result.embeddings_created == 1
    async with knowledge_session_factory() as session:
        document = (
            await session.execute(select(KnowledgeDocument))
        ).scalar_one()
        version = (
            await session.execute(select(KnowledgeDocumentVersion))
        ).scalar_one()
        chunk = (await session.execute(select(KnowledgeChunk))).scalar_one()
        embedding = (
            await session.execute(select(KnowledgeChunkEmbedding))
        ).scalar_one()
        active = (
            await session.execute(select(KnowledgeEmbeddingSet))
        ).scalar_one()

    assert document.source_key == "test:doc"
    assert version.version_number == 1
    assert version.is_current is True
    assert chunk.version_id == version.id
    assert embedding.chunk_id == chunk.id
    assert active.status == "active"


async def test_reingesting_same_content_is_idempotent(
    knowledge_session_factory,
    tmp_path,
) -> None:
    (tmp_path / "doc.md").write_text("Stable content.", encoding="utf-8")
    manifest = _write_manifest(tmp_path)
    embedder = FakeEmbeddingClient(dimension=4)

    first = await _ingest(knowledge_session_factory, manifest, embedder)
    second = await _ingest(knowledge_session_factory, manifest, embedder)

    assert first.documents_ingested == 1
    assert second.documents_skipped == 1
    assert second.versions_created == 0
    async with knowledge_session_factory() as session:
        count = await session.scalar(
            select(func.count()).select_from(KnowledgeDocumentVersion)
        )
    assert count == 1


async def test_changed_content_creates_coexisting_version(
    knowledge_session_factory,
    tmp_path,
) -> None:
    (tmp_path / "doc.md").write_text("Version one content.", encoding="utf-8")
    manifest = _write_manifest(tmp_path)
    embedder = FakeEmbeddingClient(dimension=4)

    await _ingest(knowledge_session_factory, manifest, embedder)
    (tmp_path / "doc.md").write_text("Version two content.", encoding="utf-8")
    result = await _ingest(knowledge_session_factory, manifest, embedder)

    assert result.versions_created == 1
    async with knowledge_session_factory() as session:
        documents, total = await list_knowledge_documents(
            session, limit=10, offset=0
        )
        versions, version_total = await list_knowledge_versions(
            session,
            source_key="test:doc",
            include_superseded=True,
            limit=10,
            offset=0,
        )

    assert total == 1
    assert documents[0].version_count == 2
    assert version_total == 2
    assert [item.version_number for item in versions] == [2, 1]
    assert versions[0].is_current is True
    assert versions[1].is_current is False


async def test_manifest_rejects_path_traversal_and_unsupported_files(
    knowledge_session_factory,
    tmp_path,
) -> None:
    manifest = _write_manifest(tmp_path, path="../outside.md")
    (tmp_path.parent / "outside.md").write_text("outside", encoding="utf-8")

    with pytest.raises(ValueError, match="escapes"):
        await _ingest(
            knowledge_session_factory,
            manifest,
            FakeEmbeddingClient(dimension=4),
        )

    (tmp_path / "doc.exe").write_text("not text", encoding="utf-8")
    manifest = _write_manifest(tmp_path, path="doc.exe")
    with pytest.raises(ValueError, match="unsupported"):
        await _ingest(
            knowledge_session_factory,
            manifest,
            FakeEmbeddingClient(dimension=4),
        )


async def test_embedding_failure_rolls_back_the_version(
    knowledge_session_factory,
    tmp_path,
) -> None:
    (tmp_path / "doc.md").write_text("Content to embed.", encoding="utf-8")
    manifest = _write_manifest(tmp_path)
    embedder = FakeEmbeddingClient(
        dimension=4,
        error=RuntimeError("embedding unavailable"),
    )

    with pytest.raises(RuntimeError, match="embedding unavailable"):
        await _ingest(knowledge_session_factory, manifest, embedder)

    async with knowledge_session_factory() as session:
        documents = await session.scalar(
            select(func.count()).select_from(KnowledgeDocument)
        )
        versions = await session.scalar(
            select(func.count()).select_from(KnowledgeDocumentVersion)
        )
        chunks = await session.scalar(
            select(func.count()).select_from(KnowledgeChunk)
        )
    assert documents == 0
    assert versions == 0
    assert chunks == 0
