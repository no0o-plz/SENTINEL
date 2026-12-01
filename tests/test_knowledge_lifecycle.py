from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import func, select

from sentinel.models import (
    Case,
    Endpoint,
    Event,
    KnowledgeChunk,
    KnowledgeChunkEmbedding,
    KnowledgeDocument,
    KnowledgeDocumentVersion,
    KnowledgeEmbeddingSet,
)
from sentinel.services.knowledge_admin import (
    delete_knowledge,
    list_knowledge_versions,
    reindex_knowledge,
)
from sentinel.services.knowledge_ingest import ingest_manifest
from tests.fakes import FakeEmbeddingClient


def _manifest(root: Path, content: str) -> Path:
    (root / "doc.md").write_text(content, encoding="utf-8")
    path = root / "manifest.json"
    path.write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "source_key": "doc:one",
                        "path": "doc.md",
                        "title": "Document one",
                        "publisher": "Publisher",
                        "source_type": "other",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


async def _ingest(factory, manifest: Path, embedder: FakeEmbeddingClient):
    return await ingest_manifest(
        factory,
        embedder=embedder,
        manifest_path=manifest,
        chunk_chars=40,
        chunk_overlap=5,
        max_document_bytes=10000,
        max_chunks_per_document=20,
        max_manifest_entries=20,
    )


async def test_delete_document_cascades_only_to_knowledge_tables(
    knowledge_session_factory,
    tmp_path,
) -> None:
    manifest = _manifest(tmp_path, "Knowledge content for deletion.")
    embedder = FakeEmbeddingClient(dimension=4)
    await _ingest(knowledge_session_factory, manifest, embedder)

    async with knowledge_session_factory() as session:
        endpoint = Endpoint(
            wazuh_agent_id="003",
            hostname="host",
            metadata_json={},
        )
        session.add(endpoint)
        await session.flush()
        event = Event(
            source_system="wazuh-archive",
            source_event_id="event-1",
            source_index="wazuh-archives-4.x-2026.11.30",
            endpoint_id=endpoint.id,
            event_time=datetime(2026, 11, 30, tzinfo=UTC),
            event_kind="sysmon",
            raw_json={},
        )
        case = Case(title="Case", severity="medium", status="open")
        session.add_all([event, case])
        await session.commit()

        result = await delete_knowledge(session, source_key="doc:one")
        documents = await session.scalar(
            select(func.count()).select_from(KnowledgeDocument)
        )
        versions = await session.scalar(
            select(func.count()).select_from(KnowledgeDocumentVersion)
        )
        chunks = await session.scalar(
            select(func.count()).select_from(KnowledgeChunk)
        )
        embeddings = await session.scalar(
            select(func.count()).select_from(KnowledgeChunkEmbedding)
        )
        events = await session.scalar(select(func.count()).select_from(Event))
        cases = await session.scalar(select(func.count()).select_from(Case))

    assert result.document_deleted is True
    assert result.versions_deleted == 1
    assert result.chunks_deleted == 1
    assert documents == 0
    assert versions == 0
    assert chunks == 0
    assert embeddings == 0
    assert events == 1
    assert cases == 1


async def test_deleting_current_version_promotes_previous(
    knowledge_session_factory,
    tmp_path,
) -> None:
    embedder = FakeEmbeddingClient(dimension=4)
    await _ingest(
        knowledge_session_factory,
        _manifest(tmp_path, "First version."),
        embedder,
    )
    await _ingest(
        knowledge_session_factory,
        _manifest(tmp_path, "Second version."),
        embedder,
    )

    async with knowledge_session_factory() as session:
        result = await delete_knowledge(
            session,
            source_key="doc:one",
            version_number=2,
        )
        versions, total = await list_knowledge_versions(
            session,
            source_key="doc:one",
            include_superseded=True,
            limit=10,
            offset=0,
        )

    assert result.document_deleted is False
    assert total == 1
    assert versions[0].version_number == 1
    assert versions[0].is_current is True


async def test_failed_reindex_preserves_previous_active_set(
    knowledge_session_factory,
    tmp_path,
) -> None:
    content = "A" * 90
    manifest = _manifest(tmp_path, content)
    embedder = FakeEmbeddingClient(dimension=4)
    await _ingest(knowledge_session_factory, manifest, embedder)

    async with knowledge_session_factory() as session:
        previous = (
            await session.execute(
                select(KnowledgeEmbeddingSet).where(
                    KnowledgeEmbeddingSet.status == "active"
                )
            )
        ).scalar_one()
        previous_id = previous.id
        chunk_count = await session.scalar(
            select(func.count()).select_from(KnowledgeChunk)
        )

    failing = FakeEmbeddingClient(
        dimension=4,
        error=RuntimeError("embedding failure"),
        fail_after_calls=1,
    )
    with pytest.raises(RuntimeError, match="embedding failure"):
        await reindex_knowledge(
            knowledge_session_factory,
            embedder=failing,
            force=True,
            batch_size=1,
        )

    async with knowledge_session_factory() as session:
        previous = await session.get(KnowledgeEmbeddingSet, previous_id)
        sets = list(
            (
                await session.execute(
                    select(KnowledgeEmbeddingSet).order_by(
                        KnowledgeEmbeddingSet.created_at.asc()
                    )
                )
            )
            .scalars()
            .all()
        )
        failed = next(item for item in sets if item.id != previous_id)

    assert chunk_count > 1
    assert previous is not None
    assert previous.status == "active"
    assert failed.status == "failed"
    assert failed.error_summary is not None


async def test_successful_reindex_retires_previous_set(
    knowledge_session_factory,
    tmp_path,
) -> None:
    manifest = _manifest(tmp_path, "Reindex this content.")
    embedder = FakeEmbeddingClient(dimension=4)
    await _ingest(knowledge_session_factory, manifest, embedder)

    async with knowledge_session_factory() as session:
        previous = (
            await session.execute(
                select(KnowledgeEmbeddingSet).where(
                    KnowledgeEmbeddingSet.status == "active"
                )
            )
        ).scalar_one()
        previous_id = previous.id

    result = await reindex_knowledge(
        knowledge_session_factory,
        embedder=embedder,
        force=True,
    )

    async with knowledge_session_factory() as session:
        old = await session.get(KnowledgeEmbeddingSet, previous_id)
        new = await session.get(KnowledgeEmbeddingSet, result.embedding_set_id)

    assert result.skipped is False
    assert old is not None and old.status == "retired"
    assert new is not None and new.status == "active"
