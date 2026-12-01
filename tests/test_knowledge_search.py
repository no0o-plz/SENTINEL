from __future__ import annotations

from sentinel.db.models import (
    KnowledgeChunk,
    KnowledgeChunkEmbedding,
    KnowledgeDocument,
    KnowledgeDocumentVersion,
    KnowledgeEmbeddingSet,
)
from sentinel.domain.knowledge import KnowledgeSourceType
from sentinel.knowledge.service import search_knowledge
from tests.fakes import FakeEmbeddingClient


async def _active_set(session, *, model: str = "fake-embed", dim: int = 4):
    existing = (
        await session.execute(
            KnowledgeEmbeddingSet.__table__.select().where(
                KnowledgeEmbeddingSet.embedding_model == model,
                KnowledgeEmbeddingSet.embedding_dim == dim,
                KnowledgeEmbeddingSet.status == "active",
            )
        )
    ).first()
    if existing:
        return await session.get(KnowledgeEmbeddingSet, existing.id)
    embedding_set = KnowledgeEmbeddingSet(
        embedding_model=model,
        embedding_dim=dim,
        status="active",
    )
    session.add(embedding_set)
    await session.flush()
    return embedding_set


async def _seed_document(
    session,
    *,
    source_key: str,
    vector: list[float],
    content: str = "knowledge content",
    publisher: str = "Publisher",
    source_type: KnowledgeSourceType = KnowledgeSourceType.OTHER,
    version_number: int = 1,
    is_current: bool = True,
    model: str = "fake-embed",
    dim: int = 4,
    active_set=None,
) -> KnowledgeChunk:
    if active_set is None:
        active_set = await _active_set(session, model=model, dim=dim)
    document = (
        await session.execute(
            KnowledgeDocument.__table__.select().where(
                KnowledgeDocument.source_key == source_key
            )
        )
    ).first()
    if document:
        document_record = await session.get(KnowledgeDocument, document.id)
    else:
        document_record = KnowledgeDocument(
            source_key=source_key,
            publisher=publisher,
            source_type=source_type.value,
            canonical_url=f"https://example.test/{source_key}",
        )
        session.add(document_record)
        await session.flush()
    version = KnowledgeDocumentVersion(
        document_id=document_record.id,
        version_number=version_number,
        version_label=f"v{version_number}",
        title=f"Title {source_key}",
        source_url=f"https://example.test/{source_key}",
        content_hash=f"hash-{source_key}-{version_number}",
        metadata_json={},
        is_current=is_current,
    )
    session.add(version)
    await session.flush()
    chunk = KnowledgeChunk(
        version_id=version.id,
        chunk_index=0,
        content=content,
        metadata_json={},
    )
    session.add(chunk)
    await session.flush()
    session.add(
        KnowledgeChunkEmbedding(
            chunk_id=chunk.id,
            embedding_set_id=active_set.id,
            embedding=vector,
        )
    )
    await session.commit()
    return chunk


async def test_search_returns_raw_cosine_similarity_and_deterministic_order(
    knowledge_session_factory,
) -> None:
    async with knowledge_session_factory() as session:
        await _seed_document(
            session,
            source_key="a",
            vector=[1.0, 0.0, 0.0, 0.0],
        )
        await _seed_document(
            session,
            source_key="b",
            vector=[0.8, 0.6, 0.0, 0.0],
        )
        await _seed_document(
            session,
            source_key="c",
            vector=[0.0, 1.0, 0.0, 0.0],
        )
        embedder = FakeEmbeddingClient(
            dimension=4,
            vectors={"query": [1.0, 0.0, 0.0, 0.0]},
        )

        result = await search_knowledge(
            session,
            query="query",
            embedder=embedder,
            limit=3,
        )

    assert [item.source_key for item in result.items] == ["a", "b", "c"]
    assert result.items[0].similarity == 1.0
    assert result.items[1].similarity == 0.8
    assert all(item.similarity <= 1.0 for item in result.items)


async def test_search_applies_minimum_similarity(
    knowledge_session_factory,
) -> None:
    async with knowledge_session_factory() as session:
        await _seed_document(session, source_key="a", vector=[1.0, 0.0, 0.0, 0.0])
        await _seed_document(session, source_key="b", vector=[0.8, 0.6, 0.0, 0.0])
        embedder = FakeEmbeddingClient(
            dimension=4,
            vectors={"query": [1.0, 0.0, 0.0, 0.0]},
        )

        result = await search_knowledge(
            session,
            query="query",
            embedder=embedder,
            limit=5,
            min_similarity=0.9,
        )

    assert [item.source_key for item in result.items] == ["a"]


async def test_search_filters_and_current_versions_only(
    knowledge_session_factory,
) -> None:
    async with knowledge_session_factory() as session:
        active = await _active_set(session)
        await _seed_document(
            session,
            source_key="old",
            vector=[1.0, 0.0, 0.0, 0.0],
            version_number=1,
            is_current=False,
            active_set=active,
        )
        await _seed_document(
            session,
            source_key="old",
            vector=[0.0, 1.0, 0.0, 0.0],
            version_number=2,
            is_current=True,
            active_set=active,
        )
        await _seed_document(
            session,
            source_key="mitre",
            vector=[0.0, 0.0, 1.0, 0.0],
            publisher="MITRE",
            source_type=KnowledgeSourceType.MITRE,
            active_set=active,
        )
        embedder = FakeEmbeddingClient(
            dimension=4,
            vectors={"query": [1.0, 0.0, 0.0, 0.0]},
        )

        result = await search_knowledge(
            session,
            query="query",
            embedder=embedder,
            limit=5,
            source_type=KnowledgeSourceType.MITRE,
        )

    assert [item.source_key for item in result.items] == ["mitre"]


async def test_search_never_falls_back_to_another_embedding_model(
    knowledge_session_factory,
) -> None:
    async with knowledge_session_factory() as session:
        other_set = KnowledgeEmbeddingSet(
            embedding_model="other-model",
            embedding_dim=4,
            status="active",
        )
        session.add(other_set)
        await session.flush()
        await _seed_document(
            session,
            source_key="other",
            vector=[1.0, 0.0, 0.0, 0.0],
            model="other-model",
            active_set=other_set,
        )
        embedder = FakeEmbeddingClient(
            model="fake-embed",
            dimension=4,
            vectors={"query": [1.0, 0.0, 0.0, 0.0]},
        )

        result = await search_knowledge(
            session,
            query="query",
            embedder=embedder,
            limit=5,
        )

    assert result.items == []
    assert result.active_embedding_set_id is None


async def test_search_is_bounded_and_deterministic_on_ties(
    knowledge_session_factory,
) -> None:
    async with knowledge_session_factory() as session:
        for source_key in ("b", "a"):
            await _seed_document(
                session,
                source_key=source_key,
                vector=[1.0, 0.0, 0.0, 0.0],
            )
        embedder = FakeEmbeddingClient(
            dimension=4,
            vectors={"query": [1.0, 0.0, 0.0, 0.0]},
        )

        result = await search_knowledge(
            session,
            query="query",
            embedder=embedder,
            limit=1,
        )

    assert len(result.items) == 1
    assert result.items[0].source_key == "a"
