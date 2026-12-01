from __future__ import annotations

import json
from collections.abc import AsyncIterator

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel.core.errors import UpstreamConnectionError
from sentinel.db.base import Base
from sentinel.knowledge.service import ingest_manifest
from sentinel.main import create_app
from tests.fakes import FakeEmbeddingClient


@pytest.fixture
async def knowledge_api(
    configured_settings,
    tmp_path,
) -> AsyncIterator[tuple[httpx.AsyncClient, async_sessionmaker, FakeEmbeddingClient]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/api.db")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    embedder = FakeEmbeddingClient(
        dimension=4,
        default=[1.0, 0.0, 0.0, 0.0],
        vectors={"process creation": [1.0, 0.0, 0.0, 0.0]},
    )
    app = create_app(settings=configured_settings)
    app.state.db_session_factory = factory
    app.state.embedding_client = embedder

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
    ) as client:
        yield client, factory, embedder

    await engine.dispose()


async def _seed(factory, tmp_path) -> None:
    (tmp_path / "doc.md").write_text(
        "Sysmon process creation telemetry.",
        encoding="utf-8",
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "source_key": "microsoft:sysmon-1",
                        "path": "doc.md",
                        "title": "Sysmon Event 1",
                        "source_url": "https://example.test/sysmon",
                        "publisher": "Microsoft",
                        "source_type": "microsoft",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    embedder = FakeEmbeddingClient(dimension=4, default=[1.0, 0.0, 0.0, 0.0])
    await ingest_manifest(
        factory,
        embedder=embedder,
        manifest_path=manifest,
        chunk_chars=100,
        chunk_overlap=10,
        max_document_bytes=10000,
        max_chunks_per_document=10,
        max_manifest_entries=10,
    )


async def test_knowledge_search_and_document_listing(knowledge_api, tmp_path) -> None:
    client, factory, _ = knowledge_api
    await _seed(factory, tmp_path)

    search = await client.get(
        "/api/knowledge/search",
        params={"q": "process creation", "limit": 5},
    )
    assert search.status_code == 200
    body = search.json()
    assert body["embedding_model"] == "fake-embed"
    assert body["embedding_dim"] == 4
    assert body["returned"] == 1
    assert body["items"][0]["source_key"] == "microsoft:sysmon-1"
    assert body["items"][0]["similarity"] == 1.0

    listing = await client.get(
        "/api/knowledge/documents",
        params={"source_type": "microsoft"},
    )
    assert listing.status_code == 200
    listing_body = listing.json()
    assert listing_body["pagination"]["total"] == 1
    assert listing_body["items"][0]["source_key"] == "microsoft:sysmon-1"
    assert listing_body["items"][0]["version_count"] == 1


async def test_knowledge_search_validates_bounds(knowledge_api, tmp_path) -> None:
    client, factory, _ = knowledge_api
    await _seed(factory, tmp_path)

    too_many = await client.get(
        "/api/knowledge/search",
        params={"q": "process creation", "limit": 21},
    )
    assert too_many.status_code == 422

    blank = await client.get(
        "/api/knowledge/search",
        params={"q": "   "},
    )
    assert blank.status_code == 422

    bad_similarity = await client.get(
        "/api/knowledge/search",
        params={"q": "process creation", "min_similarity": 2},
    )
    assert bad_similarity.status_code == 422

    too_many_docs = await client.get(
        "/api/knowledge/documents",
        params={"limit": 101},
    )
    assert too_many_docs.status_code == 422


async def test_knowledge_search_maps_embedding_failure(
    knowledge_api,
    tmp_path,
) -> None:
    client, factory, _ = knowledge_api
    await _seed(factory, tmp_path)
    client._transport.app.state.embedding_client = FakeEmbeddingClient(
        dimension=4,
        error=UpstreamConnectionError("embedding unavailable"),
    )

    response = await client.get(
        "/api/knowledge/search",
        params={"q": "process creation"},
    )

    assert response.status_code == 502


async def test_knowledge_routes_require_database(unconfigured_client) -> None:
    response = await unconfigured_client.get(
        "/api/knowledge/documents"
    )

    assert response.status_code == 503
    assert "DATABASE_URL" in response.json()["detail"]
