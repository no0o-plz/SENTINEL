from __future__ import annotations

import asyncio
import json
import os
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel.config import get_settings
from sentinel.models import KnowledgeEmbeddingSet
from sentinel.services.knowledge_admin import reindex_knowledge
from sentinel.services.knowledge_ingest import ingest_manifest
from sentinel.services.knowledge_query import search_knowledge
from tests.fakes import FakeEmbeddingClient

pytestmark = pytest.mark.postgres


def _admin_url() -> str:
    url = os.environ.get("SENTINEL_TEST_POSTGRES_ADMIN_URL")
    if not url:
        pytest.skip(
            "set SENTINEL_TEST_POSTGRES_ADMIN_URL to a disposable PostgreSQL "
            "admin database to run pgvector integration tests"
        )
    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql":
        pytest.skip("SENTINEL_TEST_POSTGRES_ADMIN_URL must be a PostgreSQL URL")
    return url


async def test_postgres_pgvector_ingest_search_and_reindex(tmp_path, monkeypatch) -> None:
    admin_url = _admin_url()
    parsed_admin = make_url(admin_url)
    temp_database = f"sentinel_test_{uuid.uuid4().hex}"
    test_url = parsed_admin.set(database=temp_database)
    test_url_string = test_url.render_as_string(hide_password=False)

    admin_engine = create_async_engine(admin_url, isolation_level="AUTOCOMMIT")
    created = False
    try:
        async with admin_engine.connect() as connection:
            await connection.execute(text(f'CREATE DATABASE "{temp_database}"'))
        created = True

        monkeypatch.setenv("DATABASE_URL", test_url_string)
        get_settings.cache_clear()
        root = Path(__file__).resolve().parents[1]
        config = Config(str(root / "alembic.ini"))
        config.set_main_option("script_location", str(root / "migrations"))
        await asyncio.to_thread(command.upgrade, config, "head")
        get_settings.cache_clear()

        engine = create_async_engine(test_url_string)
        try:
            async with engine.connect() as connection:
                current = await connection.scalar(text("select current_database()"))
                vector_version = await connection.scalar(
                    text(
                        "select extversion from pg_extension "
                        "where extname = 'vector'"
                    )
                )
            assert current == temp_database
            assert vector_version is not None

            factory = async_sessionmaker(engine, expire_on_commit=False)
            (tmp_path / "doc.md").write_text(
                "Sysmon Event ID 1 records process creation.",
                encoding="utf-8",
            )
            manifest = tmp_path / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "documents": [
                            {
                                "source_key": "sysmon:event-1",
                                "path": "doc.md",
                                "title": "Sysmon Event 1",
                                "publisher": "Microsoft",
                                "source_type": "microsoft",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            vector = [1.0] + [0.0] * 767
            embedder = FakeEmbeddingClient(
                dimension=768,
                default=vector,
                vectors={"process creation": vector},
            )
            await ingest_manifest(
                factory,
                embedder=embedder,
                manifest_path=manifest,
                chunk_chars=100,
                chunk_overlap=0,
                max_document_bytes=10000,
                max_chunks_per_document=10,
                max_manifest_entries=10,
            )

            async with factory() as session:
                result = await search_knowledge(
                    session,
                    query="process creation",
                    embedder=embedder,
                    limit=5,
                )
            assert result.active_embedding_set_id is not None
            assert result.items[0].source_key == "sysmon:event-1"
            assert result.items[0].similarity == pytest.approx(1.0)

            reindexed = await reindex_knowledge(
                factory,
                embedder=embedder,
                force=True,
            )
            assert reindexed.skipped is False
            async with factory() as session:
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
            assert any(item.status == "retired" for item in sets)
            assert any(item.status == "active" for item in sets)
        finally:
            await engine.dispose()
    finally:
        if created:
            async with admin_engine.connect() as connection:
                await connection.execute(
                    text(f'DROP DATABASE IF EXISTS "{temp_database}" WITH (FORCE)')
                )
        await admin_engine.dispose()
        get_settings.cache_clear()
