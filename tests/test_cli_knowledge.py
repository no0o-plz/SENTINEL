from __future__ import annotations

import asyncio
import json

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel import cli
from sentinel.core.config import Settings
from sentinel.db.base import Base
from sentinel.knowledge.service import ingest_manifest
from tests.fakes import FakeEmbeddingClient


async def _seed(factory, tmp_path) -> None:
    (tmp_path / "doc.md").write_text(
        "Command and Scripting Interpreter.",
        encoding="utf-8",
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "source_key": "mitre:T1059",
                        "path": "doc.md",
                        "title": "T1059",
                        "publisher": "MITRE",
                        "source_type": "mitre",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    await ingest_manifest(
        factory,
        embedder=FakeEmbeddingClient(dimension=4),
        manifest_path=manifest,
        chunk_chars=100,
        chunk_overlap=0,
        max_document_bytes=10000,
        max_chunks_per_document=10,
        max_manifest_entries=10,
    )


@pytest.fixture
def cli_database(tmp_path, monkeypatch):
    database_path = tmp_path / "cli.db"

    async def setup() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{database_path}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        await _seed(factory, tmp_path)
        await engine.dispose()

    asyncio.run(setup())
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+aiosqlite:///{database_path}",
    )
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    return tmp_path, monkeypatch


def test_cli_lists_and_deletes_knowledge(cli_database, capsys) -> None:
    assert cli.main(["list-knowledge", "--limit", "10"]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert listing["pagination"]["total"] == 1
    assert listing["items"][0]["source_key"] == "mitre:T1059"

    assert (
        cli.main(
            [
                "delete-knowledge",
                "--source-key",
                "mitre:T1059",
                "--confirm",
            ]
        )
        == 0
    )
    deletion = json.loads(capsys.readouterr().out)
    assert deletion["document_deleted"] is True


def test_cli_delete_requires_confirmation(cli_database, capsys) -> None:
    assert cli.main(["delete-knowledge", "--source-key", "mitre:T1059"]) == 2
    assert "--confirm" in capsys.readouterr().err


def test_cli_reindex_and_evaluate(cli_database, capsys) -> None:
    tmp_path, monkeypatch = cli_database
    embedder = FakeEmbeddingClient(
        dimension=4,
        default=[1.0, 0.0, 0.0, 0.0],
        vectors={"command execution": [1.0, 0.0, 0.0, 0.0]},
    )
    monkeypatch.setattr(
        cli.OllamaEmbeddingClient,
        "from_settings",
        classmethod(lambda cls, settings: embedder),
    )

    assert cli.main(["reindex-knowledge", "--force"]) == 0
    reindex = json.loads(capsys.readouterr().out)
    assert reindex["skipped"] is False

    dataset = tmp_path / "questions.json"
    dataset.write_text(
        json.dumps(
            {
                "questions": [
                    {
                        "question_id": "q1",
                        "category": "mitre",
                        "query": "command execution",
                        "expected_source_keys": ["mitre:T1059"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["evaluate-knowledge", "--dataset", str(dataset)]) == 0
    evaluation = json.loads(capsys.readouterr().out)
    assert evaluation["total_questions"] == 1
    assert evaluation["hit_count"] == 1
