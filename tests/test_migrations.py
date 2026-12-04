from __future__ import annotations

import sqlite3
from pathlib import Path

from alembic import command
from alembic.config import Config

from sentinel.config import get_settings


def test_alembic_migration_creates_tables(tmp_path, monkeypatch) -> None:
    database_path = tmp_path / "migration.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{database_path}")
    get_settings.cache_clear()

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "migrations"))

    try:
        command.upgrade(config, "head")
    finally:
        get_settings.cache_clear()

    with sqlite3.connect(database_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "select name from sqlite_master where type='table'"
            )
        }
        event_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(events)")
        }

    assert {
        "alembic_version",
        "endpoints",
        "events",
        "cases",
        "case_evidence",
        "case_findings",
        "case_reports",
    } <= tables
    assert {"process_guid", "parent_process_guid", "parent_process_id"} <= (
        event_columns
    )


def test_knowledge_migration_upgrades_and_downgrades(tmp_path, monkeypatch) -> None:
    database_path = tmp_path / "knowledge-migration.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{database_path}")
    get_settings.cache_clear()

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "migrations"))

    try:
        command.upgrade(config, "head")
        with sqlite3.connect(database_path) as connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "select name from sqlite_master where type='table'"
                )
            }
            indexes = {
                row[0]
                for row in connection.execute(
                    "select name from sqlite_master where type='index'"
                )
            }
        assert {
            "knowledge_documents",
            "knowledge_document_versions",
            "knowledge_chunks",
            "knowledge_embedding_sets",
            "knowledge_chunk_embeddings",
            "case_reports",
        } <= tables
        assert "uq_knowledge_versions_current" in indexes
        assert "uq_knowledge_embedding_sets_active" in indexes
        assert "ix_knowledge_chunk_embeddings_embedding" in indexes

        command.downgrade(config, "0002_cases")
        with sqlite3.connect(database_path) as connection:
            downgraded_tables = {
                row[0]
                for row in connection.execute(
                    "select name from sqlite_master where type='table'"
                )
            }
        assert "knowledge_documents" not in downgraded_tables
        assert "knowledge_chunk_embeddings" not in downgraded_tables
        assert "case_reports" not in downgraded_tables
    finally:
        get_settings.cache_clear()
