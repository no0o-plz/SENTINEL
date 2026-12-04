"""Live RAG and M5 smoke test using a temporary SQLite database and local Ollama."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import uuid
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from sentinel.clients.ollama_chat import OllamaChatClient
from sentinel.config import Settings
from sentinel.db import create_database_engine, create_session_factory
from sentinel.models import Case, CaseEvidence, CaseFinding, Endpoint, Event
from sentinel.services.evaluation import evaluate_retrieval, load_evaluation_dataset
from sentinel.services.investigation import investigate_case
from sentinel.services.knowledge_ingest import ingest_manifest
from sentinel.services.knowledge_vectors import OllamaEmbeddingClient

ROOT = Path(__file__).resolve().parents[1]
MIN_RECALL = 0.8


def _migrate(database_url: str) -> None:
    environment = {**os.environ, "DATABASE_URL": database_url}
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env=environment,
        check=True,
    )


async def _seed_case(factory) -> uuid.UUID:
    event_time = datetime.now(tz=UTC)
    async with factory() as session:
        endpoint = Endpoint(
            wazuh_agent_id="live-smoke",
            hostname="LIVE-SMOKE",
            metadata_json={},
        )
        case = Case(
            title="Suspicious PowerShell execution",
            severity="high",
            analyst_summary="Review the encoded PowerShell command and process tree.",
        )
        session.add_all([endpoint, case])
        await session.flush()
        event = Event(
            source_system="wazuh-archive",
            source_event_id=f"live-smoke-{uuid.uuid4()}",
            source_index="wazuh-archives-4.x-live-smoke",
            endpoint_id=endpoint.id,
            event_time=event_time,
            event_kind="sysmon",
            event_code="1",
            username="LAB\\analyst",
            process_name="powershell.exe",
            process_id=4242,
            process_guid="{11111111-1111-4111-8111-111111111111}",
            parent_process="explorer.exe",
            command_line="powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
            raw_json={},
        )
        session.add(event)
        await session.flush()
        session.add(
            CaseEvidence(
                case_id=case.id,
                event_id=event.id,
                relationship="anchor",
                rationale="Live smoke analyst-linked evidence.",
            )
        )
        session.add(
            CaseFinding(
                case_id=case.id,
                rule_id="suspicious-powershell",
                summary="PowerShell was launched with an encoded command.",
                rationale="Encoded PowerShell is commonly used to hide execution content.",
                confidence="medium",
                anchor_event_id=event.id,
                matched_event_ids=[str(event.id)],
            )
        )
        await session.commit()
        return case.id


async def _run(database_url: str) -> int:
    settings = Settings(_env_file=None, database_url=database_url)
    engine = create_database_engine(settings)
    factory = create_session_factory(engine)
    embedder = OllamaEmbeddingClient.from_settings(settings)
    chat = OllamaChatClient.from_settings(settings)
    try:
        ingestion = await ingest_manifest(
            factory,
            embedder=embedder,
            manifest_path=ROOT / "evaluation/corpus/manifest.json",
            chunk_chars=settings.knowledge_chunk_chars,
            chunk_overlap=settings.knowledge_chunk_overlap,
            max_document_bytes=settings.knowledge_max_document_bytes,
            max_chunks_per_document=settings.knowledge_max_chunks_per_document,
            max_manifest_entries=settings.knowledge_max_manifest_entries,
        )
        questions = load_evaluation_dataset(
            ROOT / "evaluation/retrieval_questions.json"
        )
        async with factory() as session:
            evaluation = await evaluate_retrieval(
                session,
                embedder=embedder,
                questions=questions,
                top_k=settings.knowledge_search_top_k,
                max_scan_chunks=settings.knowledge_max_search_chunks,
            )
        if evaluation.recall_at_k < MIN_RECALL:
            print(
                f"retrieval recall {evaluation.recall_at_k:.3f} is below "
                f"{MIN_RECALL:.3f}",
                file=sys.stderr,
            )
            return 1

        case_id = await _seed_case(factory)
        async with factory() as session:
            report = await investigate_case(
                session,
                case_id=case_id,
                settings=settings,
                embedder=embedder,
                chat_client=chat,
            )
        report_data = report.report_json or {}
        if not report_data.get("observed_facts"):
            print("validated report has no observed facts", file=sys.stderr)
            return 1
        if not report_data.get("evidence_references"):
            print("validated report has no evidence references", file=sys.stderr)
            return 1

        print(
            json.dumps(
                {
                    "ingestion": asdict(ingestion),
                    "retrieval": {
                        "top_k": evaluation.top_k,
                        "total_questions": evaluation.total_questions,
                        "hit_count": evaluation.hit_count,
                        "recall_at_k": evaluation.recall_at_k,
                        "mean_reciprocal_rank": evaluation.mean_reciprocal_rank,
                    },
                    "case_id": str(case_id),
                    "report_id": str(report.id),
                    "model": report.model_name,
                    "validation_status": report.validation_status,
                    "report": report_data,
                },
                indent=2,
            )
        )
        return 0
    finally:
        await embedder.aclose()
        await chat.aclose()
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run a live RAG and M5 smoke test against Ollama.",
    )
    parser.add_argument(
        "--use-env-database",
        action="store_true",
        help="Use DATABASE_URL instead of a temporary SQLite database.",
    )
    args = parser.parse_args()

    if args.use_env_database:
        database_url = os.environ.get("DATABASE_URL")
        if not database_url:
            parser.error("DATABASE_URL is not set")
        _migrate(database_url)
        return asyncio.run(_run(database_url))

    with tempfile.TemporaryDirectory(prefix="sentinel-live-smoke-") as temp_dir:
        database_url = f"sqlite+aiosqlite:///{Path(temp_dir) / 'sentinel.sqlite3'}"
        _migrate(database_url)
        return asyncio.run(_run(database_url))


if __name__ == "__main__":
    raise SystemExit(main())
