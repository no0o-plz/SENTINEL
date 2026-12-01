"""Administrative CLI for bounded ingestion and retention."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from sentinel.clients.wazuh_indexer import WazuhIndexerClient
from sentinel.core.config import Settings, get_settings
from sentinel.core.errors import ConfigurationError, SentinelError
from sentinel.core.time_range import resolve_time_range
from sentinel.db.session import create_database_engine, create_session_factory
from sentinel.ingestion.retention import purge_expired_events
from sentinel.ingestion.service import IngestionService
from sentinel.knowledge.embeddings import OllamaEmbeddingClient
from sentinel.knowledge.evaluation import (
    evaluate_retrieval,
    load_evaluation_dataset,
)
from sentinel.knowledge.service import (
    delete_knowledge,
    ingest_manifest,
    list_knowledge_documents,
    list_knowledge_versions,
    reindex_knowledge,
)


def _event_id(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("event ID must be an integer") from exc
    if not 1 <= parsed <= 65535:
        raise argparse.ArgumentTypeError("event ID must be between 1 and 65535")
    return parsed


def _parse_datetime(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("timestamps must be ISO 8601") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="SENTINEL AI administrative commands",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "status",
        help="Show whether required configuration is present",
    )

    sysmon = subparsers.add_parser(
        "ingest-sysmon",
        help="Ingest a bounded page of selected Sysmon archive events",
    )
    sysmon.add_argument("--hours", type=int, default=None)
    sysmon.add_argument("--start", default=None)
    sysmon.add_argument("--end", default=None)
    sysmon.add_argument("--limit", type=int, default=None)
    sysmon.add_argument("--agent-id", default=None)
    sysmon.add_argument("--event-id", type=_event_id, action="append", default=None)

    alerts = subparsers.add_parser(
        "ingest-alerts",
        help="Ingest a bounded page of Wazuh alerts",
    )
    alerts.add_argument("--hours", type=int, default=None)
    alerts.add_argument("--start", default=None)
    alerts.add_argument("--end", default=None)
    alerts.add_argument("--limit", type=int, default=None)
    alerts.add_argument("--agent-id", default=None)
    alerts.add_argument("--min-level", type=int, default=None)

    purge = subparsers.add_parser(
        "purge-events",
        help="Delete events older than the retention window",
    )
    purge.add_argument("--days", type=int, default=None)

    ingest_knowledge = subparsers.add_parser(
        "ingest-knowledge",
        help="Ingest a local knowledge manifest",
    )
    ingest_knowledge.add_argument("--manifest", type=Path, required=True)

    list_knowledge = subparsers.add_parser(
        "list-knowledge",
        help="List knowledge documents or versions",
    )
    list_knowledge.add_argument("--source-key", default=None)
    list_knowledge.add_argument("--include-superseded", action="store_true")
    list_knowledge.add_argument("--limit", type=int, default=100)
    list_knowledge.add_argument("--offset", type=int, default=0)

    delete_knowledge_parser = subparsers.add_parser(
        "delete-knowledge",
        help="Delete a knowledge document or version",
    )
    delete_knowledge_parser.add_argument("--source-key", required=True)
    delete_knowledge_parser.add_argument("--version-number", type=int, default=None)
    delete_knowledge_parser.add_argument("--confirm", action="store_true")

    reindex = subparsers.add_parser(
        "reindex-knowledge",
        help="Re-embed knowledge chunks with the configured model",
    )
    reindex.add_argument("--source-key", default=None)
    reindex.add_argument("--include-superseded", action="store_true")
    reindex.add_argument("--force", action="store_true")

    evaluate = subparsers.add_parser(
        "evaluate-knowledge",
        help="Evaluate retrieval against a question dataset",
    )
    evaluate.add_argument("--dataset", type=Path, required=True)
    evaluate.add_argument("--top-k", type=int, default=5)
    evaluate.add_argument("--min-similarity", type=float, default=None)

    return parser


def _require_database(settings: Settings) -> None:
    missing = settings.missing_database_settings()
    if missing:
        raise ConfigurationError(
            "Missing database configuration: " + ", ".join(missing)
        )


def _require_indexer(settings: Settings) -> None:
    missing = settings.missing_wazuh_indexer_settings()
    if missing:
        raise ConfigurationError(
            "Missing Wazuh Indexer configuration: " + ", ".join(missing)
        )


def _resolve_range(
    args: argparse.Namespace,
    settings: Settings,
) -> tuple[datetime, datetime]:
    start = _parse_datetime(args.start) if args.start else None
    end = _parse_datetime(args.end) if args.end else None
    default_hours = args.hours or settings.ingest_default_window_hours
    return resolve_time_range(
        start,
        end,
        default_hours=default_hours,
        max_hours=settings.wazuh_max_time_window_hours,
    )


def _print_json(payload: object) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


async def _run_status(settings: Settings) -> None:
    _print_json(
        {
            "database_configured": settings.database_configured(),
            "wazuh_api_configured": settings.wazuh_api_configured(),
            "wazuh_indexer_configured": settings.wazuh_indexer_configured(),
            "event_retention_days": settings.event_retention_days,
            "ingest_max_events": settings.ingest_max_events,
            "ingest_sysmon_event_ids": settings.parsed_sysmon_event_ids(),
        }
    )


async def _run_ingest_sysmon(
    args: argparse.Namespace,
    settings: Settings,
) -> None:
    _require_database(settings)
    _require_indexer(settings)
    start, end = _resolve_range(args, settings)
    limit = args.limit if args.limit is not None else settings.ingest_max_events
    event_ids = args.event_id or settings.parsed_sysmon_event_ids()
    if not event_ids:
        raise ConfigurationError(
            "No Sysmon event IDs selected; set INGEST_SYSMON_EVENT_IDS "
            "or pass --event-id"
        )

    engine = create_database_engine(settings)
    indexer = WazuhIndexerClient.from_settings(settings)
    try:
        service = IngestionService(
            indexer=indexer,
            session_factory=create_session_factory(engine),
            max_events=settings.ingest_max_events,
        )
        result = await service.ingest_sysmon(
            start=start,
            end=end,
            limit=limit,
            agent_id=args.agent_id,
            event_ids=event_ids,
        )
        _print_json(asdict(result))
    finally:
        await indexer.aclose()
        await engine.dispose()


async def _run_ingest_alerts(
    args: argparse.Namespace,
    settings: Settings,
) -> None:
    _require_database(settings)
    _require_indexer(settings)
    start, end = _resolve_range(args, settings)
    limit = args.limit if args.limit is not None else settings.ingest_max_events

    engine = create_database_engine(settings)
    indexer = WazuhIndexerClient.from_settings(settings)
    try:
        service = IngestionService(
            indexer=indexer,
            session_factory=create_session_factory(engine),
            max_events=settings.ingest_max_events,
        )
        result = await service.ingest_alerts(
            start=start,
            end=end,
            limit=limit,
            agent_id=args.agent_id,
            min_level=args.min_level,
        )
        _print_json(asdict(result))
    finally:
        await indexer.aclose()
        await engine.dispose()


async def _run_purge(args: argparse.Namespace, settings: Settings) -> None:
    _require_database(settings)
    retention_days = (
        args.days if args.days is not None else settings.event_retention_days
    )
    engine = create_database_engine(settings)
    try:
        async with create_session_factory(engine)() as session:
            deleted = await purge_expired_events(
                session,
                retention_days=retention_days,
            )
        _print_json(
            {
                "retention_days": retention_days,
                "deleted_events": deleted,
            }
        )
    finally:
        await engine.dispose()


async def _run_ingest_knowledge(
    args: argparse.Namespace,
    settings: Settings,
) -> None:
    _require_database(settings)
    engine = create_database_engine(settings)
    embedder = OllamaEmbeddingClient.from_settings(settings)
    try:
        result = await ingest_manifest(
            create_session_factory(engine),
            embedder=embedder,
            manifest_path=args.manifest,
            chunk_chars=settings.knowledge_chunk_chars,
            chunk_overlap=settings.knowledge_chunk_overlap,
            max_document_bytes=settings.knowledge_max_document_bytes,
            max_chunks_per_document=settings.knowledge_max_chunks_per_document,
            max_manifest_entries=settings.knowledge_max_manifest_entries,
        )
        _print_json(asdict(result))
    finally:
        await embedder.aclose()
        await engine.dispose()


async def _run_list_knowledge(
    args: argparse.Namespace,
    settings: Settings,
) -> None:
    _require_database(settings)
    if args.limit < 1 or args.offset < 0:
        raise ValueError("limit must be positive and offset non-negative")
    engine = create_database_engine(settings)
    try:
        async with create_session_factory(engine)() as session:
            if args.source_key:
                items, total = await list_knowledge_versions(
                    session,
                    source_key=args.source_key,
                    include_superseded=args.include_superseded,
                    limit=args.limit,
                    offset=args.offset,
                )
            else:
                items, total = await list_knowledge_documents(
                    session,
                    limit=args.limit,
                    offset=args.offset,
                )
        _print_json(
            {
                "items": [asdict(item) for item in items],
                "pagination": {
                    "limit": args.limit,
                    "offset": args.offset,
                    "total": total,
                    "returned": len(items),
                },
            }
        )
    finally:
        await engine.dispose()


async def _run_delete_knowledge(
    args: argparse.Namespace,
    settings: Settings,
) -> None:
    if not args.confirm:
        raise ValueError("--confirm is required for knowledge deletion")
    _require_database(settings)
    engine = create_database_engine(settings)
    try:
        async with create_session_factory(engine)() as session:
            result = await delete_knowledge(
                session,
                source_key=args.source_key,
                version_number=args.version_number,
            )
        _print_json(asdict(result))
    finally:
        await engine.dispose()


async def _run_reindex_knowledge(
    args: argparse.Namespace,
    settings: Settings,
) -> None:
    _require_database(settings)
    engine = create_database_engine(settings)
    embedder = OllamaEmbeddingClient.from_settings(settings)
    try:
        result = await reindex_knowledge(
            create_session_factory(engine),
            embedder=embedder,
            source_key=args.source_key,
            include_superseded=args.include_superseded,
            force=args.force,
            batch_size=settings.knowledge_embed_batch_size,
            max_chunks=settings.knowledge_max_search_chunks,
        )
        _print_json(asdict(result))
    finally:
        await embedder.aclose()
        await engine.dispose()


async def _run_evaluate_knowledge(
    args: argparse.Namespace,
    settings: Settings,
) -> None:
    _require_database(settings)
    questions = load_evaluation_dataset(args.dataset)
    engine = create_database_engine(settings)
    embedder = OllamaEmbeddingClient.from_settings(settings)
    try:
        async with create_session_factory(engine)() as session:
            result = await evaluate_retrieval(
                session,
                embedder=embedder,
                questions=questions,
                top_k=args.top_k,
                min_similarity=args.min_similarity,
                max_scan_chunks=settings.knowledge_max_search_chunks,
            )
        _print_json(asdict(result))
    finally:
        await embedder.aclose()
        await engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    settings = get_settings()

    try:
        if args.command == "status":
            asyncio.run(_run_status(settings))
        elif args.command == "ingest-sysmon":
            asyncio.run(_run_ingest_sysmon(args, settings))
        elif args.command == "ingest-alerts":
            asyncio.run(_run_ingest_alerts(args, settings))
        elif args.command == "purge-events":
            asyncio.run(_run_purge(args, settings))
        elif args.command == "ingest-knowledge":
            asyncio.run(_run_ingest_knowledge(args, settings))
        elif args.command == "list-knowledge":
            asyncio.run(_run_list_knowledge(args, settings))
        elif args.command == "delete-knowledge":
            asyncio.run(_run_delete_knowledge(args, settings))
        elif args.command == "reindex-knowledge":
            asyncio.run(_run_reindex_knowledge(args, settings))
        elif args.command == "evaluate-knowledge":
            asyncio.run(_run_evaluate_knowledge(args, settings))
        else:
            parser.error("unknown command")
    except (ConfigurationError, ValueError, SentinelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print(
            "error: operation failed; check configuration and service logs",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
