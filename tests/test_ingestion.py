from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel.clients.types import SearchPage
from sentinel.db.base import Base
from sentinel.db.models import Endpoint, Event
from sentinel.ingestion.service import IngestionService
from tests.fakes import FakeWazuhIndexerClient
from tests.sample_data import ALERT_HIT, INVALID_SYSMON_HIT, SYSMON_HIT

START = datetime(2026, 11, 30, 9, tzinfo=UTC)
END = datetime(2026, 11, 30, 11, tzinfo=UTC)


@pytest.fixture
async def session_factory(tmp_path) -> AsyncIterator[async_sessionmaker]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/sentinel.db")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def test_ingest_sysmon_persists_selected_events(session_factory) -> None:
    indexer = FakeWazuhIndexerClient(
        SearchPage(items=[SYSMON_HIT, INVALID_SYSMON_HIT], total=2)
    )
    service = IngestionService(
        indexer=indexer,
        session_factory=session_factory,
        max_events=10,
    )

    result = await service.ingest_sysmon(
        start=START,
        end=END,
        limit=5,
        agent_id="003",
        event_ids=[1, 3],
    )

    assert result.fetched == 2
    assert result.total_matching == 2
    assert result.stored == 1
    assert result.skipped_invalid == 1
    assert result.endpoints_created == 1
    assert indexer.sysmon_calls[0]["event_ids"] == [1, 3]

    async with session_factory() as session:
        endpoints = (await session.execute(select(Endpoint))).scalars().all()
        events = (await session.execute(select(Event))).scalars().all()

    assert len(endpoints) == 1
    assert endpoints[0].wazuh_agent_id == "003"
    assert endpoints[0].hostname == "DESKTOP-IAKUL8T"
    assert len(events) == 1
    event = events[0]
    assert event.source_system == "wazuh-archive"
    assert event.source_event_id == "event-1"
    assert event.source_index == "wazuh-archives-4.x-2026.11.30"
    assert event.event_kind == "sysmon"
    assert event.event_code == "1"
    assert event.process_name == "cmd.exe"
    assert event.process_guid == "{11111111-1111-1111-1111-111111111111}"
    assert event.parent_process_guid == "{22222222-2222-2222-2222-222222222222}"
    assert event.parent_process_id == 1000
    assert event.hashes_json == {"SHA256": "abc123"}
    assert event.raw_json == SYSMON_HIT["_source"]


async def test_ingest_sysmon_is_idempotent(session_factory) -> None:
    indexer = FakeWazuhIndexerClient(SearchPage(items=[SYSMON_HIT], total=1))
    service = IngestionService(
        indexer=indexer,
        session_factory=session_factory,
        max_events=10,
    )

    first = await service.ingest_sysmon(start=START, end=END, limit=5)
    second = await service.ingest_sysmon(start=START, end=END, limit=5)

    assert first.stored == 1
    assert second.stored == 0
    assert second.skipped_existing == 1

    async with session_factory() as session:
        events = (await session.execute(select(Event))).scalars().all()
    assert len(events) == 1


async def test_ingest_alerts_persists_canonical_event(session_factory) -> None:
    indexer = FakeWazuhIndexerClient(SearchPage(items=[ALERT_HIT], total=1))
    service = IngestionService(
        indexer=indexer,
        session_factory=session_factory,
        max_events=10,
    )

    result = await service.ingest_alerts(
        start=START,
        end=END,
        limit=5,
        agent_id="003",
        min_level=7,
    )

    assert result.stored == 1
    assert result.endpoints_created == 1
    assert indexer.alert_calls[0]["min_level"] == 7

    async with session_factory() as session:
        event = (await session.execute(select(Event))).scalar_one()
    assert event.source_system == "wazuh-alert"
    assert event.event_kind == "alert"
    assert event.event_code == "100001"
    assert event.process_name == "cmd.exe"


async def test_ingestion_limit_is_bounded(session_factory) -> None:
    indexer = FakeWazuhIndexerClient()
    service = IngestionService(
        indexer=indexer,
        session_factory=session_factory,
        max_events=10,
    )

    with pytest.raises(ValueError):
        await service.ingest_sysmon(start=START, end=END, limit=11)
    with pytest.raises(ValueError):
        await service.ingest_alerts(start=START, end=END, limit=0)


async def test_ingestion_rejects_inverted_range(session_factory) -> None:
    indexer = FakeWazuhIndexerClient()
    service = IngestionService(
        indexer=indexer,
        session_factory=session_factory,
        max_events=10,
    )

    with pytest.raises(ValueError):
        await service.ingest_sysmon(start=END, end=START, limit=5)
