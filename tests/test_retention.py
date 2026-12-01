from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel.db.base import Base
from sentinel.db.models import Case, CaseEvidence, Endpoint, Event
from sentinel.ingestion.retention import purge_expired_events

NOW = datetime(2026, 11, 30, 12, tzinfo=UTC)


@pytest.fixture
async def session_factory(tmp_path) -> AsyncIterator[async_sessionmaker]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/retention.db")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


def _event(source_event_id: str, event_time: datetime, endpoint_id) -> Event:
    return Event(
        source_system="wazuh-archive",
        source_event_id=source_event_id,
        source_index="wazuh-archives-4.x-2026.11.30",
        endpoint_id=endpoint_id,
        event_time=event_time,
        event_kind="sysmon",
        raw_json={"id": source_event_id},
    )


async def test_purge_expired_events_removes_only_old_records(session_factory) -> None:
    async with session_factory() as session:
        endpoint = Endpoint(wazuh_agent_id="003", metadata_json={})
        session.add(endpoint)
        await session.flush()
        session.add(_event("old", NOW - timedelta(days=60), endpoint.id))
        session.add(_event("recent", NOW - timedelta(days=5), endpoint.id))
        await session.commit()

        deleted = await purge_expired_events(
            session,
            retention_days=30,
            now=NOW,
        )

    assert deleted == 1
    async with session_factory() as session:
        remaining = (await session.execute(select(Event))).scalars().all()
    assert [event.source_event_id for event in remaining] == ["recent"]


async def test_purge_preserves_case_linked_events(session_factory) -> None:
    async with session_factory() as session:
        endpoint = Endpoint(wazuh_agent_id="003", metadata_json={})
        session.add(endpoint)
        await session.flush()

        linked_old = _event("linked-old", NOW - timedelta(days=60), endpoint.id)
        unlinked_old = _event(
            "unlinked-old",
            NOW - timedelta(days=61),
            endpoint.id,
        )
        session.add_all([linked_old, unlinked_old])
        await session.flush()

        case = Case(
            title="Retained evidence",
            status="open",
            severity="medium",
        )
        session.add(case)
        await session.flush()
        session.add(
            CaseEvidence(
                case_id=case.id,
                event_id=linked_old.id,
                relationship="anchor",
                rationale="Retain this evidence.",
            )
        )
        await session.commit()

        deleted = await purge_expired_events(
            session,
            retention_days=30,
            now=NOW,
        )

    assert deleted == 1
    async with session_factory() as session:
        remaining = (await session.execute(select(Event))).scalars().all()
    assert [event.source_event_id for event in remaining] == ["linked-old"]


async def test_purge_requires_positive_retention(session_factory) -> None:
    async with session_factory() as session:
        with pytest.raises(ValueError):
            await purge_expired_events(session, retention_days=0, now=NOW)
