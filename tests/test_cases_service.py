from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel.cases.service import (
    add_evidence,
    correlate_case,
    create_case,
    get_case,
    get_case_timeline,
    list_cases,
)
from sentinel.core.errors import ConflictError, NotFoundError
from sentinel.db.base import Base
from sentinel.db.models import Endpoint, Event
from sentinel.domain.cases import CaseSeverity, CaseStatus

BASE_TIME = datetime(2026, 11, 30, 10, tzinfo=UTC)


@pytest.fixture
async def session_factory(tmp_path) -> AsyncIterator[async_sessionmaker]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/cases.db")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def _seed_endpoint(session, agent_id: str = "003") -> Endpoint:
    endpoint = Endpoint(
        wazuh_agent_id=agent_id,
        hostname=f"host-{agent_id}",
        metadata_json={},
    )
    session.add(endpoint)
    await session.commit()
    await session.refresh(endpoint)
    return endpoint


async def _seed_event(
    session,
    *,
    endpoint_id: uuid.UUID,
    event_time: datetime = BASE_TIME,
    source_event_id: str | None = None,
    source_system: str = "wazuh-archive",
    process_guid: str | None = None,
    parent_process_guid: str | None = None,
) -> Event:
    event = Event(
        source_system=source_system,
        source_event_id=source_event_id or str(uuid.uuid4()),
        source_index="wazuh-archives-4.x-2026.11.30",
        endpoint_id=endpoint_id,
        event_time=event_time,
        event_kind="sysmon",
        process_guid=process_guid,
        parent_process_guid=parent_process_guid,
        raw_json={},
    )
    session.add(event)
    await session.commit()
    await session.refresh(event)
    return event


async def test_create_case_with_anchor_event(session_factory) -> None:
    async with session_factory() as session:
        endpoint = await _seed_endpoint(session)
        anchor = await _seed_event(session, endpoint_id=endpoint.id)

        created = await create_case(
            session,
            title="  Suspicious cmd execution  ",
            severity=CaseSeverity.HIGH,
            analyst_summary="  Analyst note  ",
            anchor_event_id=anchor.id,
        )
        case = await get_case(session, created.id)

    assert case.title == "Suspicious cmd execution"
    assert case.status == CaseStatus.OPEN.value
    assert case.severity == CaseSeverity.HIGH.value
    assert case.analyst_summary == "Analyst note"
    assert len(case.evidence_links) == 1
    assert case.evidence_links[0].event_id == anchor.id
    assert case.evidence_links[0].relationship == "anchor"


async def test_add_evidence_rejects_duplicates_and_missing_records(
    session_factory,
) -> None:
    async with session_factory() as session:
        endpoint = await _seed_endpoint(session)
        event = await _seed_event(session, endpoint_id=endpoint.id)
        case = await create_case(
            session,
            title="Manual case",
            severity=CaseSeverity.MEDIUM,
        )

        link = await add_evidence(
            session,
            case_id=case.id,
            event_id=event.id,
            relationship="manual",
            rationale="Analyst selected this event.",
            max_evidence=10,
        )

        assert link.event_id == event.id
        with pytest.raises(ConflictError):
            await add_evidence(
                session,
                case_id=case.id,
                event_id=event.id,
                relationship="manual",
                rationale="Duplicate.",
                max_evidence=10,
            )
        with pytest.raises(NotFoundError):
            await add_evidence(
                session,
                case_id=uuid.uuid4(),
                event_id=event.id,
                relationship="manual",
                rationale="Missing case.",
                max_evidence=10,
            )
        with pytest.raises(NotFoundError):
            await add_evidence(
                session,
                case_id=case.id,
                event_id=uuid.uuid4(),
                relationship="manual",
                rationale="Missing event.",
                max_evidence=10,
            )


async def test_add_evidence_enforces_case_limit(session_factory) -> None:
    async with session_factory() as session:
        endpoint = await _seed_endpoint(session)
        first = await _seed_event(session, endpoint_id=endpoint.id)
        second = await _seed_event(
            session,
            endpoint_id=endpoint.id,
            event_time=BASE_TIME + timedelta(minutes=1),
        )
        case = await create_case(
            session,
            title="Limited case",
            severity=CaseSeverity.LOW,
        )

        await add_evidence(
            session,
            case_id=case.id,
            event_id=first.id,
            relationship="manual",
            rationale="First.",
            max_evidence=1,
        )
        with pytest.raises(ConflictError):
            await add_evidence(
                session,
                case_id=case.id,
                event_id=second.id,
                relationship="manual",
                rationale="Second.",
                max_evidence=1,
            )


async def test_correlate_case_links_guid_and_parent_child_evidence(
    session_factory,
) -> None:
    async with session_factory() as session:
        endpoint = await _seed_endpoint(session)
        other_endpoint = await _seed_endpoint(session, agent_id="004")
        anchor = await _seed_event(
            session,
            endpoint_id=endpoint.id,
            process_guid="{process-a}",
            parent_process_guid="{parent}",
        )
        sibling = await _seed_event(
            session,
            endpoint_id=endpoint.id,
            event_time=BASE_TIME + timedelta(minutes=10),
            process_guid="{process-a}",
        )
        child = await _seed_event(
            session,
            endpoint_id=endpoint.id,
            event_time=BASE_TIME + timedelta(minutes=20),
            process_guid="{child}",
            parent_process_guid="{process-a}",
        )
        await _seed_event(
            session,
            endpoint_id=endpoint.id,
            event_time=BASE_TIME + timedelta(minutes=15),
            process_guid="{unrelated}",
        )
        await _seed_event(
            session,
            endpoint_id=other_endpoint.id,
            event_time=BASE_TIME + timedelta(minutes=10),
            process_guid="{process-a}",
        )
        case = await create_case(
            session,
            title="Correlated case",
            severity=CaseSeverity.HIGH,
            anchor_event_id=anchor.id,
        )

        result = await correlate_case(
            session,
            case_id=case.id,
            anchor_event_id=anchor.id,
            window_minutes=30,
            max_events=100,
            max_evidence=100,
        )
        loaded = await get_case(session, case.id)

        assert result.candidates_examined == 3
        assert result.findings_created == 2
        assert result.evidence_linked == 2
        assert len(loaded.evidence_links) == 3
        assert len(loaded.findings) == 2
        assert {link.event_id for link in loaded.evidence_links} == {
            anchor.id,
            sibling.id,
            child.id,
        }
        assert {link.relationship for link in loaded.evidence_links} == {
            "anchor",
            "parent_child",
            "same_process_guid",
        }

        rerun = await correlate_case(
            session,
            case_id=case.id,
            anchor_event_id=anchor.id,
            window_minutes=30,
            max_events=100,
            max_evidence=100,
        )
        reloaded = await get_case(session, case.id)

    assert rerun.findings_created == 0
    assert rerun.evidence_linked == 0
    assert len(reloaded.evidence_links) == 3
    assert len(reloaded.findings) == 2


async def test_correlation_candidate_query_is_bounded(session_factory) -> None:
    async with session_factory() as session:
        endpoint = await _seed_endpoint(session)
        anchor = await _seed_event(
            session,
            endpoint_id=endpoint.id,
            process_guid="{process-a}",
        )
        for minute in (1, 2, 3):
            await _seed_event(
                session,
                endpoint_id=endpoint.id,
                event_time=BASE_TIME + timedelta(minutes=minute),
                process_guid="{process-a}",
            )
        case = await create_case(
            session,
            title="Bounded case",
            severity=CaseSeverity.LOW,
            anchor_event_id=anchor.id,
        )

        result = await correlate_case(
            session,
            case_id=case.id,
            anchor_event_id=anchor.id,
            window_minutes=30,
            max_events=2,
            max_evidence=100,
        )

    assert result.candidates_examined == 2


async def test_correlation_respects_evidence_limit(session_factory) -> None:
    async with session_factory() as session:
        endpoint = await _seed_endpoint(session)
        anchor = await _seed_event(
            session,
            endpoint_id=endpoint.id,
            process_guid="{process-a}",
        )
        await _seed_event(
            session,
            endpoint_id=endpoint.id,
            event_time=BASE_TIME + timedelta(minutes=5),
            process_guid="{child}",
            parent_process_guid="{process-a}",
        )
        case = await create_case(
            session,
            title="Limit case",
            severity=CaseSeverity.MEDIUM,
            anchor_event_id=anchor.id,
        )

        with pytest.raises(ConflictError):
            await correlate_case(
                session,
                case_id=case.id,
                anchor_event_id=anchor.id,
                window_minutes=30,
                max_events=100,
                max_evidence=1,
            )


async def test_case_timeline_is_ordered_and_bounded(session_factory) -> None:
    async with session_factory() as session:
        endpoint = await _seed_endpoint(session)
        events = [
            await _seed_event(
                session,
                endpoint_id=endpoint.id,
                event_time=BASE_TIME + timedelta(minutes=minute),
                source_event_id=f"event-{minute}",
            )
            for minute in (10, 0, 5)
        ]
        case = await create_case(
            session,
            title="Timeline case",
            severity=CaseSeverity.LOW,
        )
        for event in events:
            await add_evidence(
                session,
                case_id=case.id,
                event_id=event.id,
                relationship="manual",
                rationale="Timeline evidence.",
                max_evidence=10,
            )

        first_page, total = await get_case_timeline(
            session,
            case_id=case.id,
            start=None,
            end=None,
            limit=2,
            offset=0,
        )
        second_page, _ = await get_case_timeline(
            session,
            case_id=case.id,
            start=None,
            end=None,
            limit=2,
            offset=2,
        )
        filtered, filtered_total = await get_case_timeline(
            session,
            case_id=case.id,
            start=BASE_TIME + timedelta(minutes=4),
            end=BASE_TIME + timedelta(minutes=11),
            limit=10,
            offset=0,
        )

    assert total == 3
    assert [event.source_event_id for event, _ in first_page] == [
        "event-0",
        "event-5",
    ]
    assert [event.source_event_id for event, _ in second_page] == ["event-10"]
    assert filtered_total == 2
    assert [event.source_event_id for event, _ in filtered] == [
        "event-5",
        "event-10",
    ]


async def test_list_cases_filters_and_paginates(session_factory) -> None:
    async with session_factory() as session:
        high = await create_case(
            session,
            title="High case",
            severity=CaseSeverity.HIGH,
        )
        await create_case(
            session,
            title="Low case",
            severity=CaseSeverity.LOW,
        )

        items, total = await list_cases(
            session,
            limit=10,
            offset=0,
            status=CaseStatus.OPEN,
            severity=CaseSeverity.HIGH,
        )
        page, page_total = await list_cases(
            session,
            limit=1,
            offset=0,
            status=None,
            severity=None,
        )

    assert total == 1
    assert items[0].id == high.id
    assert page_total == 2
    assert len(page) == 1
