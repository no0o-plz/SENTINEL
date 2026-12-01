from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel.db.base import Base
from sentinel.db.models import Endpoint, Event
from sentinel.main import create_app

BASE_TIME = datetime(2026, 11, 30, 10, tzinfo=UTC)


@pytest.fixture
async def db_client(
    configured_settings,
    tmp_path,
) -> AsyncIterator[tuple[httpx.AsyncClient, async_sessionmaker]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/api.db")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    app = create_app(settings=configured_settings)
    app.state.db_session_factory = factory

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
    ) as client:
        yield client, factory

    await engine.dispose()


async def _seed_correlated_data(factory) -> dict[str, uuid.UUID]:
    async with factory() as session:
        endpoint = Endpoint(
            wazuh_agent_id="003",
            hostname="DESKTOP-IAKUL8T",
            metadata_json={},
        )
        session.add(endpoint)
        await session.flush()

        anchor = Event(
            source_system="wazuh-archive",
            source_event_id="anchor",
            source_index="wazuh-archives-4.x-2026.11.30",
            endpoint_id=endpoint.id,
            event_time=BASE_TIME,
            event_kind="sysmon",
            process_guid="{process-a}",
            parent_process_guid="{parent}",
            raw_json={},
        )
        sibling = Event(
            source_system="wazuh-archive",
            source_event_id="sibling",
            source_index="wazuh-archives-4.x-2026.11.30",
            endpoint_id=endpoint.id,
            event_time=BASE_TIME + timedelta(minutes=5),
            event_kind="sysmon",
            process_guid="{process-a}",
            raw_json={},
        )
        child = Event(
            source_system="wazuh-archive",
            source_event_id="child",
            source_index="wazuh-archives-4.x-2026.11.30",
            endpoint_id=endpoint.id,
            event_time=BASE_TIME + timedelta(minutes=10),
            event_kind="sysmon",
            process_guid="{child}",
            parent_process_guid="{process-a}",
            raw_json={},
        )
        session.add_all([anchor, sibling, child])
        await session.commit()

        return {
            "endpoint": endpoint.id,
            "anchor": anchor.id,
            "sibling": sibling.id,
            "child": child.id,
        }


async def test_create_get_and_list_cases(db_client) -> None:
    client, factory = db_client
    ids = await _seed_correlated_data(factory)

    response = await client.post(
        "/api/cases",
        json={
            "title": "Suspicious cmd execution",
            "severity": "high",
            "analyst_summary": "Review process tree.",
            "anchor_event_id": str(ids["anchor"]),
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert body["title"] == "Suspicious cmd execution"
    assert body["status"] == "open"
    assert body["severity"] == "high"
    assert body["evidence_count"] == 1
    assert body["finding_count"] == 0
    assert body["evidence"][0]["relationship"] == "anchor"
    case_id = body["id"]

    detail = await client.get(f"/api/cases/{case_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == case_id

    listing = await client.get("/api/cases?status=open&severity=high")
    assert listing.status_code == 200
    assert listing.json()["pagination"]["total"] == 1
    assert listing.json()["items"][0]["id"] == case_id

    endpoints = await client.get("/api/endpoints")
    assert endpoints.status_code == 200
    assert endpoints.json()["pagination"]["total"] == 1
    assert endpoints.json()["items"][0]["wazuh_agent_id"] == "003"


async def test_correlate_and_timeline_routes(db_client) -> None:
    client, factory = db_client
    ids = await _seed_correlated_data(factory)

    created = await client.post(
        "/api/cases",
        json={"title": "Correlated case", "severity": "high"},
    )
    case_id = created.json()["id"]

    response = await client.post(
        f"/api/cases/{case_id}/correlate",
        json={"anchor_event_id": str(ids["anchor"]), "window_minutes": 30},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["evidence_count"] == 3
    assert body["finding_count"] == 2
    assert {
        evidence["event_id"] for evidence in body["evidence"]
    } == {
        str(ids["anchor"]),
        str(ids["sibling"]),
        str(ids["child"]),
    }

    rerun = await client.post(
        f"/api/cases/{case_id}/correlate",
        json={"anchor_event_id": str(ids["anchor"])},
    )
    assert rerun.status_code == 200
    assert rerun.json()["evidence_count"] == 3
    assert rerun.json()["finding_count"] == 2

    timeline = await client.get(f"/api/cases/{case_id}/timeline?limit=2")
    assert timeline.status_code == 200
    timeline_body = timeline.json()
    assert timeline_body["pagination"]["total"] == 3
    assert timeline_body["pagination"]["returned"] == 2
    assert [item["source_event_id"] for item in timeline_body["items"]] == [
        "anchor",
        "sibling",
    ]

    second_page = await client.get(
        f"/api/cases/{case_id}/timeline?limit=2&offset=2"
    )
    assert second_page.status_code == 200
    assert [item["source_event_id"] for item in second_page.json()["items"]] == [
        "child"
    ]


async def test_case_errors_are_mapped_safely(db_client) -> None:
    client, factory = db_client
    ids = await _seed_correlated_data(factory)

    created = await client.post(
        "/api/cases",
        json={"title": "Evidence case", "anchor_event_id": str(ids["anchor"])},
    )
    case_id = created.json()["id"]

    duplicate = await client.post(
        f"/api/cases/{case_id}/evidence",
        json={
            "event_id": str(ids["anchor"]),
            "relationship": "manual",
            "rationale": "Duplicate.",
        },
    )
    assert duplicate.status_code == 409

    missing_case = await client.get(f"/api/cases/{uuid.uuid4()}")
    assert missing_case.status_code == 404

    missing_event = await client.post(
        f"/api/cases/{case_id}/evidence",
        json={
            "event_id": str(uuid.uuid4()),
            "relationship": "manual",
            "rationale": "Missing event.",
        },
    )
    assert missing_event.status_code == 404

    oversized = await client.get("/api/cases?limit=501")
    assert oversized.status_code == 422

    partial_range = await client.get(
        f"/api/cases/{case_id}/timeline?start=2026-11-30T10:00:00Z"
    )
    assert partial_range.status_code == 422


async def test_case_routes_require_database(unconfigured_client) -> None:
    response = await unconfigured_client.get("/api/cases")

    assert response.status_code == 503
    assert "DATABASE_URL" in response.json()["detail"]
