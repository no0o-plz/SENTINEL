from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel.db import Base
from sentinel.errors import UpstreamConnectionError
from sentinel.main import create_app
from sentinel.models import (
    Case,
    CaseEvidence,
    CaseFinding,
    Endpoint,
    Event,
)
from tests.fakes import FakeChatClient, FakeEmbeddingClient

BASE_TIME = datetime(2026, 12, 1, 10, tzinfo=UTC)


@pytest.fixture
async def investigation_api(
    configured_settings,
    tmp_path,
) -> AsyncIterator[tuple[httpx.AsyncClient, async_sessionmaker, FakeChatClient]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/api.db")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    chat = FakeChatClient(model="fake-chat")

    app = create_app(settings=configured_settings)
    app.state.db_session_factory = factory
    app.state.embedding_client = FakeEmbeddingClient(dimension=4)
    app.state.chat_client = chat

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
    ) as client:
        yield client, factory, chat

    await engine.dispose()


async def _seed(factory) -> tuple[uuid.UUID, uuid.UUID]:
    async with factory() as session:
        endpoint = Endpoint(
            wazuh_agent_id="003",
            hostname="DESKTOP-IAKUL8T",
            metadata_json={},
        )
        case = Case(
            title="Suspicious PowerShell execution",
            severity="high",
            analyst_summary="Review the process tree.",
        )
        session.add_all([endpoint, case])
        await session.flush()
        event = Event(
            source_system="wazuh-archive",
            source_event_id="event-1",
            source_index="wazuh-archives-4.x-2026.12.01",
            endpoint_id=endpoint.id,
            event_time=BASE_TIME,
            event_kind="sysmon",
            event_code="1",
            process_name="powershell.exe",
            command_line="powershell.exe -NoProfile",
            raw_json={},
        )
        session.add(event)
        await session.flush()
        session.add(
            CaseEvidence(
                case_id=case.id,
                event_id=event.id,
                relationship="anchor",
                rationale="Analyst-linked evidence.",
            )
        )
        session.add(
            CaseFinding(
                case_id=case.id,
                rule_id="same-process-guid",
                summary="Events share a process GUID.",
                rationale="Deterministic process GUID match.",
                confidence="high",
                anchor_event_id=event.id,
                matched_event_ids=[str(event.id)],
            )
        )
        await session.commit()
        return case.id, event.id


def _valid_output(event_id: uuid.UUID) -> str:
    return json.dumps(
        {
            "summary": "Observed a suspicious process creation.",
            "observed_facts": ["A process creation event was recorded."],
            "interpretations": ["The command line warrants analyst review."],
            "hypotheses": ["The activity may be benign administrative work."],
            "evidence_references": [str(event_id)],
            "possible_techniques": ["T1059"],
            "recommendations": ["Review the process tree."],
            "unknowns": ["The initiating user intent is unknown."],
            "knowledge_references": [],
        }
    )


async def test_investigate_and_fetch_latest_report(investigation_api) -> None:
    client, factory, chat = investigation_api
    case_id, event_id = await _seed(factory)
    chat.content = _valid_output(event_id)

    response = await client.post(f"/api/cases/{case_id}/investigate")
    assert response.status_code == 201
    body = response.json()
    assert body["case_id"] == str(case_id)
    assert body["model_name"] == "fake-chat"
    assert body["validation_status"] == "validated"
    assert body["report"]["evidence_references"] == [str(event_id)]

    latest = await client.get(f"/api/cases/{case_id}/report")
    assert latest.status_code == 200
    latest_body = latest.json()
    assert latest_body["id"] == body["id"]
    assert latest_body["report"]["summary"] == body["report"]["summary"]


async def test_investigate_unknown_case_returns_404(investigation_api) -> None:
    client, _, _ = investigation_api

    response = await client.post(f"/api/cases/{uuid.uuid4()}/investigate")

    assert response.status_code == 404


async def test_missing_report_returns_404(investigation_api) -> None:
    client, factory, _ = investigation_api
    case_id, _ = await _seed(factory)

    response = await client.get(f"/api/cases/{case_id}/report")

    assert response.status_code == 404


async def test_rejected_report_is_not_returned(investigation_api) -> None:
    client, factory, chat = investigation_api
    case_id, _ = await _seed(factory)
    chat.content = _valid_output(uuid.uuid4())

    response = await client.post(f"/api/cases/{case_id}/investigate")
    assert response.status_code == 502

    latest = await client.get(f"/api/cases/{case_id}/report")
    assert latest.status_code == 404


async def test_chat_failure_returns_safe_upstream_error(
    investigation_api,
) -> None:
    client, factory, chat = investigation_api
    case_id, _ = await _seed(factory)
    chat.error = UpstreamConnectionError("Could not connect to Ollama")

    response = await client.post(f"/api/cases/{case_id}/investigate")

    assert response.status_code == 502
    body = response.json()
    assert body["error"] == "upstream_connection_error"
    assert "password" not in json.dumps(body).lower()


async def test_report_history_empty(investigation_api) -> None:
    client, factory, _ = investigation_api
    case_id, _ = await _seed(factory)

    response = await client.get(f"/api/cases/{case_id}/reports")

    assert response.status_code == 200
    body = response.json()
    assert body["items"] == []
    assert body["pagination"]["total"] == 0
    assert body["pagination"]["returned"] == 0


async def test_report_history_unknown_case_returns_empty(investigation_api) -> None:
    client, _, _ = investigation_api

    response = await client.get(f"/api/cases/{uuid.uuid4()}/reports")

    assert response.status_code == 200
    body = response.json()
    assert body["items"] == []
    assert body["pagination"]["total"] == 0


async def test_report_history_contains_all_attempts(investigation_api) -> None:
    """After one rejected + one validated attempt, history shows both rows
    newest-first; has_report reflects whether report_json is present."""
    client, factory, chat = investigation_api
    case_id, event_id = await _seed(factory)

    # first call: rejected (fabricated evidence id)
    chat.content = _valid_output(uuid.uuid4())
    r1 = await client.post(f"/api/cases/{case_id}/investigate")
    assert r1.status_code == 502

    # second call: validated
    chat.content = _valid_output(event_id)
    r2 = await client.post(f"/api/cases/{case_id}/investigate")
    assert r2.status_code == 201
    validated_id = r2.json()["id"]

    history = await client.get(f"/api/cases/{case_id}/reports")
    assert history.status_code == 200
    body = history.json()

    # With retry enabled, first (rejected) call produces 2 REJECTED rows;
    # second (validated) call produces 1 VALIDATED row → 3 total.
    assert body["pagination"]["total"] == 3
    assert body["pagination"]["returned"] == 3

    statuses = [item["validation_status"] for item in body["items"]]
    assert statuses.count("validated") == 1
    assert statuses.count("rejected") == 2

    # Validated row is present and has_report True; rejected rows have has_report False
    validated_items = [i for i in body["items"] if i["id"] == validated_id]
    assert len(validated_items) == 1
    assert validated_items[0]["has_report"] is True
    assert all(
        item["has_report"] is False
        for item in body["items"]
        if item["validation_status"] == "rejected"
    )
    assert all(
        item["failure_reason"]
        == "Output cited an evidence reference outside the bounded packet."
        for item in body["items"]
        if item["validation_status"] == "rejected"
    )

    # Raw report content and raw error_summary must not appear in the response
    raw = history.text
    assert "observed_facts" not in raw
    assert "error_summary" not in raw


async def test_report_history_pagination(investigation_api) -> None:
    client, factory, chat = investigation_api
    case_id, event_id = await _seed(factory)

    # Produce 3 validated reports
    chat.content = _valid_output(event_id)
    for _ in range(3):
        resp = await client.post(f"/api/cases/{case_id}/investigate")
        assert resp.status_code == 201

    history = await client.get(
        f"/api/cases/{case_id}/reports", params={"limit": 2, "offset": 0}
    )
    assert history.status_code == 200
    body = history.json()
    assert body["pagination"]["total"] == 3
    assert body["pagination"]["returned"] == 2
    assert len(body["items"]) == 2

    page2 = await client.get(
        f"/api/cases/{case_id}/reports", params={"limit": 2, "offset": 2}
    )
    assert page2.status_code == 200
    page2_body = page2.json()
    assert page2_body["pagination"]["returned"] == 1
    assert len(page2_body["items"]) == 1


async def test_patch_report_verdict_confirmed(investigation_api) -> None:
    client, factory, chat = investigation_api
    case_id, event_id = await _seed(factory)
    chat.content = _valid_output(event_id)

    r = await client.post(f"/api/cases/{case_id}/investigate")
    assert r.status_code == 201

    patch = await client.patch(
        f"/api/cases/{case_id}/report",
        json={"analyst_verdict": "confirmed"},
    )
    assert patch.status_code == 200
    body = patch.json()
    assert body["analyst_verdict"] == "confirmed"
    assert body["analyst_note"] is None

    # Fetching the latest report returns the verdict
    latest = await client.get(f"/api/cases/{case_id}/report")
    assert latest.status_code == 200
    assert latest.json()["analyst_verdict"] == "confirmed"


async def test_patch_report_verdict_with_note(investigation_api) -> None:
    client, factory, chat = investigation_api
    case_id, event_id = await _seed(factory)
    chat.content = _valid_output(event_id)

    await client.post(f"/api/cases/{case_id}/investigate")

    patch = await client.patch(
        f"/api/cases/{case_id}/report",
        json={"analyst_verdict": "disputed", "analyst_note": "Process is known-good."},
    )
    assert patch.status_code == 200
    body = patch.json()
    assert body["analyst_verdict"] == "disputed"
    assert body["analyst_note"] == "Process is known-good."


async def test_patch_report_verdict_invalid_value(investigation_api) -> None:
    client, factory, chat = investigation_api
    case_id, event_id = await _seed(factory)
    chat.content = _valid_output(event_id)
    await client.post(f"/api/cases/{case_id}/investigate")

    patch = await client.patch(
        f"/api/cases/{case_id}/report",
        json={"analyst_verdict": "wrong-value"},
    )
    assert patch.status_code == 422


async def test_patch_report_verdict_no_report_returns_404(investigation_api) -> None:
    client, factory, _ = investigation_api
    case_id, _ = await _seed(factory)

    patch = await client.patch(
        f"/api/cases/{case_id}/report",
        json={"analyst_verdict": "confirmed"},
    )
    assert patch.status_code == 404


async def test_history_includes_analyst_verdict(investigation_api) -> None:
    client, factory, chat = investigation_api
    case_id, event_id = await _seed(factory)
    chat.content = _valid_output(event_id)

    await client.post(f"/api/cases/{case_id}/investigate")
    await client.patch(
        f"/api/cases/{case_id}/report",
        json={"analyst_verdict": "inconclusive"},
    )

    history = await client.get(f"/api/cases/{case_id}/reports")
    assert history.status_code == 200
    items = history.json()["items"]
    validated = [i for i in items if i["validation_status"] == "validated"]
    assert len(validated) == 1
    assert validated[0]["analyst_verdict"] == "inconclusive"
