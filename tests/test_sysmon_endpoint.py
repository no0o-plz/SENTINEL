from __future__ import annotations

from sentinel.clients.types import SearchPage
from tests.fakes import FakeWazuhIndexerClient

SYSMON_HIT = {
    "_index": "wazuh-archives-4.x-2026.11.30",
    "_id": "event-1",
    "_source": {
        "timestamp": "2026-11-30T10:00:00Z",
        "agent": {"id": "003", "name": "DESKTOP-IAKUL8T"},
        "data": {
            "win": {
                "system": {
                    "eventID": "1",
                    "channel": "Microsoft-Windows-Sysmon/Operational",
                    "providerName": "Microsoft-Windows-Sysmon",
                    "computer": "DESKTOP-IAKUL8T",
                },
                "eventdata": {
                    "image": "C:\\Windows\\System32\\cmd.exe",
                    "commandLine": "cmd.exe /c whoami",
                    "user": "LAB\\analyst",
                    "processId": "4242",
                    "parentImage": "C:\\Windows\\explorer.exe",
                    "hashes": "SHA256=abc123",
                },
            }
        },
    },
}


async def test_sysmon_returns_normalized_events(app, client) -> None:
    fake = FakeWazuhIndexerClient(SearchPage(items=[SYSMON_HIT], total=1))
    app.state.wazuh_indexer_client = fake

    response = await client.get(
        "/api/events/sysmon",
        params={
            "agent_id": "003",
            "event_id": 1,
            "limit": 10,
            "start": "2026-11-29T00:00:00Z",
            "end": "2026-11-30T00:00:00Z",
        },
    )

    assert response.status_code == 200
    body = response.json()
    record = body["items"][0]
    assert record["document_id"] == "event-1"
    assert record["agent_id"] == "003"
    assert record["event_id"] == 1
    assert record["channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert record["image"] == "C:\\Windows\\System32\\cmd.exe"
    assert record["command_line"] == "cmd.exe /c whoami"
    assert record["user"] == "LAB\\analyst"
    assert record["process_id"] == 4242
    assert record["hashes"] == "SHA256=abc123"
    assert record["raw_json"]["data"]["win"]["system"]["eventID"] == "1"
    assert fake.sysmon_calls[0]["agent_id"] == "003"
    assert fake.sysmon_calls[0]["event_id"] == 1


async def test_sysmon_missing_configuration(unconfigured_client) -> None:
    response = await unconfigured_client.get("/api/events/sysmon")

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "WAZUH_INDEXER_URL" in detail


async def test_sysmon_limit_is_bounded(app, client) -> None:
    app.state.wazuh_indexer_client = FakeWazuhIndexerClient()

    response = await client.get("/api/events/sysmon", params={"limit": 501})

    assert response.status_code == 422


async def test_sysmon_rejects_invalid_event_id(app, client) -> None:
    app.state.wazuh_indexer_client = FakeWazuhIndexerClient()

    response = await client.get("/api/events/sysmon", params={"event_id": 70000})

    assert response.status_code == 422


async def test_sysmon_rejects_inverted_time_range(app, client) -> None:
    app.state.wazuh_indexer_client = FakeWazuhIndexerClient()

    response = await client.get(
        "/api/events/sysmon",
        params={
            "start": "2026-11-30T00:00:00Z",
            "end": "2026-11-29T00:00:00Z",
        },
    )

    assert response.status_code == 422
    assert "start must be earlier than end" in response.json()["detail"]
