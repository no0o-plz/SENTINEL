from __future__ import annotations

from sentinel.clients.types import SearchPage
from sentinel.core.errors import UpstreamTimeoutError
from tests.fakes import FakeWazuhIndexerClient

ALERT = {
    "_index": "wazuh-alerts-4.x-2026.11.30",
    "_id": "alert-1",
    "_source": {
        "timestamp": "2026-11-30T10:00:00Z",
        "agent": {"id": "003", "name": "DESKTOP-IAKUL8T"},
        "rule": {
            "id": "100001",
            "level": 10,
            "description": "Suspicious process execution",
            "groups": ["sysmon", "windows"],
        },
    },
}


async def test_alerts_returns_normalized_records(app, client) -> None:
    fake = FakeWazuhIndexerClient(SearchPage(items=[ALERT], total=1))
    app.state.wazuh_indexer_client = fake

    response = await client.get(
        "/api/wazuh/alerts",
        params={
            "agent_id": "003",
            "min_level": 7,
            "limit": 20,
            "offset": 0,
            "start": "2026-11-29T00:00:00Z",
            "end": "2026-11-30T00:00:00Z",
        },
    )

    assert response.status_code == 200
    body = response.json()
    record = body["items"][0]
    assert record["document_id"] == "alert-1"
    assert record["agent_id"] == "003"
    assert record["rule_id"] == "100001"
    assert record["rule_level"] == 10
    assert record["rule_groups"] == ["sysmon", "windows"]
    assert record["raw_json"]["rule"]["description"] == "Suspicious process execution"
    assert body["pagination"]["total"] == 1
    assert fake.alert_calls[0]["agent_id"] == "003"
    assert fake.alert_calls[0]["min_level"] == 7
    assert fake.alert_calls[0]["limit"] == 20


async def test_alerts_missing_configuration(unconfigured_client) -> None:
    response = await unconfigured_client.get("/api/wazuh/alerts")

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "WAZUH_INDEXER_URL" in detail
    assert "WAZUH_INDEXER_USERNAME" in detail
    assert "WAZUH_INDEXER_PASSWORD" in detail


async def test_alerts_rejects_oversized_time_window(app, client) -> None:
    app.state.wazuh_indexer_client = FakeWazuhIndexerClient()

    response = await client.get(
        "/api/wazuh/alerts",
        params={
            "start": "2026-11-01T00:00:00Z",
            "end": "2026-11-30T00:00:00Z",
        },
    )

    assert response.status_code == 422
    assert "time range must not exceed 168 hours" in response.json()["detail"]


async def test_alerts_rejects_invalid_agent_id(app, client) -> None:
    app.state.wazuh_indexer_client = FakeWazuhIndexerClient()

    response = await client.get("/api/wazuh/alerts", params={"agent_id": "abc"})

    assert response.status_code == 422


async def test_alerts_limit_is_bounded(app, client) -> None:
    app.state.wazuh_indexer_client = FakeWazuhIndexerClient()

    response = await client.get("/api/wazuh/alerts", params={"limit": 501})

    assert response.status_code == 422


async def test_alerts_maps_upstream_timeout(app, client) -> None:
    app.state.wazuh_indexer_client = FakeWazuhIndexerClient(
        error=UpstreamTimeoutError("timed out")
    )

    response = await client.get("/api/wazuh/alerts")

    assert response.status_code == 504
    assert response.json()["error"] == "upstream_timeout"
