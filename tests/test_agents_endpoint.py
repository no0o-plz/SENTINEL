from __future__ import annotations

from sentinel.clients.types import SearchPage
from sentinel.core.errors import UpstreamAuthenticationError
from tests.fakes import FakeWazuhApiClient

AGENT = {
    "id": "003",
    "name": "DESKTOP-IAKUL8T",
    "ip": "10.0.0.5",
    "status": "active",
    "lastKeepAlive": "2026-11-30T10:00:00Z",
    "os": {
        "platform": "windows",
        "name": "Microsoft Windows 11",
        "version": "10.0",
    },
    "version": "Wazuh v4.14.11",
    "group": ["default"],
    "node_name": "node01",
}


async def test_agents_returns_normalized_records(app, client) -> None:
    fake = FakeWazuhApiClient(SearchPage(items=[AGENT], total=1))
    app.state.wazuh_api_client = fake

    response = await client.get(
        "/api/wazuh/agents",
        params={"limit": 10, "offset": 0, "status": "active"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["pagination"] == {
        "limit": 10,
        "offset": 0,
        "total": 1,
        "returned": 1,
    }
    record = body["items"][0]
    assert record["id"] == "003"
    assert record["name"] == "DESKTOP-IAKUL8T"
    assert record["os_platform"] == "windows"
    assert record["agent_version"] == "Wazuh v4.14.11"
    assert fake.calls == [{"limit": 10, "offset": 0, "status": "active"}]


async def test_agents_missing_configuration(unconfigured_client) -> None:
    response = await unconfigured_client.get("/api/wazuh/agents")

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "WAZUH_API_URL" in detail
    assert "WAZUH_API_USERNAME" in detail
    assert "WAZUH_API_PASSWORD" in detail


async def test_agents_limit_is_bounded(app, client) -> None:
    app.state.wazuh_api_client = FakeWazuhApiClient()

    response = await client.get("/api/wazuh/agents", params={"limit": 501})

    assert response.status_code == 422
    assert "limit must not exceed 500" in response.json()["detail"]


async def test_agents_rejects_unknown_status(app, client) -> None:
    app.state.wazuh_api_client = FakeWazuhApiClient()

    response = await client.get("/api/wazuh/agents", params={"status": "unknown"})

    assert response.status_code == 422


async def test_agents_maps_upstream_authentication_failure(app, client) -> None:
    app.state.wazuh_api_client = FakeWazuhApiClient(
        error=UpstreamAuthenticationError("bad credentials")
    )

    response = await client.get("/api/wazuh/agents")

    assert response.status_code == 502
    assert response.json()["error"] == "upstream_authentication_error"
