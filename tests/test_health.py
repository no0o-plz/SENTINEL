from __future__ import annotations


async def test_health_without_wazuh_configuration(unconfigured_client) -> None:
    response = await unconfigured_client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["wazuh_api_configured"] is False
    assert body["wazuh_indexer_configured"] is False
    assert body["database_configured"] is False
    assert "password" not in response.text.lower()


async def test_health_with_configuration_does_not_leak_values(client) -> None:
    response = await client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    assert body["wazuh_api_configured"] is True
    assert body["wazuh_indexer_configured"] is True
    assert body["database_configured"] is True
    assert "test-password" not in response.text
    assert "wazuh.test" not in response.text
    assert "indexer.test" not in response.text
    assert "db.test" not in response.text
