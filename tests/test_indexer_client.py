from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from sentinel.clients.wazuh_indexer import WazuhIndexerClient
from sentinel.core.errors import (
    UpstreamAuthenticationError,
    UpstreamConnectionError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)

START = datetime(2026, 11, 29, tzinfo=UTC)
END = datetime(2026, 11, 30, tzinfo=UTC)


def _client(handler, **kwargs) -> WazuhIndexerClient:
    return WazuhIndexerClient(
        base_url="https://indexer.test:9200",
        username="test-user",
        password="test-password",
        alerts_index="wazuh-alerts-4.x-*",
        archives_index="wazuh-archives-4.x-*",
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


def _search_response(hit: dict) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "hits": {
                "total": {"value": 1, "relation": "eq"},
                "hits": [hit],
            }
        },
    )


async def test_search_alerts_builds_bounded_query() -> None:
    captured: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/wazuh-alerts-4.x-*/_search"
        captured.append(json.loads(request.content))
        return _search_response(
            {
                "_index": "wazuh-alerts-4.x-2026.11.30",
                "_id": "alert-1",
                "_source": {"timestamp": "2026-11-30T10:00:00Z"},
            }
        )

    async with _client(handler) as client:
        page = await client.search_alerts(
            start=START,
            end=END,
            limit=25,
            offset=50,
            agent_id="003",
            min_level=7,
        )

    assert page.total == 1
    assert page.items[0]["_id"] == "alert-1"
    body = captured[0]
    assert body["size"] == 25
    assert body["from"] == 50
    assert body["track_total_hits"] is True
    assert body["sort"] == [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]
    filters = body["query"]["bool"]["filter"]
    time_filter = {
        "range": {
            "timestamp": {
                "gte": "2026-11-29T00:00:00Z",
                "lte": "2026-11-30T00:00:00Z",
            }
        }
    }
    assert time_filter in filters
    assert {"term": {"agent.id": "003"}} in filters
    assert {"range": {"rule.level": {"gte": 7}}} in filters


async def test_search_sysmon_builds_bounded_query() -> None:
    captured: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/wazuh-archives-4.x-*/_search"
        captured.append(json.loads(request.content))
        return _search_response(
            {
                "_index": "wazuh-archives-4.x-2026.11.30",
                "_id": "event-1",
                "_source": {"timestamp": "2026-11-30T10:00:00Z"},
            }
        )

    async with _client(handler) as client:
        page = await client.search_sysmon(
            start=START,
            end=END,
            limit=10,
            offset=0,
            agent_id="003",
            event_id=1,
        )

    assert page.total == 1
    body = captured[0]
    filters = body["query"]["bool"]["filter"]
    assert {
        "term": {"data.win.system.channel": "Microsoft-Windows-Sysmon/Operational"}
    } in filters
    assert {"match": {"data.win.system.eventID": "1"}} in filters
    assert {"term": {"agent.id": "003"}} in filters


async def test_search_sysmon_supports_selected_event_ids() -> None:
    captured: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content))
        return _search_response(
            {
                "_index": "wazuh-archives-4.x-2026.11.30",
                "_id": "event-2",
                "_source": {"timestamp": "2026-11-30T10:00:00Z"},
            }
        )

    async with _client(handler) as client:
        await client.search_sysmon(
            start=START,
            end=END,
            event_ids=[1, 3, 1],
        )

    filters = captured[0]["query"]["bool"]["filter"]
    selection = next(
        item
        for item in filters
        if isinstance(item, dict) and "bool" in item and "should" in item["bool"]
    )
    assert selection["bool"]["minimum_should_match"] == 1
    assert selection["bool"]["should"] == [
        {"match": {"data.win.system.eventID": "1"}},
        {"match": {"data.win.system.eventID": "3"}},
    ]


async def test_search_sysmon_rejects_conflicting_event_filters() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    async with _client(handler) as client:
        with pytest.raises(ValueError):
            await client.search_sysmon(
                start=START,
                end=END,
                event_id=1,
                event_ids=[1, 3],
            )


async def test_indexer_authentication_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "unauthorized"})

    async with _client(handler) as client:
        with pytest.raises(UpstreamAuthenticationError):
            await client.search_alerts(start=START, end=END)


async def test_indexer_connection_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async with _client(handler) as client:
        with pytest.raises(UpstreamConnectionError):
            await client.search_sysmon(start=START, end=END)


async def test_indexer_timeout() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async with _client(handler) as client:
        with pytest.raises(UpstreamTimeoutError):
            await client.search_alerts(start=START, end=END)


async def test_indexer_error_response_is_mapped_safely() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="secret indexer details")

    async with _client(handler) as client:
        with pytest.raises(UpstreamResponseError) as exc_info:
            await client.search_alerts(start=START, end=END)

    assert "secret indexer details" not in str(exc_info.value)


async def test_indexer_malformed_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": True})

    async with _client(handler) as client:
        with pytest.raises(UpstreamResponseError):
            await client.search_alerts(start=START, end=END)


async def test_indexer_query_limits_are_enforced() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    async with _client(handler) as client:
        with pytest.raises(ValueError):
            await client.search_alerts(start=START, end=END, limit=501)
        with pytest.raises(ValueError):
            await client.search_sysmon(start=START, end=END, offset=-1)
        with pytest.raises(ValueError):
            await client.search_sysmon(
                start=END,
                end=END + timedelta(hours=1),
                limit=0,
            )
