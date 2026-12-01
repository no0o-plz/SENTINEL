from __future__ import annotations

import base64
import json

import httpx
import pytest

from sentinel.clients.wazuh_api import WazuhApiClient
from sentinel.core.errors import (
    UpstreamAuthenticationError,
    UpstreamConnectionError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)

AUTH_PATH = "/security/user/authenticate"


def _fake_jwt(exp: int | None = None) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    payload_data: dict[str, object] = {"sub": "test"}
    if exp is not None:
        payload_data["exp"] = exp
    payload = (
        base64.urlsafe_b64encode(json.dumps(payload_data).encode())
        .rstrip(b"=")
        .decode()
    )
    return f"{header}.{payload}.signature"


def _client(handler, **kwargs) -> WazuhApiClient:
    return WazuhApiClient(
        base_url="https://wazuh.test:55000",
        username="test-user",
        password="test-password",
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


async def test_authenticates_and_retrieves_agents() -> None:
    requests: list[httpx.Request] = []
    token = _fake_jwt()

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == AUTH_PATH:
            return httpx.Response(200, json={"data": {"token": token}, "error": 0})
        if request.url.path == "/agents":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [{"id": "003", "name": "DESKTOP-IAKUL8T"}],
                        "total_affected_items": 1,
                    },
                    "error": 0,
                },
            )
        return httpx.Response(404)

    async with _client(handler) as client:
        page = await client.get_agents(limit=10, offset=5, status="active")
        assert page.total == 1
        assert page.items[0]["id"] == "003"
        await client.get_agents(limit=10, offset=0)

    auth_calls = [r for r in requests if r.url.path == AUTH_PATH]
    agent_calls = [r for r in requests if r.url.path == "/agents"]
    assert len(auth_calls) == 1
    assert len(agent_calls) == 2
    assert agent_calls[0].url.params["limit"] == "10"
    assert agent_calls[0].url.params["offset"] == "5"
    assert agent_calls[0].url.params["status"] == "active"
    assert agent_calls[0].headers["authorization"] == f"Bearer {token}"


async def test_retries_once_after_unauthorized_token() -> None:
    auth_calls = 0
    agent_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_calls, agent_calls
        if request.url.path == AUTH_PATH:
            auth_calls += 1
            return httpx.Response(
                200, json={"data": {"token": f"token-{auth_calls}"}, "error": 0}
            )
        agent_calls += 1
        if agent_calls == 1:
            return httpx.Response(401, json={"error": 1})
        return httpx.Response(
            200,
            json={
                "data": {"affected_items": [], "total_affected_items": 0},
                "error": 0,
            },
        )

    async with _client(handler) as client:
        page = await client.get_agents()

    assert page.total == 0
    assert auth_calls == 2
    assert agent_calls == 2


async def test_authentication_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": 1})

    async with _client(handler) as client:
        with pytest.raises(UpstreamAuthenticationError):
            await client.get_agents()


async def test_connection_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async with _client(handler) as client:
        with pytest.raises(UpstreamConnectionError):
            await client.get_agents()


async def test_timeout() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async with _client(handler) as client:
        with pytest.raises(UpstreamTimeoutError):
            await client.get_agents()


async def test_upstream_error_response_is_mapped_safely() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == AUTH_PATH:
            return httpx.Response(200, json={"data": {"token": "token"}, "error": 0})
        return httpx.Response(500, text="secret upstream details")

    async with _client(handler) as client:
        with pytest.raises(UpstreamResponseError) as exc_info:
            await client.get_agents()

    assert "secret upstream details" not in str(exc_info.value)


async def test_query_limits_are_enforced() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    async with _client(handler) as client:
        with pytest.raises(ValueError):
            await client.get_agents(limit=501)
        with pytest.raises(ValueError):
            await client.get_agents(limit=0)
        with pytest.raises(ValueError):
            await client.get_agents(offset=-1)
