"""Tests for OllamaChatClient.check_generation_readiness and the health endpoint."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx

from sentinel.clients.ollama_chat import OllamaChatClient

# ---------------------------------------------------------------------------
# check_generation_readiness unit tests
# ---------------------------------------------------------------------------


async def test_readiness_returns_true_when_model_matches_exactly() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"models": [{"name": "qwen2.5:3b"}, {"name": "nomic-embed-text"}]},
        )

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:3b",
        transport=httpx.MockTransport(handler),
    ) as client:
        result = await client.check_generation_readiness()

    assert result is True


async def test_readiness_returns_true_when_model_has_latest_suffix() -> None:
    """Ollama may list 'qwen2.5:3b:latest' for a pulled 'qwen2.5:3b' model."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"models": [{"name": "qwen2.5:3b:latest"}]},
        )

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:3b",
        transport=httpx.MockTransport(handler),
    ) as client:
        result = await client.check_generation_readiness()

    assert result is True


async def test_readiness_returns_false_when_model_absent() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"models": [{"name": "nomic-embed-text"}]},
        )

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:3b",
        transport=httpx.MockTransport(handler),
    ) as client:
        result = await client.check_generation_readiness()

    assert result is False


async def test_readiness_returns_false_when_model_list_is_empty() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"models": []})

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:3b",
        transport=httpx.MockTransport(handler),
    ) as client:
        result = await client.check_generation_readiness()

    assert result is False


async def test_readiness_returns_none_when_ollama_unreachable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:3b",
        transport=httpx.MockTransport(handler),
    ) as client:
        result = await client.check_generation_readiness()

    assert result is None


async def test_readiness_returns_none_on_non_200_status() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:3b",
        transport=httpx.MockTransport(handler),
    ) as client:
        result = await client.check_generation_readiness()

    assert result is None


async def test_readiness_returns_none_on_malformed_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not-json")

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:3b",
        transport=httpx.MockTransport(handler),
    ) as client:
        result = await client.check_generation_readiness()

    assert result is None


# ---------------------------------------------------------------------------
# Health endpoint integration tests
# ---------------------------------------------------------------------------


async def test_health_reports_generation_model_available(app, client) -> None:
    """When chat_client.check_generation_readiness returns True the health
    endpoint exposes generation_model_available: true."""
    mock_chat = MagicMock()
    mock_chat.check_generation_readiness = AsyncMock(return_value=True)
    app.state.chat_client = mock_chat

    response = await client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["generation_model_available"] is True


async def test_health_reports_generation_model_unavailable(app, client) -> None:
    mock_chat = MagicMock()
    mock_chat.check_generation_readiness = AsyncMock(return_value=False)
    app.state.chat_client = mock_chat

    response = await client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["generation_model_available"] is False


async def test_health_reports_generation_model_null_when_ollama_unreachable(
    app, client
) -> None:
    mock_chat = MagicMock()
    mock_chat.check_generation_readiness = AsyncMock(return_value=None)
    app.state.chat_client = mock_chat

    response = await client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["generation_model_available"] is None


async def test_health_reports_generation_model_null_when_no_chat_client(
    unconfigured_app, unconfigured_client
) -> None:
    """When no chat client is set generation_model_available is null."""
    unconfigured_app.state.chat_client = None

    response = await unconfigured_client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["generation_model_available"] is None
