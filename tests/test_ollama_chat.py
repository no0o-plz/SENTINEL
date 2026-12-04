from __future__ import annotations

import json

import httpx
import pytest

from sentinel.clients.ollama_chat import OllamaChatClient
from sentinel.errors import (
    ConfigurationError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)


async def test_generate_json_sends_structured_bounded_request() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "message": {
                    "role": "assistant",
                    "content": '{"summary":"Observed process creation."}',
                }
            },
        )

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen3:4b",
        num_ctx=2048,
        transport=httpx.MockTransport(handler),
    ) as client:
        content = await client.generate_json(
            system_prompt="system instructions",
            user_prompt="bounded packet",
            schema={"type": "object"},
        )

    assert content == '{"summary":"Observed process creation."}'
    payload = captured["payload"]
    assert isinstance(payload, dict)
    assert payload["model"] == "qwen3:4b"
    assert payload["stream"] is False
    assert payload["format"] == {"type": "object"}
    assert payload["messages"][0]["role"] == "system"
    assert payload["messages"][1]["content"] == "bounded packet"
    assert payload["options"]["temperature"] == 0
    assert payload["options"]["num_ctx"] == 2048
    assert payload["options"]["num_predict"] == 1200


async def test_generate_json_maps_timeout() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen3:4b",
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(UpstreamTimeoutError):
            await client.generate_json(
                system_prompt="system",
                user_prompt="user",
                schema={},
            )


async def test_generate_json_rejects_malformed_or_oversized_output() -> None:
    def malformed(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": ""}})

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen3:4b",
        transport=httpx.MockTransport(malformed),
    ) as client:
        with pytest.raises(UpstreamResponseError):
            await client.generate_json(
                system_prompt="system",
                user_prompt="user",
                schema={},
            )

    def oversized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": "x" * 20}})

    async with OllamaChatClient(
        base_url="http://127.0.0.1:11434",
        model="qwen3:4b",
        transport=httpx.MockTransport(malformed),
    ) as client:
        with pytest.raises(UpstreamResponseError):
            await client.generate_json(
                system_prompt="system",
                user_prompt="user",
                schema={},
            )


def test_remote_plain_http_is_rejected() -> None:
    with pytest.raises(ConfigurationError):
        OllamaChatClient(
            base_url="http://ollama.example.test:11434",
            model="qwen3:4b",
        )
