from __future__ import annotations

import json

import httpx
import pytest

from sentinel.errors import (
    ConfigurationError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)
from sentinel.services.knowledge_vectors import OllamaEmbeddingClient, cosine_similarity


def _client(handler, *, dimension: int = 3) -> OllamaEmbeddingClient:
    return OllamaEmbeddingClient(
        base_url="http://127.0.0.1:11434",
        model="nomic-embed-text",
        dimension=dimension,
        timeout=1.0,
        batch_size=2,
        transport=httpx.MockTransport(handler),
    )


async def test_embed_texts_batches_and_validates_vectors() -> None:
    calls: list[list[str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert request.url.path == "/api/embed"
        assert payload["model"] == "nomic-embed-text"
        calls.append(payload["input"])
        return httpx.Response(
            200,
            json={
                "embeddings": [
                    [1.0, 0.0, 0.0]
                    for _ in payload["input"]
                ]
            },
        )

    client = _client(handler)
    try:
        vectors = await client.embed_texts(["one", "two", "three"])
    finally:
        await client.aclose()

    assert len(vectors) == 3
    assert len(calls) == 2


async def test_embedding_dimension_mismatch_is_rejected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"embeddings": [[1.0, 0.0]]})

    client = _client(handler, dimension=3)
    try:
        with pytest.raises(UpstreamResponseError, match="dimension"):
            await client.embed_texts(["one"])
    finally:
        await client.aclose()


async def test_embedding_timeout_is_mapped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out", request=request)

    client = _client(handler)
    try:
        with pytest.raises(UpstreamTimeoutError):
            await client.embed_texts(["one"])
    finally:
        await client.aclose()


async def test_remote_http_embedding_url_is_rejected() -> None:
    with pytest.raises(ConfigurationError, match="HTTPS"):
        OllamaEmbeddingClient(
            base_url="http://ollama.example.test:11434",
            model="nomic-embed-text",
            dimension=3,
        )


def test_cosine_similarity_is_raw_and_deterministic() -> None:
    assert cosine_similarity([1.0, 0.0], [1.0, 0.0]) == pytest.approx(1.0)
    assert cosine_similarity([1.0, 0.0], [0.0, 1.0]) == pytest.approx(0.0)
    assert cosine_similarity([1.0, 0.0], [-1.0, 0.0]) == pytest.approx(-1.0)
    assert cosine_similarity([0.0, 0.0], [1.0, 0.0]) == 0.0
    with pytest.raises(ValueError, match="dimensions"):
        cosine_similarity([1.0], [1.0, 0.0])
