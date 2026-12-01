"""Ollama-compatible embedding client and vector compatibility checks."""

from __future__ import annotations

import math
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from sentinel.core.config import Settings
from sentinel.core.errors import (
    ConfigurationError,
    UpstreamAuthenticationError,
    UpstreamConnectionError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)


@dataclass(frozen=True)
class EmbeddingSpec:
    model: str
    dimension: int

    def __post_init__(self) -> None:
        if not self.model.strip():
            raise ValueError("embedding model must not be blank")
        if self.dimension < 1:
            raise ValueError("embedding dimension must be positive")

    @classmethod
    def from_settings(cls, settings: Settings) -> EmbeddingSpec:
        return cls(
            model=settings.ollama_embedding_model,
            dimension=settings.knowledge_embedding_dim,
        )


def _normalize_base_url(value: str) -> str:
    normalized = value.strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigurationError("Ollama base URL must use http or https")
    if parsed.scheme == "http" and parsed.hostname not in {
        "127.0.0.1",
        "localhost",
        "::1",
    }:
        raise ConfigurationError(
            "Ollama base URL must use HTTPS unless it is a loopback address"
        )
    return normalized


def cosine_similarity(left: list[float], right: list[float]) -> float:
    if len(left) != len(right):
        raise ValueError("embedding dimensions do not match")
    dot = sum(a * b for a, b in zip(left, right, strict=True))
    left_norm = math.sqrt(sum(value * value for value in left))
    right_norm = math.sqrt(sum(value * value for value in right))
    if left_norm == 0 or right_norm == 0:
        return 0.0
    return dot / (left_norm * right_norm)


class OllamaEmbeddingClient:
    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        dimension: int,
        timeout: float = 30.0,
        batch_size: int = 16,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._spec = EmbeddingSpec(model=model, dimension=dimension)
        self._base_url = _normalize_base_url(base_url)
        self._batch_size = batch_size
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=httpx.Timeout(timeout),
            transport=transport,
            headers={"Accept": "application/json"},
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> OllamaEmbeddingClient:
        return cls(
            base_url=settings.ollama_base_url,
            model=settings.ollama_embedding_model,
            dimension=settings.knowledge_embedding_dim,
            timeout=settings.ollama_timeout_seconds,
            batch_size=settings.knowledge_embed_batch_size,
        )

    @property
    def spec(self) -> EmbeddingSpec:
        return self._spec

    async def __aenter__(self) -> OllamaEmbeddingClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        for text in texts:
            if not isinstance(text, str) or not text.strip():
                raise ValueError("embedding input must not be blank")
        embeddings: list[list[float]] = []
        for start in range(0, len(texts), self._batch_size):
            batch = texts[start : start + self._batch_size]
            embeddings.extend(await self._embed_batch(batch))
        return embeddings

    async def embed_text(self, text: str) -> list[float]:
        embeddings = await self.embed_texts([text])
        return embeddings[0]

    async def _embed_batch(self, batch: list[str]) -> list[list[float]]:
        try:
            response = await self._client.post(
                "/api/embed",
                json={"model": self._spec.model, "input": batch},
            )
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("Ollama embedding request timed out") from exc
        except httpx.HTTPError as exc:
            raise UpstreamConnectionError(
                "Could not connect to the Ollama embedding endpoint"
            ) from exc

        if response.status_code in (401, 403):
            raise UpstreamAuthenticationError(
                "Ollama embedding endpoint rejected the request"
            )
        if response.status_code >= 400:
            raise UpstreamResponseError(
                f"Ollama embedding request failed with status {response.status_code}"
            )

        try:
            payload = response.json()
            raw_embeddings = payload["embeddings"]
        except (ValueError, KeyError, TypeError) as exc:
            raise UpstreamResponseError(
                "Ollama embedding endpoint returned a malformed response"
            ) from exc

        if not isinstance(raw_embeddings, list) or len(raw_embeddings) != len(batch):
            raise UpstreamResponseError(
                "Ollama embedding endpoint returned an unexpected vector count"
            )

        validated: list[list[float]] = []
        for raw_vector in raw_embeddings:
            if not isinstance(raw_vector, list):
                raise UpstreamResponseError(
                    "Ollama embedding endpoint returned a non-list vector"
                )
            if len(raw_vector) != self._spec.dimension:
                raise UpstreamResponseError(
                    "Ollama embedding dimension does not match configuration"
                )
            vector: list[float] = []
            for value in raw_vector:
                if not isinstance(value, (int, float)) or not math.isfinite(value):
                    raise UpstreamResponseError(
                        "Ollama embedding endpoint returned a non-finite vector"
                    )
                vector.append(float(value))
            validated.append(vector)
        return validated
