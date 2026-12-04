"""Bounded Ollama-compatible chat client for structured investigation output."""

from __future__ import annotations

from typing import Any

import httpx

from sentinel.config import Settings
from sentinel.errors import (
    UpstreamAuthenticationError,
    UpstreamConnectionError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)
from sentinel.utils import normalize_ollama_base_url


class OllamaChatClient:
    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        timeout: float = 600.0,
        num_predict: int = 1200,
        num_ctx: int = 8192,
        max_output_chars: int = 12000,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        normalized_model = model.strip()
        if not normalized_model:
            raise ValueError("generation model must not be blank")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if num_predict < 1:
            raise ValueError("num_predict must be positive")
        if num_ctx < 1:
            raise ValueError("num_ctx must be positive")
        if max_output_chars < 1:
            raise ValueError("max_output_chars must be positive")
        self._model = normalized_model
        self._max_output_chars = max_output_chars
        self._num_predict = num_predict
        self._num_ctx = num_ctx
        self._client = httpx.AsyncClient(
            base_url=normalize_ollama_base_url(base_url),
            timeout=httpx.Timeout(timeout),
            transport=transport,
            headers={"Accept": "application/json"},
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> OllamaChatClient:
        return cls(
            base_url=settings.ollama_base_url,
            model=settings.ollama_generation_model,
            timeout=settings.ollama_generation_timeout_seconds,
            num_predict=settings.investigation_num_predict,
            num_ctx=settings.investigation_num_ctx,
            max_output_chars=settings.investigation_max_output_chars,
        )

    @property
    def model(self) -> str:
        return self._model

    async def __aenter__(self) -> OllamaChatClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def check_generation_readiness(self) -> bool | None:
        """Check whether the configured generation model is available.

        Returns True if the model is listed by Ollama, False if Ollama is
        reachable but the model is absent, or None if Ollama is unreachable
        or returns an unexpected response. Never raises.
        """
        try:
            response = await self._client.get(
                "/api/tags", timeout=httpx.Timeout(10.0)
            )
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None
        try:
            body = response.json()
            models = body.get("models", [])
            if not isinstance(models, list):
                return None
        except (ValueError, AttributeError):
            return None
        for entry in models:
            if isinstance(entry, dict):
                name = entry.get("name", "")
                # Ollama may append ":latest" to bare names; match both.
                if name == self._model or name.startswith(self._model + ":"):
                    return True
        return False

    async def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: dict[str, Any],
    ) -> str:
        if not system_prompt.strip() or not user_prompt.strip():
            raise ValueError("chat prompts must not be blank")
        payload = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": schema,
            "options": {
                "temperature": 0,
                "num_ctx": self._num_ctx,
                "num_predict": self._num_predict,
            },
        }
        try:
            response = await self._client.post("/api/chat", json=payload)
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("Ollama chat request timed out") from exc
        except httpx.HTTPError as exc:
            raise UpstreamConnectionError(
                "Could not connect to the Ollama chat endpoint"
            ) from exc

        if response.status_code in (401, 403):
            raise UpstreamAuthenticationError(
                "Ollama chat endpoint rejected the request"
            )
        if response.status_code >= 400:
            raise UpstreamResponseError(
                f"Ollama chat request failed with status {response.status_code}"
            )

        try:
            body = response.json()
            content = body["message"]["content"]
        except (ValueError, KeyError, TypeError) as exc:
            raise UpstreamResponseError(
                "Ollama chat endpoint returned a malformed response"
            ) from exc

        if not isinstance(content, str) or not content.strip():
            raise UpstreamResponseError(
                "Ollama chat endpoint returned empty content"
            )
        if len(content) > self._max_output_chars:
            raise UpstreamResponseError(
                "Ollama chat response exceeds the configured output limit"
            )
        return content
