from __future__ import annotations

from typing import Any

from sentinel.clients import SearchPage
from sentinel.services.knowledge_vectors import EmbeddingSpec


class FakeWazuhApiClient:
    def __init__(
        self,
        page: SearchPage | None = None,
        error: Exception | None = None,
    ) -> None:
        self.page = page or SearchPage()
        self.error = error
        self.calls: list[dict[str, Any]] = []

    async def get_agents(self, **kwargs: Any) -> SearchPage:
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.page


class FakeWazuhIndexerClient:
    def __init__(
        self,
        page: SearchPage | None = None,
        error: Exception | None = None,
    ) -> None:
        self.page = page or SearchPage()
        self.error = error
        self.alert_calls: list[dict[str, Any]] = []
        self.sysmon_calls: list[dict[str, Any]] = []

    async def search_alerts(self, **kwargs: Any) -> SearchPage:
        self.alert_calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.page

    async def search_sysmon(self, **kwargs: Any) -> SearchPage:
        self.sysmon_calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.page


class FakeEmbeddingClient:
    def __init__(
        self,
        *,
        dimension: int = 768,
        model: str = "fake-embed",
        vectors: dict[str, list[float]] | None = None,
        default: list[float] | None = None,
        error: Exception | None = None,
        fail_after_calls: int | None = None,
    ) -> None:
        self.spec = EmbeddingSpec(model=model, dimension=dimension)
        self.dimension = dimension
        self.vectors = vectors or {}
        self.default = default or [0.0] * dimension
        self.error = error
        self.fail_after_calls = fail_after_calls
        self.calls: list[list[str]] = []

    async def embed_texts(self, texts: list[str]) -> list[list[float]]:
        self.calls.append(list(texts))
        if self.error is not None and (
            self.fail_after_calls is None
            or len(self.calls) > self.fail_after_calls
        ):
            raise self.error
        return [self.vectors.get(text, self.default) for text in texts]

    async def embed_text(self, text: str) -> list[float]:
        return (await self.embed_texts([text]))[0]

    async def aclose(self) -> None:
        pass


class FakeChatClient:
    def __init__(
        self,
        *,
        content: str | None = None,
        contents: list[str] | None = None,
        error: Exception | None = None,
        model: str = "fake-chat",
    ) -> None:
        self.content = content
        self.contents = list(contents) if contents is not None else None
        self.error = error
        self.model = model
        self.calls: list[dict[str, Any]] = []

    async def generate_json(self, **kwargs: Any) -> str:
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        if self.contents is not None:
            idx = len(self.calls) - 1
            if idx < len(self.contents):
                return self.contents[idx]
            return self.contents[-1]
        if self.content is None:
            raise AssertionError("FakeChatClient content was not configured")
        return self.content

    async def aclose(self) -> None:
        pass
