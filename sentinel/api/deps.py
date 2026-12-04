"""FastAPI dependencies for settings and upstream clients."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.clients.ollama_chat import OllamaChatClient
from sentinel.clients.wazuh_api import WazuhApiClient
from sentinel.clients.wazuh_indexer import WazuhIndexerClient
from sentinel.config import Settings
from sentinel.errors import ConfigurationError
from sentinel.services.knowledge_vectors import OllamaEmbeddingClient


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_wazuh_api_client(request: Request) -> WazuhApiClient:
    client = getattr(request.app.state, "wazuh_api_client", None)
    if client is not None:
        return client

    settings: Settings = request.app.state.settings
    missing = settings.missing_wazuh_api_settings()
    if missing:
        raise ConfigurationError(
            "Missing Wazuh API configuration: " + ", ".join(missing)
        )
    raise ConfigurationError(
        "Wazuh API client is unavailable; check application startup logs"
    )


def get_wazuh_indexer_client(request: Request) -> WazuhIndexerClient:
    client = getattr(request.app.state, "wazuh_indexer_client", None)
    if client is not None:
        return client

    settings: Settings = request.app.state.settings
    missing = settings.missing_wazuh_indexer_settings()
    if missing:
        raise ConfigurationError(
            "Missing Wazuh Indexer configuration: " + ", ".join(missing)
        )
    raise ConfigurationError(
        "Wazuh Indexer client is unavailable; check application startup logs"
    )


def get_embedding_client(request: Request) -> OllamaEmbeddingClient:
    client = getattr(request.app.state, "embedding_client", None)
    if client is not None:
        return client
    return OllamaEmbeddingClient.from_settings(request.app.state.settings)


def get_chat_client(request: Request) -> OllamaChatClient:
    client = getattr(request.app.state, "chat_client", None)
    if client is not None:
        return client
    return OllamaChatClient.from_settings(request.app.state.settings)


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    factory = getattr(request.app.state, "db_session_factory", None)
    if factory is not None:
        async with factory() as session:
            yield session
        return

    settings: Settings = request.app.state.settings
    missing = settings.missing_database_settings()
    if missing:
        raise ConfigurationError(
            "Missing database configuration: " + ", ".join(missing)
        )
    raise ConfigurationError(
        "Database session is unavailable; check application startup logs"
    )


SettingsDep = Annotated[Settings, Depends(get_app_settings)]
WazuhApiClientDep = Annotated[WazuhApiClient, Depends(get_wazuh_api_client)]
WazuhIndexerClientDep = Annotated[WazuhIndexerClient, Depends(get_wazuh_indexer_client)]
DatabaseSessionDep = Annotated[AsyncSession, Depends(get_db_session)]
EmbeddingClientDep = Annotated[
    OllamaEmbeddingClient,
    Depends(get_embedding_client),
]
ChatClientDep = Annotated[
    OllamaChatClient,
    Depends(get_chat_client),
]
