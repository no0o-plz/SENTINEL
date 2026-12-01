from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sentinel.core.config import Settings
from sentinel.db.base import Base
from sentinel.main import create_app


@pytest.fixture
def configured_settings() -> Settings:
    return Settings(
        _env_file=None,
        app_name="SENTINEL AI",
        app_version="0.1.0",
        app_env="test",
        log_level="CRITICAL",
        database_url="postgresql+asyncpg://test-user:test-password@db.test:5432/sentinel",
        wazuh_api_url="https://wazuh.test:55000",
        wazuh_api_username="test-user",
        wazuh_api_password="test-password",
        wazuh_indexer_url="https://indexer.test:9200",
        wazuh_indexer_username="test-user",
        wazuh_indexer_password="test-password",
        wazuh_archives_index="wazuh-archives-4.x-*",
        wazuh_alerts_index="wazuh-alerts-4.x-*",
        wazuh_http_timeout_seconds=1.0,
        wazuh_max_page_size=500,
        wazuh_default_time_window_hours=24,
        wazuh_max_time_window_hours=168,
    )


@pytest.fixture
def unconfigured_settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    for name in (
        "DATABASE_URL",
        "WAZUH_API_URL",
        "WAZUH_API_USERNAME",
        "WAZUH_API_PASSWORD",
        "WAZUH_API_CA_CERT",
        "WAZUH_INDEXER_URL",
        "WAZUH_INDEXER_USERNAME",
        "WAZUH_INDEXER_PASSWORD",
        "WAZUH_INDEXER_CA_CERT",
    ):
        monkeypatch.delenv(name, raising=False)

    return Settings(
        _env_file=None,
        app_env="test",
        log_level="CRITICAL",
        database_url=None,
        wazuh_api_url=None,
        wazuh_api_username=None,
        wazuh_api_password=None,
        wazuh_api_ca_cert=None,
        wazuh_indexer_url=None,
        wazuh_indexer_username=None,
        wazuh_indexer_password=None,
        wazuh_indexer_ca_cert=None,
    )


@pytest.fixture
def app(configured_settings: Settings):
    return create_app(settings=configured_settings)


@pytest.fixture
def unconfigured_app(unconfigured_settings: Settings):
    return create_app(settings=unconfigured_settings)


@asynccontextmanager
async def make_client(application: Any) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as client:
        yield client


@pytest.fixture
async def client(app) -> AsyncIterator[httpx.AsyncClient]:
    async with make_client(app) as test_client:
        yield test_client


@pytest.fixture
async def unconfigured_client(unconfigured_app) -> AsyncIterator[httpx.AsyncClient]:
    async with make_client(unconfigured_app) as test_client:
        yield test_client


@pytest.fixture
async def knowledge_session_factory(
    tmp_path,
) -> AsyncIterator[async_sessionmaker]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/knowledge.db")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()
