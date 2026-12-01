"""Async database engine and session factory helpers."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from sentinel.core.config import Settings
from sentinel.core.errors import ConfigurationError


def create_database_engine(settings: Settings) -> AsyncEngine:
    if not settings.database_configured():
        raise ConfigurationError("Missing database configuration: DATABASE_URL")
    assert settings.database_url is not None
    return create_async_engine(
        settings.database_url.get_secret_value(),
        echo=settings.database_echo,
        pool_pre_ping=True,
    )


def create_session_factory(
    engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)
