"""FastAPI application factory and process entrypoint."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from sentinel.api.routes import (
    cases,
    endpoints,
    events,
    health,
    knowledge,
    wazuh,
)
from sentinel.clients.wazuh_api import WazuhApiClient
from sentinel.clients.wazuh_indexer import WazuhIndexerClient
from sentinel.core.config import Settings, get_settings
from sentinel.core.errors import (
    ConfigurationError,
    ConflictError,
    NotFoundError,
    SentinelError,
    UpstreamAuthenticationError,
    UpstreamConnectionError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)
from sentinel.core.logging import configure_logging
from sentinel.db.session import create_database_engine, create_session_factory
from sentinel.knowledge.embeddings import OllamaEmbeddingClient

logger = logging.getLogger(__name__)


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(ConfigurationError)
    async def _configuration_error(
        request: Request, exc: ConfigurationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"detail": str(exc), "error": "configuration_error"},
        )

    @app.exception_handler(NotFoundError)
    async def _not_found_error(
        request: Request, exc: NotFoundError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={"detail": str(exc), "error": "not_found"},
        )

    @app.exception_handler(ConflictError)
    async def _conflict_error(
        request: Request, exc: ConflictError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=409,
            content={"detail": str(exc), "error": "conflict"},
        )

    @app.exception_handler(UpstreamAuthenticationError)
    async def _authentication_error(
        request: Request, exc: UpstreamAuthenticationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=502,
            content={"detail": str(exc), "error": "upstream_authentication_error"},
        )

    @app.exception_handler(UpstreamConnectionError)
    async def _connection_error(
        request: Request, exc: UpstreamConnectionError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=502,
            content={"detail": str(exc), "error": "upstream_connection_error"},
        )

    @app.exception_handler(UpstreamTimeoutError)
    async def _timeout_error(
        request: Request, exc: UpstreamTimeoutError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=504,
            content={"detail": str(exc), "error": "upstream_timeout"},
        )

    @app.exception_handler(UpstreamResponseError)
    async def _response_error(
        request: Request, exc: UpstreamResponseError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=502,
            content={"detail": str(exc), "error": "upstream_response_error"},
        )

    @app.exception_handler(SentinelError)
    async def _application_error(
        request: Request, exc: SentinelError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal application error", "error": "application_error"},
        )

    @app.exception_handler(Exception)
    async def _unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled application error")
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error", "error": "internal_error"},
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings or get_settings()
    configure_logging(resolved_settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = resolved_settings
        app.state.wazuh_api_client = None
        app.state.wazuh_indexer_client = None
        app.state.db_engine = None
        app.state.db_session_factory = None
        app.state.embedding_client = None

        try:
            app.state.embedding_client = OllamaEmbeddingClient.from_settings(
                resolved_settings
            )
        except ConfigurationError as exc:
            logger.warning("Embedding client not initialized: %s", exc)

        if resolved_settings.database_configured():
            try:
                engine = create_database_engine(resolved_settings)
                app.state.db_engine = engine
                app.state.db_session_factory = create_session_factory(engine)
            except Exception:
                logger.warning(
                    "Database engine not initialized; check DATABASE_URL"
                )
        else:
            logger.info(
                "Database is not configured; persistence features will return "
                "configuration errors"
            )

        if resolved_settings.wazuh_api_configured():
            try:
                app.state.wazuh_api_client = WazuhApiClient.from_settings(
                    resolved_settings
                )
            except ConfigurationError as exc:
                logger.warning("Wazuh API client not initialized: %s", exc)
        else:
            logger.info(
                "Wazuh API is not configured; agent routes will return configuration errors"
            )

        if resolved_settings.wazuh_indexer_configured():
            try:
                app.state.wazuh_indexer_client = WazuhIndexerClient.from_settings(
                    resolved_settings
                )
            except ConfigurationError as exc:
                logger.warning("Wazuh Indexer client not initialized: %s", exc)
        else:
            logger.info(
                "Wazuh Indexer is not configured; alert and Sysmon routes will "
                "return configuration errors"
            )

        logger.info(
            "SENTINEL AI started (environment=%s, version=%s)",
            resolved_settings.app_env,
            resolved_settings.app_version,
        )
        try:
            yield
        finally:
            if app.state.wazuh_api_client is not None:
                await app.state.wazuh_api_client.aclose()
            if app.state.wazuh_indexer_client is not None:
                await app.state.wazuh_indexer_client.aclose()
            if app.state.embedding_client is not None:
                await app.state.embedding_client.aclose()
            if app.state.db_engine is not None:
                await app.state.db_engine.dispose()
            logger.info("SENTINEL AI stopped")

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.wazuh_api_client = None
    app.state.wazuh_indexer_client = None
    app.state.db_engine = None
    app.state.db_session_factory = None
    app.state.embedding_client = None

    app.include_router(health.router, prefix="/api")
    app.include_router(wazuh.router, prefix="/api")
    app.include_router(events.router, prefix="/api")
    app.include_router(endpoints.router, prefix="/api")
    app.include_router(cases.router, prefix="/api")
    app.include_router(knowledge.router, prefix="/api")
    _register_exception_handlers(app)
    return app


app = create_app()
