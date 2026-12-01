"""Application health route."""

from __future__ import annotations

from fastapi import APIRouter

from sentinel.api.deps import SettingsDep
from sentinel.schemas.health import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health(settings: SettingsDep) -> HealthResponse:
    return HealthResponse(
        status="ok",
        app=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        wazuh_api_configured=settings.wazuh_api_configured(),
        wazuh_indexer_configured=settings.wazuh_indexer_configured(),
        database_configured=settings.database_configured(),
    )
