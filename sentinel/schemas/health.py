"""Health response schema."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]
    app: str
    version: str
    environment: str
    wazuh_api_configured: bool
    wazuh_indexer_configured: bool
    database_configured: bool
