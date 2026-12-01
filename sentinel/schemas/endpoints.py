"""Persisted endpoint response schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from sentinel.schemas.common import Pagination


class EndpointRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    wazuh_agent_id: str
    hostname: str | None = None
    platform: str | None = None
    last_seen_at: datetime | None = None
    metadata_json: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class EndpointsResponse(BaseModel):
    items: list[EndpointRecord]
    pagination: Pagination
