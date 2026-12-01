"""Wazuh alert response schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict

from sentinel.schemas.common import Pagination


class AlertRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    index: str | None = None
    document_id: str | None = None
    timestamp: str | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    rule_id: str | None = None
    rule_level: int | None = None
    rule_description: str | None = None
    rule_groups: list[str] | None = None
    raw_json: dict[str, Any]


class AlertsResponse(BaseModel):
    items: list[AlertRecord]
    pagination: Pagination
