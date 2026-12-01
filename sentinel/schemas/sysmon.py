"""Sysmon archive response schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict

from sentinel.schemas.common import Pagination


class SysmonRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    index: str | None = None
    document_id: str | None = None
    timestamp: str | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    event_id: int | None = None
    channel: str | None = None
    provider_name: str | None = None
    computer: str | None = None
    user: str | None = None
    image: str | None = None
    command_line: str | None = None
    process_id: int | None = None
    parent_image: str | None = None
    parent_command_line: str | None = None
    hashes: str | dict[str, Any] | None = None
    raw_json: dict[str, Any]


class SysmonResponse(BaseModel):
    items: list[SysmonRecord]
    pagination: Pagination
