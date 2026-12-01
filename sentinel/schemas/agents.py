"""Wazuh agent response schemas."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from sentinel.schemas.common import Pagination


class AgentRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None
    ip: str | None = None
    status: str | None = None
    last_keep_alive: str | None = None
    os_platform: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    agent_version: str | None = None
    group: list[str] | None = None
    node_name: str | None = None


class AgentsResponse(BaseModel):
    items: list[AgentRecord]
    pagination: Pagination
