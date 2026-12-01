"""Canonical event schema used before persistence."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class CanonicalEvent(BaseModel):
    """Normalized evidence with a stable source reference and raw payload."""

    model_config = ConfigDict(extra="forbid")

    source_system: Literal["wazuh-alert", "wazuh-archive"]
    source_event_id: str
    source_index: str
    endpoint_wazuh_agent_id: str
    endpoint_hostname: str | None = None
    event_time: datetime
    event_kind: str
    event_code: str | None = None
    username: str | None = None
    process_name: str | None = None
    process_id: int | None = None
    process_guid: str | None = Field(default=None, max_length=64)
    parent_process: str | None = None
    parent_process_guid: str | None = Field(default=None, max_length=64)
    parent_process_id: int | None = None
    command_line: str | None = None
    hashes_json: dict[str, Any] | None = None
    source_ip: str | None = None
    raw_json: dict[str, Any]
