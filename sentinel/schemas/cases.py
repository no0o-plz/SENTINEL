"""Case, evidence, finding, and timeline API schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel.domain.cases import CaseSeverity, CaseStatus
from sentinel.schemas.common import Pagination


class CaseCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=255)
    severity: CaseSeverity = CaseSeverity.MEDIUM
    analyst_summary: str | None = Field(default=None, max_length=10000)
    anchor_event_id: uuid.UUID | None = None

    @field_validator("title")
    @classmethod
    def _title_not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("title must not be blank")
        return stripped

    @field_validator("analyst_summary")
    @classmethod
    def _summary_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class CaseRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    status: CaseStatus
    severity: CaseSeverity
    analyst_summary: str | None = None
    created_at: datetime
    updated_at: datetime


class EvidenceEvent(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_system: str
    source_event_id: str
    source_index: str
    event_time: datetime
    event_kind: str
    event_code: str | None = None
    username: str | None = None
    process_name: str | None = None
    process_id: int | None = None
    process_guid: str | None = None
    parent_process: str | None = None
    parent_process_guid: str | None = None
    parent_process_id: int | None = None
    command_line: str | None = None
    source_ip: str | None = None


class CaseEvidenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_id: uuid.UUID
    relationship: str
    rationale: str
    linked_at: datetime
    event: EvidenceEvent


class CaseFindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    rule_id: str
    rule_version: str
    summary: str
    rationale: str
    confidence: str
    anchor_event_id: uuid.UUID
    matched_event_ids: list[uuid.UUID]
    created_at: datetime


class CaseDetail(CaseRead):
    evidence_count: int
    finding_count: int
    evidence: list[CaseEvidenceRead]
    findings: list[CaseFindingRead]


class CaseListResponse(BaseModel):
    items: list[CaseRead]
    pagination: Pagination


class CaseEvidenceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: uuid.UUID
    relationship: str = Field(min_length=1, max_length=64)
    rationale: str = Field(min_length=1, max_length=2000)

    @field_validator("relationship", "rationale")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("value must not be blank")
        return stripped


class CaseCorrelateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    anchor_event_id: uuid.UUID
    window_minutes: int | None = Field(default=None, ge=1, le=1440)


class TimelineItem(BaseModel):
    event_id: uuid.UUID
    source_system: str
    source_event_id: str
    source_index: str
    event_time: datetime
    event_kind: str
    event_code: str | None = None
    username: str | None = None
    process_name: str | None = None
    process_id: int | None = None
    process_guid: str | None = None
    parent_process: str | None = None
    parent_process_guid: str | None = None
    parent_process_id: int | None = None
    command_line: str | None = None
    source_ip: str | None = None
    relationship: str
    rationale: str
    linked_at: datetime


class CaseTimelineResponse(BaseModel):
    items: list[TimelineItem]
    pagination: Pagination
