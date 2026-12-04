"""API request and response schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
)

from sentinel.enums import (
    AnalystVerdict,
    CaseSeverity,
    CaseStatus,
    KnowledgeSourceType,
    ReportValidationStatus,
)


# --- common ---
class Pagination(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int
    offset: int
    total: int
    returned: int


# --- agents ---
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


# --- alerts ---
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


# --- endpoints ---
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


# --- health ---
class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]
    app: str
    version: str
    environment: str
    wazuh_api_configured: bool
    wazuh_indexer_configured: bool
    database_configured: bool
    generation_model_available: bool | None = None


# --- sysmon ---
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


# --- cases ---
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


# --- knowledge ---
class KnowledgeSearchItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    document_id: uuid.UUID
    source_key: str
    version_id: uuid.UUID
    version_number: int
    version_label: str | None = None
    chunk_id: uuid.UUID
    chunk_index: int
    title: str
    source_url: str | None = None
    publisher: str
    source_type: KnowledgeSourceType
    content: str
    similarity: float


class KnowledgeSearchResponse(BaseModel):
    items: list[KnowledgeSearchItem]
    embedding_model: str
    embedding_dim: int
    active_embedding_set_id: uuid.UUID | None = None
    scanned_chunks: int
    limit: int
    returned: int


class KnowledgeDocumentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_key: str
    title: str
    publisher: str
    source_type: KnowledgeSourceType
    source_url: str | None = None
    version_number: int
    version_label: str | None = None
    content_hash: str
    ingested_at: datetime
    version_count: int
    chunk_count: int


class KnowledgeDocumentListResponse(BaseModel):
    items: list[KnowledgeDocumentRead]
    pagination: Pagination


# --- investigation reports ---
ReportText = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=2000),
]
ReportSummary = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=4000),
]


class InvestigationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: ReportSummary
    observed_facts: list[ReportText] = Field(min_length=1, max_length=50)
    interpretations: list[ReportText] = Field(max_length=50)
    hypotheses: list[ReportText] = Field(max_length=50)
    evidence_references: list[uuid.UUID] = Field(min_length=1, max_length=200)
    possible_techniques: list[ReportText] = Field(max_length=50)
    recommendations: list[ReportText] = Field(max_length=50)
    unknowns: list[ReportText] = Field(max_length=50)
    knowledge_references: list[uuid.UUID] = Field(max_length=50)


class CaseReportRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    case_id: uuid.UUID
    generated_at: datetime
    model_name: str
    prompt_version: str
    packet_hash: str
    validation_status: ReportValidationStatus
    analyst_verdict: AnalystVerdict | None = None
    analyst_note: str | None = None
    report: InvestigationReport


class ReportVerdictUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analyst_verdict: AnalystVerdict
    analyst_note: str | None = Field(default=None, max_length=1000)

    @field_validator("analyst_note")
    @classmethod
    def _note_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class CaseReportAttempt(BaseModel):
    """Read-only audit record for a single report attempt.

    Never exposes report_json or raw error_summary content. ``failure_reason`` is
    a sanitized category derived from the stored error summary.
    """

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    case_id: uuid.UUID
    generated_at: datetime
    model_name: str
    prompt_version: str
    packet_hash: str
    validation_status: ReportValidationStatus
    analyst_verdict: AnalystVerdict | None = None
    has_report: bool
    failure_reason: str | None = None


class CaseReportHistoryResponse(BaseModel):
    items: list[CaseReportAttempt]
    pagination: Pagination
