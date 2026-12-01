"""Case creation, evidence linking, correlation, and timeline routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException

from sentinel.api.deps import DatabaseSessionDep, SettingsDep
from sentinel.api.params import (
    CaseSeverityParam,
    CaseStatusParam,
    EndParam,
    LimitParam,
    OffsetParam,
    StartParam,
)
from sentinel.api.time_range import resolve_time_range
from sentinel.cases import service as case_service
from sentinel.db.models import Case, Event
from sentinel.schemas.cases import (
    CaseCorrelateRequest,
    CaseCreate,
    CaseDetail,
    CaseEvidenceCreate,
    CaseEvidenceRead,
    CaseFindingRead,
    CaseListResponse,
    CaseRead,
    CaseTimelineResponse,
    TimelineItem,
)
from sentinel.schemas.common import Pagination

router = APIRouter(tags=["cases"])


def _validate_limit(limit: int, max_page_size: int) -> None:
    if limit > max_page_size:
        raise HTTPException(
            status_code=422,
            detail=f"limit must not exceed {max_page_size}",
        )


def _case_detail(case: Case) -> CaseDetail:
    base = CaseRead.model_validate(case)
    evidence = sorted(
        case.evidence_links,
        key=lambda link: (link.event.event_time, str(link.id)),
    )
    findings = sorted(
        case.findings,
        key=lambda finding: (finding.created_at, finding.rule_id, str(finding.id)),
    )
    return CaseDetail(
        **base.model_dump(),
        evidence_count=len(evidence),
        finding_count=len(findings),
        evidence=[
            CaseEvidenceRead.model_validate(link) for link in evidence
        ],
        findings=[CaseFindingRead.model_validate(finding) for finding in findings],
    )


def _timeline_item(event: Event, evidence) -> TimelineItem:
    return TimelineItem(
        event_id=event.id,
        source_system=event.source_system,
        source_event_id=event.source_event_id,
        source_index=event.source_index,
        event_time=event.event_time,
        event_kind=event.event_kind,
        event_code=event.event_code,
        username=event.username,
        process_name=event.process_name,
        process_id=event.process_id,
        process_guid=event.process_guid,
        parent_process=event.parent_process,
        parent_process_guid=event.parent_process_guid,
        parent_process_id=event.parent_process_id,
        command_line=event.command_line,
        source_ip=event.source_ip,
        relationship=evidence.relationship,
        rationale=evidence.rationale,
        linked_at=evidence.linked_at,
    )


@router.post("/cases", response_model=CaseDetail, status_code=201)
async def create_case(
    payload: CaseCreate,
    session: DatabaseSessionDep,
) -> CaseDetail:
    created = await case_service.create_case(
        session,
        title=payload.title,
        severity=payload.severity,
        analyst_summary=payload.analyst_summary,
        anchor_event_id=payload.anchor_event_id,
    )
    case = await case_service.get_case(session, created.id)
    return _case_detail(case)


@router.get("/cases", response_model=CaseListResponse)
async def list_cases(
    settings: SettingsDep,
    session: DatabaseSessionDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    status: CaseStatusParam = None,
    severity: CaseSeverityParam = None,
) -> CaseListResponse:
    _validate_limit(limit, settings.wazuh_max_page_size)
    cases, total = await case_service.list_cases(
        session,
        limit=limit,
        offset=offset,
        status=status,
        severity=severity,
    )
    return CaseListResponse(
        items=[CaseRead.model_validate(case) for case in cases],
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=total,
            returned=len(cases),
        ),
    )


@router.get("/cases/{case_id}", response_model=CaseDetail)
async def get_case(
    case_id: uuid.UUID,
    session: DatabaseSessionDep,
) -> CaseDetail:
    case = await case_service.get_case(session, case_id)
    return _case_detail(case)


@router.get("/cases/{case_id}/timeline", response_model=CaseTimelineResponse)
async def get_case_timeline(
    case_id: uuid.UUID,
    settings: SettingsDep,
    session: DatabaseSessionDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    start: StartParam = None,
    end: EndParam = None,
) -> CaseTimelineResponse:
    _validate_limit(limit, settings.wazuh_max_page_size)
    if (start is None) != (end is None):
        raise HTTPException(
            status_code=422,
            detail="start and end must be provided together",
        )

    resolved_start = None
    resolved_end = None
    if start is not None and end is not None:
        try:
            resolved_start, resolved_end = resolve_time_range(
                start,
                end,
                default_hours=settings.wazuh_max_time_window_hours,
                max_hours=settings.wazuh_max_time_window_hours,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    rows, total = await case_service.get_case_timeline(
        session,
        case_id=case_id,
        start=resolved_start,
        end=resolved_end,
        limit=limit,
        offset=offset,
    )
    return CaseTimelineResponse(
        items=[_timeline_item(event, evidence) for event, evidence in rows],
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=total,
            returned=len(rows),
        ),
    )


@router.post("/cases/{case_id}/evidence", response_model=CaseDetail)
async def add_case_evidence(
    case_id: uuid.UUID,
    payload: CaseEvidenceCreate,
    settings: SettingsDep,
    session: DatabaseSessionDep,
) -> CaseDetail:
    await case_service.add_evidence(
        session,
        case_id=case_id,
        event_id=payload.event_id,
        relationship=payload.relationship,
        rationale=payload.rationale,
        max_evidence=settings.case_max_evidence,
    )
    case = await case_service.get_case(session, case_id)
    return _case_detail(case)


@router.post("/cases/{case_id}/correlate", response_model=CaseDetail)
async def correlate_case(
    case_id: uuid.UUID,
    payload: CaseCorrelateRequest,
    settings: SettingsDep,
    session: DatabaseSessionDep,
) -> CaseDetail:
    window_minutes = payload.window_minutes or settings.correlation_window_minutes
    await case_service.correlate_case(
        session,
        case_id=case_id,
        anchor_event_id=payload.anchor_event_id,
        window_minutes=window_minutes,
        max_events=settings.correlation_max_events,
        max_evidence=settings.case_max_evidence,
    )
    case = await case_service.get_case(session, case_id)
    return _case_detail(case)
