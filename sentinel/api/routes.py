"""Bounded HTTP routes for health, Wazuh, events, cases, and knowledge."""

from __future__ import annotations

import asyncio
import uuid

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.api.deps import (
    ChatClientDep,
    DatabaseSessionDep,
    EmbeddingClientDep,
    SettingsDep,
    WazuhApiClientDep,
    WazuhIndexerClientDep,
)
from sentinel.api.params import (
    AgentIdParam,
    AgentStatusParam,
    CaseSeverityParam,
    CaseStatusParam,
    EndParam,
    EventIdParam,
    KnowledgeQueryParam,
    KnowledgeSourceTypeParam,
    LimitParam,
    MinLevelParam,
    MinSimilarityParam,
    OffsetParam,
    PublisherParam,
    StartParam,
    resolve_time_range,
    validate_limit,
)
from sentinel.models import Case, CaseReport, Endpoint, Event
from sentinel.normalizers import (
    normalize_agent,
    normalize_alert_hit,
    normalize_sysmon_hit,
)
from sentinel.schemas import (
    AgentRecord,
    AgentsResponse,
    AlertRecord,
    AlertsResponse,
    CaseCorrelateRequest,
    CaseCreate,
    CaseDetail,
    CaseEvidenceCreate,
    CaseEvidenceRead,
    CaseFindingRead,
    CaseListResponse,
    CaseRead,
    CaseReportAttempt,
    CaseReportHistoryResponse,
    CaseReportRead,
    CaseTimelineResponse,
    EndpointRecord,
    EndpointsResponse,
    HealthResponse,
    InvestigationReport,
    KnowledgeDocumentListResponse,
    KnowledgeDocumentRead,
    KnowledgeSearchItem,
    KnowledgeSearchResponse,
    Pagination,
    ReportVerdictUpdate,
    SysmonRecord,
    SysmonResponse,
    TimelineItem,
)
from sentinel.services import cases as case_service
from sentinel.services.investigation import (
    get_latest_case_report,
    investigate_case,
)
from sentinel.services.knowledge_admin import list_knowledge_documents
from sentinel.services.knowledge_query import search_knowledge

# Per-case concurrency lock: prevents parallel investigate calls for the same case.
_investigate_locks: dict[uuid.UUID, asyncio.Lock] = {}


def _get_investigate_lock(case_id: uuid.UUID) -> asyncio.Lock:
    if case_id not in _investigate_locks:
        _investigate_locks[case_id] = asyncio.Lock()
    return _investigate_locks[case_id]


health_router = APIRouter(tags=["health"])
wazuh_router = APIRouter(tags=["wazuh"])
events_router = APIRouter(tags=["events"])
endpoints_router = APIRouter(tags=["endpoints"])
cases_router = APIRouter(tags=["cases"])
knowledge_router = APIRouter(tags=["knowledge"])


async def _list_endpoint_records(
    session: AsyncSession,
    *,
    limit: int,
    offset: int,
) -> tuple[list[Endpoint], int]:
    total = await session.scalar(select(func.count()).select_from(Endpoint)) or 0
    statement = (
        select(Endpoint)
        .order_by(Endpoint.wazuh_agent_id.asc())
        .limit(limit)
        .offset(offset)
    )
    items = list((await session.execute(statement)).scalars().all())
    return items, total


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
        evidence=[CaseEvidenceRead.model_validate(link) for link in evidence],
        findings=[CaseFindingRead.model_validate(finding) for finding in findings],
    )


def _report_read(report: CaseReport) -> CaseReportRead:
    if report.report_json is None:
        raise HTTPException(status_code=500, detail="Report is unavailable")
    return CaseReportRead(
        id=report.id,
        case_id=report.case_id,
        generated_at=report.generated_at,
        model_name=report.model_name,
        prompt_version=report.prompt_version,
        packet_hash=report.packet_hash,
        validation_status=report.validation_status,
        analyst_verdict=report.analyst_verdict,
        analyst_note=report.analyst_note,
        report=InvestigationReport.model_validate(report.report_json),
    )


def _attempt_failure_reason(
    validation_status: str,
    error_summary: str | None,
) -> str | None:
    summary = (error_summary or "").casefold()
    if validation_status == "rejected":
        if "evidence outside the packet" in summary:
            return "Output cited an evidence reference outside the bounded packet."
        if "knowledge outside the packet" in summary:
            return "Output cited a knowledge reference outside the bounded packet."
        if "report schema" in summary:
            return "Output did not match the report schema."
        if "size limit" in summary:
            return "Output exceeded the configured size limit."
        return "Output was rejected by validation."
    if validation_status == "failed":
        if "timed out" in summary:
            return "Model request timed out."
        if "status 404" in summary:
            return "Configured model was unavailable."
        if "connect" in summary or "connection" in summary:
            return "Model endpoint was unreachable."
        return "Generation failed before validation."
    return None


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


# --- health ---
@health_router.get("/health", response_model=HealthResponse)
async def health(request: Request, settings: SettingsDep) -> HealthResponse:
    chat_client = getattr(request.app.state, "chat_client", None)
    generation_model_available: bool | None = None
    if chat_client is not None:
        generation_model_available = await chat_client.check_generation_readiness()
    return HealthResponse(
        status="ok",
        app=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        wazuh_api_configured=settings.wazuh_api_configured(),
        wazuh_indexer_configured=settings.wazuh_indexer_configured(),
        database_configured=settings.database_configured(),
        generation_model_available=generation_model_available,
    )


# --- wazuh ---
@wazuh_router.get("/wazuh/agents", response_model=AgentsResponse)
async def list_agents(
    settings: SettingsDep,
    client: WazuhApiClientDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    status: AgentStatusParam = None,
) -> AgentsResponse:
    validate_limit(limit, settings.wazuh_max_page_size)
    page = await client.get_agents(limit=limit, offset=offset, status=status)
    items = [AgentRecord.model_validate(normalize_agent(raw)) for raw in page.items]
    return AgentsResponse(
        items=items,
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=page.total,
            returned=len(items),
        ),
    )


@wazuh_router.get("/wazuh/alerts", response_model=AlertsResponse)
async def list_alerts(
    settings: SettingsDep,
    indexer: WazuhIndexerClientDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    agent_id: AgentIdParam = None,
    start: StartParam = None,
    end: EndParam = None,
    min_level: MinLevelParam = None,
) -> AlertsResponse:
    validate_limit(limit, settings.wazuh_max_page_size)
    resolved_start, resolved_end = resolve_time_range(
        start,
        end,
        default_hours=settings.wazuh_default_time_window_hours,
        max_hours=settings.wazuh_max_time_window_hours,
    )
    page = await indexer.search_alerts(
        start=resolved_start,
        end=resolved_end,
        limit=limit,
        offset=offset,
        agent_id=agent_id,
        min_level=min_level,
    )
    items = [AlertRecord.model_validate(normalize_alert_hit(raw)) for raw in page.items]
    return AlertsResponse(
        items=items,
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=page.total,
            returned=len(items),
        ),
    )


# --- events ---
@events_router.get("/events/sysmon", response_model=SysmonResponse)
async def list_sysmon(
    settings: SettingsDep,
    indexer: WazuhIndexerClientDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    agent_id: AgentIdParam = None,
    event_id: EventIdParam = None,
    start: StartParam = None,
    end: EndParam = None,
) -> SysmonResponse:
    if limit > settings.wazuh_max_page_size:
        raise HTTPException(
            status_code=422,
            detail=f"limit must not exceed {settings.wazuh_max_page_size}",
        )

    resolved_start, resolved_end = resolve_time_range(
        start,
        end,
        default_hours=settings.wazuh_default_time_window_hours,
        max_hours=settings.wazuh_max_time_window_hours,
    )
    page = await indexer.search_sysmon(
        start=resolved_start,
        end=resolved_end,
        limit=limit,
        offset=offset,
        agent_id=agent_id,
        event_id=event_id,
    )
    items = [SysmonRecord.model_validate(normalize_sysmon_hit(raw)) for raw in page.items]
    return SysmonResponse(
        items=items,
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=page.total,
            returned=len(items),
        ),
    )


# --- endpoints ---
@endpoints_router.get("/endpoints", response_model=EndpointsResponse)
async def list_endpoints(
    settings: SettingsDep,
    session: DatabaseSessionDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
) -> EndpointsResponse:
    if limit > settings.wazuh_max_page_size:
        raise HTTPException(
            status_code=422,
            detail=f"limit must not exceed {settings.wazuh_max_page_size}",
        )

    endpoints, total = await _list_endpoint_records(
        session,
        limit=limit,
        offset=offset,
    )
    return EndpointsResponse(
        items=[EndpointRecord.model_validate(endpoint) for endpoint in endpoints],
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=total,
            returned=len(endpoints),
        ),
    )


# --- cases ---
@cases_router.post("/cases", response_model=CaseDetail, status_code=201)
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


@cases_router.get("/cases", response_model=CaseListResponse)
async def list_cases(
    settings: SettingsDep,
    session: DatabaseSessionDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    status: CaseStatusParam = None,
    severity: CaseSeverityParam = None,
) -> CaseListResponse:
    validate_limit(limit, settings.wazuh_max_page_size)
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


@cases_router.get("/cases/{case_id}", response_model=CaseDetail)
async def get_case(
    case_id: uuid.UUID,
    session: DatabaseSessionDep,
) -> CaseDetail:
    case = await case_service.get_case(session, case_id)
    return _case_detail(case)


@cases_router.get("/cases/{case_id}/timeline", response_model=CaseTimelineResponse)
async def get_case_timeline(
    case_id: uuid.UUID,
    settings: SettingsDep,
    session: DatabaseSessionDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    start: StartParam = None,
    end: EndParam = None,
) -> CaseTimelineResponse:
    validate_limit(limit, settings.wazuh_max_page_size)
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


@cases_router.post("/cases/{case_id}/evidence", response_model=CaseDetail)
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


@cases_router.post("/cases/{case_id}/correlate", response_model=CaseDetail)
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


@cases_router.post(
    "/cases/{case_id}/investigate",
    response_model=CaseReportRead,
    status_code=201,
)
async def investigate_case_route(
    case_id: uuid.UUID,
    settings: SettingsDep,
    session: DatabaseSessionDep,
    embedder: EmbeddingClientDep,
    chat_client: ChatClientDep,
) -> CaseReportRead:
    lock = _get_investigate_lock(case_id)
    if lock.locked():
        raise HTTPException(
            status_code=409,
            detail="An investigation is already running for this case.",
        )
    async with lock:
        try:
            report = await investigate_case(
                session,
                case_id=case_id,
                settings=settings,
                embedder=embedder,
                chat_client=chat_client,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    return _report_read(report)


@cases_router.get("/cases/{case_id}/report", response_model=CaseReportRead)
async def get_case_report(
    case_id: uuid.UUID,
    session: DatabaseSessionDep,
) -> CaseReportRead:
    report = await get_latest_case_report(session, case_id=case_id)
    return _report_read(report)


@cases_router.patch(
    "/cases/{case_id}/report",
    response_model=CaseReportRead,
)
async def update_report_verdict(
    case_id: uuid.UUID,
    payload: ReportVerdictUpdate,
    session: DatabaseSessionDep,
) -> CaseReportRead:
    report = await get_latest_case_report(session, case_id=case_id)
    report.analyst_verdict = payload.analyst_verdict.value
    report.analyst_note = payload.analyst_note
    await session.commit()
    await session.refresh(report)
    return _report_read(report)


@cases_router.get(
    "/cases/{case_id}/reports",
    response_model=CaseReportHistoryResponse,
)
async def list_case_report_history(
    case_id: uuid.UUID,
    session: DatabaseSessionDep,
    limit: LimitParam = 20,
    offset: OffsetParam = 0,
) -> CaseReportHistoryResponse:
    validate_limit(limit, max_page_size=100)
    total = await session.scalar(
        select(func.count())
        .select_from(CaseReport)
        .where(CaseReport.case_id == case_id)
    ) or 0
    statement = (
        select(CaseReport)
        .where(CaseReport.case_id == case_id)
        .order_by(CaseReport.generated_at.desc(), CaseReport.id.desc())
        .limit(limit)
        .offset(offset)
    )
    rows = list((await session.execute(statement)).scalars().all())
    items = [
        CaseReportAttempt(
            id=row.id,
            case_id=row.case_id,
            generated_at=row.generated_at,
            model_name=row.model_name,
            prompt_version=row.prompt_version,
            packet_hash=row.packet_hash,
            validation_status=row.validation_status,
            analyst_verdict=row.analyst_verdict,
            has_report=row.report_json is not None,
            failure_reason=_attempt_failure_reason(
                row.validation_status,
                row.error_summary,
            ),
        )
        for row in rows
    ]
    return CaseReportHistoryResponse(
        items=items,
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=total,
            returned=len(items),
        ),
    )


# --- knowledge ---
@knowledge_router.get("/knowledge/search", response_model=KnowledgeSearchResponse)
async def search_knowledge_route(
    settings: SettingsDep,
    session: DatabaseSessionDep,
    embedder: EmbeddingClientDep,
    q: KnowledgeQueryParam,
    limit: LimitParam = 5,
    min_similarity: MinSimilarityParam = None,
    source_type: KnowledgeSourceTypeParam = None,
    publisher: PublisherParam = None,
) -> KnowledgeSearchResponse:
    if limit > 20:
        raise HTTPException(status_code=422, detail="limit must not exceed 20")

    result = await search_knowledge(
        session,
        query=q,
        embedder=embedder,
        limit=limit,
        min_similarity=min_similarity,
        source_type=source_type,
        publisher=publisher,
        max_scan_chunks=settings.knowledge_max_search_chunks,
    )
    return KnowledgeSearchResponse(
        items=[
            KnowledgeSearchItem.model_validate(item) for item in result.items
        ],
        embedding_model=result.embedding_model,
        embedding_dim=result.embedding_dim,
        active_embedding_set_id=result.active_embedding_set_id,
        scanned_chunks=result.scanned_chunks,
        limit=limit,
        returned=len(result.items),
    )


@knowledge_router.get(
    "/knowledge/documents",
    response_model=KnowledgeDocumentListResponse,
)
async def list_knowledge_documents_route(
    settings: SettingsDep,
    session: DatabaseSessionDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    source_type: KnowledgeSourceTypeParam = None,
    publisher: PublisherParam = None,
) -> KnowledgeDocumentListResponse:
    if limit > settings.knowledge_max_page_size:
        raise HTTPException(
            status_code=422,
            detail=(
                "limit must not exceed "
                f"{settings.knowledge_max_page_size}"
            ),
        )

    documents, total = await list_knowledge_documents(
        session,
        limit=limit,
        offset=offset,
        source_type=source_type,
        publisher=publisher,
    )
    return KnowledgeDocumentListResponse(
        items=[
            KnowledgeDocumentRead.model_validate(document)
            for document in documents
        ],
        pagination=Pagination(
            limit=limit,
            offset=offset,
            total=total,
            returned=len(documents),
        ),
    )


