"""Bounded HTTP routes for health, Wazuh, events, cases, and knowledge."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.api.deps import (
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
from sentinel.models import Case, Endpoint, Event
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
    CaseTimelineResponse,
    EndpointRecord,
    EndpointsResponse,
    HealthResponse,
    KnowledgeDocumentListResponse,
    KnowledgeDocumentRead,
    KnowledgeSearchItem,
    KnowledgeSearchResponse,
    Pagination,
    SysmonRecord,
    SysmonResponse,
    TimelineItem,
)
from sentinel.services import cases as case_service
from sentinel.services.knowledge_admin import list_knowledge_documents
from sentinel.services.knowledge_query import search_knowledge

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
async def health(settings: SettingsDep) -> HealthResponse:
    return HealthResponse(
        status="ok",
        app=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        wazuh_api_configured=settings.wazuh_api_configured(),
        wazuh_indexer_configured=settings.wazuh_indexer_configured(),
        database_configured=settings.database_configured(),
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


