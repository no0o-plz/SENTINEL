"""Bounded read-only Wazuh agent and alert routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from sentinel.api.deps import SettingsDep, WazuhApiClientDep, WazuhIndexerClientDep
from sentinel.api.params import (
    AgentIdParam,
    AgentStatusParam,
    EndParam,
    LimitParam,
    MinLevelParam,
    OffsetParam,
    StartParam,
)
from sentinel.api.time_range import resolve_time_range
from sentinel.normalizers import normalize_agent, normalize_alert_hit
from sentinel.schemas.agents import AgentRecord, AgentsResponse
from sentinel.schemas.alerts import AlertRecord, AlertsResponse
from sentinel.schemas.common import Pagination

router = APIRouter(tags=["wazuh"])


def _validate_limit(limit: int, max_page_size: int) -> None:
    if limit > max_page_size:
        raise HTTPException(
            status_code=422,
            detail=f"limit must not exceed {max_page_size}",
        )


@router.get("/wazuh/agents", response_model=AgentsResponse)
async def list_agents(
    settings: SettingsDep,
    client: WazuhApiClientDep,
    limit: LimitParam = 100,
    offset: OffsetParam = 0,
    status: AgentStatusParam = None,
) -> AgentsResponse:
    _validate_limit(limit, settings.wazuh_max_page_size)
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


@router.get("/wazuh/alerts", response_model=AlertsResponse)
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
    _validate_limit(limit, settings.wazuh_max_page_size)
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
