"""Bounded read-only Sysmon archive route."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from sentinel.api.deps import SettingsDep, WazuhIndexerClientDep
from sentinel.api.params import (
    AgentIdParam,
    EndParam,
    EventIdParam,
    LimitParam,
    OffsetParam,
    StartParam,
)
from sentinel.api.time_range import resolve_time_range
from sentinel.normalizers import normalize_sysmon_hit
from sentinel.schemas.common import Pagination
from sentinel.schemas.sysmon import SysmonRecord, SysmonResponse

router = APIRouter(tags=["events"])


@router.get("/events/sysmon", response_model=SysmonResponse)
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
