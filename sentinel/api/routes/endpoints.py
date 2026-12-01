"""Bounded read-only persisted endpoint route."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from sentinel.api.deps import DatabaseSessionDep, SettingsDep
from sentinel.api.params import LimitParam, OffsetParam
from sentinel.endpoints.service import list_endpoints as list_endpoint_records
from sentinel.schemas.common import Pagination
from sentinel.schemas.endpoints import EndpointRecord, EndpointsResponse

router = APIRouter(tags=["endpoints"])


@router.get("/endpoints", response_model=EndpointsResponse)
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

    endpoints, total = await list_endpoint_records(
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
