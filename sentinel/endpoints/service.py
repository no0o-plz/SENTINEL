"""Bounded queries for persisted endpoints."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.db.models import Endpoint


async def list_endpoints(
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
