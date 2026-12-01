"""Explicit event retention cleanup."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.db.models import CaseEvidence, Event


async def purge_expired_events(
    session: AsyncSession,
    *,
    retention_days: int,
    now: datetime | None = None,
) -> int:
    """Delete expired events that are not linked to a case as evidence."""

    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")

    reference = now or datetime.now(UTC)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=UTC)
    cutoff = reference - timedelta(days=retention_days)

    case_linked_event_ids = select(CaseEvidence.event_id)
    result = await session.execute(
        delete(Event).where(
            Event.event_time < cutoff,
            ~Event.id.in_(case_linked_event_ids),
        )
    )
    await session.commit()
    return result.rowcount or 0
