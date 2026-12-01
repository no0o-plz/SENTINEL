"""HTTP wrapper around bounded time-range validation."""

from __future__ import annotations

from datetime import datetime

from fastapi import HTTPException

from sentinel.core.time_range import resolve_time_range as _resolve_time_range


def resolve_time_range(
    start: datetime | None,
    end: datetime | None,
    *,
    default_hours: int,
    max_hours: int,
) -> tuple[datetime, datetime]:
    try:
        return _resolve_time_range(
            start,
            end,
            default_hours=default_hours,
            max_hours=max_hours,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
