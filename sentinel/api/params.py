"""Reusable validated query parameter annotations."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import HTTPException, Query

from sentinel.enums import CaseSeverity, CaseStatus, KnowledgeSourceType
from sentinel.utils import resolve_time_range as _resolve_time_range

AgentStatus = Literal["active", "disconnected", "pending", "never_connected"]

LimitParam = Annotated[int, Query(ge=1, description="Maximum records to return")]
OffsetParam = Annotated[int, Query(ge=0, description="Pagination offset")]
AgentIdParam = Annotated[
    str | None,
    Query(pattern=r"^\d{3,}$", description="Wazuh agent ID, for example 003"),
]
StartParam = Annotated[
    datetime | None,
    Query(description="ISO 8601 start time; naive values are treated as UTC"),
]
EndParam = Annotated[
    datetime | None,
    Query(description="ISO 8601 end time; naive values are treated as UTC"),
]
EventIdParam = Annotated[
    int | None,
    Query(ge=1, le=65535, description="Windows Sysmon event ID"),
]
MinLevelParam = Annotated[
    int | None,
    Query(ge=0, le=16, description="Minimum Wazuh rule level"),
]
AgentStatusParam = Annotated[AgentStatus | None, Query(description="Agent status")]
CaseStatusParam = Annotated[CaseStatus | None, Query(description="Case status")]
CaseSeverityParam = Annotated[CaseSeverity | None, Query(description="Case severity")]
KnowledgeSourceTypeParam = Annotated[
    KnowledgeSourceType | None,
    Query(description="Knowledge source type"),
]
KnowledgeQueryParam = Annotated[
    str,
    Query(
        min_length=1,
        max_length=512,
        pattern=r"\S",
        description="Knowledge search query",
    ),
]
MinSimilarityParam = Annotated[
    float | None,
    Query(ge=-1.0, le=1.0, description="Minimum cosine similarity"),
]
PublisherParam = Annotated[
    str | None,
    Query(min_length=1, max_length=255, description="Knowledge publisher"),
]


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


def validate_limit(limit: int, max_page_size: int) -> None:
    if limit > max_page_size:
        raise HTTPException(
            status_code=422,
            detail=f"limit must not exceed {max_page_size}",
        )
