"""Explainable, deterministic correlation rules over persisted events."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sentinel.db.models import Event
from sentinel.domain.cases import FindingConfidence


@dataclass(frozen=True)
class CorrelationFinding:
    rule_id: str
    rule_version: str
    summary: str
    rationale: str
    confidence: str
    anchor_event_id: uuid.UUID
    matched_event_ids: tuple[uuid.UUID, ...]


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _is_eligible(
    anchor: Event,
    candidate: Event,
    window: timedelta,
) -> bool:
    if candidate.id == anchor.id:
        return False
    if candidate.endpoint_id != anchor.endpoint_id:
        return False
    delta = abs(_as_utc(candidate.event_time) - _as_utc(anchor.event_time))
    return delta <= window


def _ordered(events: Sequence[Event]) -> list[Event]:
    return sorted(
        events,
        key=lambda event: (_as_utc(event.event_time), str(event.id)),
    )


def same_process_guid(
    anchor: Event,
    candidates: Sequence[Event],
    window: timedelta,
) -> list[CorrelationFinding]:
    """Link events that share the anchor's Sysmon ProcessGuid."""

    guid = anchor.process_guid
    if not guid:
        return []

    normalized_guid = guid.casefold()
    matched = _ordered(
        [
            candidate
            for candidate in candidates
            if _is_eligible(anchor, candidate, window)
            and candidate.process_guid
            and candidate.process_guid.casefold() == normalized_guid
        ]
    )
    if not matched:
        return []

    minutes = int(window.total_seconds() // 60)
    return [
        CorrelationFinding(
            rule_id="same_process_guid",
            rule_version="1",
            summary="Events share a Sysmon ProcessGuid",
            rationale=(
                f"ProcessGuid {guid} matches anchor event "
                f"{anchor.source_event_id} and {len(matched)} related "
                f"event(s) on the same endpoint within {minutes} minutes."
            ),
            confidence=FindingConfidence.HIGH.value,
            anchor_event_id=anchor.id,
            matched_event_ids=tuple(event.id for event in matched),
        )
    ]


def parent_child(
    anchor: Event,
    candidates: Sequence[Event],
    window: timedelta,
) -> list[CorrelationFinding]:
    """Link child processes to the anchor and the anchor to its parent."""

    anchor_process_guid = (
        anchor.process_guid.casefold() if anchor.process_guid else None
    )
    anchor_parent_guid = (
        anchor.parent_process_guid.casefold()
        if anchor.parent_process_guid
        else None
    )
    children = _ordered(
        [
            candidate
            for candidate in candidates
            if anchor_process_guid
            and _is_eligible(anchor, candidate, window)
            and candidate.parent_process_guid
            and candidate.parent_process_guid.casefold() == anchor_process_guid
        ]
    )
    parents = _ordered(
        [
            candidate
            for candidate in candidates
            if anchor_parent_guid
            and _is_eligible(anchor, candidate, window)
            and candidate.process_guid
            and candidate.process_guid.casefold() == anchor_parent_guid
        ]
    )
    if not children and not parents:
        return []

    matched: dict[uuid.UUID, Event] = {
        event.id: event for event in [*children, *parents]
    }
    ordered = _ordered(list(matched.values()))
    rationale_parts: list[str] = []
    if children:
        rationale_parts.append(
            f"{len(children)} event(s) reference anchor ProcessGuid "
            f"{anchor.process_guid} as parent"
        )
    if parents:
        rationale_parts.append(
            f"{len(parents)} event(s) match anchor ParentProcessGuid "
            f"{anchor.parent_process_guid}"
        )

    minutes = int(window.total_seconds() // 60)
    return [
        CorrelationFinding(
            rule_id="parent_child",
            rule_version="1",
            summary="Parent-child process relationship",
            rationale=(
                f"{'; '.join(rationale_parts)} on the same endpoint within "
                f"{minutes} minutes."
            ),
            confidence=FindingConfidence.HIGH.value,
            anchor_event_id=anchor.id,
            matched_event_ids=tuple(event.id for event in ordered),
        )
    ]


def correlate(
    anchor: Event,
    candidates: Sequence[Event],
    window: timedelta,
) -> list[CorrelationFinding]:
    """Run all supported rules and return findings in a stable order."""

    findings = [
        *same_process_guid(anchor, candidates, window),
        *parent_child(anchor, candidates, window),
    ]
    return sorted(findings, key=lambda finding: finding.rule_id)
