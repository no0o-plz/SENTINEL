"""Transactional case, evidence, correlation, and timeline operations."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from sentinel.core.errors import ConflictError, NotFoundError
from sentinel.correlation.rules import CorrelationFinding, correlate
from sentinel.db.models import Case, CaseEvidence, CaseFinding, Event
from sentinel.domain.cases import CaseSeverity, CaseStatus


@dataclass(frozen=True)
class CorrelationResult:
    candidates_examined: int
    findings_created: int
    evidence_linked: int


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


async def _get_case(
    session: AsyncSession,
    case_id: uuid.UUID,
    *,
    with_relations: bool = False,
) -> Case:
    statement = select(Case).where(Case.id == case_id)
    if with_relations:
        statement = statement.options(
            selectinload(Case.evidence_links).selectinload(CaseEvidence.event),
            selectinload(Case.findings),
        )
    case = (await session.execute(statement)).scalar_one_or_none()
    if case is None:
        raise NotFoundError("Case not found")
    return case


async def _get_event(session: AsyncSession, event_id: uuid.UUID) -> Event:
    event = await session.get(Event, event_id)
    if event is None:
        raise NotFoundError("Event not found")
    return event


def _finding_key(
    rule_id: str,
    anchor_event_id: uuid.UUID,
    matched_event_ids: list[str],
) -> tuple[str, uuid.UUID, tuple[str, ...]]:
    return rule_id, anchor_event_id, tuple(matched_event_ids)


async def create_case(
    session: AsyncSession,
    *,
    title: str,
    severity: CaseSeverity,
    analyst_summary: str | None = None,
    anchor_event_id: uuid.UUID | None = None,
) -> Case:
    normalized_title = title.strip()
    if not normalized_title:
        raise ValueError("title must not be blank")

    summary = analyst_summary.strip() if analyst_summary else None
    case = Case(
        title=normalized_title,
        status=CaseStatus.OPEN.value,
        severity=severity.value,
        analyst_summary=summary or None,
    )
    session.add(case)
    await session.flush()

    if anchor_event_id is not None:
        anchor = await _get_event(session, anchor_event_id)
        session.add(
            CaseEvidence(
                case_id=case.id,
                event_id=anchor.id,
                relationship="anchor",
                rationale="Anchor event selected by analyst.",
            )
        )

    await session.commit()
    await session.refresh(case)
    return case


async def get_case(session: AsyncSession, case_id: uuid.UUID) -> Case:
    return await _get_case(session, case_id, with_relations=True)


async def list_cases(
    session: AsyncSession,
    *,
    limit: int,
    offset: int,
    status: CaseStatus | None = None,
    severity: CaseSeverity | None = None,
) -> tuple[list[Case], int]:
    filters = []
    if status is not None:
        filters.append(Case.status == status.value)
    if severity is not None:
        filters.append(Case.severity == severity.value)

    total = (
        await session.scalar(
            select(func.count()).select_from(Case).where(*filters)
        )
        or 0
    )
    statement = (
        select(Case)
        .where(*filters)
        .order_by(Case.created_at.desc(), Case.id.desc())
        .limit(limit)
        .offset(offset)
    )
    items = list((await session.execute(statement)).scalars().all())
    return items, total


async def add_evidence(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    event_id: uuid.UUID,
    relationship: str,
    rationale: str,
    max_evidence: int,
) -> CaseEvidence:
    if max_evidence < 1:
        raise ValueError("max_evidence must be at least 1")

    await _get_case(session, case_id)
    event = await _get_event(session, event_id)

    existing = await session.scalar(
        select(CaseEvidence.id).where(
            CaseEvidence.case_id == case_id,
            CaseEvidence.event_id == event_id,
        )
    )
    if existing is not None:
        raise ConflictError("Event is already linked to this case")

    evidence_count = (
        await session.scalar(
            select(func.count())
            .select_from(CaseEvidence)
            .where(CaseEvidence.case_id == case_id)
        )
        or 0
    )
    if evidence_count >= max_evidence:
        raise ConflictError(f"Case evidence limit of {max_evidence} reached")

    link = CaseEvidence(
        case_id=case_id,
        event_id=event.id,
        relationship=relationship.strip(),
        rationale=rationale.strip(),
    )
    if not link.relationship or not link.rationale:
        raise ValueError("relationship and rationale must not be blank")

    session.add(link)
    await session.commit()
    await session.refresh(link)
    return link


async def correlate_case(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    anchor_event_id: uuid.UUID,
    window_minutes: int,
    max_events: int,
    max_evidence: int,
) -> CorrelationResult:
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")
    if max_events < 1:
        raise ValueError("max_events must be at least 1")
    if max_evidence < 1:
        raise ValueError("max_evidence must be at least 1")

    case = await _get_case(session, case_id)
    anchor = await _get_event(session, anchor_event_id)
    return await _run_correlation(
        session,
        case=case,
        anchor=anchor,
        window_minutes=window_minutes,
        max_events=max_events,
        max_evidence=max_evidence,
    )


async def _run_correlation(
    session: AsyncSession,
    *,
    case: Case,
    anchor: Event,
    window_minutes: int,
    max_events: int,
    max_evidence: int,
) -> CorrelationResult:
    window = timedelta(minutes=window_minutes)
    anchor_time = _as_utc(anchor.event_time)
    statement = (
        select(Event)
        .where(
            Event.endpoint_id == anchor.endpoint_id,
            Event.event_time >= anchor_time - window,
            Event.event_time <= anchor_time + window,
            Event.id != anchor.id,
        )
        .order_by(Event.event_time.asc(), Event.id.asc())
        .limit(max_events)
    )
    candidates = list((await session.execute(statement)).scalars().all())

    existing_links = list(
        (
            await session.execute(
                select(CaseEvidence).where(CaseEvidence.case_id == case.id)
            )
        )
        .scalars()
        .all()
    )
    existing_event_ids = {link.event_id for link in existing_links}
    evidence_count = len(existing_links)

    findings = correlate(anchor, candidates, window)
    existing_findings = list(
        (
            await session.execute(
                select(CaseFinding).where(CaseFinding.case_id == case.id)
            )
        )
        .scalars()
        .all()
    )
    existing_keys = {
        _finding_key(
            finding.rule_id,
            finding.anchor_event_id,
            list(finding.matched_event_ids),
        )
        for finding in existing_findings
    }

    findings_to_create: list[tuple[CorrelationFinding, list[str]]] = []
    required_evidence: dict[uuid.UUID, CorrelationFinding] = {}
    for finding in findings:
        matched_ids = [str(event_id) for event_id in finding.matched_event_ids]
        key = _finding_key(finding.rule_id, finding.anchor_event_id, matched_ids)
        if key in existing_keys:
            continue
        findings_to_create.append((finding, matched_ids))
        for event_id in finding.matched_event_ids:
            if event_id not in existing_event_ids:
                required_evidence.setdefault(event_id, finding)

    anchor_is_new = anchor.id not in existing_event_ids
    new_link_count = len(required_evidence) + (1 if anchor_is_new else 0)
    if evidence_count + new_link_count > max_evidence:
        raise ConflictError(
            "Correlation requires more evidence links than the configured "
            f"limit of {max_evidence}"
        )

    evidence_linked = 0
    if anchor_is_new:
        session.add(
            CaseEvidence(
                case_id=case.id,
                event_id=anchor.id,
                relationship="anchor",
                rationale="Anchor event selected by analyst.",
            )
        )
        existing_event_ids.add(anchor.id)
        evidence_linked += 1

    for event_id, finding in required_evidence.items():
        session.add(
            CaseEvidence(
                case_id=case.id,
                event_id=event_id,
                relationship=finding.rule_id,
                rationale=finding.rationale,
            )
        )
        existing_event_ids.add(event_id)
        evidence_linked += 1

    for finding, matched_ids in findings_to_create:
        session.add(
            CaseFinding(
                case_id=case.id,
                rule_id=finding.rule_id,
                rule_version=finding.rule_version,
                summary=finding.summary,
                rationale=finding.rationale,
                confidence=finding.confidence,
                anchor_event_id=finding.anchor_event_id,
                matched_event_ids=matched_ids,
            )
        )

    await session.commit()
    return CorrelationResult(
        candidates_examined=len(candidates),
        findings_created=len(findings_to_create),
        evidence_linked=evidence_linked,
    )


async def get_case_timeline(
    session: AsyncSession,
    *,
    case_id: uuid.UUID,
    start: datetime | None,
    end: datetime | None,
    limit: int,
    offset: int,
) -> tuple[list[tuple[Event, CaseEvidence]], int]:
    await _get_case(session, case_id)

    filters = [CaseEvidence.case_id == case_id]
    if start is not None:
        filters.append(Event.event_time >= _as_utc(start))
    if end is not None:
        filters.append(Event.event_time <= _as_utc(end))

    total = (
        await session.scalar(
            select(func.count())
            .select_from(CaseEvidence)
            .join(Event, CaseEvidence.event_id == Event.id)
            .where(*filters)
        )
        or 0
    )
    statement = (
        select(Event, CaseEvidence)
        .join(CaseEvidence, CaseEvidence.event_id == Event.id)
        .where(*filters)
        .order_by(Event.event_time.asc(), Event.id.asc())
        .limit(limit)
        .offset(offset)
    )
    rows = (await session.execute(statement)).all()
    return [(event, evidence) for event, evidence in rows], total
