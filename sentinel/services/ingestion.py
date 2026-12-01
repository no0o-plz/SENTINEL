"""Bounded, idempotent ingestion of selected Wazuh evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel.clients import SearchPage
from sentinel.clients.wazuh_indexer import WazuhIndexerClient
from sentinel.events import CanonicalEvent
from sentinel.models import CaseEvidence, Endpoint, Event
from sentinel.normalizers import (
    canonical_event_from_alert,
    canonical_event_from_sysmon,
)
from sentinel.utils import optional_as_utc


@dataclass(frozen=True)
class IngestionResult:
    source_system: str
    fetched: int
    total_matching: int
    stored: int
    skipped_existing: int
    skipped_invalid: int
    endpoints_created: int
    endpoints_updated: int



class IngestionService:
    """Fetches a bounded page and persists only new canonical events."""

    def __init__(
        self,
        *,
        indexer: WazuhIndexerClient,
        session_factory: async_sessionmaker[AsyncSession],
        max_events: int = 500,
    ) -> None:
        self._indexer = indexer
        self._session_factory = session_factory
        self._max_events = max_events

    def _validate_limit(self, limit: int) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if limit > self._max_events:
            raise ValueError(f"limit must not exceed {self._max_events}")

    @staticmethod
    def _validate_range(start: datetime, end: datetime) -> None:
        if start >= end:
            raise ValueError("start must be earlier than end")

    async def ingest_sysmon(
        self,
        *,
        start: datetime,
        end: datetime,
        limit: int,
        agent_id: str | None = None,
        event_ids: list[int] | None = None,
    ) -> IngestionResult:
        self._validate_limit(limit)
        self._validate_range(start, end)

        page = await self._indexer.search_sysmon(
            start=start,
            end=end,
            limit=limit,
            offset=0,
            agent_id=agent_id,
            event_ids=event_ids,
        )
        candidates = [
            candidate
            for hit in page.items
            if (candidate := canonical_event_from_sysmon(hit)) is not None
        ]
        return await self._persist("wazuh-archive", candidates, page)

    async def ingest_alerts(
        self,
        *,
        start: datetime,
        end: datetime,
        limit: int,
        agent_id: str | None = None,
        min_level: int | None = None,
    ) -> IngestionResult:
        self._validate_limit(limit)
        self._validate_range(start, end)

        page = await self._indexer.search_alerts(
            start=start,
            end=end,
            limit=limit,
            offset=0,
            agent_id=agent_id,
            min_level=min_level,
        )
        candidates = [
            candidate
            for hit in page.items
            if (candidate := canonical_event_from_alert(hit)) is not None
        ]
        return await self._persist("wazuh-alert", candidates, page)

    async def _persist(
        self,
        source_system: str,
        candidates: list[CanonicalEvent],
        page: SearchPage,
    ) -> IngestionResult:
        fetched = len(page.items)
        skipped_invalid = fetched - len(candidates)
        if not candidates:
            return IngestionResult(
                source_system=source_system,
                fetched=fetched,
                total_matching=page.total,
                stored=0,
                skipped_existing=0,
                skipped_invalid=skipped_invalid,
                endpoints_created=0,
                endpoints_updated=0,
            )

        stored = 0
        skipped_existing = 0
        created_agents: set[str] = set()
        updated_agents: set[str] = set()

        async with self._session_factory() as session:
            existing_ids = await self._existing_source_ids(
                session,
                source_system,
                [candidate.source_event_id for candidate in candidates],
            )
            endpoint_cache: dict[str, Endpoint] = {}

            for candidate in candidates:
                if candidate.source_event_id in existing_ids:
                    skipped_existing += 1
                    continue

                endpoint, created = await self._get_or_create_endpoint(
                    session, candidate, endpoint_cache
                )
                agent_id = candidate.endpoint_wazuh_agent_id
                if created:
                    created_agents.add(agent_id)
                elif agent_id not in created_agents:
                    updated_agents.add(agent_id)

                session.add(self._event_from_candidate(candidate, endpoint))
                stored += 1

            await session.commit()

        return IngestionResult(
            source_system=source_system,
            fetched=fetched,
            total_matching=page.total,
            stored=stored,
            skipped_existing=skipped_existing,
            skipped_invalid=skipped_invalid,
            endpoints_created=len(created_agents),
            endpoints_updated=len(updated_agents),
        )

    @staticmethod
    async def _existing_source_ids(
        session: AsyncSession,
        source_system: str,
        source_event_ids: list[str],
    ) -> set[str]:
        statement = select(Event.source_event_id).where(
            Event.source_system == source_system,
            Event.source_event_id.in_(source_event_ids),
        )
        result = await session.execute(statement)
        return set(result.scalars())

    async def _get_or_create_endpoint(
        self,
        session: AsyncSession,
        candidate: CanonicalEvent,
        cache: dict[str, Endpoint],
    ) -> tuple[Endpoint, bool]:
        agent_id = candidate.endpoint_wazuh_agent_id
        cached = cache.get(agent_id)
        if cached is not None:
            self._update_endpoint(cached, candidate)
            return cached, False

        statement = select(Endpoint).where(Endpoint.wazuh_agent_id == agent_id)
        endpoint = (await session.execute(statement)).scalar_one_or_none()
        if endpoint is None:
            endpoint = Endpoint(
                wazuh_agent_id=agent_id,
                hostname=candidate.endpoint_hostname,
                last_seen_at=candidate.event_time,
                metadata_json={"first_source": candidate.source_system},
            )
            session.add(endpoint)
            await session.flush()
            cache[agent_id] = endpoint
            return endpoint, True

        self._update_endpoint(endpoint, candidate)
        cache[agent_id] = endpoint
        return endpoint, False

    @staticmethod
    def _update_endpoint(endpoint: Endpoint, candidate: CanonicalEvent) -> None:
        if candidate.endpoint_hostname and not endpoint.hostname:
            endpoint.hostname = candidate.endpoint_hostname

        last_seen = optional_as_utc(endpoint.last_seen_at)
        if last_seen is None or candidate.event_time > last_seen:
            endpoint.last_seen_at = candidate.event_time

        metadata: dict[str, Any] = dict(endpoint.metadata_json or {})
        metadata["last_source"] = candidate.source_system
        endpoint.metadata_json = metadata

    @staticmethod
    def _event_from_candidate(
        candidate: CanonicalEvent,
        endpoint: Endpoint,
    ) -> Event:
        return Event(
            source_system=candidate.source_system,
            source_event_id=candidate.source_event_id,
            source_index=candidate.source_index,
            endpoint_id=endpoint.id,
            event_time=candidate.event_time,
            event_kind=candidate.event_kind,
            event_code=candidate.event_code,
            username=candidate.username,
            process_name=candidate.process_name,
            process_id=candidate.process_id,
            process_guid=candidate.process_guid,
            parent_process=candidate.parent_process,
            parent_process_guid=candidate.parent_process_guid,
            parent_process_id=candidate.parent_process_id,
            command_line=candidate.command_line,
            hashes_json=candidate.hashes_json,
            source_ip=candidate.source_ip,
            raw_json=candidate.raw_json,
        )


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
