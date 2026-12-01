from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sentinel.correlation.rules import (
    correlate,
    parent_child,
    same_process_guid,
)
from sentinel.db.models import Event

ENDPOINT_ID = uuid.uuid4()
OTHER_ENDPOINT_ID = uuid.uuid4()
BASE_TIME = datetime(2026, 11, 30, 10, tzinfo=UTC)
WINDOW = timedelta(minutes=30)


def _event(
    *,
    event_time: datetime = BASE_TIME,
    endpoint_id: uuid.UUID = ENDPOINT_ID,
    source_system: str = "wazuh-archive",
    process_guid: str | None = None,
    parent_process_guid: str | None = None,
) -> Event:
    return Event(
        id=uuid.uuid4(),
        source_system=source_system,
        source_event_id=str(uuid.uuid4()),
        source_index="wazuh-archives-4.x-2026.11.30",
        endpoint_id=endpoint_id,
        event_time=event_time,
        event_kind="sysmon",
        process_guid=process_guid,
        parent_process_guid=parent_process_guid,
        raw_json={},
    )


def test_same_process_guid_links_within_endpoint_and_window() -> None:
    anchor = _event(process_guid="{process-a}")
    sibling = _event(
        event_time=BASE_TIME + timedelta(minutes=10),
        process_guid="{process-a}",
    )
    outside_window = _event(
        event_time=BASE_TIME + timedelta(minutes=45),
        process_guid="{process-a}",
    )
    other_endpoint = _event(
        event_time=BASE_TIME + timedelta(minutes=10),
        endpoint_id=OTHER_ENDPOINT_ID,
        process_guid="{process-a}",
    )
    unrelated = _event(
        event_time=BASE_TIME + timedelta(minutes=10),
        process_guid="{process-b}",
    )

    findings = same_process_guid(
        anchor,
        [sibling, outside_window, other_endpoint, unrelated],
        WINDOW,
    )

    assert len(findings) == 1
    assert findings[0].rule_id == "same_process_guid"
    assert findings[0].matched_event_ids == (sibling.id,)
    assert findings[0].confidence == "high"
    assert "{process-a}" in findings[0].rationale


def test_parent_child_links_both_directions() -> None:
    anchor = _event(
        process_guid="{child}",
        parent_process_guid="{parent}",
    )
    child = _event(
        event_time=BASE_TIME + timedelta(minutes=5),
        process_guid="{grandchild}",
        parent_process_guid="{child}",
    )
    parent = _event(
        event_time=BASE_TIME - timedelta(minutes=5),
        process_guid="{parent}",
    )

    findings = parent_child(anchor, [child, parent], WINDOW)

    assert len(findings) == 1
    assert findings[0].rule_id == "parent_child"
    assert findings[0].matched_event_ids == (parent.id, child.id)
    assert "{child}" in findings[0].rationale
    assert "{parent}" in findings[0].rationale


def test_parent_child_deduplicates_events_matching_both_directions() -> None:
    anchor = _event(
        process_guid="{a}",
        parent_process_guid="{b}",
    )
    both = _event(
        process_guid="{b}",
        parent_process_guid="{a}",
    )

    findings = parent_child(anchor, [both], WINDOW)

    assert len(findings) == 1
    assert findings[0].matched_event_ids == (both.id,)


def test_rules_require_guid_values() -> None:
    anchor = _event()
    candidate = _event(process_guid="{process-a}")

    assert same_process_guid(anchor, [candidate], WINDOW) == []
    assert parent_child(anchor, [candidate], WINDOW) == []


def test_correlate_returns_both_rules_in_stable_order() -> None:
    anchor = _event(process_guid="{process-a}")
    sibling = _event(
        event_time=BASE_TIME + timedelta(minutes=5),
        process_guid="{process-a}",
    )
    child = _event(
        event_time=BASE_TIME + timedelta(minutes=10),
        process_guid="{child}",
        parent_process_guid="{process-a}",
    )

    findings = correlate(anchor, [child, sibling], WINDOW)

    assert [finding.rule_id for finding in findings] == [
        "parent_child",
        "same_process_guid",
    ]


def test_alert_and_sysmon_events_can_share_process_guid() -> None:
    anchor = _event(
        source_system="wazuh-alert",
        process_guid="{process-a}",
    )
    archive = _event(
        event_time=BASE_TIME + timedelta(minutes=1),
        source_system="wazuh-archive",
        process_guid="{process-a}",
    )

    findings = same_process_guid(anchor, [archive], WINDOW)

    assert len(findings) == 1
    assert findings[0].matched_event_ids == (archive.id,)
