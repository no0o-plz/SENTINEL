from __future__ import annotations

from sentinel.ingestion.normalization import (
    canonical_event_from_alert,
    canonical_event_from_sysmon,
)
from tests.sample_data import ALERT_HIT, SYSMON_HIT


def test_canonical_event_from_sysmon() -> None:
    event = canonical_event_from_sysmon(SYSMON_HIT)

    assert event is not None
    assert event.source_system == "wazuh-archive"
    assert event.source_event_id == "event-1"
    assert event.source_index == "wazuh-archives-4.x-2026.11.30"
    assert event.endpoint_wazuh_agent_id == "003"
    assert event.endpoint_hostname == "DESKTOP-IAKUL8T"
    assert event.event_time.isoformat() == "2026-11-30T10:00:00+00:00"
    assert event.event_kind == "sysmon"
    assert event.event_code == "1"
    assert event.username == "LAB\\analyst"
    assert event.process_name == "cmd.exe"
    assert event.process_id == 4242
    assert event.process_guid == "{11111111-1111-1111-1111-111111111111}"
    assert event.parent_process == "explorer.exe"
    assert event.parent_process_guid == "{22222222-2222-2222-2222-222222222222}"
    assert event.parent_process_id == 1000
    assert event.command_line == "cmd.exe /c whoami"
    assert event.hashes_json == {"SHA256": "abc123"}
    assert event.source_ip == "10.0.0.9"
    assert event.raw_json == SYSMON_HIT["_source"]


def test_canonical_event_from_alert() -> None:
    event = canonical_event_from_alert(ALERT_HIT)

    assert event is not None
    assert event.source_system == "wazuh-alert"
    assert event.source_event_id == "alert-1"
    assert event.source_index == "wazuh-alerts-4.x-2026.11.30"
    assert event.event_kind == "alert"
    assert event.event_code == "100001"
    assert event.username == "LAB\\analyst"
    assert event.process_name == "cmd.exe"
    assert event.process_guid == "{11111111-1111-1111-1111-111111111111}"
    assert event.parent_process == "explorer.exe"
    assert event.parent_process_guid == "{22222222-2222-2222-2222-222222222222}"
    assert event.parent_process_id == 1000
    assert event.hashes_json == {"SHA256": "abc123"}
    assert event.source_ip == "10.0.0.9"
    assert event.raw_json == ALERT_HIT["_source"]


def test_canonical_event_rejects_missing_required_source_fields() -> None:
    assert canonical_event_from_sysmon({" _id": "missing"}) is None
    assert canonical_event_from_alert({"_id": "missing", "_source": {}}) is None
