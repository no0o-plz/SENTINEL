from __future__ import annotations

from sentinel.normalizers import normalize_agent, normalize_alert_hit, normalize_sysmon_hit


def test_normalize_sysmon_supports_alternate_field_names() -> None:
    hit = {
        "_index": "wazuh-archives-4.x-2026.11.30",
        "_id": "event-2",
        "_source": {
            "timestamp": "2026-11-30T10:00:00Z",
            "agent": {"id": 3, "name": "DESKTOP-IAKUL8T"},
            "data": {
                "win": {
                    "system": {"eventId": "5", "Channel": "Sysmon"},
                    "eventdata": {
                        "Image": "C:\\Windows\\System32\\notepad.exe",
                        "CommandLine": "notepad.exe",
                        "ProcessGuid": "{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}",
                        "ParentProcessGuid": "{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}",
                        "ParentProcessId": "1000",
                    },
                }
            },
        },
    }

    record = normalize_sysmon_hit(hit)

    assert record["agent_id"] == "003"
    assert record["event_id"] == 5
    assert record["channel"] == "Sysmon"
    assert record["image"] == "C:\\Windows\\System32\\notepad.exe"
    assert record["command_line"] == "notepad.exe"
    assert record["process_guid"] == "{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}"
    assert record["parent_process_guid"] == "{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}"
    assert record["parent_process_id"] == 1000
    assert record["raw_json"] == hit["_source"]


def test_normalize_sysmon_handles_missing_data() -> None:
    record = normalize_sysmon_hit({"_id": "empty", "_source": {}})

    assert record["event_id"] is None
    assert record["image"] is None
    assert record["raw_json"] == {}


def test_normalize_alert_preserves_raw_evidence() -> None:
    source = {
        "timestamp": "2026-11-30T10:00:00Z",
        "agent": {"id": 3, "name": "DESKTOP-IAKUL8T"},
        "rule": {"id": 100001, "level": "10", "description": "Test"},
    }

    record = normalize_alert_hit({"_index": "wazuh-alerts", "_id": "a1", "_source": source})

    assert record["agent_id"] == "003"
    assert record["rule_id"] == "100001"
    assert record["rule_level"] == 10
    assert record["raw_json"] == source


def test_normalize_agent_handles_missing_os() -> None:
    record = normalize_agent({"id": "001", "name": "linux-endpoint"})

    assert record["id"] == "001"
    assert record["os_platform"] is None
    assert record["group"] is None
