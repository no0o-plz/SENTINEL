from __future__ import annotations

SYSMON_HIT = {
    "_index": "wazuh-archives-4.x-2026.11.30",
    "_id": "event-1",
    "_source": {
        "timestamp": "2026-11-30T10:00:00Z",
        "agent": {"id": "003", "name": "DESKTOP-IAKUL8T"},
        "data": {
            "win": {
                "system": {
                    "eventID": "1",
                    "channel": "Microsoft-Windows-Sysmon/Operational",
                    "providerName": "Microsoft-Windows-Sysmon",
                    "computer": "DESKTOP-IAKUL8T",
                },
                "eventdata": {
                    "image": "C:\\Windows\\System32\\cmd.exe",
                    "commandLine": "cmd.exe /c whoami",
                    "user": "LAB\\analyst",
                    "processId": "4242",
                    "processGuid": "{11111111-1111-1111-1111-111111111111}",
                    "parentImage": "C:\\Windows\\explorer.exe",
                    "parentProcessGuid": "{22222222-2222-2222-2222-222222222222}",
                    "parentProcessId": "1000",
                    "hashes": "SHA256=abc123",
                    "sourceIp": "10.0.0.9",
                },
            }
        },
    },
}

INVALID_SYSMON_HIT = {
    "_index": "wazuh-archives-4.x-2026.11.30",
    "_id": "event-invalid",
    "_source": {
        "agent": {"id": "003", "name": "DESKTOP-IAKUL8T"},
        "data": {"win": {"system": {"eventID": "1"}}},
    },
}

ALERT_HIT = {
    "_index": "wazuh-alerts-4.x-2026.11.30",
    "_id": "alert-1",
    "_source": {
        "timestamp": "2026-11-30T10:00:00Z",
        "agent": {"id": "003", "name": "DESKTOP-IAKUL8T"},
        "rule": {
            "id": "100001",
            "level": 10,
            "description": "Suspicious process execution",
            "groups": ["sysmon", "windows"],
        },
        "data": {
            "srcip": "10.0.0.9",
            "win": {
                "eventdata": {
                    "image": "C:\\Windows\\System32\\cmd.exe",
                    "commandLine": "cmd.exe /c whoami",
                    "user": "LAB\\analyst",
                    "processId": "4242",
                    "processGuid": "{11111111-1111-1111-1111-111111111111}",
                    "parentImage": "C:\\Windows\\explorer.exe",
                    "parentProcessGuid": "{22222222-2222-2222-2222-222222222222}",
                    "parentProcessId": "1000",
                    "hashes": "SHA256=abc123",
                }
            },
        },
    },
}
