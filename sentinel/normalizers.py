"""Defensive normalization for untrusted Wazuh records."""

from __future__ import annotations

from typing import Any


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _first(mapping: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value is not None:
            return value
    return None


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _agent_id(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value:03d}"
    text = str(value)
    return text or None


def normalize_agent(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a Wazuh agent record to stable API fields."""

    os_info = _as_dict(raw.get("os"))
    groups = raw.get("group")
    return {
        "id": _agent_id(raw.get("id")),
        "name": raw.get("name"),
        "ip": raw.get("ip"),
        "status": raw.get("status"),
        "last_keep_alive": raw.get("lastKeepAlive"),
        "os_platform": os_info.get("platform"),
        "os_name": os_info.get("name"),
        "os_version": os_info.get("version"),
        "agent_version": raw.get("version"),
        "group": groups if isinstance(groups, list) else None,
        "node_name": raw.get("node_name"),
    }


def normalize_alert_hit(hit: dict[str, Any]) -> dict[str, Any]:
    """Map an Indexer alert hit to stable API fields plus raw evidence."""

    source = _as_dict(hit.get("_source"))
    rule = _as_dict(source.get("rule"))
    agent = _as_dict(source.get("agent"))
    groups = rule.get("groups")
    return {
        "index": hit.get("_index"),
        "document_id": hit.get("_id"),
        "timestamp": source.get("timestamp") or source.get("@timestamp"),
        "agent_id": _agent_id(agent.get("id")),
        "agent_name": agent.get("name"),
        "rule_id": str(rule.get("id")) if rule.get("id") is not None else None,
        "rule_level": _as_int(rule.get("level")),
        "rule_description": rule.get("description"),
        "rule_groups": groups if isinstance(groups, list) else None,
        "raw_json": source,
    }


def normalize_sysmon_hit(hit: dict[str, Any]) -> dict[str, Any]:
    """Map a raw archive hit to Sysmon fields, preserving raw evidence."""

    source = _as_dict(hit.get("_source"))
    data = _as_dict(source.get("data"))
    win = _as_dict(data.get("win")) or _as_dict(source.get("win"))
    system = _as_dict(win.get("system"))
    eventdata = _as_dict(win.get("eventdata"))
    agent = _as_dict(source.get("agent"))

    return {
        "index": hit.get("_index"),
        "document_id": hit.get("_id"),
        "timestamp": source.get("timestamp") or source.get("@timestamp"),
        "agent_id": _agent_id(agent.get("id")),
        "agent_name": agent.get("name"),
        "event_id": _as_int(_first(system, "eventID", "eventId", "event_id")),
        "channel": _first(system, "channel", "Channel"),
        "provider_name": _first(system, "providerName", "ProviderName"),
        "computer": _first(system, "computer", "Computer"),
        "user": _first(eventdata, "user", "userName", "User"),
        "image": _first(eventdata, "image", "Image"),
        "command_line": _first(eventdata, "commandLine", "CommandLine"),
        "process_id": _as_int(
            _first(eventdata, "processId", "ProcessId", "processID")
        ),
        "process_guid": _first(eventdata, "processGuid", "ProcessGuid"),
        "parent_image": _first(eventdata, "parentImage", "ParentImage"),
        "parent_process_guid": _first(
            eventdata, "parentProcessGuid", "ParentProcessGuid"
        ),
        "parent_process_id": _as_int(
            _first(eventdata, "parentProcessId", "ParentProcessId")
        ),
        "parent_command_line": _first(
            eventdata, "parentCommandLine", "ParentCommandLine"
        ),
        "hashes": _first(eventdata, "hashes", "Hashes", "hash"),
        "raw_json": source,
    }
