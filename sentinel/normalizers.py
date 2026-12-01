"""Defensive normalization for untrusted Wazuh records."""

from __future__ import annotations

import ntpath
from datetime import UTC, datetime
from typing import Any

from sentinel.events import CanonicalEvent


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


def _parse_event_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _basename(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return ntpath.basename(value)


def _as_guid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 64:
        return None
    return text


def _parse_hashes(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict) and value:
        return {str(key): str(item) for key, item in value.items()}
    if not isinstance(value, str) or not value.strip():
        return None

    parsed: dict[str, Any] = {}
    for part in value.split(","):
        algorithm, separator, digest = part.partition("=")
        if separator and algorithm.strip() and digest.strip():
            parsed[algorithm.strip().upper()] = digest.strip()
    return parsed or None


def _win_eventdata(source: dict[str, Any]) -> dict[str, Any]:
    data = _as_dict(source.get("data"))
    win = _as_dict(data.get("win")) or _as_dict(source.get("win"))
    return _as_dict(win.get("eventdata"))


def canonical_event_from_sysmon(hit: dict[str, Any]) -> CanonicalEvent | None:
    """Build a canonical event from a raw Sysmon archive hit."""

    normalized = normalize_sysmon_hit(hit)
    event_time = _parse_event_time(normalized.get("timestamp"))
    source_event_id = normalized.get("document_id")
    source_index = normalized.get("index")
    agent_id = normalized.get("agent_id")

    if not event_time or not source_event_id or not source_index or not agent_id:
        return None

    source = _as_dict(normalized.get("raw_json"))
    eventdata = _win_eventdata(source)
    event_id = normalized.get("event_id")

    return CanonicalEvent(
        source_system="wazuh-archive",
        source_event_id=str(source_event_id),
        source_index=str(source_index),
        endpoint_wazuh_agent_id=str(agent_id),
        endpoint_hostname=normalized.get("agent_name"),
        event_time=event_time,
        event_kind="sysmon",
        event_code=str(event_id) if event_id is not None else None,
        username=normalized.get("user"),
        process_name=_basename(normalized.get("image")),
        process_id=_as_int(normalized.get("process_id")),
        process_guid=_as_guid(normalized.get("process_guid")),
        parent_process=_basename(normalized.get("parent_image")),
        parent_process_guid=_as_guid(normalized.get("parent_process_guid")),
        parent_process_id=_as_int(normalized.get("parent_process_id")),
        command_line=normalized.get("command_line"),
        hashes_json=_parse_hashes(normalized.get("hashes")),
        source_ip=_first(eventdata, "sourceIp", "SourceIp", "sourceIP"),
        raw_json=source,
    )


def canonical_event_from_alert(hit: dict[str, Any]) -> CanonicalEvent | None:
    """Build a canonical event from an Indexer alert hit."""

    normalized = normalize_alert_hit(hit)
    event_time = _parse_event_time(normalized.get("timestamp"))
    source_event_id = normalized.get("document_id")
    source_index = normalized.get("index")
    agent_id = normalized.get("agent_id")

    if not event_time or not source_event_id or not source_index or not agent_id:
        return None

    source = _as_dict(normalized.get("raw_json"))
    data = _as_dict(source.get("data"))
    eventdata = _win_eventdata(source)

    return CanonicalEvent(
        source_system="wazuh-alert",
        source_event_id=str(source_event_id),
        source_index=str(source_index),
        endpoint_wazuh_agent_id=str(agent_id),
        endpoint_hostname=normalized.get("agent_name"),
        event_time=event_time,
        event_kind="alert",
        event_code=normalized.get("rule_id"),
        username=_first(eventdata, "user", "userName")
        or _first(data, "srcuser", "dstuser"),
        process_name=_basename(_first(eventdata, "image", "Image")),
        process_id=_as_int(_first(eventdata, "processId", "ProcessId")),
        process_guid=_as_guid(
            _first(eventdata, "processGuid", "ProcessGuid")
        ),
        parent_process=_basename(_first(eventdata, "parentImage", "ParentImage")),
        parent_process_guid=_as_guid(
            _first(eventdata, "parentProcessGuid", "ParentProcessGuid")
        ),
        parent_process_id=_as_int(
            _first(eventdata, "parentProcessId", "ParentProcessId")
        ),
        command_line=_first(eventdata, "commandLine", "CommandLine"),
        hashes_json=_parse_hashes(_first(eventdata, "hashes", "Hashes")),
        source_ip=_first(data, "srcip")
        or _first(eventdata, "sourceIp", "SourceIp"),
        raw_json=source,
    )
