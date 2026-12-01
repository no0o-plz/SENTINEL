"""Map raw Wazuh records into the canonical event schema."""

from __future__ import annotations

import ntpath
from datetime import UTC, datetime
from typing import Any

from sentinel.domain.events import CanonicalEvent
from sentinel.normalizers import normalize_alert_hit, normalize_sysmon_hit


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
