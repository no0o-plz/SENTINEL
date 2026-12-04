"""Bounded time-range resolution shared by API and ingestion code."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

from sentinel.errors import ConfigurationError


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def optional_as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return as_utc(value)


def resolve_time_range(
    start: datetime | None,
    end: datetime | None,
    *,
    default_hours: int,
    max_hours: int,
) -> tuple[datetime, datetime]:
    """Apply defaults and enforce a maximum query window.

    Raises ``ValueError`` for invalid or oversized ranges so callers can map
    the failure to their own transport-specific error type.
    """

    now = datetime.now(UTC)
    if start is None and end is None:
        end = now
        start = end - timedelta(hours=default_hours)
    elif start is None:
        assert end is not None
        start = end - timedelta(hours=default_hours)
    elif end is None:
        end = now

    resolved_start = as_utc(start)
    resolved_end = as_utc(end)

    if resolved_start >= resolved_end:
        raise ValueError("start must be earlier than end")
    if resolved_end - resolved_start > timedelta(hours=max_hours):
        raise ValueError(f"time range must not exceed {max_hours} hours")
    return resolved_start, resolved_end


def normalize_ollama_base_url(value: str) -> str:
    normalized = value.strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigurationError("Ollama base URL must use http or https")
    if parsed.scheme == "http" and parsed.hostname not in {
        "127.0.0.1",
        "localhost",
        "::1",
    }:
        raise ConfigurationError(
            "Ollama base URL must use HTTPS unless it is a loopback address"
        )
    return normalized
