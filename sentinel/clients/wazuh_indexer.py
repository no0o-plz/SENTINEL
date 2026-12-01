"""Asynchronous read-only client for the Wazuh Indexer."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from sentinel.clients.types import SearchPage
from sentinel.core.config import Settings
from sentinel.core.errors import (
    ConfigurationError,
    UpstreamAuthenticationError,
    UpstreamConnectionError,
    UpstreamResponseError,
    UpstreamTimeoutError,
)


def _require_https(url: str) -> str:
    normalized = url.strip().rstrip("/")
    if not normalized.lower().startswith("https://"):
        raise ConfigurationError("Wazuh Indexer URL must use HTTPS")
    return normalized


def _verify_value(ca_cert: Path | None) -> bool | str:
    if ca_cert is None:
        return True
    if not ca_cert.exists():
        raise ConfigurationError(f"CA certificate file does not exist: {ca_cert}")
    return str(ca_cert)


def _index_time(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    else:
        value = value.astimezone(UTC)
    return value.isoformat().replace("+00:00", "Z")


class WazuhIndexerClient:
    """Read-only OpenSearch client for Wazuh alert and archive indices.

    Query bodies are constructed server-side from typed parameters. Callers
    cannot supply arbitrary query DSL.
    """

    def __init__(
        self,
        *,
        base_url: str,
        username: str,
        password: str,
        alerts_index: str = "wazuh-alerts-4.x-*",
        archives_index: str = "wazuh-archives-4.x-*",
        verify: bool | str = True,
        timeout: float = 10.0,
        max_page_size: int = 500,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = _require_https(base_url)
        self._alerts_index = alerts_index
        self._archives_index = archives_index
        self._max_page_size = max_page_size
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            auth=httpx.BasicAuth(username, password),
            timeout=httpx.Timeout(timeout),
            verify=verify,
            transport=transport,
            headers={"Accept": "application/json"},
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> WazuhIndexerClient:
        missing = settings.missing_wazuh_indexer_settings()
        if missing:
            raise ConfigurationError(
                "Missing Wazuh Indexer configuration: " + ", ".join(missing)
            )
        assert settings.wazuh_indexer_url is not None
        assert settings.wazuh_indexer_username is not None
        assert settings.wazuh_indexer_password is not None
        return cls(
            base_url=settings.wazuh_indexer_url,
            username=settings.wazuh_indexer_username.get_secret_value(),
            password=settings.wazuh_indexer_password.get_secret_value(),
            alerts_index=settings.wazuh_alerts_index,
            archives_index=settings.wazuh_archives_index,
            verify=_verify_value(settings.wazuh_indexer_ca_cert),
            timeout=settings.wazuh_http_timeout_seconds,
            max_page_size=settings.wazuh_max_page_size,
        )

    async def __aenter__(self) -> WazuhIndexerClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def _validate_pagination(self, limit: int, offset: int) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if limit > self._max_page_size:
            raise ValueError(f"limit must not exceed {self._max_page_size}")
        if offset < 0:
            raise ValueError("offset must be non-negative")

    @staticmethod
    def _validate_index(index: str) -> str:
        cleaned = index.strip()
        if not cleaned or "/" in cleaned or any(ch.isspace() for ch in cleaned):
            raise ConfigurationError("Invalid Wazuh index expression")
        return cleaned

    async def _search(self, index: str, body: dict[str, Any]) -> SearchPage:
        safe_index = self._validate_index(index)
        try:
            response = await self._client.post(f"/{safe_index}/_search", json=body)
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("Wazuh Indexer request timed out") from exc
        except httpx.HTTPError as exc:
            raise UpstreamConnectionError(
                "Could not connect to the Wazuh Indexer"
            ) from exc

        if response.status_code in (401, 403):
            raise UpstreamAuthenticationError(
                "Wazuh Indexer rejected the configured credentials"
            )
        if response.status_code >= 400:
            raise UpstreamResponseError(
                f"Wazuh Indexer request failed with status {response.status_code}"
            )

        try:
            payload = response.json()
            hits_block = payload["hits"]
            hits = hits_block["hits"]
        except (ValueError, KeyError, TypeError) as exc:
            raise UpstreamResponseError(
                "Wazuh Indexer returned a malformed search response"
            ) from exc

        if not isinstance(hits, list):
            raise UpstreamResponseError(
                "Wazuh Indexer returned an unexpected hits payload"
            )

        total_raw = hits_block.get("total", len(hits))
        if isinstance(total_raw, dict):
            total_raw = total_raw.get("value", len(hits))
        try:
            total = int(total_raw)
        except (TypeError, ValueError) as exc:
            raise UpstreamResponseError(
                "Wazuh Indexer returned an invalid hit total"
            ) from exc

        return SearchPage(items=hits, total=total)

    async def search_alerts(
        self,
        *,
        start: datetime,
        end: datetime,
        limit: int = 100,
        offset: int = 0,
        agent_id: str | None = None,
        min_level: int | None = None,
    ) -> SearchPage:
        """Search the Wazuh alerts index with a bounded time range."""

        self._validate_pagination(limit, offset)
        filters: list[dict[str, Any]] = [
            {
                "range": {
                    "timestamp": {
                        "gte": _index_time(start),
                        "lte": _index_time(end),
                    }
                }
            }
        ]
        if agent_id:
            filters.append({"term": {"agent.id": agent_id}})
        if min_level is not None:
            filters.append({"range": {"rule.level": {"gte": min_level}}})

        body: dict[str, Any] = {
            "size": limit,
            "from": offset,
            "track_total_hits": True,
            "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}],
            "query": {"bool": {"filter": filters}},
        }
        return await self._search(self._alerts_index, body)

    async def search_sysmon(
        self,
        *,
        start: datetime,
        end: datetime,
        limit: int = 100,
        offset: int = 0,
        agent_id: str | None = None,
        event_id: int | None = None,
        event_ids: list[int] | None = None,
    ) -> SearchPage:
        """Search raw Sysmon events in the Wazuh archives index."""

        self._validate_pagination(limit, offset)
        if event_id is not None and event_ids:
            raise ValueError("Provide event_id or event_ids, not both")
        filters: list[dict[str, Any]] = [
            {
                "term": {
                    "data.win.system.channel": (
                        "Microsoft-Windows-Sysmon/Operational"
                    )
                }
            },
            {
                "range": {
                    "timestamp": {
                        "gte": _index_time(start),
                        "lte": _index_time(end),
                    }
                }
            },
        ]
        if agent_id:
            filters.append({"term": {"agent.id": agent_id}})
        if event_id is not None:
            filters.append({"match": {"data.win.system.eventID": str(event_id)}})
        elif event_ids:
            should_filters = [
                {"match": {"data.win.system.eventID": str(value)}}
                for value in sorted(set(event_ids))
                if 1 <= value <= 65535
            ]
            if should_filters:
                filters.append(
                    {
                        "bool": {
                            "should": should_filters,
                            "minimum_should_match": 1,
                        }
                    }
                )

        body: dict[str, Any] = {
            "size": limit,
            "from": offset,
            "track_total_hits": True,
            "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}],
            "query": {"bool": {"filter": filters}},
        }
        return await self._search(self._archives_index, body)
