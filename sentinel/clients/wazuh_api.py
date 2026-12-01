"""Asynchronous read-only client for the Wazuh Manager API."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import time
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

_AUTH_PATH = "/security/user/authenticate"
_DEFAULT_TOKEN_TTL_SECONDS = 300.0
_TOKEN_REFRESH_SKEW_SECONDS = 30.0


def _require_https(url: str, service: str) -> str:
    normalized = url.strip().rstrip("/")
    if not normalized.lower().startswith("https://"):
        raise ConfigurationError(f"{service} URL must use HTTPS")
    return normalized


def _verify_value(ca_cert: Path | None) -> bool | str:
    if ca_cert is None:
        return True
    if not ca_cert.exists():
        raise ConfigurationError(f"CA certificate file does not exist: {ca_cert}")
    return str(ca_cert)


def _jwt_expiry(token: str) -> float | None:
    try:
        _, payload, _ = token.split(".")
        padded = payload + "=" * (-len(payload) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        data = json.loads(decoded)
        exp = data.get("exp")
        return float(exp) if exp is not None else None
    except (ValueError, TypeError, KeyError, binascii.Error):
        return None


class WazuhApiClient:
    """Small async wrapper around the Wazuh Manager API.

    Authentication uses a short-lived JWT obtained with HTTP Basic Auth. The
    token is cached until shortly before expiry and refreshed once on a 401.
    """

    def __init__(
        self,
        *,
        base_url: str,
        username: str,
        password: str,
        verify: bool | str = True,
        timeout: float = 10.0,
        max_page_size: int = 500,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = _require_https(base_url, "Wazuh API")
        self._auth = httpx.BasicAuth(username, password)
        self._max_page_size = max_page_size
        self._token: str | None = None
        self._token_expires_at = 0.0
        self._token_lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=httpx.Timeout(timeout),
            verify=verify,
            transport=transport,
            headers={"Accept": "application/json"},
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> WazuhApiClient:
        missing = settings.missing_wazuh_api_settings()
        if missing:
            raise ConfigurationError(
                "Missing Wazuh API configuration: " + ", ".join(missing)
            )
        assert settings.wazuh_api_url is not None
        assert settings.wazuh_api_username is not None
        assert settings.wazuh_api_password is not None
        return cls(
            base_url=settings.wazuh_api_url,
            username=settings.wazuh_api_username.get_secret_value(),
            password=settings.wazuh_api_password.get_secret_value(),
            verify=_verify_value(settings.wazuh_api_ca_cert),
            timeout=settings.wazuh_http_timeout_seconds,
            max_page_size=settings.wazuh_max_page_size,
        )

    async def __aenter__(self) -> WazuhApiClient:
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

    async def _authenticate(self) -> str:
        try:
            response = await self._client.post(_AUTH_PATH, auth=self._auth)
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("Wazuh API authentication timed out") from exc
        except httpx.HTTPError as exc:
            raise UpstreamConnectionError("Could not connect to the Wazuh API") from exc

        if response.status_code in (401, 403):
            raise UpstreamAuthenticationError(
                "Wazuh API rejected the configured credentials"
            )
        if response.status_code >= 400:
            raise UpstreamResponseError(
                f"Wazuh API authentication failed with status {response.status_code}"
            )

        try:
            payload = response.json()
            token = payload["data"]["token"]
        except (ValueError, KeyError, TypeError) as exc:
            raise UpstreamResponseError(
                "Wazuh API authentication returned a malformed response"
            ) from exc

        if not isinstance(token, str) or not token:
            raise UpstreamResponseError(
                "Wazuh API authentication returned an empty token"
            )

        expiry = _jwt_expiry(token)
        self._token = token
        self._token_expires_at = (
            expiry if expiry is not None else time.time() + _DEFAULT_TOKEN_TTL_SECONDS
        )
        return token

    async def _get_token(self) -> str:
        async with self._token_lock:
            if (
                self._token is None
                or time.time() >= self._token_expires_at - _TOKEN_REFRESH_SKEW_SECONDS
            ):
                return await self._authenticate()
            return self._token

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        allow_retry: bool = True,
    ) -> dict[str, Any]:
        token = await self._get_token()
        try:
            response = await self._client.request(
                method,
                path,
                params=params,
                headers={"Authorization": f"Bearer {token}"},
            )
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("Wazuh API request timed out") from exc
        except httpx.HTTPError as exc:
            raise UpstreamConnectionError("Could not connect to the Wazuh API") from exc

        if response.status_code == 401 and allow_retry:
            async with self._token_lock:
                self._token = None
                self._token_expires_at = 0.0
            return await self._request(
                method, path, params=params, allow_retry=False
            )

        if response.status_code in (401, 403):
            raise UpstreamAuthenticationError(
                "Wazuh API rejected the configured credentials"
            )
        if response.status_code >= 400:
            raise UpstreamResponseError(
                f"Wazuh API request failed with status {response.status_code}"
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise UpstreamResponseError("Wazuh API returned malformed JSON") from exc

        if not isinstance(payload, dict):
            raise UpstreamResponseError("Wazuh API returned an unexpected payload")
        if payload.get("error") not in (None, 0):
            raise UpstreamResponseError("Wazuh API returned an error response")
        return payload

    async def get_agents(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        status: str | None = None,
    ) -> SearchPage:
        """Return a bounded page of Wazuh agents."""

        self._validate_pagination(limit, offset)
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if status:
            params["status"] = status

        payload = await self._request("GET", "/agents", params=params)
        data = payload.get("data")
        if not isinstance(data, dict):
            raise UpstreamResponseError("Wazuh API agents response is missing data")

        items = data.get("affected_items", [])
        if not isinstance(items, list):
            raise UpstreamResponseError("Wazuh API agents response is malformed")

        total_raw = data.get("total_affected_items", len(items))
        try:
            total = int(total_raw)
        except (TypeError, ValueError) as exc:
            raise UpstreamResponseError(
                "Wazuh API agents response has an invalid total"
            ) from exc

        return SearchPage(items=items, total=total)
