"""Shared client result types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SearchPage:
    """A bounded page of raw upstream records."""

    items: list[dict[str, Any]] = field(default_factory=list)
    total: int = 0
