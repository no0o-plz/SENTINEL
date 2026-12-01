"""Shared response models."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class Pagination(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int
    offset: int
    total: int
    returned: int
