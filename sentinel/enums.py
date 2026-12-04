"""Shared lifecycle and source values used across the application."""

from __future__ import annotations

from enum import StrEnum

KNOWLEDGE_EMBEDDING_DIMENSION = 768


class CaseStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CLOSED = "closed"


class CaseSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingConfidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class KnowledgeSourceType(StrEnum):
    MITRE = "mitre"
    WAZUH = "wazuh"
    MICROSOFT = "microsoft"
    LINUX = "linux"
    PLAYBOOK = "playbook"
    OTHER = "other"


class EmbeddingSetStatus(StrEnum):
    BUILDING = "building"
    ACTIVE = "active"
    FAILED = "failed"
    RETIRED = "retired"


class ReportValidationStatus(StrEnum):
    VALIDATED = "validated"
    REJECTED = "rejected"
    FAILED = "failed"


class AnalystVerdict(StrEnum):
    CONFIRMED = "confirmed"
    DISPUTED = "disputed"
    INCONCLUSIVE = "inconclusive"
