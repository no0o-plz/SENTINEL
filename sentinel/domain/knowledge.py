"""Knowledge lifecycle values shared by API, services, and persistence."""

from __future__ import annotations

from enum import StrEnum

KNOWLEDGE_EMBEDDING_DIMENSION = 768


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
