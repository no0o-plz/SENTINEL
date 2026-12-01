"""Retrieval evaluation for the local knowledge base."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.enums import KnowledgeSourceType
from sentinel.services.knowledge_query import search_knowledge
from sentinel.services.knowledge_vectors import OllamaEmbeddingClient


class EvaluationQuestion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question_id: str = Field(min_length=1, max_length=128)
    category: str = Field(min_length=1, max_length=64)
    query: str = Field(min_length=1, max_length=512)
    expected_source_keys: list[str] = Field(min_length=1)

    @field_validator("question_id", "category", "query")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("value must not be blank")
        return stripped

    @field_validator("expected_source_keys")
    @classmethod
    def _keys_not_blank(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values if value.strip()]
        if not cleaned:
            raise ValueError("expected_source_keys must not be blank")
        return cleaned


class EvaluationDataset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    questions: list[EvaluationQuestion] = Field(min_length=1)


@dataclass(frozen=True)
class EvaluationQuestionResult:
    question_id: str
    category: str
    query: str
    expected_source_keys: list[str]
    retrieved_source_keys: list[str]
    hit: bool
    reciprocal_rank: float


@dataclass(frozen=True)
class RetrievalEvaluationResult:
    top_k: int
    total_questions: int
    hit_count: int
    recall_at_k: float
    mean_reciprocal_rank: float
    results: list[EvaluationQuestionResult]


def load_evaluation_dataset(path: Path) -> list[EvaluationQuestion]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("retrieval evaluation dataset could not be read") from exc
    return EvaluationDataset.model_validate(payload).questions


async def evaluate_retrieval(
    session: AsyncSession,
    *,
    embedder: OllamaEmbeddingClient,
    questions: list[EvaluationQuestion],
    top_k: int = 5,
    min_similarity: float | None = None,
    source_type: KnowledgeSourceType | None = None,
    publisher: str | None = None,
    max_scan_chunks: int = 10000,
) -> RetrievalEvaluationResult:
    if not 1 <= top_k <= 20:
        raise ValueError("top_k must be between 1 and 20")

    results: list[EvaluationQuestionResult] = []
    for question in questions:
        search_result = await search_knowledge(
            session,
            query=question.query,
            embedder=embedder,
            limit=top_k,
            min_similarity=min_similarity,
            source_type=source_type,
            publisher=publisher,
            max_scan_chunks=max_scan_chunks,
        )
        retrieved = [item.source_key for item in search_result.items]
        first_rank: int | None = None
        for rank, source_key in enumerate(retrieved, start=1):
            if source_key in question.expected_source_keys:
                first_rank = rank
                break
        results.append(
            EvaluationQuestionResult(
                question_id=question.question_id,
                category=question.category,
                query=question.query,
                expected_source_keys=question.expected_source_keys,
                retrieved_source_keys=retrieved,
                hit=first_rank is not None,
                reciprocal_rank=(1.0 / first_rank if first_rank else 0.0),
            )
        )

    hit_count = sum(1 for result in results if result.hit)
    total = len(results)
    return RetrievalEvaluationResult(
        top_k=top_k,
        total_questions=total,
        hit_count=hit_count,
        recall_at_k=hit_count / total if total else 0.0,
        mean_reciprocal_rank=(
            sum(result.reciprocal_rank for result in results) / total
            if total
            else 0.0
        ),
        results=results,
    )
