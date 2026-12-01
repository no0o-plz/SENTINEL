from __future__ import annotations

import json

import pytest

from sentinel.services.evaluation import (
    EvaluationQuestion,
    evaluate_retrieval,
    load_evaluation_dataset,
)
from sentinel.services.knowledge_ingest import ingest_manifest
from tests.fakes import FakeEmbeddingClient


async def _seed(factory, tmp_path) -> None:
    (tmp_path / "alpha.md").write_text("alpha", encoding="utf-8")
    (tmp_path / "beta.md").write_text("beta", encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "source_key": "doc:alpha",
                        "path": "alpha.md",
                        "title": "Alpha",
                        "publisher": "Test",
                        "source_type": "other",
                    },
                    {
                        "source_key": "doc:beta",
                        "path": "beta.md",
                        "title": "Beta",
                        "publisher": "Test",
                        "source_type": "other",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    embedder = FakeEmbeddingClient(
        dimension=4,
        default=[0.0, 0.0, 0.0, 1.0],
        vectors={
            "alpha": [1.0, 0.0, 0.0, 0.0],
            "beta": [0.0, 1.0, 0.0, 0.0],
            "alpha question": [1.0, 0.0, 0.0, 0.0],
            "beta question": [0.0, 1.0, 0.0, 0.0],
        },
    )
    await ingest_manifest(
        factory,
        embedder=embedder,
        manifest_path=manifest,
        chunk_chars=100,
        chunk_overlap=0,
        max_document_bytes=10000,
        max_chunks_per_document=10,
        max_manifest_entries=10,
    )


def test_load_evaluation_dataset(tmp_path) -> None:
    dataset = tmp_path / "questions.json"
    dataset.write_text(
        json.dumps(
            {
                "questions": [
                    {
                        "question_id": "q1",
                        "category": "mitre",
                        "query": "What is T1059?",
                        "expected_source_keys": ["mitre:T1059"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    questions = load_evaluation_dataset(dataset)

    assert len(questions) == 1
    assert questions[0].category == "mitre"


def test_load_evaluation_dataset_rejects_invalid_payload(tmp_path) -> None:
    dataset = tmp_path / "questions.json"
    dataset.write_text(
        json.dumps(
            {
                "questions": [
                    {
                        "question_id": "q1",
                        "category": "mitre",
                        "query": " ",
                        "expected_source_keys": [],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        load_evaluation_dataset(dataset)


async def test_evaluate_retrieval_reports_recall_and_mrr(
    knowledge_session_factory,
    tmp_path,
) -> None:
    await _seed(knowledge_session_factory, tmp_path)
    embedder = FakeEmbeddingClient(
        dimension=4,
        default=[0.0, 0.0, 0.0, 1.0],
        vectors={
            "alpha question": [1.0, 0.0, 0.0, 0.0],
            "beta question": [0.0, 1.0, 0.0, 0.0],
            "missing question": [0.0, 0.0, 1.0, 0.0],
        },
    )
    questions = [
        EvaluationQuestion(
            question_id="q1",
            category="alpha",
            query="alpha question",
            expected_source_keys=["doc:alpha"],
        ),
        EvaluationQuestion(
            question_id="q2",
            category="beta",
            query="beta question",
            expected_source_keys=["doc:beta"],
        ),
        EvaluationQuestion(
            question_id="q3",
            category="missing",
            query="missing question",
            expected_source_keys=["doc:missing"],
        ),
    ]

    async with knowledge_session_factory() as session:
        result = await evaluate_retrieval(
            session,
            embedder=embedder,
            questions=questions,
            top_k=2,
        )

    assert result.total_questions == 3
    assert result.hit_count == 2
    assert result.recall_at_k == pytest.approx(2 / 3)
    assert result.mean_reciprocal_rank == pytest.approx(2 / 3)
    assert result.results[0].hit is True
    assert result.results[0].reciprocal_rank == 1.0
    assert result.results[2].hit is False
    assert result.results[2].reciprocal_rank == 0.0


def test_repository_evaluation_assets_are_valid() -> None:
    from pathlib import Path

    from sentinel.services.knowledge_ingest import load_manifest

    root = Path(__file__).resolve().parents[1] / "evaluation"
    entries = load_manifest(root / "corpus" / "manifest.json", max_entries=1000)
    questions = load_evaluation_dataset(root / "retrieval_questions.json")

    source_keys = {entry.source_key for entry in entries}
    assert len(entries) >= 10
    assert len(questions) >= 10
    assert all(
        set(question.expected_source_keys) <= source_keys
        for question in questions
    )
    assert all(
        (root / "corpus" / entry.path).is_file()
        for entry in entries
    )
    assert {question.category for question in questions} >= {
        "mitre",
        "sysmon",
        "windows",
        "linux",
        "incident-response",
    }
