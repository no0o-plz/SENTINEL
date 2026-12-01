from __future__ import annotations

import pytest

from sentinel.services.knowledge_vectors import chunk_text, content_hash


def test_chunk_text_is_deterministic_and_overlaps() -> None:
    text = "A" * 25
    chunks = chunk_text(text, chunk_chars=10, overlap=3, max_chunks=10)

    assert [chunk.index for chunk in chunks] == [0, 1, 2, 3]
    assert chunks[0].content == "A" * 10
    assert chunks[1].content == "A" * 10
    assert all(chunk.content for chunk in chunks)


def test_chunk_text_normalizes_line_endings() -> None:
    chunks = chunk_text(
        "line one\r\nline two\rline three",
        chunk_chars=100,
        overlap=0,
        max_chunks=10,
    )

    assert chunks[0].content == "line one\nline two\nline three"


def test_chunk_text_rejects_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        chunk_text("", chunk_chars=10, overlap=0, max_chunks=10)
    with pytest.raises(ValueError):
        chunk_text("content", chunk_chars=10, overlap=10, max_chunks=10)
    with pytest.raises(ValueError):
        chunk_text("content", chunk_chars=10, overlap=0, max_chunks=0)
    with pytest.raises(ValueError):
        chunk_text("A" * 50, chunk_chars=10, overlap=0, max_chunks=2)


def test_content_hash_is_sha256() -> None:
    assert content_hash("abc") == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )
