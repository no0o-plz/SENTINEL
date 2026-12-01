"""Deterministic text chunking and content hashing."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass


@dataclass(frozen=True)
class TextChunk:
    index: int
    content: str


def content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def chunk_text(
    text: str,
    *,
    chunk_chars: int,
    overlap: int,
    max_chunks: int,
) -> list[TextChunk]:
    if chunk_chars < 1:
        raise ValueError("chunk_chars must be positive")
    if overlap < 0 or overlap >= chunk_chars:
        raise ValueError("overlap must be non-negative and smaller than chunk_chars")
    if max_chunks < 1:
        raise ValueError("max_chunks must be positive")

    normalized = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        raise ValueError("document content must not be blank")

    chunks: list[TextChunk] = []
    start = 0
    while start < len(normalized):
        end = min(start + chunk_chars, len(normalized))
        chunk = normalized[start:end].strip()
        if chunk:
            chunks.append(TextChunk(index=len(chunks), content=chunk))
            if len(chunks) > max_chunks:
                raise ValueError(
                    f"document exceeds the maximum of {max_chunks} chunks"
                )
        if end >= len(normalized):
            break
        start = end - overlap
    return chunks
