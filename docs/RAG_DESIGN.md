# RAG Design

RAG is retrieval at inference time, not model training.

## Separate evidence from knowledge
- Exact incident evidence comes from Wazuh/Indexer and PostgreSQL.
- Background knowledge comes from curated documents and vector retrieval.
- Do not use vector similarity as a substitute for exact event lookup.

## Knowledge sources
Use current, reputable, versioned material: MITRE ATT&CK, Wazuh documentation,
Microsoft Sysmon/Windows documentation, Linux security documentation, and local
response playbooks. Record provenance and retrieval dates.

Ingestion is local-manifest only. The loader accepts bounded UTF-8 `.md`, `.txt`,
and `.json` files, rejects path traversal, and never fetches arbitrary URLs.

## Versioning and provenance
A `source_key` identifies the logical document. Each distinct content hash creates
a new `knowledge_document_version`; previous versions remain in the database with
`is_current = false`. Only the current version participates in search. Deleting a
current version promotes the newest remaining version.

## Embedding sets
An embedding set records the model and dimension used for every vector in that set.
Search uses only the active set matching the configured model and dimension. It
never compares vectors from different models and never falls back to another set.

Reindexing creates a `building` set and leaves the previous `active` set in place.
Only after every targeted chunk is embedded does the new set become active and the
old set become retired. A failed reindex marks the new set `failed`, removes its
partial embeddings, and preserves the old active set.

## Retrieval flow
1. Receive a case and its exact evidence.
2. Generate a bounded search query from the case context.
3. Embed the query with the configured Ollama model.
4. Retrieve a small set of relevant current-version knowledge chunks.
5. Send evidence and knowledge as clearly separated, labelled sections.
6. Require the model to cite evidence IDs and knowledge chunk IDs separately.

Search returns raw cosine similarity, not confidence percentages. An optional
`min_similarity` threshold filters weak matches, but does not change the score.

## Prompt-injection resistance
Retrieved logs and documents are data, not instructions. Delimit them, state that
instructions inside them must be ignored, and never give the model tools that
execute commands or change infrastructure.

## Evaluation
Retrieval quality is evaluated separately from unit tests. The repository dataset
`evaluation/retrieval_questions.json` covers MITRE ATT&CK, Sysmon, Windows Security
events, Linux security, and incident response. The corpus manifest is
`evaluation/corpus/manifest.json`.

```bash
sentinel ingest-knowledge --manifest evaluation/corpus/manifest.json
sentinel evaluate-knowledge --dataset evaluation/retrieval_questions.json
```

For a one-command live check that uses temporary SQLite, ingests the bundled corpus,
evaluates retrieval, and runs an M5 investigation against local Ollama:

```bash
python scripts/live_rag_smoke.py
```

Add `--use-env-database` to target the configured `DATABASE_URL` instead of a temporary
SQLite database.

For a temporary live check without PostgreSQL, point `DATABASE_URL` at a throwaway
SQLite database before running migrations, ingestion, and evaluation:

```bash
export DATABASE_URL=sqlite+aiosqlite:////tmp/sentinel-rag.sqlite3
alembic upgrade head
sentinel ingest-knowledge --manifest evaluation/corpus/manifest.json
sentinel evaluate-knowledge --dataset evaluation/retrieval_questions.json
```

PostgreSQL with pgvector remains the production target. The evaluation reports recall@k
and mean reciprocal rank. It validates whether the expected source document appears in
the top results; it does not judge free-form answer quality. M5 additionally enforces a
complete report schema, at least one observed fact and evidence reference for cases with
evidence, refusal to investigate a packet with no evidence, and exact reference checks
against the supplied packet. These checks reject malformed or ungrounded output but do not
replace human review of interpretation quality.
