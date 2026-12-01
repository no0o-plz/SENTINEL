# SENTINEL AI

SENTINEL is a local-first, AI-assisted security investigation platform built on top of an existing Wazuh deployment.

Milestones 1–4 provide a FastAPI backend that can:

- Report application health.
- Retrieve Wazuh agents through the Wazuh Manager API.
- Retrieve alerts from the Wazuh Indexer.
- Retrieve bounded Windows Sysmon events from the Wazuh archives index.
- Normalize selected Sysmon and alert documents into a canonical event schema.
- Persist canonical events in PostgreSQL with idempotent ingestion.
- Purge events older than an explicit retention window.
- Create cases, link evidence, and query bounded case timelines.
- Run deterministic, explainable correlation over persisted events.
- Ingest versioned local knowledge documents into a pgvector knowledge base.
- Search knowledge with Ollama embeddings and list document provenance.
- List, delete, and safely reindex knowledge without disrupting the active set.
- Evaluate retrieval quality separately from unit tests.

Wazuh access remains read-only. M3 and M4 write only to the local PostgreSQL database.
No LLM generation, frontend, or response actions are included yet.

## Current infrastructure

- Wazuh 4.14.11 all-in-one server.
- Windows endpoint with Wazuh Agent and Sysmon.
- Ubuntu endpoint with Wazuh Agent.
- Raw JSON archives enabled and indexed.
- Archive indices follow `wazuh-archives-4.x-YYYY.MM.DD`.
- Existing Dashboard data view is named `wazuh-archives-`. The application uses the
  configurable concrete expression `wazuh-archives-4.x-*` instead.

## Architecture note

The Wazuh Manager API in 4.14 does not expose historical alerts. Alerts are stored in the
Wazuh Indexer under `wazuh-alerts-4.x-*`. The `GET /api/wazuh/alerts` route therefore reads
alerts through the Indexer client while keeping Wazuh credentials server-side.

## Requirements

- Python 3.11 or newer.
- PostgreSQL 14 or newer with the `vector` extension for canonical events and
  knowledge embeddings.
- Ollama with an embedding model such as `nomic-embed-text` for knowledge search.
- Network access from the backend to the Wazuh API (port 55000) and Wazuh Indexer
  (port 9200).
- CA certificate files if the lab uses self-signed TLS certificates.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
```

Edit `.env` locally. Never commit it or paste its contents into chat, logs, or documentation.

Apply database migrations explicitly before starting the application:

```bash
alembic upgrade head
```

## Configuration

Configuration is loaded with Pydantic Settings from environment variables and `.env`.

| Variable | Required | Purpose |
| --- | --- | --- |
| `APP_ENV` | No | Runtime environment label. |
| `APP_HOST` | No | Bind host when starting with uvicorn. |
| `APP_PORT` | No | Bind port when starting with uvicorn. |
| `LOG_LEVEL` | No | Logging level, default `INFO`. |
| `WAZUH_API_URL` | For agent routes | Wazuh Manager API base URL, HTTPS. |
| `WAZUH_API_USERNAME` | For agent routes | Wazuh API username. |
| `WAZUH_API_PASSWORD` | For agent routes | Wazuh API password. |
| `WAZUH_API_CA_CERT` | If needed | CA bundle path for Wazuh API TLS. |
| `WAZUH_INDEXER_URL` | For alert/Sysmon routes | Wazuh Indexer base URL, HTTPS. |
| `WAZUH_INDEXER_USERNAME` | For alert/Sysmon routes | Indexer username. |
| `WAZUH_INDEXER_PASSWORD` | For alert/Sysmon routes | Indexer password. |
| `WAZUH_INDEXER_CA_CERT` | If needed | CA bundle path for Indexer TLS. |
| `WAZUH_ARCHIVES_INDEX` | No | Archive index expression, default `wazuh-archives-4.x-*`. |
| `WAZUH_ALERTS_INDEX` | No | Alert index expression, default `wazuh-alerts-4.x-*`. |
| `WAZUH_HTTP_TIMEOUT_SECONDS` | No | Upstream request timeout, default `10`. |
| `WAZUH_MAX_PAGE_SIZE` | No | Maximum records per request, default `500`. |
| `WAZUH_DEFAULT_TIME_WINDOW_HOURS` | No | Default query window, default `24`. |
| `WAZUH_MAX_TIME_WINDOW_HOURS` | No | Maximum query window, default `168`. |
| `DATABASE_URL` | For persistence/CLI | SQLAlchemy async URL, e.g. `postgresql+asyncpg://...`. |
| `DATABASE_ECHO` | No | Log SQL statements, default `false`. |
| `EVENT_RETENTION_DAYS` | No | Explicit purge threshold, default `90`. |
| `INGEST_MAX_EVENTS` | No | Maximum records per ingestion run, default `10000`. |
| `INGEST_DEFAULT_WINDOW_HOURS` | No | Default CLI ingestion window, default `24`. |
| `INGEST_SYSMON_EVENT_IDS` | No | Comma-separated Sysmon event IDs selected for ingestion. |
| `CORRELATION_WINDOW_MINUTES` | No | Default correlation window, default `30`. |
| `CORRELATION_MAX_EVENTS` | No | Maximum candidate events per correlation run, default `500`. |
| `CASE_MAX_EVIDENCE` | No | Maximum evidence links per case, default `1000`. |
| `OLLAMA_BASE_URL` | For knowledge search | Ollama base URL. HTTP is allowed only for loopback; remote hosts require HTTPS. |
| `OLLAMA_EMBEDDING_MODEL` | No | Embedding model, default `nomic-embed-text`. |
| `OLLAMA_TIMEOUT_SECONDS` | No | Embedding request timeout, default `30`. |
| `KNOWLEDGE_EMBEDDING_DIM` | No | Embedding dimension, default `768`; must match the model. |
| `KNOWLEDGE_EMBED_BATCH_SIZE` | No | Embedding batch size, default `16`. |
| `KNOWLEDGE_CHUNK_CHARS` | No | Maximum chunk size, default `1200`. |
| `KNOWLEDGE_CHUNK_OVERLAP` | No | Chunk overlap, default `200`; must be smaller than chunk size. |
| `KNOWLEDGE_MAX_DOCUMENT_BYTES` | No | Maximum document size, default `2_000_000`. |
| `KNOWLEDGE_MAX_CHUNKS_PER_DOCUMENT` | No | Maximum chunks per document, default `500`. |
| `KNOWLEDGE_MAX_MANIFEST_ENTRIES` | No | Maximum manifest entries, default `1000`. |
| `KNOWLEDGE_SEARCH_TOP_K` | No | Default search result count, default `5`. |
| `KNOWLEDGE_MAX_SEARCH_CHUNKS` | No | Maximum chunks scanned by fallback search, default `10000`. |
| `KNOWLEDGE_MAX_PAGE_SIZE` | No | Maximum knowledge document page size, default `100`. |

TLS verification is always enabled. The application does not provide an insecure TLS mode.

## Database migrations

The application never creates or alters tables at startup. Schema changes are applied with
Alembic:

```bash
alembic upgrade head
alembic current
```

The migrations create `endpoints`, `events`, `cases`, `case_evidence`, `case_findings`,
`knowledge_documents`, `knowledge_document_versions`, `knowledge_chunks`,
`knowledge_embedding_sets`, `knowledge_chunk_embeddings`, and `alembic_version`.
PostgreSQL migrations enable the `vector` extension and create an HNSW cosine index.
Tests apply the same migrations to temporary SQLite databases.

## Run

```bash
uvicorn sentinel.main:app --host 0.0.0.0 --port 8000
```

Health check:

```bash
curl http://127.0.0.1:8000/api/health
```

Health works without Wazuh credentials and never returns URLs, usernames, passwords, or
certificate paths. It reports `database_configured` without exposing the database URL.

## Ingestion CLI

The CLI is available after `pip install -e .` as `sentinel`, or through
`python -m sentinel.cli`.

```bash
sentinel status
sentinel ingest-sysmon --agent-id 003 --hours 24 --limit 1000
sentinel ingest-sysmon --agent-id 003 --start 2026-11-30T09:00:00Z --end 2026-11-30T11:00:00Z
sentinel ingest-alerts --agent-id 003 --min-level 7 --limit 500
sentinel purge-events --days 90
sentinel ingest-knowledge --manifest evaluation/corpus/manifest.json
sentinel list-knowledge --limit 100
sentinel list-knowledge --source-key mitre:T1059 --include-superseded
sentinel delete-knowledge --source-key mitre:T1059 --confirm
sentinel reindex-knowledge --force
sentinel evaluate-knowledge --dataset evaluation/retrieval_questions.json
```

Ingestion is bounded, idempotent on `(source_system, source_event_id)`, and stores the raw
source document alongside normalized fields. `purge-events` is explicit and never runs
automatically. Events linked to a case are preserved even when they exceed retention.

Knowledge ingestion is local-manifest based; it never fetches arbitrary URLs. Reindexing
builds a new embedding set while the previous active set remains available. A failed
reindex marks the new set failed and preserves the old active set. `delete-knowledge`
requires `--confirm` and cascades only through knowledge chunks and embeddings.

## API routes

### `GET /api/health`

Returns application status and whether Wazuh API, Indexer, and database configuration is
present.

### `GET /api/wazuh/agents`

Query parameters:

- `limit`: 1–500, default `100`.
- `offset`: non-negative, default `0`.
- `status`: `active`, `disconnected`, `pending`, or `never_connected`.

### `GET /api/wazuh/alerts`

Reads `WAZUH_ALERTS_INDEX` through the Indexer.

Query parameters:

- `limit`: 1–500, default `100`.
- `offset`: non-negative, default `0`.
- `agent_id`: three or more digits, for example `003`.
- `start`, `end`: ISO 8601 timestamps. Defaults to the last 24 hours.
- `min_level`: Wazuh rule level 0–16.

Maximum time window is 168 hours.

### `GET /api/events/sysmon`

Reads `WAZUH_ARCHIVES_INDEX` through the Indexer and filters on the Sysmon channel.

Query parameters:

- `limit`: 1–500, default `100`.
- `offset`: non-negative, default `0`.
- `agent_id`: three or more digits, for example `003`.
- `event_id`: Windows Sysmon event ID, 1–65535.
- `start`, `end`: ISO 8601 timestamps. Defaults to the last 24 hours.

Responses include normalized fields and the original `raw_json` source document for evidence
traceability.

### `GET /api/knowledge/search`

Searches the active embedding set for the configured model and dimension.

Query parameters:

- `q`: required, 1–512 characters.
- `limit`: 1–20, default `5`.
- `min_similarity`: optional raw cosine similarity from `-1.0` to `1.0`.
- `source_type`: `mitre`, `wazuh`, `microsoft`, `linux`, `playbook`, or `other`.
- `publisher`: optional publisher filter.

Results include raw cosine similarity, document/version provenance, chunk text, and the
active embedding set ID. Search never falls back to a different model.

### `GET /api/knowledge/documents`

Returns bounded current knowledge documents with version and chunk counts. Supports
`limit`, `offset`, `source_type`, and `publisher`.

### `GET /api/endpoints`

Returns bounded persisted endpoints with pagination.

### `POST /api/cases`

Creates a local case. Optional fields: `severity`, `analyst_summary`, and
`anchor_event_id`. An anchor event is linked as evidence with relationship `anchor`.

### `GET /api/cases`

Returns bounded cases with optional `status` and `severity` filters.

### `GET /api/cases/{case_id}`

Returns case details, linked evidence, and deterministic findings.

### `GET /api/cases/{case_id}/timeline`

Returns linked evidence ordered by event time. Supports `limit`, `offset`, and optional
`start`/`end`; provide both timestamps when filtering by time.

### `POST /api/cases/{case_id}/evidence`

Links an existing event to a case with an explicit `relationship` and `rationale`.
Duplicate links return `409`.

### `POST /api/cases/{case_id}/correlate`

Runs deterministic rules from an anchor event using an optional `window_minutes`. Supported
rules:

- `same_process_guid`: same endpoint and equal Sysmon `ProcessGuid` within the window.
- `parent_child`: parent/child links using `ProcessGuid` and `ParentProcessGuid`.

PID-only matching is intentionally not used. Correlation is analyst-triggered, bounded, and
idempotent for evidence links and identical findings.

## Error handling

- Missing configuration returns HTTP `503` with the names of missing variables only.
- Unknown cases or events return HTTP `404`.
- Duplicate evidence links or evidence-limit conflicts return HTTP `409`.
- Upstream authentication or connection failures return HTTP `502`.
- Upstream timeouts return HTTP `504`.
- Invalid or unbounded query parameters return HTTP `422`.
- Upstream response bodies are never echoed to API clients.
- Logs redact common credential patterns and never include passwords or tokens.

## Tests

Tests mock Wazuh and Ollama and require no live credentials, Ollama server, or PostgreSQL
server. Migration tests use temporary SQLite databases. The repository retrieval dataset is
validated by tests but evaluated separately from unit tests:

```bash
pytest -q
ruff check .
sentinel evaluate-knowledge --dataset evaluation/retrieval_questions.json
```

Live PostgreSQL/pgvector and Ollama verification requires configured services and is reported
separately from the mocked suite. The pgvector integration test creates and drops a random
temporary database; it never uses `DATABASE_URL`:

```bash
SENTINEL_TEST_POSTGRES_ADMIN_URL="postgresql+asyncpg://USER:PASSWORD@HOST:5432/postgres" \
  pytest -m postgres
```

## Security notes

- Wazuh access is read-only; case and evidence writes are local only.
- Indexer credentials stay on the backend.
- Endpoint telemetry and raw event content are treated as untrusted data.
- Query DSL is constructed server-side; clients cannot submit arbitrary DSL.
- Do not expose the Indexer port 9200 publicly.
- Do not disable TLS verification. Provide CA certificate paths instead.
- Use a dedicated least-privilege PostgreSQL role.
- Never commit `.env` or credentials.
- Telemetry and knowledge documents are untrusted input; they are stored and returned as
  data, never executed.
- Knowledge ingestion accepts only local manifest files with bounded size, UTF-8 text,
  allowed extensions, and path-traversal checks.
- Multi-user authentication is not implemented yet. Keep the API on a trusted lab network.
- Correlation rules are deterministic and explainable; no model decides facts.

## Not implemented yet

LLM investigation/generation, React frontend, multi-user access control, and automated
response actions. M5 has not started.
