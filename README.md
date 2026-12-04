# SENTINEL AI

SENTINEL is a local-first, AI-assisted security investigation platform built on top of an existing Wazuh deployment. It is designed for a controlled lab and hackathon demo, not production use.

## The wish

I wish AI-powered cybersecurity tools weren't so expensive. So, I decided to build my own: SENTINEL AI. It combines the free, open-source SIEM Wazuh with a locally powered LLM using Ollama and RAG for context-aware investigations."

SENTINEL turns that wish into a bounded workflow: deterministic evidence collection, local
knowledge retrieval, schema-validated model output, reference verification, and an analyst
verdict that never rewrites the generated report.

## Built with IBM Bob

IBM Bob was used across three working sessions for repository review, implementation
planning, and AI/frontend integration. Bob made 295 tool calls and drove the frontend AI
integration plus backend report-readiness, retry, history, and analyst-verdict work. The
human review focused on security boundaries, validation behavior, and test verification.

See [`docs/BUILDING_WITH_BOB.md`](docs/BUILDING_WITH_BOB.md) for the sanitized build record
and contribution details.

Milestones 1–7 provide a FastAPI backend and a React investigation workspace that can:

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
- Generate bounded, grounded AI investigation reports from case evidence and retrieved knowledge.
- Validate report structure and reject fabricated evidence or knowledge references.
- Retry once after a validation failure and keep immutable report history for each case.
- Record analyst verdicts without altering the generated report content.
- Report generation-model readiness through `/api/health`.
- Present endpoints, alerts, cases, timelines, evidence, knowledge, and reports in a browser.
- Clearly separate source facts, deterministic findings, and advisory AI interpretation.

Wazuh access remains read-only. Local writes are limited to the PostgreSQL database.
AI output is advisory only; no automated response actions are included.

Current verification results, known limitations, and the security posture are documented in
[`docs/STATUS.md`](docs/STATUS.md).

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
- Node.js 22.12 or newer and npm for the frontend.
- PostgreSQL 14 or newer with the `vector` extension for canonical events and
  knowledge embeddings.
- Ollama with an embedding model such as `nomic-embed-text` for knowledge search.
- Ollama with a generation model such as `qwen2.5:3b` for advisory investigation reports.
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
| `OLLAMA_GENERATION_MODEL` | For investigation routes | Generation model, default `qwen2.5:3b`. |
| `OLLAMA_TIMEOUT_SECONDS` | No | Embedding request timeout, default `30`. |
| `OLLAMA_GENERATION_TIMEOUT_SECONDS` | No | Generation request timeout, default `600`. |
| `INVESTIGATION_MAX_EVENTS` | No | Maximum evidence events in an investigation packet, default `30`. |
| `INVESTIGATION_MAX_FINDINGS` | No | Maximum findings in a packet, default `15`. |
| `INVESTIGATION_MAX_KNOWLEDGE_CHUNKS` | No | Maximum retrieved knowledge chunks, default `4`. |
| `INVESTIGATION_MAX_FIELD_CHARS` | No | Per-field packet truncation limit, default `1000`. |
| `INVESTIGATION_MAX_PACKET_CHARS` | No | Maximum serialized packet size, default `8000`. |
| `INVESTIGATION_MAX_OUTPUT_CHARS` | No | Maximum model output size, default `12000`. |
| `INVESTIGATION_NUM_CTX` | No | Ollama context window for generation, default `8192`. |
| `INVESTIGATION_NUM_PREDICT` | No | Maximum generated tokens, default `1200`. |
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
`case_reports`, `knowledge_documents`, `knowledge_document_versions`, `knowledge_chunks`,
`knowledge_embedding_sets`, `knowledge_chunk_embeddings`, and `alembic_version`.
PostgreSQL migrations enable the `vector` extension and create an HNSW cosine index.
Tests apply the same migrations to temporary SQLite databases.

For local UI or RAG experiments without PostgreSQL, a throwaway SQLite database is
supported. This is not a production configuration:

```bash
export DATABASE_URL=sqlite+aiosqlite:////tmp/sentinel-dev.sqlite3
alembic upgrade head
sentinel ingest-knowledge --manifest evaluation/corpus/manifest.json
uvicorn sentinel.main:app --host 127.0.0.1 --port 8000
```

## Run

Build the frontend first, then start FastAPI. When `frontend/dist/index.html` exists the
backend serves the single-page app at `/` and keeps all API routes under `/api`.

```bash
cd frontend
nvm use  # optional, uses frontend/.nvmrc
npm install
npm run build
cd ..
uvicorn sentinel.main:app --host 0.0.0.0 --port 8000
```

For frontend development, run Vite and FastAPI together. Vite proxies `/api` to
`http://127.0.0.1:8000` by default; override the target with
`VITE_API_PROXY_TARGET` if needed.

```bash
# terminal 1
uvicorn sentinel.main:app --host 127.0.0.1 --port 8000

# terminal 2
cd frontend
nvm use  # optional, uses frontend/.nvmrc
npm run dev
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
cd frontend && npm run typecheck && npm test && npm run build
```

Live PostgreSQL/pgvector and Ollama verification requires configured services and is reported
separately from the mocked suite. The pgvector integration test creates and drops a random
temporary database; it never uses `DATABASE_URL`:

```bash
SENTINEL_TEST_POSTGRES_ADMIN_URL="postgresql+asyncpg://USER:PASSWORD@HOST:5432/postgres" \
  pytest -m postgres
```

For an end-to-end local check with real Ollama, a temporary SQLite database, corpus
ingestion, retrieval evaluation, and an M5 investigation:

```bash
python scripts/live_rag_smoke.py
```

The script uses the default local Ollama models, prints a JSON summary, and removes its
temporary database. To run against an existing PostgreSQL database instead:

```bash
export DATABASE_URL=postgresql+asyncpg://...
python scripts/live_rag_smoke.py --use-env-database
```

## AI-assisted investigations

After creating a case and linking evidence, request a bounded advisory report:

```bash
curl -X POST http://127.0.0.1:8000/api/cases/CASE_ID/investigate
curl http://127.0.0.1:8000/api/cases/CASE_ID/report
```

The report separates observed facts, interpretations, hypotheses, recommendations, and
unknowns. A case must have at least one linked evidence event. The model must return every
report field, at least one observed fact and evidence reference, and only evidence or
knowledge IDs present in the bounded packet. The latest validated report is returned;
failed or rejected attempts are retained for audit but are not exposed as reports.

Validation failures are retried once with the same packet. Investigation is serialized per
case, so a concurrent request returns `409`. Report attempt history is metadata-only:

```bash
curl http://127.0.0.1:8000/api/cases/CASE_ID/reports
```

Analysts can annotate the latest validated report without changing its content:

```bash
curl -X PATCH http://127.0.0.1:8000/api/cases/CASE_ID/report \
  -H 'Content-Type: application/json' \
  -d '{"analyst_verdict":"confirmed"}'
```

`GET /api/health` reports `generation_model_available` by checking Ollama for the configured
generation model.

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
- Investigation prompts treat telemetry and knowledge as untrusted data; model output is
  schema-validated and every evidence/knowledge reference is checked against the packet.
- Model output is advisory and cannot execute commands or trigger response actions.
- Failed and rejected investigation attempts are recorded without storing invalid output.

## Status and limitations

This is a hackathon and lab project, not a production system. Multi-user access control,
global rate limiting, automated response actions, and answer-quality/prompt-injection
evaluation are not implemented yet. See [`docs/STATUS.md`](docs/STATUS.md) for the current
verification results and known gaps.

## License

MIT. See [`LICENSE`](LICENSE).
