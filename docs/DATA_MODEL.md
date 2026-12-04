# Data Model

## Endpoints
- id (internal UUID)
- wazuh_agent_id
- hostname
- platform
- last_seen_at
- metadata_json

## Events
- id (internal UUID)
- source_system (`wazuh-alert` or `wazuh-archive`)
- source_event_id (exact source identifier when available)
- source_index
- endpoint_id
- event_time
- event_kind
- event_code
- username
- process_name
- process_id
- process_guid
- parent_process
- parent_process_guid
- parent_process_id
- command_line (access-controlled; avoid unnecessary display)
- hashes_json
- source_ip
- raw_json
- ingested_at

## Cases
- id
- title
- status (`open`, `investigating`, `closed`)
- severity (`low`, `medium`, `high`, `critical`)
- created_at
- updated_at
- analyst_summary

## Case evidence
- id
- case_id
- event_id
- relationship
- rationale
- linked_at

Unique per `(case_id, event_id)`.

## Case findings
- id
- case_id
- rule_id
- rule_version
- summary
- rationale
- confidence
- anchor_event_id
- matched_event_ids
- created_at

Findings are append-only correlation records. Evidence links are idempotent.

## Case reports
- id
- case_id
- generated_at
- model_name
- prompt_version
- packet_hash
- validation_status (`validated`, `rejected`, `failed`)
- report_json (validated reports only)
- error_summary (safe failure summary; no raw invalid output)
- analyst_verdict (`confirmed`, `disputed`, `inconclusive`, or null)
- analyst_note (optional, bounded)

Report content is immutable. Only validated reports are returned by the latest-report endpoint.
Attempt history is metadata-only and includes rejected/failed attempts without exposing invalid
model output. Analyst verdicts annotate the latest validated report and do not alter report JSON.

## Knowledge documents
- id
- source_key (stable logical identity, unique)
- publisher
- source_type (`mitre`, `wazuh`, `microsoft`, `linux`, `playbook`, `other`)
- canonical_url
- created_at
- updated_at

## Knowledge document versions
- id
- document_id
- version_number
- version_label
- title
- source_url
- content_hash
- metadata_json
- is_current
- ingested_at

Unique per `(document_id, version_number)` and `(document_id, content_hash)`. At most one
current version per document. Multiple versions coexist so provenance and history are
preserved.

## Knowledge chunks
- id
- version_id
- chunk_index
- content
- metadata_json
- created_at

Unique per `(version_id, chunk_index)`. Chunks are deleted with their version.

## Knowledge embedding sets
- id
- embedding_model
- embedding_dim
- status (`building`, `active`, `failed`, `retired`)
- created_at
- completed_at
- error_summary

At most one active set per `(embedding_model, embedding_dim)`. Reindexing builds a new set;
the previous active set is retired only after the new set completes. Failed reindexes are
marked failed and their partial embeddings are removed.

## Knowledge chunk embeddings
- id
- chunk_id
- embedding_set_id
- embedding (`vector(768)` on PostgreSQL, JSON on SQLite)
- created_at

Unique per `(chunk_id, embedding_set_id)`. PostgreSQL uses an HNSW index with
`vector_cosine_ops`. Search only reads embeddings from the active set matching the configured
model and dimension.

## Reports
Table: `case_reports`.

- id
- case_id
- generated_at
- model_name
- prompt_version
- packet_hash
- report_json
- validation_status (`validated`, `rejected`, `failed`)
- error_summary

Reports are immutable audit records. A successful investigation stores the validated
structured report JSON. Rejected output stores only a safe validation summary, never the raw
model output. Failed upstream calls store a safe error summary. `report_json` is null for
non-validated rows. `GET /api/cases/{case_id}/report` returns only the latest validated row.
Deleting a case cascades to its reports; deleting knowledge never deletes reports.

Use migrations. Keep raw evidence immutable; corrections belong in normalized fields or annotations. Add indexes for event_time, endpoint_id, source_event_id, process GUIDs, and case relationships. Apply configurable retention and access controls. Retention skips events linked to a case so case evidence is not silently deleted.

Knowledge deletion cascades only through knowledge documents, versions, chunks, and
embeddings. It never deletes cases, evidence, or canonical events.
