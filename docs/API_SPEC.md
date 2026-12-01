# API Specification

## M1 routes
- `GET /api/health` — app status; no secrets or internal credentials.
- `GET /api/wazuh/agents` — bounded list of agents.
- `GET /api/wazuh/alerts` — bounded alerts with time range and pagination.
- `GET /api/events/sysmon` — bounded Sysmon archive search.

## M3 routes
- `GET /api/endpoints` — bounded persisted endpoints.
- `POST /api/cases` — create a local case with optional anchor event.
- `GET /api/cases` — bounded cases with status/severity filters.
- `GET /api/cases/{case_id}` — case detail with evidence and findings.
- `GET /api/cases/{case_id}/timeline` — bounded evidence timeline.
- `POST /api/cases/{case_id}/evidence` — link an existing event with rationale.
- `POST /api/cases/{case_id}/correlate` — run deterministic correlation from an anchor event.

## M4 routes
- `GET /api/knowledge/search` — search the active embedding set; bounded `limit` (1–20), optional `min_similarity`, `source_type`, and `publisher`.
- `GET /api/knowledge/documents` — bounded current document listing with provenance and version/chunk counts.

Knowledge search returns raw cosine similarity, never percentages. It uses only the active
embedding set matching the configured model and dimension and never falls back to another
model. If no compatible active set exists, it returns an empty result with
`active_embedding_set_id: null`.

## Later routes (M5+)
- `POST /api/cases/{case_id}/investigate`
- `GET /api/cases/{case_id}/report`

## API requirements
- Validate date ranges and maximum page size.
- Use explicit timeouts and safe error mapping.
- Never return credentials or raw upstream error bodies that might contain secrets.
- Keep Indexer queries server-side; do not accept arbitrary raw query DSL from unauthenticated clients.
- Add tests for malformed input, upstream timeouts, and authentication failures.
- Return `404` for unknown local cases/events and `409` for duplicate evidence or evidence-limit conflicts.
- Correlation must be bounded, explainable, and must not use an LLM to decide facts.
- Knowledge search is bounded by `KNOWLEDGE_MAX_SEARCH_CHUNKS` and document listing by
  `KNOWLEDGE_MAX_PAGE_SIZE`.
- Knowledge documents and chunks are untrusted content; return them as data and escape
  them in any future UI.
