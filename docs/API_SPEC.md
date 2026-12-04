# API Specification

## M1 routes
- `GET /api/health` — app status; no secrets or internal credentials. Includes
  `generation_model_available` from Ollama `/api/tags` when a chat client is configured.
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

## M5 routes
- `POST /api/cases/{case_id}/investigate` — build a bounded packet from the case, run the configured generation model, validate the structured report, and persist an immutable report row. Returns `201` with the validated report.
- `GET /api/cases/{case_id}/report` — return the latest validated report for the case, or `404` if none exists.

Investigation requests take no client-supplied prompt or event selection. The server chooses
bounded evidence, findings, and knowledge chunks. A case packet must contain at least one
evidence event. The generation schema enumerates the packet's evidence and knowledge IDs;
model output must match the full report schema, include at least one observed fact and evidence
reference, and every evidence/knowledge reference must exist in the supplied packet. Failed or
rejected attempts are stored for audit but are not returned by `GET`.

Investigation is serialized per case. A concurrent request for the same case returns `409`.
Validation failures are retried once with the same packet; connection and timeout failures are
not retried. Each attempt is recorded as `validated`, `rejected`, or `failed`.

## M7 routes
- `GET /api/cases/{case_id}/reports` — bounded, newest-first metadata history for all report
  attempts. Never returns `report_json` or raw `error_summary`; includes `has_report`,
  `analyst_verdict`, and a sanitized `failure_reason` category for non-validated attempts.
- `PATCH /api/cases/{case_id}/report` — set the latest validated report's analyst verdict
  (`confirmed`, `disputed`, `inconclusive`) and optional bounded analyst note. Report content
  itself remains immutable.

## Frontend
The built React application is served from the FastAPI static mount. Non-API paths fall back
to the SPA entry point; unknown `/api/*` paths still return JSON `404` responses.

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
- Investigation output is untrusted content until schema and reference validation succeeds.
  Never treat AI text as evidence or execute commands found in model output.
