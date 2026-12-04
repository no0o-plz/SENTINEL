# Project Status

SENTINEL AI is a local-first, read-only investigation layer over an existing Wazuh
deployment. It is suitable for a controlled lab demo and hackathon presentation. It is
not production-ready.

## Verified

- Backend tests: `171 passed, 1 skipped`
- Backend lint: `ruff check .` passes
- Frontend typecheck: passes
- Frontend tests: `4 passed`
- Frontend production build: passes
- Database migrations: `0001` through `0005`
- Live lab validation: a real Wazuh Sysmon case produced a validated report with
  evidence and knowledge references

## Implemented

- Read-only Wazuh API and Indexer access
- Bounded Sysmon and alert retrieval
- Canonical event persistence and retention
- Cases, evidence links, timelines, and deterministic correlation
- Versioned knowledge ingestion and pgvector retrieval
- Ollama embeddings and local generation
- Bounded investigation packets and strict report validation
- Generation schema constrained to packet evidence and knowledge IDs
- Fabricated evidence and knowledge ID rejection
- One bounded retry after validation failure
- Report persistence with rejected/failed attempt audit rows
- Report attempt history API with sanitized failure reasons
- Analyst verdicts (`confirmed`, `disputed`, `inconclusive`) with optional notes
- Generation model readiness in `/api/health` and startup warnings
- React investigation workspace for overview, alerts, cases, timelines, reports,
  knowledge, and endpoints

## Known Limitations

- No multi-user authentication or authorization.
- No global rate limiting. Investigation is serialized per case only.
- No answer-quality or prompt-injection evaluation corpus yet.
- No retention or backup procedure for reports and pgvector state.
- No persisted generation latency or token metrics.
- Frontend XSS/injection regression coverage is limited.
- Wazuh access requires a manually managed SSH tunnel or equivalent lab routing.
- The application is intended for a trusted local network.
- Validation checks structure and provenance, not the truth of model conclusions.

## Security Posture

- Wazuh access is read-only.
- No autonomous response or containment actions.
- Model output is advisory only.
- Every evidence and knowledge reference is checked against the bounded packet.
- Invalid model output is never persisted as a report.
- Secrets are loaded from environment variables; `.env` is ignored by Git.
- TLS verification remains enabled; custom CA bundles are supported.

## Next Work

1. Answer-quality and prompt-injection evaluation harness.
2. Local API access protection and global rate limiting.
3. Retention and backup documentation for PostgreSQL and pgvector.
4. Generation latency and token observability.
5. Expanded frontend rendering and citation regression tests.
