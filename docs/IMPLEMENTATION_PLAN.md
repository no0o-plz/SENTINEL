# Implementation Plan

## M1 — Backend foundation and read-only connectivity
FastAPI app, settings, health endpoint, Wazuh API client, Indexer client, bounded endpoints for agents/alerts/Sysmon, mocked tests.

## M2 — Normalization and persistence
Define canonical event schema. Preserve raw JSON and source identifiers. Add PostgreSQL, SQLAlchemy 2.x, Alembic. Store only selected events with explicit retention settings.

## M3 — Correlation and cases
Create cases/incidents, evidence links, timeline queries, deterministic correlation rules. Start with endpoint + time window + process GUID/parent-child relationships where available. Correlation must be explainable and testable; do not use an LLM to decide the underlying facts.

## M4 — Knowledge base and RAG
Ingest curated MITRE ATT&CK material, Wazuh documentation, operating-system security documentation, and vetted response playbooks. Store source title, URL, version/date, and chunk metadata. Use vector search only for knowledge retrieval; use SQL/Indexer for exact evidence retrieval.

## M5 — AI-assisted investigation
Call a configurable Ollama-compatible endpoint. Send only a bounded case packet and relevant retrieved knowledge. Require structured output:
- summary
- observed_facts
- interpretations
- hypotheses
- evidence_references
- possible_techniques
- recommendations
- unknowns
- knowledge_references

Validate all evidence references against the supplied packet. Never let model output create facts or fabricate event IDs. AI recommendations are advisory only.

## M6 — Frontend
React + TypeScript + Vite. Views: Overview, Endpoints, Alerts, Cases, Case detail, Timeline, Evidence, Knowledge Base, Reports. Render raw telemetry safely and clearly distinguish source facts from AI interpretation.

## M7 — Evaluation and hardening
Use benign test activity: normal application launches, test account logins, harmless file creation/modification, and service status checks. Verify ingestion, normalization, correlation, evidence traceability, model grounding, and failure handling. Add access control, audit logging, retention, backup, and deployment docs.

## Rule
Do not implement more than one milestone per approval cycle.
