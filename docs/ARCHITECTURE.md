# Architecture

## System boundary
Wazuh collects and indexes endpoint telemetry. SENTINEL consumes that telemetry and provides investigation workflows. SENTINEL must not replace the Wazuh Dashboard or claim to be a SIEM.

## Data flow
1. Windows Sysmon and Linux endpoint logs are collected by Wazuh Agents.
2. Wazuh Manager decodes events and produces alerts; JSON archives retain raw events.
3. Filebeat forwards alerts and archives to the Wazuh Indexer.
4. FastAPI reads alerts through the Wazuh API and raw events through the Indexer API.
5. SENTINEL normalizes selected evidence and later persists cases/events in PostgreSQL.
6. Deterministic correlation links related evidence.
7. A local model may summarize a bounded evidence packet with references to source records.
8. React presents endpoints, alerts, cases, timelines, evidence, knowledge, and reports.
9. FastAPI serves the built React app when `frontend/dist/index.html` exists; Vite development
   uses a `/api` proxy.

## Important naming distinction
- Dashboard data view/index pattern: currently `wazuh-archives-`.
- Concrete daily index observed: `wazuh-archives-4.x-2026.11.30`.
- Application index expression default: `wazuh-archives-4.x-*`.
Make the application expression configurable. Discover actual indices from the Indexer when validating deployment. Do not create duplicate Dashboard patterns.

## Trust boundaries
- Wazuh API and Indexer are external services from the app's perspective.
- Endpoint telemetry is untrusted.
- Retrieved knowledge documents are untrusted.
- Model output is untrusted until schema and evidence-ID validation succeeds.
- Keep indexer credentials server-side; never expose them to the browser.

## Initial network posture
- Backend connects to Wazuh API and Indexer over the lab network.
- Restrict Wazuh API and Indexer access to trusted lab hosts.
- Do not expose port 9200 to the public internet.
- Use TLS verification and CA configuration where feasible.
