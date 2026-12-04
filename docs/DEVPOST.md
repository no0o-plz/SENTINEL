# Devpost Submission Draft

## Project name

SENTINEL AI

## Tagline

An AI investigator that refuses to invent evidence.

## The "I wish"

I wish my Wazuh alerts came with an investigation narrative I could defend in a
post-incident review—one that shows its evidence, admits uncertainty, and never invents an
IOC.

## What I built

SENTINEL AI is a local-first, read-only investigation layer over an existing Wazuh
deployment. It turns a case into a bounded evidence packet, retrieves relevant knowledge,
and asks a local Ollama model for a structured investigation report.

The report is treated as untrusted output. SENTINEL validates the schema, checks every
evidence and knowledge reference against the packet, and rejects fabricated references.
A failed validation is retried once. Rejected and failed attempts are retained for audit
but are never exposed as reports. Analysts can record `confirmed`, `disputed`, or
`inconclusive` verdicts without changing the generated report content.

Wazuh access is read-only. No model output can execute commands, change Wazuh
configuration, or trigger a response action.

## How I used IBM Bob

I used IBM Bob as the implementation assistant across three working sessions:

1. Repository review and gap analysis
2. Implementation planning and milestone selection
3. AI/frontend integration and backend report work

Bob made 295 tool calls, including 31 `apply_diff` edits, 4 `write_file` operations, and
102 shell commands. Bob drove the frontend AI integration and implemented backend
generation-model readiness, bounded validation retry, report history, analyst verdicts,
the supporting migration, and regression tests.

I directed the work and reviewed the output. My review focused on keeping Wazuh read-only,
keeping secrets out of prompts and generated files, rejecting fabricated references,
ensuring invalid output is never persisted as a report, and verifying behavior with the
test suite.

Raw Bob conversation data is not published because it may contain local lab details. A
sanitized record of the work is in `docs/BUILDING_WITH_BOB.md`.

## Impact

Alert triage is noisy, and generic LLM summaries are hard to trust during an investigation.
SENTINEL gives small SOC and lab teams a defensible first-pass narrative without sending
telemetry to a cloud model or giving the model authority to act.

The important outcome is not just a summary. It is a traceable path from source events to
deterministic findings to retrieved knowledge to advisory model interpretation—with explicit
uncertainty and human control.

## How it works

1. Retrieve bounded Wazuh alerts and Sysmon events.
2. Normalize and persist canonical events.
3. Build a case, link evidence, and run deterministic correlation.
4. Retrieve relevant knowledge with local Ollama embeddings.
5. Build a bounded investigation packet.
6. Generate a structured report with a local Ollama model.
7. Validate structure and every evidence/knowledge reference.
8. Retry once after validation failure.
9. Persist only validated reports; retain rejected attempts as metadata.
10. Let an analyst record a verdict without rewriting the report.

## Challenges

- Keeping the model useful while preventing fabricated evidence.
- Separating source facts, deterministic findings, and advisory interpretation.
- Bounding packet size, query scope, and output size.
- Keeping Wazuh credentials server-side and access read-only.
- Making report failures auditable without storing invalid model output.

## Accomplishments

- End-to-end investigation workflow from Wazuh case to validated report.
- Evidence and knowledge reference verification.
- Bounded retry and immutable report history.
- Analyst verdicts that preserve the original report.
- Real lab validation with a Wazuh Sysmon case.
- 171 backend tests passing, 1 skipped.
- Frontend typecheck, tests, and production build passing.

## What I learned

Grounding is more than putting documents in a prompt. It requires bounded inputs, strict
output contracts, reference validation, auditability, and a clear boundary between model
interpretation and analyst authority.

## What's next

- Answer-quality and prompt-injection evaluation.
- Authentication and global rate limiting.
- Retention and backup procedures.
- Generation latency and token observability.
- Broader frontend citation and rendering regression tests.

## Built with

- Python, FastAPI, SQLAlchemy, Alembic
- PostgreSQL with pgvector
- Ollama (`nomic-embed-text`, `qwen2.5:3b`)
- React, TypeScript, Vite
- Wazuh 4.14
- IBM Bob

## Links

- Public repository: <https://github.com/no0o-plz/SENTINEL>
- Demo video: `[add video URL]`
- Team members: `[add teammate if any]`

## Submission checklist

- [ ] Public GitHub repository is pushed and accessible while logged out.
- [ ] Repository contains `LICENSE`, `README.md`, `docs/STATUS.md`, and
      `docs/BUILDING_WITH_BOB.md`.
- [ ] Repository does not contain `.env`, raw Bob transcripts, or `frontend/node_modules`.
- [ ] Demo video is at most 3 minutes and shows the validated report.
- [ ] Devpost description includes the "I wish" story and the IBM Bob section.
- [ ] Team members are added, if applicable.
