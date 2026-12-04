# Building SENTINEL with IBM Bob

SENTINEL AI was built during the hackathon window with IBM Bob as the primary
implementation assistant. Bob worked in three sessions against this repository:

1. Repository review and gap analysis
2. Implementation planning and milestone selection
3. AI/frontend integration and backend report work

The work was human-directed and human-reviewed. Bob generated code and tests; the human
analyst set the security boundaries, reviewed the validation contract, verified test
results, and made the final integration decisions.

## Bob usage metrics

These counts are derived from Bob's local task metadata, not from published conversation
content.

| Metric | Count |
| --- | ---: |
| Bob sessions | 3 |
| Conversation messages | 617 |
| User messages | 37 |
| Assistant messages | 282 |
| Tool result messages | 295 |
| Tool calls | 295 |

Tool calls by type:

| Tool | Count |
| --- | ---: |
| `read_file` | 103 |
| `execute_command` | 102 |
| `apply_diff` | 31 |
| `update_todo_list` | 24 |
| `list_files` | 13 |
| `grep` | 6 |
| `insert_content` | 5 |
| `ask_followup_question` | 4 |
| `write_file` | 4 |
| `glob` | 2 |
| `use_skill` | 1 |

## Files Bob worked on most

These are the repository paths most frequently referenced in Bob's tool calls. Counts
include reads and edits, so they indicate where Bob spent implementation effort rather
than a line-count attribution.

| File | References |
| --- | ---: |
| `sentinel/api/routes.py` | 27 |
| `sentinel/schemas.py` | 13 |
| `tests/test_investigation_service.py` | 13 |
| `tests/test_investigation_api.py` | 6 |
| `sentinel/services/investigation.py` | 5 |
| `sentinel/clients/ollama_chat.py` | 4 |
| `sentinel/models.py` | 4 |
| `frontend/src/pages/CaseReportPage.tsx` | 4 |
| `frontend/src/api/queries.ts` | 4 |
| `frontend/src/api/types.ts` | 2 |
| `frontend/src/components/ReportView.tsx` | 2 |
| `frontend/src/components/AppShell.tsx` | 2 |
| `frontend/src/pages/OverviewPage.tsx` | 2 |
| `frontend/src/styles.css` | 2 |
| `migrations/versions/0005_report_verdict.py` | 2 |

## What Bob implemented

Bob drove these changes under human direction:

- Generation-model readiness checking through Ollama
- Health endpoint reporting for generation readiness
- Bounded retry after report validation failure
- Immutable report attempt history
- Analyst verdict and note support
- Alembic migration for report verdict fields
- Investigation service and API tests
- Frontend AI integration, report rendering, history, and verdict controls
- Documentation updates for the new report workflow

## How the work was reviewed

Bob's output was not treated as trusted by default. The human review focused on:

- Keeping Wazuh access read-only
- Preventing secrets from entering prompts, logs, or generated files
- Rejecting fabricated evidence and knowledge references
- Ensuring invalid model output is never persisted as a report
- Verifying that retry and history behavior remained bounded
- Running backend, migration, frontend, and lint checks

Final verification for the submission:

- Backend: `171 passed, 1 skipped`
- Lint: `ruff check .` passes
- Frontend: typecheck, `4 passed` tests, production build
- Database migrations: `0001` through `0005`
- Live lab validation: a real Wazuh Sysmon case produced a validated report with evidence
  and knowledge references

## Evidence and privacy

The raw Bob conversation transcripts are intentionally not published. They may contain
local lab data and operational details that do not belong in a public repository. This
document records only aggregate metadata, task themes, file paths, and verified outcomes.
