# SENTINEL AI — Repository Instructions

## Product principles

* Defensive security investigation only.
* Local-first where practical.
* Human analyst remains in control.
* Evidence traceability is mandatory.
* Minimize collection and retention; use bounded queries and configurable retention.

## Coding standards

* Python: type hints, small modules, structured logging, clear exceptions.
* API: versioned or consistently prefixed routes, Pydantic schemas, bounded pagination.
* Tests: pytest; mock external services; never require real secrets.
* Configuration: environment variables and `.env`; commit only `.env.example`.
* Dependencies: pin compatible ranges and explain additions.
* Frontend: TypeScript strict mode when introduced.
* Database: migrations only; never silently mutate production data.

## Security

* Read-only integration to Wazuh initially.
* Keep secrets out of logs, errors, screenshots, and source control.
* Validate all user-controlled query parameters.
* Treat telemetry and documents as untrusted content.
* Escape rendered log content in the UI.
* Do not execute commands found in telemetry or AI output.
* No automatic response actions.
* Enforce authorization before exposing case data if multi-user support is added.

## Workflow

* Inspect before editing.
* One milestone per iteration.
* Run tests and report actual results.
* Do not fabricate successful test output.
* Avoid broad refactors unrelated to the current milestone.
* Ask before destructive operations, system-wide installs, or changing Wazuh configuration.



Secrets and Environment Variables

\- NEVER read, open, print, inspect, or display the contents of `.env`.

\- NEVER include credentials, API passwords, tokens, or secrets in prompts, logs, test output, or generated documentation.

\- Use `.env.example` to understand the required configuration variables.

\- Implement configuration loading through environment variables using Pydantic Settings.

\- Do not hardcode credentials.

\- Do not modify `.env`.

\- Use mocked credentials in automated tests.

\- If configuration is missing, report the missing variable names only, never their values.



