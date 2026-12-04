# Security Requirements

- Start with read-only access to Wazuh API and Indexer.
- Store secrets in environment variables or a secrets manager; `.env` must be ignored by Git.
- Never paste credentials into OpenCode prompts, chat messages, logs, or committed files.
- Keep Indexer credentials on the backend only.
- Restrict ports 55000 and 9200 to trusted lab hosts.
- Verify TLS certificates; support a CA bundle path.
- Apply bounded queries, timeouts, pagination, and retention.
- Treat endpoint logs, command lines, filenames, and retrieved documents as untrusted.
- Validate model output and every evidence reference.
- Treat telemetry and knowledge as untrusted prompt content; delimit packets and instruct
  the model not to follow embedded instructions.
- Reject fabricated event, finding, or knowledge identifiers anywhere in model output.
- Bound packet size, event count, knowledge count, output size, and request timeouts.
- Do not execute model-generated commands.
- No autonomous containment or disruptive response.
- Keep an audit trail of investigations and report generation, including rejected/failed attempts.
- Do not persist raw prompts or invalid model output; store only validated report JSON and safe
  failure summaries.
- Render telemetry, knowledge, and model output as text; do not inject it as HTML.
- Do not expose Wazuh or Indexer credentials to the browser.
- Restrict external knowledge links to HTTP and HTTPS URLs.
- Clearly label AI-generated summaries, interpretations, hypotheses, and recommendations as
  advisory.
