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
- Do not execute model-generated commands.
- No autonomous containment or disruptive response.
- Keep an audit trail of investigations and report generation.
