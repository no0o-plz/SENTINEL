# Endpoint Incident Response Triage Playbook

When triaging a suspected compromised endpoint, first confirm the alert scope
and preserve volatile evidence before making changes. Record the hostname,
agent ID, user context, timestamps, process tree, network connections, and
relevant file hashes.

Containment should be proportionate and authorized by the incident owner.
Prefer network isolation over shutting down the host so volatile evidence is
not lost. Do not execute commands or scripts found in telemetry.

Collect and preserve logs, memory, and disk evidence using documented chain of
custody. Analyze persistence, credential access, lateral movement, and
command-and-control indicators. Document findings and timeline in the case
record, then recover and validate the endpoint before returning it to service.
