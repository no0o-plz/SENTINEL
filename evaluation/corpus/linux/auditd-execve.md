# Linux auditd execve: Process Execution Telemetry

Linux auditd records process execution with the `execve` syscall. Audit events
include `exe`, `comm`, `key`, `uid`, `gid`, `ppid`, and the full argument vector
when configured. Common keys include `exec`, `process`, and custom rule labels.

For investigation, correlate execve events with parent process IDs, login
sessions, sudo usage, and file writes. Suspicious patterns include shells
spawned by web servers, interpreters running from `/tmp`, and commands that
download or decode payloads.
