# Sysmon Event ID 1: Process Creation

Sysmon Event ID 1 records process creation. Important fields include Image,
CommandLine, ParentImage, ParentCommandLine, User, ProcessGuid, ProcessId,
CurrentDirectory, Hashes, and IntegrityLevel.

Use Event ID 1 to investigate suspicious command lines, unusual parent-child
relationships, living-off-the-land binaries, and processes launched from
temporary or user-writable directories. Correlate ProcessGuid with Sysmon
network and file events to reconstruct activity.
