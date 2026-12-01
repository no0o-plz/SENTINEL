# Windows Security Event ID 4688: A New Process Has Been Created

Windows Security Event ID 4688 records new process creation when process
creation auditing is enabled. Fields include NewProcessName, ProcessId,
ParentProcessName, CreatorProcessId, SubjectUserName, and CommandLine when
command-line auditing is configured.

Use 4688 to detect suspicious execution, but account for gaps when command-line
auditing is disabled. Sysmon Event ID 1 usually provides richer process and
parent-process context.
