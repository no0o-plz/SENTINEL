# Windows Security Event ID 4624: Successful Logon

Windows Security Event ID 4624 records a successful logon. Key fields include
SubjectUserName, TargetUserName, LogonType, IpAddress, WorkstationName, and
AuthenticationPackageName.

Logon Type 2 is interactive, Type 3 is network, Type 7 is unlock, Type 8 is
network cleartext, Type 9 is runas, and Type 10 is remote interactive. Analysts
should baseline normal logon types and investigate unusual source addresses,
service accounts logging on interactively, and logons immediately followed by
privilege use or process creation.
