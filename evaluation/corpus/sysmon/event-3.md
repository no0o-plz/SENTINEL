# Sysmon Event ID 3: Network Connection

Sysmon Event ID 3 records network connections observed by the endpoint sensor.
Useful fields include Image, User, Protocol, SourceIp, SourcePort,
DestinationIp, DestinationHostname, DestinationPort, and Initiated.

Event ID 3 is valuable for identifying command-and-control traffic, lateral
movement, and unexpected outbound connections from scripting interpreters or
system processes. Correlate the connection with the ProcessGuid from Sysmon
Event ID 1.
