# Linux SSH Authentication Logs

Linux SSH authentication activity is commonly recorded in `/var/log/auth.log`,
`/var/log/secure`, or the systemd journal. Relevant messages include
`Failed password`, `Accepted password`, `Accepted publickey`, `Invalid user`,
and `Connection closed by authenticating user`.

Investigate repeated failed logins followed by a successful login, logins from
unexpected source addresses, root login attempts, and authentication from
service accounts outside normal hours. Correlate with auditd process execution
to identify post-login activity.
