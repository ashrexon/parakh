# Security Policy

Parakh is an early-access file-triage app, not an antivirus or incident-response service. Use it only as an additional source of context alongside endpoint protection. A result with no warning signs does not establish that a file is benign. Do not use Parakh as the response tool for an active incident.

## Reporting a vulnerability

Please do not post exploitable details in a public issue. Email `hello@ashrexon.com` with the affected version, impact, reproduction steps, and any relevant logs. Do not attach live malware samples. Use a harmless reproducer where possible.

## Safe handling

Parakh must never execute, open through another application, upload, or delete a checked file. A parser crash, timeout, resource limit, or skipped check must never produce a clean result. File parsing is untrusted-input processing; the worker boundary reduces exposure but does not make malformed files harmless or eliminate implementation risk.

