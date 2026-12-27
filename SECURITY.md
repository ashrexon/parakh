# Security Policy

Parakh is not yet a production security tool. Do not use an early build as a malware verdict or on a system where a real incident is underway.

## Reporting a vulnerability

Please do not post exploitable details in a public issue. Email `hello@ashrexon.com` with the affected version, impact, reproduction steps, and any relevant logs. Do not attach live malware samples. Use a harmless reproducer where possible.

## Safe handling

Parakh must never execute, open through another application, upload, or delete a checked file. A parser crash, timeout, resource limit, or skipped check must never produce a clean result. Until isolation is complete and tested, treat file parsing as untrusted input processing without a security boundary.

