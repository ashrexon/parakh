# Parakh

Parakh (परख, “to examine”) is planned as a local-first Windows file-checking assistant for people who should not have to interpret malware jargon. It explains warning signs and never labels a file safe.

This repository is at an early development stage. The current implementation is only the first CLI stage; do not use it as a security product or as a substitute for endpoint protection.

## Current stage

Stage 1 implements file signature identification, SHA-256, filename-trick checks, conservative verdict rules, and JSON output. ZIP contents, signatures, Office/PDF active content, isolation, GUI, translations, and watching are not implemented yet. Files that need those checks return “Couldn’t check” rather than a clean result.

## Build and test

```sh
go test ./...
go vet ./...
go run ./cmd/parakh --json ./path/to/file
```

Parakh reads a file locally and does not run, upload, or delete it. Stage 1 does not yet provide a sandbox; inspect `STATUS.md` before using any build.

## Project notes

- [PLAN.md](PLAN.md) is the readable project plan transcribed from the supplied DOCX.
- [STATUS.md](STATUS.md) records completed work, test results, gaps, and human checks.
- [LEARN.md](LEARN.md) explains each completed stage and includes review questions.
- [DEPENDENCIES.md](DEPENDENCIES.md) records dependency purpose and license.
- [SECURITY.md](SECURITY.md) explains responsible vulnerability reporting.

