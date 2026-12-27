# Parakh

Parakh (परख, “to examine”) is planned as a local-first Windows file-checking assistant for people who should not have to interpret malware jargon. It explains warning signs and never labels a file safe.

This repository is at an early development stage. The current implementation is a command-line prototype; do not use it as a security product or as a substitute for endpoint protection.

## Current stage

Stages 1-3 implement file signature identification, SHA-256, filename-trick checks, conservative verdict rules, JSON output, bounded nested-ZIP inspection without extracting files, PE signature handling, archive program/unsigned-DLL pairing, and initial script/shortcut/disk-image handling. Stage 4 has a Linux seccomp worker and a Windows AppContainer/Job Object worker; both take a read-only file handle and fail closed on setup errors or timeouts. The Windows implementation cross-compiles but has not yet been runtime-tested on Windows. Office/PDF active-content checks, YARA-X, GUI, translations, and watching are still to come.

## Build and test

```sh
go test ./...
go vet ./...
mkdir -p build
go build -o build/parakh-worker ./cmd/worker
go build -o build/parakh ./cmd/parakh
./build/parakh --json ./path/to/file
```

Parakh reads a file locally and does not run, upload, or delete it. Windows worker isolation is implemented but not runtime-validated; inspect `STATUS.md` before using any build, and do not use this prototype to check hostile files on a production workstation.

## Project notes

- [PLAN.md](PLAN.md) is the readable project plan transcribed from the supplied DOCX.
- [STATUS.md](STATUS.md) records completed work, test results, gaps, and human checks.
- [LEARN.md](LEARN.md) explains each completed stage and includes review questions.
- [DEPENDENCIES.md](DEPENDENCIES.md) records dependency purpose and license.
- [SECURITY.md](SECURITY.md) explains responsible vulnerability reporting.

