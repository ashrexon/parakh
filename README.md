# Parakh

Parakh (परख, “to examine”) is planned as a local-first Windows file-checking assistant for people who should not have to interpret malware jargon. It explains warning signs and never labels a file safe.

This repository is at an early development stage. The current implementation is a command-line prototype; do not use it as a security product or as a substitute for endpoint protection.

## Current stage

Stages 1-4 implement the CLI, bounded nested-ZIP inspection, program and active-file triage, and isolated workers. Linux uses seccomp; Windows uses an AppContainer token with no capabilities and a resource-limited Job Object. Stage 5 adds Office/PDF active-content checks and YARA-X in the worker. The bundled rule set currently contains only a harmless EICAR test-string rule, so Parakh does not yet provide broad malware-signature coverage. The Windows worker cross-compiles but has not been runtime-tested on Windows. GUI, history, translations, and folder watching are still to come.

## Build and test

```sh
export PKG_CONFIG_PATH=/path/to/yara-x/lib/pkgconfig
go test -tags static_link ./...
go vet -tags static_link ./...
mkdir -p build
go build -tags static_link -o build/parakh-worker ./cmd/worker
go build -tags static_link -o build/parakh ./cmd/parakh
./build/parakh --json ./path/to/file
```

Builds require Go 1.26+, cgo, pkg-config, a C compiler, and the pinned YARA-X C API static library. Set `PKG_CONFIG_PATH` to the YARA-X install's pkg-config directory. Parakh reads a file locally and does not run, upload, or delete it. Windows worker isolation is implemented but not runtime-validated, and the current YARA rule set is only a test signature; inspect `STATUS.md` before using any build and do not use this prototype to check hostile files on a production workstation.

## Project notes

- [PLAN.md](PLAN.md) is the readable project plan transcribed from the supplied DOCX.
- [STATUS.md](STATUS.md) records completed work, test results, gaps, and human checks.
- [LEARN.md](LEARN.md) explains each completed stage and includes review questions.
- [DEPENDENCIES.md](DEPENDENCIES.md) records dependency purpose and license.
- [SECURITY.md](SECURITY.md) explains responsible vulnerability reporting.
- [LICENSE](LICENSE) is the Apache License 2.0; [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) carries the bundled YARA-X and protobuf notices.

