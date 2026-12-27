# Parakh

Parakh (परख, “to examine”) is planned as a local-first Windows file-checking assistant for people who should not have to interpret malware jargon. It explains warning signs and never labels a file safe.

This repository is at an early development stage. It now includes a CLI and a Wails desktop prototype with local history, file/folder selection, drag-and-drop, technical details, and text reports. Do not use it as a security product or as a substitute for endpoint protection.

## Current stage

Stages 1-5 implement the CLI, bounded nested-ZIP inspection, program and active-file triage, isolated workers, Office/PDF checks, and YARA-X integration. Stage 6 adds the Wails desktop shell and local SQLite history. Folder selection checks each regular file through the worker, up to 100 files and a two-minute batch budget; traversal stops after 2,048 entries or five seconds. Links are not followed and every omitted item is disclosed. Stage 7 adds English and Hindi locale files for the interface, results, native dialogs, and reports. The bundled YARA-X rule is only a harmless test signature, so this is not broad malware detection. Windows worker and desktop runtime behavior remain unverified on Windows. Folder watching and installer packaging remain to come.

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

The desktop frontend can be bundled with Node.js and npm:

```sh
cd app/desktop/frontend
npm ci
npm run build
cd ../../..
go test -tags desktop,purego,static_link ./...
go build -tags desktop,purego,static_link -o build/parakh-desktop ./app/desktop
```

Builds require Go 1.26+, cgo, pkg-config, a C compiler, and a matching YARA-X C API static library. Vite 8 also requires Node.js 20.19+ or 22.12+. `purego` is used here only for Wails' Linux build path; Windows builds use `-tags desktop,static_link` and require the Windows YARA-X static library and a compatible C toolchain. Parakh checks files in a separate worker and does not run, upload, or delete them. Windows worker and app behavior is not runtime-validated, the current YARA rule is only a test signature, and no installer exists. Read `STATUS.md` before using any build; do not use this prototype to check hostile files on a production workstation.

## Project notes

- [PLAN.md](PLAN.md) is the readable project plan transcribed from the supplied DOCX.
- [STATUS.md](STATUS.md) records completed work, test results, gaps, and human checks.
- [LEARN.md](LEARN.md) explains each completed stage and includes review questions.
- [DEPENDENCIES.md](DEPENDENCIES.md) records dependency purpose and license.
- [SECURITY.md](SECURITY.md) explains responsible vulnerability reporting.
- [LICENSE](LICENSE) is the Apache License 2.0; [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) carries dependency notices.
- [app/desktop](app/desktop) contains the Wails desktop shell and local frontend.

