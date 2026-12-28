# Parakh

Parakh (परख, “to examine”) is a local-first file-triage app for people who should not have to interpret malware jargon. It explains warning signs and never labels a file safe.

This remains an early prototype, not a security product. Its bundled YARA-X rule is only a harmless EICAR test signature, so it does not provide broad malware detection. Do not use this build to check hostile files on a production workstation or as a substitute for endpoint protection.

## Current Build

The CLI, bounded archive and active-content checks, isolated worker, Wails desktop UI, local history, text reports, English/Hindi locales, and local folder watcher are implemented. Legacy `.doc`, `.xls`, and `.ppt` files receive bounded macro-storage checks; image-only PDF streams are accepted as image data, while password-protected PDFs receive a distinct incomplete-check result. Manual folder checks inspect up to 100 files and two minutes; traversal stops after 2,048 entries or five seconds. The watcher monitors direct children of Downloads and added folders while Parakh is open, waits for stable metadata, and checks up to 16,384 directory entries per pass. The Wails task builds the app and matching worker sidecar together.

Stage 9 adds a per-user Windows installer definition, a packaging script, CI workflows, and product/developer/release guides. The Windows workflow is intended to test worker isolation and limits, signatures, the app build, and install/launch/uninstall on a hosted Windows runner; its passing log must be checked for the exact final commit. The installer is unsigned. See [the Windows 11 VM checklist](docs/WINDOWS-VM-TEST.md) for the remaining human desktop pass.

## Build and Test

See [the developer guide](docs/DEVELOPER_GUIDE.md) for platform prerequisites. On Linux, with Go 1.26+, Node.js 22, Rust, `cargo-c`, a C compiler, `pkg-config`, GTK 4, and WebKitGTK 6 installed:

```sh
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0
cargo install cargo-c --locked
./scripts/build-yara-x.sh
YARA_PC="$(find .build/yara-x -type f -name yara_x_capi.pc -print -quit)"
test -n "$YARA_PC"
export PKG_CONFIG_PATH="$(cd "$(dirname "$YARA_PC")" && pwd)"
export CGO_ENABLED=1
go test -count=1 -tags desktop,purego,static_link ./...
go vet -tags desktop,purego,static_link ./...
(cd app/desktop && wails3 build -tags desktop,purego,static_link)
```

The build writes `app/desktop/bin/parakh` and `app/desktop/bin/parakh-worker`. Keep the sidecar next to the desktop executable. Windows requires the matching Windows YARA-X C API and a compatible C toolchain; see the developer guide.

## Safety Notes

- A result of `Couldn’t check` means the item is unchecked. Do not treat a timeout, crash, limit, unsupported feature, or skipped file as clean.
- `No warning signs found` only describes the checks available in this prototype. Unknown threats can still be missed.
- Parakh does not execute, preview, upload, or delete checked files.
- Never add real malware to this repository. Use harmless fixtures.
- Read [STATUS.md](STATUS.md) for verified work, known limitations, and required human checks.

## Project Notes

- [PLAN.md](PLAN.md): project plan.
- [STATUS.md](STATUS.md): completed work, actual test logs, blockers, and human checks.
- [LEARN.md](LEARN.md): simple explanations and five review questions for each stage.
- [User guide](docs/USER_GUIDE.md), [developer guide](docs/DEVELOPER_GUIDE.md), and [release checklist](docs/RELEASE_CHECKLIST.md).
- [DEPENDENCIES.md](DEPENDENCIES.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): dependency reasons and license notes.
- [SECURITY.md](SECURITY.md): responsible vulnerability reporting.
- [LICENSE](LICENSE): Apache License 2.0.
