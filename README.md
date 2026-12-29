# Parakh

**Local file-risk triage with a clear next step.** Parakh checks suspicious files on the computer where they arrive and explains what it found in English or Hindi. It never runs, previews, uploads, or deletes a checked file.

Parakh is an early-access source preview for limited, supervised trials alongside existing endpoint protection. It is not an antivirus, and a result with no warning signs is not proof that a file is benign.

## What It Checks

- File content and names, including programs disguised as documents.
- ZIP archives and nested ZIPs in memory, with size, depth, entry, and time limits.
- Windows program signatures, plus scripts, shortcuts, and disk images. A program beside an unsigned DLL in a received ZIP is flagged as a risky pair.
- Office active-content indicators and bounded metadata in legacy `.doc`, `.xls`, and `.ppt` files.
- PDF actions and scripts, while treating scanned-image streams as image data.
- New files in Downloads and folders the user adds, with optional tray startup and pause controls on Windows.

File parsing runs in a separate restricted worker. A crash, timeout, unsupported format, or limit produces **Couldn’t check**, not a clean result. Results and history stay local.

## Important Limits

- Broad known-malware detection is **not included yet**. The bundled YARA-X rule is only a harmless EICAR test signature.
- RAR, 7z, email files, and macro-code analysis are not supported.
- Parakh complements endpoint protection; it does not replace it or provide an incident-response verdict.
- The Windows installer is unsigned and may download Microsoft WebView2 if it is not already installed.

## Windows Trial Build

The latest passing build is available from the [Parakh CI workflow](https://github.com/ashrexon/parakh/actions/workflows/ci.yml). Open a successful run and download `parakh-windows-validation-installer`. The installer is a per-user x64 build. Its start-at-sign-in choice is off unless you opt in; Settings can change it later. CI artifacts expire, so this is not a permanent release download.

Use the build only in a limited, supervised trial. Review the [user guide](docs/USER_GUIDE.md) and [known limitations](STATUS.md) first. The [Windows 11 checklist](docs/WINDOWS-VM-TEST.md) covers native tray and notification behavior.

## Build and Test

See the [developer guide](docs/DEVELOPER_GUIDE.md) for platform prerequisites. On Linux, with Go 1.26+, Node.js 22, Rust, `cargo-c`, a C compiler, `pkg-config`, GTK 4, and WebKitGTK 6 installed:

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

The build writes `app/desktop/bin/parakh` and `app/desktop/bin/parakh-worker`. Keep the worker sidecar next to the desktop app.

## Project Docs

- [User guide](docs/USER_GUIDE.md) and [developer guide](docs/DEVELOPER_GUIDE.md)
- [Product plan](PLAN.md), [status and limitations](STATUS.md), and [release checklist](docs/RELEASE_CHECKLIST.md)
- [Security policy](SECURITY.md), [dependencies](DEPENDENCIES.md), and [third-party notices](THIRD_PARTY_NOTICES.md)
- [Project goals](GOAL.md) and [learning notes](LEARN.md)

## License

Parakh is licensed under the [Apache License 2.0](LICENSE).
