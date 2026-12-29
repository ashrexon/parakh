# Parakh Developer Guide

## Requirements

- Go 1.26 or newer, using the version declared in `go.mod` for reproducible builds.
- Node.js 22 and npm for the Wails frontend.
- Rust and `cargo-c` to build the pinned YARA-X C API.
- A C compiler and `pkg-config` for cgo.
- Wails v3.2.0 CLI for the desktop app.
- Linux desktop builds: GTK 4 and WebKitGTK 6 development libraries.
- Windows builds: MSYS2 UCRT64 GCC/pkgconf and the `x86_64-pc-windows-gnu` Rust target.

## Linux Build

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

The desktop task builds `app/desktop/bin/parakh` and the matching `parakh-worker` sidecar. Keep both together. The worker is the only process that reads checked file contents.

## Windows Build and Installer

Use an x64 Windows host. Install MSYS2 UCRT64 GCC and pkgconf, a Rust toolchain with the GNU Windows target, and `cargo-c`. Then run:

```powershell
./scripts/build-yara-x.ps1
$pc = Get-ChildItem .build/yara-x-windows -Filter yara_x_capi.pc -Recurse | Select-Object -First 1
$env:PKG_CONFIG_PATH = $pc.DirectoryName
$env:CC = "x86_64-w64-mingw32-gcc"
$env:CGO_ENABLED = "1"
go test -count=1 -tags desktop,purego,static_link ./...
go vet -tags desktop,purego,static_link ./...
Push-Location app/desktop
wails3 build -tags desktop,purego,static_link
Pop-Location
choco install nsis --yes
./scripts/package-windows.ps1
```

The NSIS package is a per-user x64 installer. It installs the app and worker sidecar under the user's Programs directory and invokes Microsoft's WebView2 Evergreen bootstrapper. The bootstrapper may need internet access if the runtime is not already present. Start-at-sign-in is unchecked unless the user opts in; silent installs can explicitly opt in with `/PARAKHSTARTUP=1`. The installer is not code-signed yet.

## Safety Boundaries

- Keep all parsing and content reads inside `cmd/worker`/`internal/scan`; the desktop process should pass handles or paths only.
- Never execute, preview through another application, upload, or delete a checked file.
- Any malformed content, unsupported feature, timeout, worker crash, or limit must remain `Couldn’t check`, never a clean result.
- Keep filename and archive content in text-only UI sinks. Treat every string from a file as untrusted.
- Use harmless fixtures for tests. Do not download or add real malware samples.
- Fuzz each new file reader for at least ten minutes and save the actual log in `test-results/`.
- Update `DEPENDENCIES.md`, `THIRD_PARTY_NOTICES.md`, `STATUS.md`, and `LEARN.md` when changing product behavior or dependencies.

## CI

`.github/workflows/ci.yml` tests and builds on Ubuntu and Windows. The Windows job checks signatures, parser/worker limits, and the harmless synthetic Office corpus; then it builds the NSIS installer, installs and starts the app on a fresh hosted runner, verifies a watched-folder drop through the installed app, tests both default-off and opted-in startup, and uninstalls both installs. Workflow definitions are not evidence of a pass until Actions has run and its logs have been reviewed. Artifacts are accessible to repository readers and expire according to the retention period in the workflow.
