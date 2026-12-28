# Dependencies

## Application dependencies

| Dependency | Pinned version | Purpose | License |
| --- | --- | --- | --- |
| Go standard library | Go 1.26 or newer | CLI, bounded file I/O, hashing, JSON, ZIP, Windows APIs, and tests | BSD-3-Clause |
| Wails | `github.com/wailsapp/wails/v3` v3.2.0 | Native desktop window, service bindings, file dialogs, OS file-drop events, system tray, and desktop notifications | MIT |
| SQLite driver | `github.com/mattn/go-sqlite3` v1.14.55 | Private local history database; stores results, hashes, and display names, not file bytes or full paths | MIT; bundled SQLite amalgamation is public domain |
| YARA-X Go bindings | `github.com/VirusTotal/yara-x/go` v1.24.0 | Compile and scan locally bundled YARA-X rules inside the worker | BSD-3-Clause |
| YARA-X C API | upstream commit `ff2052503a06d660e71fb5acac4d4c43334c4b86` (v1.24.0) | Native engine used by the Go bindings; statically linked into the worker | BSD-3-Clause; its Cargo dependency licenses are retained in the pinned upstream lockfile and must be included in release SBOM review |
| Go protobuf | `google.golang.org/protobuf` v1.33.0 | YARA-X binding API data types | BSD-3-Clause |
| `github.com/richardlehane/mscfb` | v1.0.10 | Bounded directory-level inspection of legacy Compound File Binary Office documents without extracting streams | Apache-2.0 |
| `github.com/richardlehane/msoleps` | v1.0.3 (transitive) | OLE property-set support required by `mscfb` | Apache-2.0 |
| `github.com/coder/websocket` | v1.8.14 (indirect) | Wails updater/runtime transport dependency | ISC |
| `github.com/ebitengine/purego` | v0.11.3 (indirect) | Wails Linux pure-Go desktop build support | Apache-2.0 |
| `github.com/go-ole/go-ole` | v1.3.0 (indirect) | Wails Windows COM/WebView integration | MIT |
| `github.com/godbus/dbus/v5` | v5.2.2 (indirect) | Wails Linux desktop integration | BSD-3-Clause |
| `git.sr.ht/~jackmordaunt/go-toast/v2` | v2.0.3 (indirect) | Wails Windows native notification delivery and activation | MIT OR Unlicense |
| `golang.org/x/sys` | v0.48.0 (indirect) | Platform system calls used by Wails and the worker | BSD-3-Clause |
| `golang.org/x/term` | v0.46.0 (indirect) | Wails CLI terminal support | BSD-3-Clause |
| Wails JavaScript runtime | `@wailsio/runtime` 3.2.0 | Local UI-to-Go bindings and Wails desktop events | MIT |
| Vite | 8.4.6 | Build-time bundling of the local desktop interface; not used at runtime | MIT |
| Playwright | 1.56.1 | CI-only headless Chromium screenshots for English/Hindi home, result, history, and settings screens | Apache-2.0 |

The only bundled YARA rule at this stage is Parakh's own EICAR test-string rule. It is a harmless test signature, not a malware corpus. Parakh does not download rules or files at runtime. Rule updates are not implemented; any future update mechanism must authenticate a signed manifest before replacing rules.

Legacy `.doc`, `.xls`, and `.ppt` inspection uses `mscfb` only to parse the Compound File Binary directory and identify macro-related storages. Parakh does not execute macros or extract document streams to disk. The reader is bounded by the same 200 MB input cap and a 5,000-entry directory cap.

The Wails UI is a static local bundle. It does not load remote pages, fonts, scripts, or styles. SQLite history is capped at 500 records; if history is unavailable, checks can still run and the UI reports that saving failed.

## Build-only tools

| Tool | Purpose | License |
| --- | --- | --- |
| Rust toolchain | Build the pinned YARA-X C API for the target platform | MIT OR Apache-2.0 |
| `cargo-c` | Produce the C header, pkg-config metadata, and static library consumed by cgo | MIT OR Apache-2.0 |
| C compiler and pkg-config | Link the YARA-X C API into the worker | Toolchain-specific; not shipped by Parakh |
| Node.js and npm | Install and bundle the local Wails frontend | Node.js MIT; npm Artistic-2.0 |
| Wails CLI | Generate typed bindings and run/build the desktop app | MIT |
| NSIS 3 | Build the per-user Windows installer; Parakh uses the zlib compressor module | zlib/libpng license for NSIS core; compressor-specific terms are not used by this config |
| Microsoft WebView2 Evergreen bootstrapper/runtime | Render the Wails window on Windows; installer invokes the bootstrapper if needed | Microsoft distribution component; see Microsoft's WebView2 distribution terms |

Build tooling is not bundled as a runtime process. Linux builds use `cargo cinstall -p yara-x-capi --release --library-type staticlib`; Windows release builds must produce and link the matching Windows static library with a compatible C toolchain. `-tags static_link` is required for application builds. Vite 8 requires Node 20.19+ or 22.12+.

`go.mod`, `go.sum`, and `app/desktop/frontend/package-lock.json` pin application dependencies. The YARA-X source is pinned to the commit above, so its `Cargo.lock` controls Rust transitive versions. Before a distributable release, generate an SBOM and verify every Rust, npm, WebView2, and packaging-tool dependency's license and notices; the YARA-X engine and Wails CLI have larger build graphs than the direct application dependency list. GitHub Actions tooling is build-only and is not shipped with Parakh.
