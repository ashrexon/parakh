# Dependencies

## Application dependencies

| Dependency | Pinned version | Purpose | License |
| --- | --- | --- | --- |
| Go standard library | Go 1.26 or newer | CLI, bounded file I/O, hashing, JSON, ZIP, Windows APIs, and tests | BSD-3-Clause |
| YARA-X Go bindings | `github.com/VirusTotal/yara-x/go` v1.24.0 | Compile and scan locally bundled YARA-X rules inside the worker | BSD-3-Clause |
| YARA-X C API | upstream commit `ff2052503a06d660e71fb5acac4d4c43334c4b86` (v1.24.0) | Native engine used by the Go bindings; statically linked into the worker | BSD-3-Clause; its Cargo dependency licenses are retained in the pinned upstream lockfile and must be included in release SBOM review |
| Go protobuf | `google.golang.org/protobuf` v1.33.0 | YARA-X binding API data types | BSD-3-Clause |

The only bundled YARA rule at this stage is Parakh's own EICAR test-string rule. It is a harmless test signature, not a malware corpus. Parakh does not download rules or files at runtime. Rule updates are not implemented; any future update mechanism must authenticate a signed manifest before replacing rules.

## Build-only tools

| Tool | Purpose | License |
| --- | --- | --- |
| Rust toolchain | Build the pinned YARA-X C API for the target platform | MIT OR Apache-2.0 |
| `cargo-c` | Produce the C header, pkg-config metadata, and static library consumed by cgo | MIT OR Apache-2.0 |
| C compiler and pkg-config | Link the YARA-X C API into the worker | Toolchain-specific; not shipped by Parakh |

Build tooling is not bundled as a runtime process. Linux builds use `cargo cinstall -p yara-x-capi --release --library-type staticlib`; Windows release builds must produce and link the matching Windows static library. `-tags static_link` is required for application builds.

## Planned dependencies

| Candidate | Purpose | Status |
| --- | --- | --- |
| Wails v3 | Windows desktop shell | Not added; review the exact release and license before Stage 6 |
| SQLite driver | Local scan history and report metadata | Not added; prefer a small, auditable driver and pin its license before Stage 6 |
| Folder watcher | Watch Downloads and user-added folders | Not added; evaluate the standard library first, then add one small cross-platform dependency only if necessary |

`go.mod` and `go.sum` pin Go modules. The YARA-X source is pinned to the commit above, so its `Cargo.lock` controls Rust transitive versions. Before a distributable release, generate an SBOM and verify every Rust crate's license and notices; the YARA-X engine has a materially larger transitive build graph than the Go dependency table alone suggests.
