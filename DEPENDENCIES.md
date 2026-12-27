# Dependencies

## Current dependencies

Parakh currently uses only the Go standard library. This keeps the first CLI stage small, auditable, and offline.

| Dependency | Purpose | License | Status |
| --- | --- | --- | --- |
| Go standard library | CLI flags, bounded file I/O, hashing, JSON, ZIP parsing, PE parsing, Windows system-call bindings, and tests | BSD-3-Clause | Go 1.18 toolchain available in this workspace; no third-party code added through stage 3 |

## Planned dependencies

No planned dependency is included until its stage is implemented and tested.

| Candidate | Planned purpose | License review |
| --- | --- | --- |
| YARA-X Go bindings | Local signature matching in stage 5 | Required before adoption; pin version and review transitive licenses |
| Wails | Windows desktop shell in stage 6 | Required before adoption; pin version and review transitive licenses |

