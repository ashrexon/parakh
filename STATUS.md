# Status

Last updated: 2026-12-28

## Done

- Product plan transcribed from the supplied DOCX to `PLAN.md`; the original DOCX is preserved locally and ignored by Git.
- Stage 1 CLI: real file signatures for selected common formats, SHA-256, filename-trick signals, conservative verdicts, and `--json`.
- Stage 2 nested ZIP traversal: no extraction to disk; per-file, per-archive entry-count, total expanded-data, and nesting-depth limits are enforced.
- A harmless PE fixture named `invoice.pdf.exe` inside a nested ZIP returns “Don't open”. A ZIP whose declared expanded size exceeds the limit returns “Couldn't check” before inflation.
- Stage 3 program and active-file triage: bounded PE header parsing, Windows Authenticode verification code, unsigned-program warnings, program/unsigned-DLL pairing in archives, and script/shortcut/disk-image verdicts.
- Stage 3 harmless fixtures prove that a disguised program and a program beside an unsigned DLL in a ZIP return “Don't open”; scripts and shortcuts inside archives also return “Don't open”. Standalone unsigned programs, scripts, shortcuts, and disk images return “Be careful”.
- Files are read only. The CLI does not execute, open through another application, upload, or delete the target.
- Stages 1-3 use no third-party dependencies.
- Local test and vet output is saved under `test-results/` after each completed stage.

## Tested

- `go test ./...` passed on Linux amd64 with Go 1.18.1; output: `test-results/stage-01-go-test.txt`.
- `go vet ./...` passed on Linux amd64 with Go 1.18.1; output: `test-results/stage-01-go-vet.txt` (the real command emitted no diagnostics).
- `go test ./...` passed after Stage 2; output: `test-results/stage-02-go-test.txt`.
- `go vet ./...` passed after Stage 2; output: `test-results/stage-02-go-vet.txt` (the real command emitted no diagnostics).
- `go test -count=1 ./...` passed after Stage 3 on Linux amd64 with Go 1.18.1; output: `test-results/stage-03-go-test.txt`.
- `go vet ./...` passed after Stage 3; output: `test-results/stage-03-go-vet.txt` (the real command emitted no diagnostics).
- `GOOS=windows GOARCH=amd64 go build ./...` passed; output: `test-results/stage-03-windows-build.txt` (the real command emitted no diagnostics).

## Not done

- Stage 4 separate restricted worker, network denial, and resource limits.
- Stage 5 Office/PDF active-content checks and YARA-X.
- Stage 6 Wails GUI, drag/drop, details, history, and reports.
- Stage 7 English/Hindi locale files.
- Stage 8 folder watcher.
- Stage 9 installer, CI, and user/developer documentation.
- Windows build, install, run, and uninstall validation.

## Known problems and limitations

- The CLI is an early build, not a complete scanner. PDF, Office, unsigned or unverified program cases, and unknown formats still return “Couldn't check” or a warning until later checks exist.
- ZIP decompression currently runs in the CLI process. It has strict limits but no worker isolation until Stage 4; do not treat this build as safe for hostile files on a production workstation.
- The Windows Authenticode implementation cross-compiles but has not been run on Windows. Signature behavior, worker isolation, and desktop behavior cannot be claimed from this environment.
- Filename and file-signature checks are triage signals, not malware detection.
- Program signature verification of a PE in an archive is not performed because members are never written to disk; a present certificate table is reported as unverified and fails closed.

## Human checks still required

- Review the exact verdict wording with non-technical English and Hindi speakers before release.
- Test false-positive rate against at least 500 ordinary office files.
- Validate worker sandbox, network denial, app install/run/uninstall, and code signing on clean Windows machines before 1.0.
- On Windows, runtime-test trusted, unsigned, invalid, and unavailable Authenticode cases, and verify no trust-provider network access.
- Review the product name and trademark availability before public release.

