# Status

Last updated: 2026-12-27

## Done

- Product plan transcribed from the supplied DOCX to `PLAN.md`; the original DOCX is preserved locally and ignored by Git.
- Stage 1 CLI: real file signatures for selected common formats, SHA-256, filename-trick signals, conservative verdicts, and `--json`.
- Files are read only. The CLI does not execute, open through another application, upload, or delete the target.
- Stage 1 uses no third-party dependencies.
- Local test and vet output is saved under `test-results/` after each completed stage.

## Tested

- `go test ./...` passed on Linux amd64 with Go 1.18.1; output: `test-results/stage-01-go-test.txt`.
- `go vet ./...` passed on Linux amd64 with Go 1.18.1; output: `test-results/stage-01-go-vet.txt` (the real command emitted no diagnostics).

## Not done

- Stage 2 nested ZIP inspection and archive resource limits (next; not started until Stage 1 tests passed).
- Stage 3 signature verification, companion DLL checks, script/shortcut/disk-image checks.
- Stage 4 separate restricted worker, network denial, and resource limits.
- Stage 5 Office/PDF active-content checks and YARA-X.
- Stage 6 Wails GUI, drag/drop, details, history, and reports.
- Stage 7 English/Hindi locale files.
- Stage 8 folder watcher.
- Stage 9 installer, CI, and user/developer documentation.
- Windows build, install, run, and uninstall validation.

## Known problems and limitations

- Stage 1 is an early CLI, not a complete scanner. ZIP, PDF, Office, executable, script, shortcut, disk-image, and unknown formats return “Couldn’t check” when their required later-stage checks are not available.
- The CLI is running in a Linux workspace with Go 1.18. Windows worker isolation and desktop behavior cannot be claimed from this environment.
- Filename and file-signature checks are triage signals, not malware detection.

## Human checks still required

- Review the exact verdict wording with non-technical English and Hindi speakers before release.
- Test false-positive rate against at least 500 ordinary office files.
- Validate worker sandbox, network denial, app install/run/uninstall, and code signing on clean Windows machines before 1.0.
- Review the product name and trademark availability before public release.

