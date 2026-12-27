# Status

Last updated: 2026-12-28

## Done

- Product plan transcribed from the supplied DOCX to `PLAN.md`; the original DOCX is preserved locally and ignored by Git.
- Stage 1 CLI: real file signatures for selected common formats, SHA-256, filename-trick signals, conservative verdicts, and `--json`.
- Stage 2 nested ZIP traversal: no extraction to disk; per-file, per-archive entry-count, total expanded-data, and nesting-depth limits are enforced.
- A harmless PE fixture named `invoice.pdf.exe` inside a nested ZIP returns “Don't open”. A ZIP whose declared expanded size exceeds the limit returns “Couldn't check” before inflation.
- Stage 3 program and active-file triage: bounded PE header parsing, Windows Authenticode verification code, unsigned-program warnings, program/unsigned-DLL pairing in archives, and script/shortcut/disk-image verdicts.
- Stage 3 harmless fixtures prove that a disguised program and a program beside an unsigned DLL in a ZIP return “Don't open”; scripts and shortcuts inside archives also return “Don't open”. Standalone unsigned programs, scripts, shortcuts, and disk images return “Be careful”.
- Stage 4 Linux worker path: the parent passes a read-only file handle and does not read file contents; the worker drops to UID 65534 when started as root, applies memory/CPU/file-descriptor limits, denies network and further file-open/exec syscalls with seccomp, and is stopped after the 60-second wall-clock limit.
- Stage 4 Linux tests prove nested-ZIP inspection happens in the worker, socket creation is denied, and a timed-out worker returns “Couldn't check”.
- Stage 4 Windows worker implementation now opens a non-reparse read-only handle, starts the worker with a per-user AppContainer token with zero capabilities, applies a Job Object CPU/memory limit before releasing the worker request, and fails closed on setup errors. The network-denial test now exercises the child after containment is attached on both platforms.
- Current file readers each completed a 10-minute harmless-input fuzz run without a crash: file-type detection, PE headers, bounded ZIP traversal, and the top-level read/hash path. Logs are saved under `test-results/fuzz-*-10m.txt`.
- Files are read only. The CLI does not execute, open through another application, upload, or delete the target.
- Stages 1-4 use no third-party dependencies.
- Local test and vet output is saved under `test-results/` after each completed stage.

## Tested

- `go test ./...` passed on Linux amd64 with Go 1.18.1; output: `test-results/stage-01-go-test.txt`.
- `go vet ./...` passed on Linux amd64 with Go 1.18.1; output: `test-results/stage-01-go-vet.txt` (the real command emitted no diagnostics).
- `go test ./...` passed after Stage 2; output: `test-results/stage-02-go-test.txt`.
- `go vet ./...` passed after Stage 2; output: `test-results/stage-02-go-vet.txt` (the real command emitted no diagnostics).
- `go test -count=1 ./...` passed after Stage 3 on Linux amd64 with Go 1.18.1; output: `test-results/stage-03-go-test.txt`.
- `go vet ./...` passed after Stage 3; output: `test-results/stage-03-go-vet.txt` (the real command emitted no diagnostics).
- `GOOS=windows GOARCH=amd64 go build ./...` passed; output: `test-results/stage-03-windows-build.txt` (the real command emitted no diagnostics).
- `go test -count=1 ./...` passed on Linux after Stage 4 worker work; output: `test-results/stage-04-go-test.txt`.
- `go vet ./...` passed after Stage 4 worker work; output: `test-results/stage-04-go-vet.txt` (the real command emitted no diagnostics).
- `GOOS=windows GOARCH=amd64 go build ./...` passed after Stage 4 worker work; output: `test-results/stage-04-windows-build.txt` (the real command emitted no diagnostics).
- Current Stage 4 changes passed `go test -count=1 ./...`, `go vet ./...`, and a Windows amd64 cross-build; outputs: `test-results/stage-04-final-go-test.txt`, `test-results/stage-04-final-go-vet.txt`, and `test-results/stage-04-final-windows-build.txt`.
- Windows `go test -c` builds passed for the CLI and worker test packages; outputs: `test-results/stage-04-windows-cmd-test-build.txt` and `test-results/stage-04-windows-worker-test-build.txt`. These are compile checks only, not Windows runtime tests.
- Final `go test -count=1 ./...` and `go vet ./...` passed; outputs: `test-results/final-go-test.txt` and `test-results/final-go-vet.txt`.
- Final Windows amd64 package and test cross-builds passed; outputs: `test-results/final-windows-build.txt`, `test-results/final-windows-cli-test-build.txt`, and `test-results/final-windows-worker-test-build.txt`. No Windows test binary was run.
- 10-minute fuzz passes: `test-results/fuzz-filetype-10m.txt`, `test-results/fuzz-pecheck-10m.txt`, `test-results/fuzz-archivecheck-10m.txt`, and `test-results/fuzz-scan-10m.txt`.

## Not done

- Windows worker sandbox code is implemented and cross-compiles, but it is not runtime-validated on Windows. Stage 4 remains unverified for Windows until AppContainer, handle inheritance, network denial, CPU/memory limits, timeout and crash behavior are exercised on a real Windows machine.
- Stage 5 is not started: Office/PDF active-content checks and YARA-X still need implementation inside the worker boundary.
- Stage 6 is blocked on Stage 5 and the Windows worker: the Wails GUI, drag/drop, details, history, and reports are not started.
- Stage 7 is blocked on Stage 6: English/Hindi locale files are not started.
- Stage 8 is blocked on the desktop foundation: folder watching is not started.
- Stage 9 is blocked on the preceding product stages: installer, CI, and release-ready user/developer docs are not started.
- Windows build, install, run, and uninstall validation.

## Known problems and limitations

- The CLI is an early build, not a complete scanner. PDF, Office, unsigned or unverified program cases, and unknown formats still return “Couldn't check” or a warning until later checks exist.
- On Linux, ZIP decompression runs inside the worker. The Windows AppContainer worker is implemented but not runtime-tested; do not treat the Windows build as ready for hostile files on a production workstation.
- The Windows Authenticode and AppContainer worker implementations cross-compile but have not been run on Windows. Cross-compilation cannot establish that AppContainer startup, inherited handles, network denial, Job Object limits, or Authenticode behave correctly at runtime.
- `GOAL.md` is not present in the repository or searched workspace. This work follows `PLAN.md` and the “DONE ONLY WHEN” criteria pasted in the conversation; requirements unique to the missing file cannot be verified.

## Done-only-when gate

- Go tests and `go vet`: pass on Linux; latest outputs are saved in `test-results/final-go-test.txt` and `test-results/final-go-vet.txt`.
- Current file readers: each completed a 10-minute fuzz run with no crash; see the four `test-results/fuzz-*-10m.txt` logs.
- Nested `invoice.pdf.exe`: a harmless fixture returns “Don't open”.
- Harmless program beside an unsigned DLL in a ZIP: returns “Don't open” in the scan tests.
- ZIP bomb and killed worker: the worker integration test returns “Couldn't check” for a ZIP bomb; the supervisor test returns “Couldn't check” after killing a timed-out worker.
- Worker network denial: proven by a Linux seccomp test. The equivalent Windows AppContainer test is implemented and cross-compiles, but has not run on Windows.
- Clean Windows app install/run/uninstall: not met; no desktop app or installer exists yet, and no Windows runtime is available here.
- Filename and file-signature checks are triage signals, not malware detection.
- Program signature verification of a PE in an archive is not performed because members are never written to disk; a present certificate table is reported as unverified and fails closed.

## Human checks still required

- Review the exact verdict wording with non-technical English and Hindi speakers before release.
- Test false-positive rate against at least 500 ordinary office files.
- Validate worker sandbox, network denial, app install/run/uninstall, and code signing on clean Windows machines before 1.0.
- On Windows, runtime-test trusted, unsigned, invalid, and unavailable Authenticode cases, and verify no trust-provider network access.
- Runtime-test Windows worker file-handle transfer, AppContainer/no-network enforcement, memory/CPU limits, timeout handling, and crash handling on a clean Windows VM before release.
- Review YARA rule-set licenses and verify signed rule updates before including or enabling rules.
- Confirm employment/IP ownership permits publishing the project and ask the CA firm whether it can pilot-test.
- Review the product name and trademark availability before public release.

