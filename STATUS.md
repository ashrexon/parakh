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
- Stage 5 adds bounded OOXML package checks for VBA projects, embedded/ActiveX content, hidden parts, external relationships, and automatic-action markers; PDF action-name checks include hex-escaped names and bounded Flate streams. Unsupported PDF filters, malformed structures, YARA errors, and inspection-limit failures return “Couldn't check”.
- Stage 5 integrates the official YARA-X Go bindings and statically linked C API. The current locally bundled rule set intentionally includes only the harmless EICAR test-string rule; it is not a production malware-signature corpus and does not provide broad malware detection.
- Stage 5 scans the root file and each decompressed ZIP member through a bounded visitor without extracting members to disk. The EICAR rule is tested on a plain harmless fixture and a compressed ZIP member.
- Stage 6 desktop workflow: Wails v3 window, native file/folder pickers, file-drop events, per-file folder scans with traversal/time caps, local bounded SQLite history, deletion, and text report export. All file contents still go through the worker; the UI does not read or launch targets.
- Stage 6 frontend and Wails desktop bundle builds passed on Linux. This proves compilation only, not visual interaction or Windows runtime behavior.
- Stage 7 English/Hindi locale files drive the desktop UI, verdict summaries, reason explanations, file-type/signature labels, folder notices, native dialog prompts, and text reports. The chosen language is stored locally; no translation service is used.
- Stage 8 watches the default `~/Downloads` folder when present plus user-added folders. It uses metadata-only polling, skips links and common partial-download suffixes, waits for three matching observations, checks through the existing worker, and emits localized watcher results. Existing items are baselined at startup; only direct children are monitored. Both watcher polling and manual folder selection now use bounded `ReadDir(n)` calls instead of reading an entire directory before applying the entry cap.
- Stage 9 adds an x64 per-user NSIS installer definition, a Windows packaging script that includes the Wails-generated WebView2 bootstrapper, Linux/Windows GitHub Actions jobs, and user/developer/release-checklist docs. The installer preserves user data on uninstall. It is unsigned and has not run on Windows here.
- File-type detection, PE headers, bounded ZIP traversal, Office package inspection, PDF inspection, and the top-level scan path each completed a 10-minute harmless-input fuzz run without a crash. Logs are saved under `test-results/fuzz-*-10m.txt`.
- Files are read only. The CLI does not execute, open through another application, upload, or delete the target.
- Stages 1-4 use no third-party Go dependencies. Stage 5 adds pinned YARA-X Go/C API and protobuf dependencies; licenses and build notes are in `DEPENDENCIES.md` and `THIRD_PARTY_NOTICES.md`.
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
- Stage 5 passed Go 1.27.5 `go test -tags static_link -count=1 ./...` and `go vet -tags static_link ./...` on Linux with the YARA-X C API built from the pinned upstream commit; outputs are saved as `test-results/stage-05-go-test.txt` and `test-results/stage-05-go-vet.txt`.
- Stage 6 passed `go test -count=1 -tags desktop,purego,static_link ./...`, `go vet -tags desktop,purego,static_link ./...`, the frontend production build, a direct desktop Go build, and `wails3 build -tags desktop,purego,static_link` on Linux. Outputs: `test-results/stage-06-go-test.txt`, `test-results/stage-06-go-vet.txt`, `test-results/stage-06-frontend-build.txt`, `test-results/stage-06-desktop-build.txt`, and `test-results/stage-06-wails-build.txt`.
- Stage 7 passed `go test -count=1 -tags desktop,purego,static_link ./...`, `go vet -tags desktop,purego,static_link ./...`, the frontend production build, and the Wails desktop build on Linux. Outputs: `test-results/stage-07-go-test.txt`, `test-results/stage-07-go-vet.txt`, `test-results/stage-07-frontend-build.txt`, and `test-results/stage-07-wails-build.txt`.
- Stage 8 passed the complete tagged Go test suite, `go vet`, frontend build, and Wails desktop build on Linux. Outputs: `test-results/stage-08-go-test.txt`, `test-results/stage-08-go-vet.txt`, `test-results/stage-08-frontend-build.txt`, and `test-results/stage-08-wails-build.txt`.
- Stage 9 passed the tagged Go test suite, `go vet`, frontend build, and Wails app-plus-worker build on Linux. Outputs: `test-results/stage-09-linux-go-test.txt`, `test-results/stage-09-linux-go-vet.txt`, `test-results/stage-09-frontend-build.txt`, and `test-results/stage-09-linux-wails-build.txt`.
- Stage 9 Windows configuration and docs are present, but there is no Windows execution log. The CI workflow is the planned Windows build/install/launch/uninstall check; it must pass on the exact release commit before those items can be marked complete.
- Windows `go test -c` builds passed for the CLI and worker test packages; outputs: `test-results/stage-04-windows-cmd-test-build.txt` and `test-results/stage-04-windows-worker-test-build.txt`. These are compile checks only, not Windows runtime tests.
- Final `go test -count=1 ./...` and `go vet ./...` passed; outputs: `test-results/final-go-test.txt` and `test-results/final-go-vet.txt`.
- Final Windows amd64 package and test cross-builds passed; outputs: `test-results/final-windows-build.txt`, `test-results/final-windows-cli-test-build.txt`, and `test-results/final-windows-worker-test-build.txt`. No Windows test binary was run.
- 10-minute fuzz passes: `test-results/fuzz-filetype-10m.txt`, `test-results/fuzz-pecheck-10m.txt`, `test-results/fuzz-archivecheck-10m.txt`, `test-results/fuzz-officecheck-10m.txt`, `test-results/fuzz-pdfcheck-10m.txt`, and `test-results/fuzz-scan-10m.txt`.

## Not done

- Windows worker sandbox code is implemented and cross-compiles, but it is not runtime-validated on Windows. Stage 4 remains unverified for Windows until AppContainer, handle inheritance, network denial, CPU/memory limits, timeout and crash behavior are exercised on a real Windows machine.
- Stage 5 implementation is partial: the engine and active-content checks are integrated, but the bundled YARA-X rules only detect the harmless EICAR test string. A reviewed, appropriately licensed, signed-update-capable production rule corpus is not included.
- Stage 5 remains incomplete for release: a reviewed, licensed production YARA rule corpus and authenticated signed-rule update mechanism are not included. The EICAR-only engine path is test coverage, not broad detection. Desktop work can proceed, but must expose this limit clearly and cannot be called a complete scanner.
- Stage 6 implementation and Linux builds are complete. Windows runtime behavior, native file-drop interaction, and clean-machine install/run/uninstall remain unverified because this environment has no Windows runtime; installer work is Stage 9.
- Stage 7 implementation and builds are complete. Native-speaker review of the Hindi wording remains a release check.
- Stage 8 implementation and Linux tests/builds are complete. Runtime notifications, startup and folder permissions still need a real desktop pass, especially on Windows.
- The Wails task now emits the worker executable beside the desktop executable; `test-results/stage-08-wails-build.txt` shows both build commands. The earlier Stage 6 Wails log records main-app compilation only and was not a complete runtime bundle.
- Stage 9 implementation is present, but release verification is blocked until the Windows Actions job runs successfully and the installer is exercised on a clean supported Windows VM. Broad YARA coverage and signed rule updates are also absent.
- Windows build, install, run, and uninstall validation.

## Known problems and limitations

- The CLI is an early build, not a complete scanner. YARA-X currently has only an EICAR test rule, so it must not be represented as broad malware detection. Legacy OLE Office documents and PDFs using unsupported/encrypted filters return “Couldn't check”.
- On Linux, ZIP decompression runs inside the worker. The Windows AppContainer worker is implemented but not runtime-tested; do not treat the Windows build as ready for hostile files on a production workstation.
- The watcher runs only while Parakh is open and scans direct files in each watched folder, not nested subfolders. Existing files are baselined at startup. A folder with more than 2,048 entries reports a limit; entries after that boundary are not checked by that polling pass.
- The Windows installer is unsigned, depends on the WebView2 Evergreen bootstrapper when the runtime is missing, and has not been compiled or run on Windows in this environment.
- The Windows Authenticode and AppContainer worker implementations cross-compile but have not been run on Windows. Cross-compilation cannot establish that AppContainer startup, inherited handles, network denial, Job Object limits, or Authenticode behave correctly at runtime.
- `GOAL.md` is not present in the repository or searched workspace. This work follows `PLAN.md` and the “DONE ONLY WHEN” criteria pasted in the conversation; requirements unique to the missing file cannot be verified.

## Done-only-when gate

- Go tests and `go vet`: pass on Linux; latest outputs are saved in `test-results/stage-09-linux-go-test.txt` and `test-results/stage-09-linux-go-vet.txt`.
- Current file readers: each completed a 10-minute fuzz run with no crash; see all six `test-results/fuzz-*-10m.txt` logs.
- Nested `invoice.pdf.exe`: a harmless fixture returns “Don't open”.
- Harmless program beside an unsigned DLL in a ZIP: returns “Don't open” in the scan tests.
- ZIP bomb and killed worker: the worker integration test returns “Couldn't check” for a ZIP bomb; the supervisor test returns “Couldn't check” after killing a timed-out worker.
- Worker network denial: proven by a Linux seccomp test. The equivalent Windows AppContainer test is implemented and cross-compiles, but has not run on Windows.
- YARA-X: the EICAR test rule is exercised on plain and compressed fixtures. No real malware samples or third-party malware rule sets are included.
- Clean Windows app install/run/uninstall: not met here. An installer script and Windows CI smoke test now exist, but neither has run in this environment. A successful hosted Windows workflow and a clean supported Windows VM review are still required.
- Filename and file-signature checks are triage signals, not malware detection.
- Program signature verification of a PE in an archive is not performed because members are never written to disk; a present certificate table is reported as unverified and fails closed.

## Human checks still required

- Review the exact verdict wording with non-technical English and Hindi speakers before release.
- Test false-positive rate against at least 500 ordinary office files.
- Validate worker sandbox, network denial, app install/run/uninstall, and code signing on clean Windows machines before 1.0.
- Validate watcher startup, Downloads discovery (including redirected Windows folders), add/remove flows, and notifications on clean Windows and Linux desktop sessions.
- On Windows, runtime-test trusted, unsigned, invalid, and unavailable Authenticode cases, and verify no trust-provider network access.
- Runtime-test Windows worker file-handle transfer, AppContainer/no-network enforcement, memory/CPU limits, timeout handling, and crash handling on a clean Windows VM before release.
- Review YARA rule-set licenses and verify signed rule updates before including or enabling rules.
- Add and validate a real, licensed detection rule corpus without downloading or using real malware samples; until then the YARA-X stage is only an engine integration plus EICAR test coverage.
- Confirm employment/IP ownership permits publishing the project and ask the CA firm whether it can pilot-test.
- Review the product name and trademark availability before public release.

