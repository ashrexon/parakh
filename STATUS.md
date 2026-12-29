# Status

Last updated: 2026-12-29

## Done

- `GOAL.md` records the supplied Parakh goal; only its push rule is adapted to the private `ashrexon/parakh` repository requirement. It was committed separately as `432824b`.
- Stages 1-9 remain implemented: CLI triage, nested ZIP checks, program/action heuristics, restricted worker, Office/PDF/YARA-X checks, Wails UI, English/Hindi locales, folder watcher, installer, CI, and user/developer documentation.
- Windows start-at-sign-in is opt-in both in the installer and Settings. The installer choice is unchecked by default; a silent install can opt in explicitly with `/PARAKHSTARTUP=1`. Windows can start the app hidden in the tray with Open, Pause watching, and Quit actions.
- Folder watching can be paused/resumed in Settings or the tray; the UI shows a clear paused banner. Non-clean watcher results request a localized native notification, and notification activation is wired to reopen the exact result. Clean watcher results do not produce a notification.
- Windows CI checks a trusted signed program from the runner, harmless legacy and modern Office/PDF/photo fixtures, password-protected PDF messaging, a disguised program named `invoice-<id>.pdf`, and a new file detected by the installed app watcher. The harmless fixture is not launched or removed.
- The legacy Compound File Binary reader now preflights sector counts and applies strict parser read/byte budgets. A regression test proves an impossible DIFAT count is rejected after only the fixed header read.
- CI is configured to generate 200 harmless synthetic `.doc`, `.xls`, `.docx`, and `.xlsx` files and report the “Don't open” false-alarm rate. Generated fixtures do not replace testing real office files.
- CI is configured to capture home, result, history, settings, and paused-settings screens in English and Hindi as a private workflow artifact. The manifest states that these are browser-rendered UI captures, not native Windows screenshots.
- `LEARN.md` retains five plain-language questions for each of the nine stages. `docs/WINDOWS-VM-TEST.md` includes opt-in startup, tray, localized notification, quiet-clean-result, and pause/resume checks.

## Tested

- Implementation validation run [52380363614](https://github.com/ashrexon/parakh/actions/runs/52380363614) passed Linux and Windows on code commit `94e12eca60b46b37af82f07ea523ae79a67b27c9`. It ran all tests and vet checks, built both desktop apps, built the Windows installer, and completed install/launch/watch/uninstall smoke tests.
- The installer log confirms default install leaves start-at-sign-in off; explicit opt-in writes `"C:\Users\runneradmin\AppData\Local\Programs\Parakh\parakh.exe" --background`; opted-in uninstall removes the startup value and app files. NSIS compiled without the earlier quoting/version warnings.
- Windows worker supervisor and installed-app watcher checks passed. The watcher detected a newly dropped harmless disguised-program fixture in its configured folder.
- The generated office corpus passed: 200 files, 0 “Don't open” false alarms, **0.00% generated-fixture false-alarm rate**. This is not a real-world false-positive estimate and generated files do not replace real Office-file testing.
- Run artifacts include `parakh-windows-validation-logs`, `parakh-windows-validation-installer`, `parakh-linux-amd64`, and `parakh-bilingual-ui-screenshots`. They are accessible to repository readers and retained for the periods configured in CI. Screenshots cover five UI states in English and Hindi; they are browser-rendered captures, not native Windows UI screenshots.
- Ten-minute fuzz logs record passing runs for archive, file type, legacy/modern Office, PDF, PE, and scan readers under `test-results/fuzz-*-10m*.txt`; the bounded malformed legacy Office regression also passes.
- Local Linux `go test -count=1 -tags desktop,purego,static_link ./...`, `go vet -tags desktop,purego,static_link ./...`, and desktop/worker builds passed with Go 1.26.0 and the pinned YARA-X C API.

## Not Done

- Broad deployment is not ready; current coverage supports only a limited, supervised private office trial alongside existing endpoint protection. Do not present Parakh as an antivirus or use a no-warning result as assurance that a file is benign.
- Native Windows notification appearance/click activation and tray interaction are not independently evidenced in a retained test record. The owner reports the manual VM test as done, but details were not recorded.
- No reviewed broad known-malware rules, signed rule updates, installer signing, release SBOM, real-world 500-file false-positive study, or recorded non-technical/Hindi comprehension review exists. Parakh is not a complete antivirus and must not be the only office protection.

## Known Problems

- The YARA-X corpus is intentionally EICAR-only. A result with no warning signs does not establish that a file is free of malware.
- The Office fuzz run had intermittent periods with no reported executions (up to 27 seconds) before continuing and passing. Fuzzing did not crash, but it is not a worst-case CPU benchmark; bounded-parser and worker time-limit checks remain important.
- Legacy Office checks inspect bounded Compound File Binary directory metadata and known macro-storage names; they do not execute or analyze macro code. Malformed, encrypted, unsupported, or over-budget content returns “Couldn't check.”
- PDF parsing is bounded and not a full PDF implementation. Password-protected files have a distinct calm “Couldn't check” explanation; damaged or unsupported streams also remain incomplete. JPEG image streams do not by themselves make a PDF check incomplete.
- The watcher monitors direct children, schedules at most ten checks per poll, and reads at most 16,384 directory entries per watched root per poll. Larger folders can have delayed or explicitly unvisited items.
- The Windows installer is unsigned and may need internet access to install Microsoft's WebView2 runtime. That setup traffic is separate from file checking.

## Human Checks Still Required

- Manual Windows VM test: **done by owner, details not recorded**. Treat native tray/toast behavior as lacking independently recorded evidence.
- Have a fluent Hindi reader review the wording and have non-technical users review verdict comprehension.
- Before broad office deployment, finish the real-file detection corpus, signed rule-update design, installer signing, SBOM, false-positive study, and clean-machine review. Keep existing endpoint protection enabled.
