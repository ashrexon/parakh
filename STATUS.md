# Status

Last updated: 2026-12-28

## Done

- `GOAL.md` records the supplied Parakh goal; only its push rule is adapted to the private `ashrexon/parakh` repository requirement. It was committed separately as `432824b`.
- Stages 1-9 remain implemented: CLI triage, nested ZIP checks, program/action heuristics, restricted worker, Office/PDF/YARA-X checks, Wails UI, English/Hindi locales, folder watcher, installer, CI, and user/developer documentation.
- Windows start-at-sign-in is opt-in both in the installer and Settings. The installer choice is unchecked by default. Windows can start the app hidden in the tray with Open, Pause watching, and Quit actions.
- Folder watching can be paused/resumed in Settings or the tray; the UI shows a clear paused banner. Non-clean watcher results request a localized native notification, and notification activation is wired to reopen the exact result. Clean watcher results do not produce a notification.
- Windows CI is configured to check a trusted signed PowerShell program from the runner, harmless Office/PDF/photo fixtures, password-protected PDF messaging, and an installed-app watcher flow using a generated harmless PE-shaped fixture named `invoice-<id>.pdf`. The fixture is not launched or removed.
- The legacy Compound File Binary reader now preflights sector counts and applies strict parser read/byte budgets. A regression test proves an impossible DIFAT count is rejected after only the fixed header read.
- CI is configured to generate 200 harmless synthetic `.doc`, `.xls`, `.docx`, and `.xlsx` files and report the “Don't open” false-alarm rate. Generated fixtures do not replace testing real office files.
- CI is configured to capture home, result, history, settings, and paused-settings screens in English and Hindi as a private workflow artifact. The manifest states that these are browser-rendered UI captures, not native Windows screenshots.
- `LEARN.md` retains five plain-language questions for each of the nine stages. `docs/WINDOWS-VM-TEST.md` now includes opt-in startup, tray, localized notification, quiet-clean-result, and pause/resume checks.

## Tested

- Local Linux `go test -count=1 -tags desktop,purego,static_link ./...` passed with Go 1.26.0 and the pinned YARA-X C API. Local `go vet -tags desktop,purego,static_link ./...` passed.
- Local desktop and worker binaries built with Go 1.26.0 and the pinned YARA-X C API.
- The generated office corpus passed: 200 files, 0 “Don't open” false alarms, **0.00% generated-fixture false-alarm rate**. This is not a real-world false-positive estimate.
- Wails produced local Linux desktop and worker binaries; Playwright produced 10 local English/Hindi screenshots. CI is configured to upload the corresponding screenshots and manifest for the final commit.
- Hosted run [52354191929](https://github.com/ashrexon/parakh/actions/runs/52354191929) passed Linux. Windows reached test/vet and exposed three issues: a missing Wails toast module checksum, a catalog-signed PowerShell fixture that was not suitable for the embedded-signature check, and incorrect startup command escaping. Fixes are committed locally; a fresh Windows run is still required.
- Hosted run [52360625485](https://github.com/ashrexon/parakh/actions/runs/52360625485) passed Linux and Windows test/vet, app build, and installer build. Its install smoke test stopped before installation because the PowerShell JSON serializer call had no matching overload; CI now uses `ConvertTo-Json`, and another hosted run is required.
- Windows compilation, trusted-signature runtime checks, installer behavior, installed-app watch-folder detection, and the final hosted Windows run are pending for this change; no Windows result is claimed yet.
- The changed Office reader completed a fresh ten-minute `FuzzInspect` run on commit `1cac710`: 4,908,804 executions, no crash. The captured log is `test-results/fuzz-office-legacy-preflight-10m.txt`.

## Not Done

- The final hosted GitHub Actions run has not yet passed for this change. Do not call the private office trial ready until the Windows job, installer smoke test, installed-app watcher check, Linux job, and screenshot artifact all pass.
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
