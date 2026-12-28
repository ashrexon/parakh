# Status

Last updated: 2026-12-28

## Done

- `GOAL.md` records the supplied Parakh goal; only its push rule is adapted to the private `ashrexon/parakh` repository requirement. It was committed separately as `432824b`.
- Stages 1-9 are implemented: CLI triage, nested ZIP checks, program/action heuristics, restricted worker, Office/PDF/YARA-X checks, Wails UI, English/Hindi locales, folder watcher, installer definition, CI, and user/developer documentation.
- Harmless tests cover certificate-bearing programs beside unsigned DLLs, nested `invoice.pdf.exe`, password-protected PDF messaging, JPEG image streams, legacy Office macro storages, archive/Office limits, watcher discovery in a folder with more than 10,000 entries, worker crash/timeout, and Linux worker network denial.
- The desktop UI and exported reports state plainly that known-malware rules are not included yet; the only bundled YARA-X rule is the harmless EICAR test signature.
- Windows CI is configured to test worker isolation/network denial/resource limits, signature outcomes, the app build, and installer install/launch/uninstall. It also runs the supervisor's harmless-file checks against the worker executable from the installed directory. It saves commit-stamped logs and the installer as separate workflow artifacts.
- `docs/WINDOWS-VM-TEST.md` contains the manual Windows 11 click-by-click check.
- `LEARN.md` explains all nine stages in plain language and has five review questions for each stage.

## Tested

- Hosted Actions run `52288336972` passed on commit `d4b2a073effa529949aa18a07394a13d55a160fd`. Linux test/vet and desktop build passed. Windows test/vet, worker network denial against a live loopback listener, Job Object CPU/memory limits, crash/timeout handling, signature checks, app/worker build, installer build, install, launch, and uninstall all passed.
- The run uploaded `parakh-windows-validation-logs`, `parakh-windows-validation-installer`, and `parakh-linux-amd64` artifacts to the private repository. Windows validation logs are retained for 14 days; the installer and Linux app/log artifact are retained for seven days. Downloaded logs were inspected and carry the exact commit hash in Windows test/vet/build/package/install-smoke logs and Linux test/vet logs. The installer exited 0, ran for six seconds, and uninstalled with exit 0.
- Local Linux test and vet reruns also passed with Go 1.26.0 and the pinned YARA-X C API. Their output is in `/tmp/parakh-tests-before-bounded-network-commit.log` and `/tmp/parakh-vet-before-bounded-network-commit.log`.
- The frontend production build and direct Linux desktop Go build passed in CI.
- Targeted Linux tests passed for Office, PDF, scanning, watcher, worker, and signature packages. The watcher stress test includes 10,005 baseline files and observes a newly added file.
- The changed Office/legacy CFB, PDF, and top-level scan readers each passed a fresh 10-minute fuzz run with no crash. Logs are `test-results/fuzz-office-legacy-10m.txt`, `test-results/fuzz-pdf-10m.txt`, and `test-results/fuzz-scan-10m-current.txt`; each records source commit `8e1350969ef5801069ec969fd617cef5944bd42f`.
- Prior 10-minute fuzz logs for the unchanged file-type, PE, and archive readers are also in `test-results/`.

## Not Done

- The interactive Windows 11 VM checklist has not been completed by a human. Hosted CI checks installation, launch, and the installed worker path, but cannot replace the hands-on UI review.
- No trusted Authenticode fixture is included; Windows tests cover harmless unsigned, invalid-certificate, and unavailable-file cases. A trusted-signer runtime case remains for a future Windows VM check.
- A reviewed and licensed broad known-malware rule corpus, signed rule updates, clean-machine usability review, installer signing, and a release SBOM remain absent. Parakh must not be described as a complete antivirus or production malware detector.
- Hindi wording and verdict comprehension have not yet been reviewed by a fluent Hindi speaker and non-technical users.
- Before any real office deployment, the remaining detection-corpus, rule-update, signing, SBOM, false-positive, clean-machine, and manual Windows VM work above still needs a human owner. Do not use Parakh as the only protection in the meantime.

## Known Problems

- The current YARA-X corpus is intentionally EICAR-only. A result with no warning signs does not establish that a file is free of malware.
- Legacy Office checks identify known macro-storage names in a bounded Compound File Binary directory; they do not execute or analyze macro code. Unsupported, malformed, encrypted, or over-limit content returns “Couldn't check.”
- PDF parsing is deliberately bounded and is not a full PDF implementation. Unsupported or damaged content and password protection return “Couldn't check”; image-only JPEG streams do not by themselves make the check incomplete.
- The watcher runs only while Parakh is open, monitors direct children, schedules at most ten checks per poll, and reads at most 16,384 directory entries per root per poll. It reports when a limit is hit.
- Malformed legacy compound-file fuzz inputs sometimes cause long CPU-heavy intervals before the reader returns; the full 10-minute fuzz pass completed without a crash. The worker's time limit remains fail-closed, but a difficult file can take up to the configured limit to return “Couldn't check.”
- The Windows installer is unsigned and may need network access to install Microsoft's WebView2 runtime. That setup traffic is separate from checking files.

## Human Checks Still Required

- Complete the Windows 11 VM checklist's interactive UI review.
- Have a fluent Hindi reader review the wording and have non-technical users review the verdict comprehension.
- Before any real office deployment, finish the separately listed detection-corpus, rule-update, signing, SBOM, false-positive, and clean-machine release work. Do not use Parakh as the only protection in the meantime.
