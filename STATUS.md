# Status

Last updated: 2026-12-28

## Done

- `GOAL.md` records the supplied Parakh goal; only its push rule is adapted to the private `ashrexon/parakh` repository requirement. It was committed separately as `432824b`.
- Stages 1-9 are implemented: CLI triage, nested ZIP checks, program/action heuristics, restricted worker, Office/PDF/YARA-X checks, Wails UI, English/Hindi locales, folder watcher, installer definition, CI, and user/developer documentation.
- Harmless tests cover certificate-bearing programs beside unsigned DLLs, nested `invoice.pdf.exe`, password-protected PDF messaging, JPEG image streams, legacy Office macro storages, archive/Office limits, watcher discovery in a folder with more than 10,000 entries, worker crash/timeout, and Linux worker network denial.
- The desktop UI and exported reports state plainly that known-malware rules are not included yet; the only bundled YARA-X rule is the harmless EICAR test signature.
- Windows CI is configured to test worker isolation/network denial/resource limits, signature outcomes, the app build, and installer install/launch/uninstall. It saves commit-stamped logs and the installer as separate workflow artifacts.
- `docs/WINDOWS-VM-TEST.md` contains the manual Windows 11 click-by-click check.
- `LEARN.md` explains all nine stages in plain language and has five review questions for each stage.

## Tested

- The first push to the confirmed-private repository succeeded after the credential's workflow permission was updated. No credential was written to this repository.
- On Linux, Go 1.26.0 and the existing pinned YARA-X C API install, the complete tagged Go test suite and matching `go vet` both passed after the Windows-path/signature fixes currently in the local working tree. The rerun output is in `/tmp/parakh-local-tests-after-windows-fixes.log` and `/tmp/parakh-local-vet-after-windows-fixes.log`; these local logs are not repository artifacts.
- The frontend production build and direct Linux desktop Go build passed.
- Targeted Linux tests passed for Office, PDF, scanning, watcher, worker, and signature packages. The watcher stress test includes 10,005 baseline files and observes a newly added file.
- The Windows signature test package cross-compiled on Linux. This is a compile check only, not Windows runtime evidence.
- The changed Office/legacy CFB, PDF, and top-level scan readers each passed a fresh 10-minute fuzz run with no crash. Logs are `test-results/fuzz-office-legacy-10m.txt`, `test-results/fuzz-pdf-10m.txt`, and `test-results/fuzz-scan-10m-current.txt`; each records source commit `8e1350969ef5801069ec969fd617cef5944bd42f`.
- Prior 10-minute fuzz logs for the unchanged file-type, PE, and archive readers are also in `test-results/`.
- Hosted run `0dc1a50` confirmed the SQLite drive-letter URI and malformed-certificate classification fixes: neither failed on Windows. Linux showed that the discovered YARA-X pkg-config directory was exported as a relative path, which fails when Go invokes pkg-config from package build directories; run `853aba9` passed Linux test/vet with the absolute-path correction. Windows worker tests on `853aba9` still failed when querying `TokenIsAppContainer` on the token returned by `CreateAppContainerToken`. A local change now verifies a query-capable duplicate while retaining the original token for process creation; this needs another Windows run. No Windows pass log is available.

## Not Done

- Windows hosted-runner tests, worker network denial, Job Object limits, crash/timeout behavior, signature fixtures, installer build, launch, and uninstall remain unverified until a rerun on the final commit completes successfully and its logs are reviewed.
- The manual Windows 11 VM checklist has not been completed by a human.
- No trusted Authenticode fixture is included; Windows tests cover harmless unsigned, invalid-certificate, and unavailable-file cases. A trusted-signer runtime case remains for a future Windows VM check.
- A reviewed and licensed broad known-malware rule corpus, signed rule updates, clean-machine usability review, Hindi language review, installer signing, and a release SBOM remain absent. Parakh must not be described as a complete antivirus or production malware detector.
- The final commit still needs fresh Linux tagged test/vet logs and Windows CI logs/artifacts. The generated `test-results/validation-<commit>/` directory is ignored so recording logs does not change the tested commit. The three fresh fuzz runs above are saved against the exact source commit.

## Known Problems

- The current YARA-X corpus is intentionally EICAR-only. A result with no warning signs does not establish that a file is free of malware.
- Legacy Office checks identify known macro-storage names in a bounded Compound File Binary directory; they do not execute or analyze macro code. Unsupported, malformed, encrypted, or over-limit content returns “Couldn't check.”
- PDF parsing is deliberately bounded and is not a full PDF implementation. Unsupported or damaged content and password protection return “Couldn't check”; image-only JPEG streams do not by themselves make the check incomplete.
- The watcher runs only while Parakh is open, monitors direct children, schedules at most ten checks per poll, and reads at most 16,384 directory entries per root per poll. It reports when a limit is hit.
- Malformed legacy compound-file fuzz inputs sometimes cause long CPU-heavy intervals before the reader returns; the full 10-minute fuzz pass completed without a crash. The worker's time limit remains fail-closed, but a difficult file can take up to the configured limit to return “Couldn't check.”
- The Windows installer is unsigned and may need network access to install Microsoft's WebView2 runtime. That setup traffic is separate from checking files.
- The stored GitHub credential verified that `ashrexon/parakh` is private, but GitHub rejected the push because this credential lacks the `workflow` scope needed to create/update `.github/workflows/ci.yml`. No remote refs changed. Add that permission to the credential used by this machine, then recheck the private flag before retrying. Never send the credential in chat.

## Human Checks Still Required

- Confirm `ashrexon/parakh` remains private before every push, then review passing Actions logs/artifacts for the exact final commit.
- Complete the Windows 11 VM checklist, including actual UI interaction and the installed app's worker path.
- Have a fluent Hindi reader review the wording and have non-technical users review the verdict comprehension.
- Before any real office deployment, finish the separately listed detection-corpus, rule-update, signing, SBOM, false-positive, and clean-machine release work. Do not use Parakh as the only protection in the meantime.
