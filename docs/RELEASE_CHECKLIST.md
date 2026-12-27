# Release Checklist

Parakh is not a 1.0 malware scanner. Do not publish a release until every applicable item below is completed and evidence is recorded.

## Product and Detection

- [ ] Replace the EICAR-only test rule with a reviewed, licensed production detection corpus; record every rule source and license.
- [ ] Define and implement an authenticated, signed rule-update mechanism before shipping any updates.
- [ ] Test at least 500 ordinary office files for false positives without using real malware.
- [ ] Have non-technical English and Hindi speakers review every verdict and reason.
- [ ] Run a usability session with at least three non-technical users and record comprehension changes.

## Security

- [ ] Run every file-reader fuzz target for ten minutes after the final code change and save real output.
- [ ] Re-run nested `invoice.pdf.exe`, harmless program plus unsigned-DLL, ZIP-bomb, killed-worker, and worker-no-network tests.
- [ ] Test Windows AppContainer, handle transfer, resource limits, crash/timeout behavior, and Authenticode states at runtime.
- [ ] Confirm the app and installer are code-signed; document the signing identity and verification steps.
- [ ] Review the full Go, Rust, npm, WebView2, and packaging-tool dependency/license inventory and produce an SBOM.
- [ ] Verify that install/uninstall preserve user history intentionally and provide a clear way to remove local data.
- [ ] Review watcher behavior for redirected Downloads locations, inaccessible roots, symlinks/reparse points, large directories, and files that change during a check.

## Clean-Machine Validation

- [ ] On a clean supported Windows x64 VM, install the actual installer, launch the app, check harmless fixtures, verify watcher behavior, and uninstall.
- [ ] Repeat on a clean supported Linux desktop with the documented GTK/WebKit dependencies.
- [ ] Capture versions, exact commands, actual outputs, and screenshots in the release evidence folder.
- [ ] Ensure the release workflow has passed on the exact commit to be distributed.

## Release Hygiene

- [ ] Review all known limitations in `STATUS.md` and update the user guide.
- [ ] Confirm product-name/trademark and employment/IP ownership checks are complete.
- [ ] Do not publish a “safe” claim, broad malware-detection claim, or security guarantee.
- [ ] Do not release if any failed, skipped, limited, or blocked check can appear as a clean result.
