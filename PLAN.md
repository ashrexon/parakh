# Product Plan

## Purpose

Parakh is a local-first file-triage app for people who need a clear, cautious next step when a file looks unusual. The app should explain warning signs without asking the user to interpret malware-analysis jargon. It must complement, never replace, the organization’s endpoint protection and security process.

## Product Principles

- Keep checked file contents on the user’s device. Never execute, preview, upload, or delete a checked file.
- Treat file names, metadata, archives, and document contents as untrusted input.
- Use bounded readers and a separate worker with platform restrictions, memory limits, and deadlines.
- Never equate “no warning signs found” with “safe.” Crashes, timeouts, unsupported content, and resource limits must remain “Couldn’t check.”
- Make the primary guidance understandable in English and Hindi, with technical evidence available to IT staff.
- Prefer explicit, explainable rules over a single opaque risk score.

## Current Scope

The current preview includes:

- Real file-type identification, SHA-256, and filename/content mismatch checks.
- In-memory ZIP and nested-ZIP inspection with entry, depth, expanded-size, and time limits.
- Program-signature checks on Windows and heuristics for scripts, shortcuts, disk images, and executable/unsigned-DLL pairs.
- Bounded Office active-content checks, including macro-storage indicators in legacy `.doc`, `.xls`, and `.ppt` containers.
- Bounded PDF checks for actions and scripts, with a distinct incomplete-check explanation for password-protected documents.
- A restricted worker, local history and text reports, English/Hindi UI, and a folder watcher with Windows tray controls and notifications.
- A per-user Windows installer and Linux/Windows CI builds and tests.

## Known Boundaries

- The bundled YARA-X rule is only a harmless EICAR test signature. There is no broad known-malware detection corpus or automatic rule update system.
- RAR, 7z, `.eml`, and `.msg` are not supported. Legacy Office checks identify bounded metadata and macro-related storages; they do not inspect or execute macro code.
- Watching covers direct children of configured folders and is bounded. Redirected Downloads folders may need to be added manually.
- The Windows installer is not code-signed. WebView2 setup may need network access when the runtime is missing; file checking itself remains local.
- Browser-rendered CI screenshots do not establish the appearance or activation behavior of native Windows notifications and tray menus.

## Work Before a Production Release

1. Build and license-review a useful malware-detection ruleset; design signed, authenticated rule updates before distributing rule updates.
2. Test a representative corpus of at least 500 ordinary office files and publish the corpus methodology and measured false-alarm rate. Synthetic fixtures are not a substitute.
3. Have fluent English/Hindi readers and non-technical users review the guidance and record comprehension findings.
4. Complete a clean Windows VM installation and interaction record, including native tray and notification activation; run the equivalent documented Linux desktop check.
5. Sign distributable binaries, review the full build dependency graph, and produce an SBOM.
6. Re-run all tests and file-reader fuzz targets on the exact release commit, preserve logs, and review all known limitations.

Until these items are complete, distribute only as a clearly labeled preview and keep endpoint protection enabled. A public source repository is not the same as a production release.
