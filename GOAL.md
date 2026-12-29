Build Parakh 1.0 as described in PLAN.md: a Windows desktop app that checks suspicious files locally and tells non-technical people, in plain English or Hindi, whether to open them.

BUILD IN THIS ORDER. Start the next stage only when all tests pass.
1. CLI: real file type, SHA-256, name tricks, verdict rules, --json
2. ZIP reading: nested archives, all limits from PLAN.md, nothing extracted to disk
3. Programs: signature check, program beside an unsigned DLL, scripts, shortcuts, disk images
4. Worker: separate low-privilege process with no network, memory and time limits. Move ALL file reading into it.
5. Office macros, PDF scripts and auto-actions, YARA-X rules
6. Wails desktop app: drag and drop, result screen, details, history, report
7. English and Hindi from locale files
8. Folder watcher for Downloads and user-added folders
9. Installer, GitHub Actions build, user and developer docs

NEVER
- Run, open, upload or delete a checked file
- Say a file is "safe" or show a green tick
- Show a clean result after a crash, timeout, limit or skipped check
- Download or use real malware
- Weaken, skip or delete a test to make it pass
- Fake a feature, or leave a stub that looks finished
- Push only to `ashrexon/parakh`, after verifying the repository identity before each push
- Create a GitHub Release, create accounts, or spend money without explicit maintainer approval

ALWAYS
- Use few, well-known dependencies and record each one's reason and licence in DEPENDENCIES.md
- Commit in small steps
- Keep STATUS.md updated: done, tested, not done, known problems
- Maintain `LEARN.md` with plain-language explanations and five review questions for each stage
- If blocked, write it in STATUS.md and continue with work that doesn't depend on it

DONE ONLY WHEN
- go vet and all tests pass, with the real output saved
- Every file reader has been fuzzed for 10 minutes with no crash
- invoice.pdf.exe inside a nested ZIP gives "Don't open"
- A harmless program + unsigned DLL in a ZIP gives "Don't open"
- A ZIP bomb and a killed worker both give "Couldn't check"
- A test proves the worker has no network access
- The app builds, installs, runs and uninstalls on clean Windows. If you can't test this, say so. Don't claim it.
- STATUS.md lists everything a human must still check
