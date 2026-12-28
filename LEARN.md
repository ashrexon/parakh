# Learn With Parakh

## Stage 1: file identity, hashes, and first verdicts

The CLI does not trust a filename to tell it what a file is. It reads a small prefix and checks known byte signatures, then hashes the file bytes with SHA-256. A filename such as `invoice.pdf.exe` is suspicious because it puts a document-looking suffix before an executable suffix. A confirmed program named `invoice.pdf` is also a direct content/name mismatch. Both cases can justify “Don’t open”; the filename alone cannot.

Verdicts are rule-based, not scores. “No warning signs found” means the checks available at this stage did not identify a warning; it does not mean safe. If a later-stage check is needed but not present, the result is “Couldn’t check.”

### Questions

1. Why does Parakh inspect bytes instead of trusting `.pdf` or `.exe`?
2. What does the SHA-256 value identify, and what does it not prove?
3. Why is `invoice.pdf.exe` stronger evidence when the bytes identify a program?
4. Why do ZIP and PDF files return “Couldn’t check” before their deeper checks exist?
5. What kinds of mistakes could a filename-only heuristic make?

## Stage 2: nested ZIPs without extraction

Parakh reads archive entries through Go's ZIP reader and never recreates their paths on disk. Each entry is streamed through a bounded reader; nested ZIP bytes are retained only in memory and only within the same limits. Declared sizes are checked before decompression, actual bytes are counted while reading, and CRC/format errors prevent a clean result. The plan's limits are 200 MB per file, 1 GB total expanded data, 5,000 entries per archive, and five archive levels.

The integration test builds harmless nested ZIP fixtures and puts a harmless PE-shaped byte fixture inside one under the name `invoice.pdf.exe`. Parakh identifies the content/name mismatch and returns “Don't open.” A separate crafted ZIP header declares a member larger than the cap; Parakh rejects it before inflating the member.

### Questions

1. Why is `zip.NewReader` safer here than extracting each member to a temporary folder?
2. Why check both the declared uncompressed size and the bytes actually read?
3. What does the 1 GB expanded-data budget protect against?
4. Why should a corrupted CRC or password-protected member prevent a clean result?
5. Why is a bounded parser still not a substitute for the restricted worker planned in Stage 4?

## Stage 3: programs and files that can start actions

For a Windows program, Parakh first checks the PE headers and certificate-table bounds. On Windows it asks the operating system's trust provider to validate a standalone program without asking Windows to fetch trust data. A missing signature produces “Be careful”; an invalid signature also produces a warning; and a trusted signature is not a clean result because known-malware rules are not included yet. If the trust check cannot run, the result stays “Couldn't check.” A certificate table inside a ZIP is only marked as present, never trusted, because Parakh does not extract files to disk. Harmless Windows tests cover unsigned, invalid-certificate, and unavailable-file outcomes.

An archive containing a program beside an unsigned DLL gets “Don't open,” because the pair can indicate DLL side-loading. Scripts and shortcuts inside received archives get the same strong warning. Standalone scripts, shortcuts, and disk images get “Be careful,” since their presence alone is not proof of malware. All examples in the tests are harmless byte fixtures. Windows CI verifies the trusted signature of a signed PowerShell executable already on the runner; Parakh reads it for the test but never launches it.

### Questions

1. Why does a trusted digital signature not mean a program is harmless?
2. Why does Parakh treat a signed file inside a ZIP as unverified for now?
3. What is DLL side-loading, and why does a nearby unsigned DLL matter?
4. Why is a shortcut inside a received archive treated more strongly than a standalone disk image?
5. Why does the Windows test inspect a trusted runner program without launching it?

## Stage 4: a separate worker (Linux seccomp; Windows AppContainer)

The command-line parent opens a read-only handle but never reads the file bytes. It hands that handle to a separate worker. On Linux, the worker applies address-space, CPU, and open-file limits; drops to UID 65534 when the parent is root; and installs a kernel seccomp policy that denies network sockets, new file opens, and program execution. A 60-second parent deadline kills a worker that does not finish. Missing, malformed, crashed, or timed-out worker output becomes “Couldn't check.” Tests check the real worker on harmless notes, nested ZIP data, and an oversized ZIP; they make it attempt socket creation without connecting anywhere and force the supervisor to kill a helper process.

On Windows, the parent opens a read-only handle without following a reparse point, duplicates that handle for inheritance, and starts the worker with an AppContainer token that has no capabilities. The worker verifies its token before reading. The parent attaches the process to a Job Object with CPU, memory, and kill-on-close limits before it sends the request. Setup failures return “Couldn't check.” Windows CI launches the diagnostic worker through the same containment path and releases it only after the job is assigned. It also runs the installed app against a harmless file in a configured watch folder and checks the resulting local history entry.

### Questions

1. Why can the parent pass an open handle without reading the file itself?
2. What does seccomp deny, and why is a code comment alone not enough to prove that?
3. Why does the worker need a memory limit as well as a time limit?
4. Why is “Couldn't check” the right result when the worker crashes or times out?
5. Why does Windows need a runtime AppContainer test even after its code cross-compiles?

## Stage 5: active content and YARA-X

The worker now runs the same bounded checks plus local YARA-X rules. For ZIP files, the archive reader calls a visitor with each decompressed member in memory; it never writes archive paths to disk. The visitor runs YARA-X and then discards the member buffer. A match returns “Don't open”; if rule compilation or scanning fails, the result is “Couldn't check.”

Office Open XML packages are ZIPs too. Parakh looks for macro projects, embedded/ActiveX parts, hidden parts, external relationships, and markers associated with automatic actions. Legacy `.doc`, `.xls`, and `.ppt` files use a bounded Compound File Binary directory reader to identify macro storages without extracting them. A fixed-size header preflight rejects impossible sector counts before the third-party parser can loop, and a read-operation/byte budget stops malformed directory chains from consuming unbounded work. A regression test proves a forged DIFAT count is rejected after the one header read. PDF checks inspect action names (including hex-escaped names) and decode bounded Flate streams; JPEG image streams are treated as image data, not unsupported active content. Password-protected PDFs get their own “Couldn't check” explanation. Malformed streams, unsupported filters, or resource-limit failures never get a clean result. Known-malware rules are not included yet: the bundled YARA-X rule is only the harmless EICAR test signature. It proves the engine path works but is not a malware corpus, so a match-free result is not evidence that a file is malware-free.

### Questions

1. Why does the archive visitor hand member bytes to a callback instead of extracting them to a folder?
2. Why does an unsupported PDF filter produce “Couldn't check” instead of “No warning signs found”?
3. How does the old-Office header preflight prevent a malformed sector count from causing a long loop?
4. Why can an Office external relationship or embedded object deserve a warning without proving the document is malicious?
5. Why must future YARA rule updates be signed and license-reviewed before Parakh accepts them?

## Stage 6: desktop workflow, history, and reports

The Wails window uses native file selection and operating-system file-drop events. The web UI sends only a path to the Go service; the existing worker still owns every byte read. The Wails task builds both the desktop executable and its `parakh-worker` sidecar into the same output directory. On Windows, closing the window hides it to the tray, where Open, Pause watching, and Quit remain available. Clicking a non-clean watcher notification brings the window forward and shows that exact stored result. Clean watcher results stay quiet. It never calls a previewer or launches a selected file. Display text from a filename, archive entry, or stored result is inserted as text, not interpreted as HTML.

When a folder is selected, the parent enumerates names and file metadata only, skips links and special files, and checks each regular file separately through the worker. Folder traversal stops after 2,048 entries or five seconds; file checks stop after 100 files or two minutes. The interface reports skipped or unvisited items and does not invent a single folder-wide clean result. SQLite history retains up to 500 result records, including hashes and names, but not file bytes or the original full path. Users can remove entries or save a text report. The screen and report both warn that the current YARA-X rules are only a harmless EICAR test signature.

### Questions

1. Why does the desktop interface pass a path to the worker instead of reading the file in JavaScript?
2. Why does a folder result contain separate file results instead of one folder verdict?
3. What does the 100-file folder cap protect, and how does the UI disclose unvisited files?
4. Why does local history omit the original full path and file bytes?
5. Why should clean watcher results remain quiet while warning results create a notification?

## Stage 7: English and Hindi locale files

The desktop app now has a language selector and remembers the choice on this computer. English and Hindi strings live in `locales/en.json` and `locales/hi.json`; the same files are embedded by Go for native dialogs, tray actions, and notifications, and bundled into the frontend at build time. Verdict names, summaries, file-type labels, reason codes, folder-limit notices, history actions, picker prompts, and exported text reports use the selected language. File names, hashes, and rule names remain as data rather than being translated. CI captures the home, result, history, and settings screens in both languages. The locale test requires both files to have the same non-empty keys. The Hindi wording is an initial product translation and still needs review by fluent users before release.

### Questions

1. Why are finding explanations translated by stable reason code instead of translating the English sentence returned by a scanner?
2. Why does the app keep file names and hashes unchanged when the language changes?
3. Why should a missing translation fall back to neutral wording rather than a reassuring verdict?
4. What does the locale parity test catch when someone adds a new screen label?
5. Why do screenshots and locale-key parity not prove that Hindi instructions are understandable?

## Stage 8: local folder watcher

Parakh now watches the user’s `Downloads` folder when it exists and lets the user add or remove more folders. It checks only direct regular-file children, does not follow links, ignores common partial-download suffixes, and waits until file size and modification time match across three observations before sending a path to the existing worker. The watcher reads names and metadata only; the worker still owns file-content reads. Existing files are recorded as a baseline at startup rather than all being scanned again. Each polling pass processes at most 16,384 directory entries and schedules at most ten checks, so very busy or larger folders can have delayed or explicitly unvisited items. Watching can be paused from Settings or the tray and the UI labels the paused state clearly. Clean results are silent; other results create a localized Windows notification whose click opens the saved result. CI starts the installed Windows app and verifies a new file is detected in its configured watched folder. A separate stress test builds a folder with over 10,000 existing files and confirms a later new file is detected.

### Questions

1. Why does the watcher wait for several unchanged file observations before asking the worker to check a download?
2. Why does the watcher ignore shortcuts to folders and partial-download suffixes?
3. Why are old files treated as a startup baseline instead of being scanned all at once?
4. What should a user conclude when a watched folder reaches its entry limit or is paused?
5. Why does the watcher send a path to the worker rather than reading file bytes itself?

## Stage 9: installer, CI, and project guides

The Windows installer is a per-user x64 NSIS package. It puts `parakh.exe` and `parakh-worker.exe` together under the user’s Programs folder, creates Start-menu shortcuts, and leaves local history and watch settings alone when uninstalled. Its optional start-at-sign-in component is unchecked by default; the explicit `/PARAKHSTARTUP=1` option supports a user-approved silent install. Settings can enable or disable the same registry entry; the `--background` launch argument hides the window while keeping the tray available. It invokes the WebView2 Evergreen bootstrapper if needed, which can need internet access to install Microsoft’s runtime. The installer is not signed. GitHub Actions runs Windows tests, worker isolation/limit checks, trusted and untrusted signature checks, build, default-off and opted-in install/launch/uninstall, and a new-file check against the running installed app. It also generates 200 harmless synthetic office fixtures; CI records the generated-fixture false alarm rate and explicitly does not treat it as a real-world corpus. CI stores commit-stamped logs, the installer, and bilingual home/result/history/settings screenshots as private workflow artifacts. `docs/WINDOWS-VM-TEST.md` gives a manual Windows 11 checklist. The owner reports the manual VM check as done, but details were not recorded, so native tray and toast behavior still lacks independently recorded evidence.

### Questions

1. Why does the installer place the worker next to the desktop executable?
2. Why does uninstall leave Parakh’s local history and watched-folder settings in place?
3. What network action can the WebView2 bootstrapper take, and why is it separate from checking user files?
4. Why is an unsigned installer likely to produce a warning even if its code builds correctly?
5. Why do installed-app CI checks and browser screenshots still not prove every native tray/toast interaction in a Windows VM?

