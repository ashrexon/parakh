Parakh: full product plan
27 Dec 2026 · @Bro
Parakh (परख, “to examine”) is a free, open source tool that checks a suspicious file on your own PC and tells you in plain language whether to open it. Nothing is uploaded, so there is no server to pay for.
Who it is for
Parakh is for office staff who are not technical: accountants, clinics, schools, small shops. They get files on WhatsApp and email all day and have nobody to ask.
What the user sees
A ZIP lands in their Downloads folder.
Parakh notices it and checks it within a few seconds.
A small message appears: “Don’t open this file. It contains a program pretending to be a document.”
They can read why, save a report, or send it to the person who handles IT.
The user never has to know what a DLL is. The technical details sit behind a “Show details” button for IT people.
Parakh works next to antivirus. It does not replace it, and it will never call a file safe.
What already exists
Local file checkers already exist, so “it runs offline” is not enough to stand out. The ones found so far are built for analysts and learners.
Tool
What it says it is
malware-analysis-tool
Self-hosted risk score with plain English reasons, for analysts
Artifacta
Windows investigation workbench that gives evidence, not a verdict
suspicious-file-scanner
Desktop app for people learning security
Checker-Tool
Triage tool for security teams, with threat lookups
What Parakh does differently
It comes to the user. It watches the folder where files land, so nobody has to remember to scan.
It gives one clear instruction, not a report full of numbers.
It speaks the user’s language: English and Hindi first, Marathi next.
It checks files together, so a program sitting beside an unsigned DLL is caught as a pair.
These four points are the product. If one gets dropped to save time, Parakh becomes one more scanner.
Only malware-analysis-tool’s page was read in full. The other three descriptions come from their GitHub summaries, so try each tool before you start coding.
Features
Version 1.0
Feature
What it does
Folder watcher
Checks new files in Downloads and any folder the user adds, including where WhatsApp saves files
Drag and drop
Checks any file or folder by hand
Real file type
Reads the content, so a program renamed to .pdf is caught
Name tricks
Catches invoice.pdf.exe, long spaces and reversed text in names
Archives
Looks inside ZIP, and inside ZIPs within ZIPs
Programs and DLLs
Checks signatures and flags a program beside an unsigned DLL
Risky file types
Flags shortcuts, scripts and disk images sent as documents
Office and PDF
Finds macros, auto-run actions, scripts and hidden files
YARA
Matches files against known malware patterns
Report
Saves a one-page PDF or text report with the file hash
Languages
English and Hindi
After 1.0
RAR and 7z archives
Email files (.eml and .msg)
Marathi and other languages
Plugins, so other people can add checks
An “ask my IT person” button that prepares a message with the report
Never
Running the file to see what it does
Uploading files or collecting user data
Deleting files without asking
How it works
Each file goes through the same steps, and the risky part runs in a separate process.
Notice: the watcher sees a new file and waits until the download is finished.
Hand over: the main app starts a small worker process with limited rights and no network access.
Identify: the worker reads the real file type and calculates the SHA-256 hash.
Unpack: archives are read in memory, with limits on size, depth and number of files.
Check: each check looks at the file and returns signals, such as “has a macro”.
Decide: the rules turn the signals into one verdict.
Explain: the app shows the message in the user’s language and saves the result.
If the worker crashes or runs out of time, the user sees “Couldn’t check this file”, never a green result.
Tech stack
Part
Choice
Why
Language
Go
One small program to install, and safer than C for reading hostile files
Screen
Wails
Desktop app built with Go and simple web pages
Malware rules
YARA-X
The newer YARA, with an official Go library
Signature check
Windows’ own signature functions
No need to build it yourself
Storage
SQLite file on the PC
History stays with the user
Installer
Built by GitHub Actions
Free, and anyone can see how it was built
Docker is not used for the app, because office staff will not install Docker. The separate worker process does the isolation instead.
How it decides
The verdict comes from simple written rules, not a score. Anyone can read why a file got its result.
Verdict
When
What the user is told
Don’t open
A program pretending to be a document, a program beside an unsigned DLL in a received archive, a script or shortcut inside an archive, or a known malware match
Don’t open it. Call the sender and ask if they really sent it
Be careful
Macros, PDF scripts, an unsigned program, a disk image, or a password-protected archive
Open it only if you expected it and have checked with the sender
Couldn’t check
The file is damaged, too large, locked or timed out
Treat it as risky until someone checks it
No warning signs found
None of the checks found anything
Nothing suspicious was found, but new malware can be missed
The strongest signal wins. Ten small doubts never add up to “Don’t open” on their own.
Every verdict shows at least one reason in plain words.
There is no “safe” verdict and no green tick.
Some real software ships a signed program with an unsigned DLL. The rule therefore applies strongly only to files that arrived in an archive, and this is the first place to look for false alarms.
Safety and testing
Every file Parakh opens may be an attack on Parakh itself, so the tool has to be hard to break.
Starting limits
Limit
Value
Largest file
200 MB
Unpacked size
1 GB in total
Files in one archive
5,000
Archives inside archives
5 levels
Time per file
60 seconds
Rules for the code
Never write unpacked files to disk using the names inside the archive.
Never show text from a file as HTML on the screen.
Never send a file to another program to open it.
Check that YARA rule updates are signed before using them.
Add a SECURITY.md so people can report bugs privately.
Testing
Use harmless test files you make yourself for the public repo, plus the standard EICAR test file.
Keep real malware samples only in an isolated virtual machine. Never put them in the repo or on your work laptop.
Test at least 500 normal office files. Target: fewer than 1 in 100 marked “Don’t open” by mistake.
Run Go’s fuzz testing on every file reader before 1.0.
Watch three non-technical people use it. If they can’t explain the message back to you, rewrite the message.
Repo layout
parakh/  cmd/parakh/        command-line version  cmd/worker/        isolated process that reads files  app/               desktop app and screens  internal/watch/    folder watcher  internal/filetype/ real file type detection  internal/archive/  ZIP reading with limits  internal/checks/   one folder per check  internal/verdict/  rules that decide the result  locales/           English and Hindi messages  rules/             YARA rules and their licences  testdata/          harmless test files only  docs/              user guide and developer guide
Use the Apache 2.0 licence, and check the licence of every YARA rule set before including it.
Build schedule
Version 1.0 takes about six months at 5 to 6 hours a week. Each month ends with something that works.
Month (2027)
Build
Done when
January
Command line, file types, name tricks, ZIP reading with limits
It catches invoice.pdf.exe inside a nested ZIP
February
Program and DLL checks, scripts, shortcuts, verdict rules
A harmless copy of the CA case layout gets “Don’t open”
March
Separate worker process, Office and PDF checks
A crash in the worker never shows a clean result
April
YARA, desktop screen, English and Hindi
A non-technical person can use it without help
May
Folder watcher, installer, private test in one small office
It runs for two weeks without trouble
June
Fuzz testing, fixes, docs, public 1.0
All tests pass and the download is signed
Publish the repo in January with a clear “early version” note. Steady work in public helps your profile more than one big upload.
Launch
Publish the CA firm story and Parakh in the same week.
Record a 30-second video: ZIP arrives, warning appears.
Post it on X, LinkedIn, and the null and OWASP communities.
Submit it to tool showcases at Indian security conferences.
Mark a few easy tasks “good first issue”, especially translations.
Good signs three months after launch: 100 stars, 5 outside contributors, and 10 offices using it. Treat these as goals, not promises.
Cost
Running cost is zero, because there is no server.
Item
Cost
Code, downloads and build on GitHub
Free for public projects
Website on GitHub Pages
Free
Signing the Windows installer
Free if SignPath Foundation accepts the project
Custom domain
Optional, paid yearly
Without signing, Windows warns people about an unknown publisher. Apply once there is a working release, and have a backup plan in case they say no.
Before you write code
☐ Try the four existing tools and note what confuses a normal user
☐ Check that your employment contract lets you own and publish this
☐ Check that the name Parakh is free on GitHub and as a trademark
☐ Ask the CA firm if they would test it in May
