# Parakh User Guide

Parakh is an early local file-triage app. It checks files on this computer and explains warning signs before you open them. It does not run, preview, upload, or delete the selected file.

During Windows setup, **Start Parakh quietly when I sign in to Windows** is an optional unchecked choice. Enable it only if you want Parakh to start in the system tray after sign-in. You can also turn this setting on or off later from **Settings**.

## Check a File

1. Open Parakh and choose English or Hindi in the top bar.
2. Choose a file, drop up to ten files, or choose a folder for a bounded batch check.
3. Read the instruction and the reasons. `Couldn’t check` means the inspection did not finish; treat that item as unchecked.
4. Open technical details to review the detected type, SHA-256, signature state, and which checks completed.
5. Save a text report if you need to share the result with your IT contact.

`No warning signs found` is not a claim that a file is safe. New and unknown threats can be missed. Keep your normal endpoint protection enabled. Known-malware rules are not included yet; the only bundled YARA-X rule is a harmless EICAR test signature, not broad malware coverage. Older `.doc`, `.xls`, and `.ppt` files get a bounded macro-storage check. Password-protected PDFs receive a distinct incomplete-check explanation.

## Automatic Folder Checks

While Parakh is open, it monitors `~/Downloads` if that directory exists. Use **Add folder** to monitor another folder, including the folder where a messaging app saves files. It checks direct regular-file children only, does not follow links, ignores common `.part` and `.crdownload` partial-download names, and waits for file size and modification time to remain unchanged across three observations. Existing files are not scanned when monitoring starts.

Each polling pass considers at most 16,384 directory entries and schedules at most ten checks. A limit or unreadable folder produces a notice; items outside the limit are not checked. Monitoring stops when Parakh closes. The current default path is `~/Downloads`; redirected Windows Downloads locations may need to be added manually.

## Local Data

History is stored in the current user's application data folder, up to 500 results. It contains file names, hashes, results, and timestamps, not file bytes or original full paths. Watched-folder settings contain the chosen folder paths. Removing a history entry does not remove its source file. Uninstalling Parakh preserves local history and watch settings; remove those settings separately if you want them gone.

## What To Do With a Warning

- `Don’t open`: leave the file unopened and ask your IT/security contact to review the report.
- `Be careful`: do not rely on the filename or sender alone; verify through a separate trusted channel.
- `Couldn’t check`: treat the file as unchecked and ask for help rather than retrying it by opening it.

Parakh is not an antivirus replacement or an incident-response tool. If you already opened a suspicious file, disconnect the affected computer from the network and contact your IT/security support. Do not delete evidence before responders advise you.

On Windows, the installer can contact Microsoft through the WebView2 Evergreen bootstrapper if the runtime is missing. That setup traffic is separate from file checking; Parakh does not send the selected file to Microsoft or another service.
