# Windows 11 VM Check

This is a manual desktop check in addition to the hosted Windows Actions job. Use a disposable Windows 11 VM with a standard (non-administrator) user. Use only the harmless fixtures described here; never use malware samples.

## Before installing

1. Open the private `ashrexon/parakh` repository on GitHub and select **Actions**.
2. Open the passing **Parakh CI** run for the exact commit being checked.
3. Under **Artifacts**, download `parakh-windows-validation-logs` and `parakh-windows-validation-installer` and extract them inside the VM.
4. Confirm the logs artifact includes commit-stamped test/vet/install logs and the installer artifact contains `Parakh-0.1.0-Setup.exe`.
5. Compare the commit hash in the logs with the commit shown on the workflow run.

## Install and launch

1. Double-click `Parakh-0.1.0-Setup.exe`.
2. If Windows asks for confirmation because the installer is unsigned, verify that the file came from the private workflow artifact, then choose **Run** for this test VM only.
3. On the component-choice screen, confirm **Start Parakh quietly when I sign in to Windows** is unchecked. Leave it off for this first launch.
4. Complete the per-user install. If WebView2 is missing, allow the Microsoft bootstrapper to install it, then finish the Parakh setup.
5. Open **Start**, search for **Parakh**, and launch it.
6. Confirm the main screen appears and the coverage note says known-malware rules are not included yet.
7. Open **Settings** and confirm start-at-sign-in is off. Turn it on, confirm the setting message, then turn it back off so the VM does not retain an auto-start preference.
8. Close the window with its close button. Confirm Parakh remains in the system tray. Open the tray menu, choose **Open Parakh**, and confirm the window returns.

## Harmless file checks

1. In the VM, create a text file named `office-note.txt` with the text `Harmless Parakh Windows VM check`.
2. In Parakh, select that file using the file picker. Confirm the result is not described as “safe” and includes the coverage limitation.
3. Create or copy a harmless text fixture named `invoice.pdf.exe` that contains text only. Select it in Parakh and confirm the misleading double extension is called out. Do not rename a real program for this check.
4. Use a harmless password-protected PDF only if one is already available for testing. Confirm the result says Parakh could not inspect it and asks for an accessible copy or IT help. Do not upload it.
5. Open **History** and confirm the new results appear. Export a report and confirm it includes the known-malware-rules limitation.

## Watcher and removal

1. Add a temporary VM folder through the watched-folder controls.
2. Create a harmless text file named `invoice.pdf.exe` in that folder and wait for a Windows notification. Select it and confirm the result opens in Parakh. This filename-only fixture is a warning test, not a program and must not be run.
3. Change the app language to Hindi, create another harmless text file named `notice.pdf.exe`, and confirm the next notification is in Hindi.
4. Use **Pause watching** in the tray menu. Confirm the watched-folder status visibly says **PAUSED**. Add a file and confirm it is not checked while paused; choose **Resume watching** and confirm new files are checked again.
5. Confirm no Windows notification appears for a normal harmless text file with no warning signs.
6. Choose **Quit** in the tray menu, then relaunch Parakh from Start. Remove the temporary folder from the watch list.
7. Open **Settings > Apps > Installed apps**, select **Parakh**, then choose **Uninstall**.
8. Confirm Parakh is absent from Start and Installed apps. Confirm user history and settings are preserved if the uninstall prompt says they are retained.
9. Leave harmless test files in the disposable VM and do not use them for anything else.

## Record the result

Record the Windows edition/build, VM provider, workflow commit, whether WebView2 was already installed, each checklist result, and any screenshots or errors. Do not include private client files or secrets. A failed step stays failed; do not infer success from the CI log alone.

The hosted Windows workflow also starts the installed app against a disposable watched folder and verifies that a new harmless disguised-program fixture appears in local history as “Don't open.” UI screenshots are browser-rendered CI captures; they do not prove native Windows toast appearance or tray interaction. The owner VM check above is the right place to confirm those native interactions.
