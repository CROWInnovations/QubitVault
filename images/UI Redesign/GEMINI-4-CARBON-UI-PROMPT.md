# How to Prompt Gemini 4 Carbon to Build This Complete UI, Standalone Binary & Commercial Windows Installer/Uninstaller

Copy and paste the master prompt template below (replacing `[APP NAME]`, `[CLI ALIAS]`, `[VENDOR NAME]`, and `[TOOLBAR ACTIONS]` with your project's details) whenever you want **Gemini 4 Carbon** to build a complete, ship-ready cross-platform desktop utility with **this exact flush UI**, **unlimited-size standalone binaries**, and a **fully furnished Windows Installer & Uninstaller**—without missing any of the real-world desktop, binary, or installer details on the first pass.

---

## Master Copy-Paste Prompt for Gemini 4 Carbon (UI + Standalone Binary + Windows Installer/Uninstaller)

```text
Build [APP NAME] (by [VENDOR NAME]) as a native cross-platform C# (.NET + Avalonia) desktop application, synchronous CLI ([CLI ALIAS]), and commercial-grade Windows x64 Installer & Uninstaller. Follow every UI, binary, compatibility, and installer requirement below with zero shortcuts:

===============================================================================
PART 1 — DESKTOP UI & UX CONTRACT (FLUSH ZERO-BOX DESIGN, LIGHT/DARK MODE)
===============================================================================
1. 4-ROW SHELL GEOMETRY (STRICTLY NO CARD BOXES & NO DEAD GAPS):
   - Top Brand Header (~120–140 px tall, full width, #FFFFFF background in Light mode, 1px #DFE3ED bottom border):
     Display the panoramic brand banner flush-left/center, and place only compact utility controls on the far right: [Light/Dark Moon-Sun Icon], "Settings", and "About" (which opens a dedicated modal popup dialog with version, encryption/capability specs, vendor URL, and required open-source attribution).
   - Labeled Icon Action Toolbar (78 px tall, #FAFBFE background, 1px #DFE3ED bottom border):
     Horizontal toolbar of 84 px wide icon-over-label buttons (27 px crisp vector outline icons with distinct semantic accent colors + 13 px semibold labels below). Separate logical button groups with thin 38 px vertical 1px #DFE3ED dividers. Highlight the active toolbar tab with a soft lavender pill (#EEE9FF fill, #5326BA text, 7 px radius) and hover/discover lift feedback.
     Toolbar commands: [TOOLBAR ACTIONS — e.g., Add, Extract, Test | Browse, Checksum | USB vault, Keys, Tools].
   - Main Workspace (Choose Variant A or Variant B to match the tool):
     * Variant A — Full-Width Flush Utility Pages + Explicit Target Picker + Bottom Selected-Targets Table (Preferred for Archivers & System Utilities):
       - NEVER pre-load a default user directory on startup (open cleanly with 0 targets selected).
       - Provide explicit "+ Select Directory..." and "+ Select File(s)..." buttons (plus drag-and-drop) at the top-right of the page header, and display chosen items in a structured bottom table (columns: Drive, Directory Location, Selected Folder / File Name(s), Files / Type, Total Size [right-aligned tabular-nums], Modified, Remove).
       - Use the full window width in balanced 2-column flush borderless sections separated ONLY by bold uppercase section titles and a thin 1px #DFE3ED horizontal rule — NEVER wrap sections inside square/rounded card boxes or cram forms into a narrow sidebar.
     * Variant B — Split File-Explorer + 400 px Right Contextual Task Pane (When Building a Live Folder Browser):
       - Left 1fr table (#FFFFFF): 48 px Breadcrumb + "Search files" bar, 37 px sortable #F7F8FC header ([Checkbox], Name, Type, Size, Modified), 48 px rows with 1px #EDF0F5 dividers (#F1EDFF selected fill), and a #F5F6FB selection summary bar.
       - Right 400 px Contextual Task Pane (#FAFBFE, 1px #DFE3ED left border, collapsing below 960 px): show only the active tool's primary 3–5 fields (36 px inputs/dropdowns, 1px #CCD3E1 border, 6 px radius), tuck advanced settings under borderless "▸ Options" disclosure links, and pin ONE full-width primary CTA button (#683AD7, 42 px height, 7 px radius).
   - Bottom Status & Attribution Bar (36–38 px tall, #F7F8FC background, 1px #DFE3ED top border):
     Left: "<App Name> <Version>". Center: required license/original-creator attribution centered horizontally. Right: live verified status readout.

2. DIALOGS, RIGHT-CLICK POPUPS & UI THREAD RESPONSIVENESS:
   - Modal Step Dialogs: Collect passphrases (with confirm + show/hide toggle + Enter-key submission) and destructive confirmations in clean 420–480 px modal dialogs when clicking the primary action button. Never store secrets in UI draft state or ship fake sample data.
   - Lightweight Standalone Right-Click Popups: Right-clicking a file in Explorer/Linux for quick actions (e.g., "Compute Hash", "Quick Archive", "Extract Here", "Test Integrity") MUST open a fast, compact standalone popup window for that single target — never open the full main dashboard just to display a file hash.
   - Non-Blocking Async Execution: Run all file I/O, compression, hashing, archive browsing/renaming/deleting, and cryptographic key derivation on background worker threads (Task.Run) with disabled-button guards and clear modal error popups so the UI and 3D animations never freeze.

3. LIGHT & DARK PALETTE TOKENS + TRUE 1:1 FONT SCALING:
   - Light Mode (Default): Canvas #FFFFFF, Pane/Toolbar #FAFBFE, Sub-bar/Footer #F7F8FC, Hairlines #DFE3ED, Row dividers #EDF0F5, Input border #CCD3E1, Primary ink #20283D, Secondary ink #58667F, Primary accent #683AD7 (hover #5324B4), Active/Note pill #EEE9FF (#4E319A text), Selected row #F1EDFF, Destructive red #DC2626.
   - Dark Mode (1-Click Header Moon/Sun Toggle): Canvas #0F1420, Pane/Toolbar #151C2C, Sub-bar/Footer #121826, Hairlines #253047, Row dividers #1C2538, Input border #33415E, Primary ink #EEF2FF, Secondary ink #94A3B8, Primary accent #7C4DFF, Active/Note pill #261E47, Selected row #221B40.

===============================================================================
PART 2 — STANDALONE BINARY & CROSS-SYSTEM COMPATIBILITY REQUIREMENTS
===============================================================================
1. CLEAN SINGLE-FILE BINARIES ONLY (ZERO HELPER SCRIPTS):
   - Produce ONLY self-contained single-file executables in dist/:
     * Windows Standalone GUI + CLI: <AppName>.exe
     * Windows Graphical & Silent Installer/Uninstaller: <AppName>-Setup.exe
     * Linux Standalone GUI + CLI + Self-Installer: <cli>-linux-x64
   - NEVER ship .bat, .cmd, .ps1, .sh, or .py wrapper scripts, and strip all local build/debug paths (-p:DebugType=None -p:DebugSymbols=false -p:PathMap=...).

2. UNLIMITED 64-BIT DISK STREAMING (NO 2 GB OR IN-MEMORY CAPS):
   - NEVER use File.ReadAllBytes, MemoryStream payload buffers, or 32-bit int offsets for file data.
   - Stream all packing, compression, AEAD chunk encryption/decryption, multi-volume splits (.part001), Reed-Solomon parity (.par), and multi-pass file shredding using 64-bit (long) disk streams, staging temporary files in the destination drive/folder so multi-gigabyte and multi-terabyte files never hit .NET's 2 GB array limit or overflow C:\Temp.

3. WINDOWS GUI vs. SYNCHRONOUS CONSOLE CLI SUBSYSTEM SPLIT:
   - Keep <AppName>.exe compiled as WINDOWS_GUI (WinExe) so double-clicking, Explorer right-click popups, and USB auto-run never flash a black console window.
   - Configure the installed Windows CLI binary (<cli>.exe, with UTF-8 console encoding) as WINDOWS_CUI (PE Subsystem = 3) so PowerShell and CMD wait synchronously, capture stdout/stderr without forcing pipes, return exact $LASTEXITCODE values, and support interactive hidden password prompts just like 7z.exe.
   - On Linux without $DISPLAY or $WAYLAND_DISPLAY (headless SSH), detect headless mode cleanly before initializing X11/Wayland and print a helpful CLI usage hint instead of throwing an unhandled display exception.

4. CROSS-COMPUTER PORTABILITY & LOCKED-DOWN OS RESILIENCE:
   - Default hardware/PC-binding ("System Lock") to OFF (opt-in) so archives and 1-to-N Multi-USB RAID-0 drives move seamlessly across different computers, USB controllers, drive letters, and arbitrary USB port orders (discovering member drives by cryptographic array UUID, auto-locking within 2 seconds if any active RAID-0 drive is yanked, and auto-healing interrupted writes via Copy-on-Write + encrypted transaction journals).
   - Detect Windows USB drives in < 1 ms via non-elevated native Win32 DeviceIoControl (IOCTL_STORAGE_QUERY_PROPERTY with metadata-only access 0) rather than spawning powershell.exe (which adds cold-start lag and fails when PowerShell/WMI is blocked by corporate AppLocker/WDAC).
   - When embedding the portable app onto encrypted USB drives, embed both Windows (<AppName>.exe + Autorun.inf) and Linux (<AppName>) standalone binaries whenever available and free space permits.
   - Use conditioned cryptographic randomness (OS/hardware CSPRNG mixed through HKDF-SHA-512 into a prediction-resistant NIST SP 800-90A HMAC_DRBG(SHA-512) sized to each PQC algorithm's exact KeyGen/Encaps/Sign seed format), skip inaccessible/reparse-point subfolders safely during recursive scans, and provide safe state-directory fallbacks when HOME / LOCALAPPDATA are unset.

===============================================================================
PART 3 — COMMERCIAL WINDOWS INSTALLER & UNINSTALLER (<AppName>-Setup.exe & Uninstall.exe)
===============================================================================
Build <AppName>-Setup.exe as a pure native 64-bit (/platform:x64, PE Machine 0x8664) self-contained graphical & silent installer that also extracts a lightweight standalone Uninstall.exe (< 1 MB) into the target folder. Include ALL standard commercial Windows installer/uninstaller capabilities:

1. NATIVE x64 ARCHITECTURE, WIN32 MANIFEST & FILE DETAILS ("PROPERTIES -> DETAILS"):
   - Compile strictly with /platform:x64 so ProgramFiles resolves to "C:\Program Files" (never WOW64 "Program Files (x86)") and HKLM writes to native 64-bit registry keys.
   - Embed a Win32 application manifest (/win32manifest) declaring requestedExecutionLevel="asInvoker" (so Local User installs never demand admin rights), Windows 10/11 <supportedOS> compatibility GUIDs (eliminating false Windows Program Compatibility Assistant warnings on close), PerMonitorV2 High-DPI awareness, and longPathAware.
   - Populate [assembly: AssemblyTitle, AssemblyDescription, AssemblyCompany, AssemblyProduct, AssemblyCopyright, AssemblyVersion, AssemblyFileVersion] so Explorer Properties -> Details and Task Manager show complete vendor/version metadata on both <AppName>-Setup.exe and Uninstall.exe (never 0.0.0.0).

2. LOCAL USER vs. EVERYONE SCOPE + SAFE PATH QUOTING:
   - Prompt clearly between:
     * Local User Only (Default — %LOCALAPPDATA%\Programs\<AppName>, HKCU shell menus, User PATH, zero UAC/Admin required).
     * Everyone / All Users (C:\Program Files\<AppName>, HKLM shell menus, System PATH, elevates cleanly on Install/Uninstall click via Verb="runas").
   - Set UseMnemonic = false on all WinForms labels/checkboxes/buttons so "&" is never swallowed, and normalize/escape trailing backslashes in directory arguments (QuoteArg) so CommandLineToArgvW never corrupts elevated CLI flags.

3. PRE-INSTALL SHA-384 INTEGRITY CHECK, SINGLE-INSTANCE GUARD & UPGRADE ROLLBACK:
   - Seal the embedded payload archive with a 48-byte SHA-384 footer digest and verify it in constant time BEFORE stopping running app instances or modifying any existing installed file (aborting safely if the download is truncated or corrupted).
   - Guard interactive GUI windows with a Local\ mutex (scoped strictly to interactive GUI mode so elevated --silent --system UAC child processes never deadlock).
   - Snapshot existing installed files to .bak backups before extraction (with retry backoff for transient antivirus file scans) and automatically roll back to the previous working files if any disk/extraction error occurs mid-upgrade.

4. LIVE ZERO-LAG 0%–100% PROGRESS BAR, DISK-SPACE CHECK & LICENSE VIEWER:
   - Display required disk space vs. live target-drive free space and auto-detect "New Install" vs. "Upgrade / Reinstall" on the target folder.
   - Include an "I accept the Apache-2.0 License Agreement" checkbox plus a clickable "View License & Attribution" link opening a scrollable modal with the embedded LICENSE and NOTICE files (and extract LICENSE + NOTICE into the install folder).
   - Run all install/uninstall work on a background thread (updating UI via BeginInvoke) with an instant-painted custom 0%–100% progress bar (avoiding Win32 msctls_progress32's 400 ms animation lag) and live step-by-step status text so the window never freezes.
   - In --silent CLI mode, never spawn persistent background watcher daemons inside the installer's process tree so Start-Process -Wait, Winget, SCCM, and CI pipelines exit immediately on completion.

5. COMPLETION POPUPS, STANDALONE Uninstall.exe & SELF-CLEANING %TEMP% BOUNCE:
   - Install Completion Popup: At 100%, display an itemized "Installation Complete" dialog (scope, target path, installed binaries including Uninstall.exe, registered Explorer menus, PATH, and shortcuts), switch "Close" to "Finish", and ask "Would you like to launch <AppName> now?" (Yes/No).
   - Dedicated Uninstall.exe & Windows Installed Apps Registration: Write the lightweight stub as <InstallDir>\Uninstall.exe, create a Start Menu "Uninstall <AppName>" shortcut, register complete Windows Settings -> Installed Apps metadata (UninstallString, QuietUninstallString, DisplayName, DisplayVersion, Publisher, InstallLocation, InstallScope, InstallDate, DisplayIcon, EstimatedSize, URLInfoAbout, HelpLink, NoModify, NoRepair), and broadcast WM_SETTINGCHANGE ("Environment" with 1500 ms SMTO_ABORTIFHUNG timeout) so new terminals see PATH changes immediately without signing out.
   - Full Graphical & Self-Cleaning Uninstall Flow: When Uninstall.exe is launched from inside <InstallDir> (or from Windows Installed Apps), automatically bounce a temporary copy through %TEMP% so <InstallDir>\Uninstall.exe and the empty <InstallDir> folder can be deleted without Windows file-lock errors (while preserving any unrelated user files). Prompt for confirmation first (including an UNCHECKED-by-default "Also remove saved settings & local keyring" option), run the 0%–100% removal progress bar, show an itemized "Uninstall Complete" popup listing every removed binary, shortcut, menu, PATH, and registry entry, and clean up the temporary %TEMP% uninstaller on exit.
```

---

## One-Paragraph Quick Steering Prompt (Short Form)

If you want to steer **Gemini 4 Carbon** in a single concise paragraph:

> *"Build `[APP NAME]` as pure single-file x64 executables (`<App>.exe` `WINDOWS_GUI`, `<cli>.exe` synchronous `WINDOWS_CUI`, `<App>-Setup.exe` native `/platform:x64` installer + standalone `Uninstall.exe`, and `<cli>-linux-x64`—zero `.bat`/`.ps1`/`.sh`/`.py` scripts) using a **Daylight-First Flush Zero-Box UI** (`#FFFFFF` canvas, `#FAFBFE` 78 px colored-icon toolbar, `1px #DFE3ED` section hairlines with **zero card boxes**, `#683AD7` primary buttons, 1-click Light/Dark header toggle, `About` modal popup, zero pre-loaded startup folder with explicit file/folder picker buttons + bottom target table, lightweight standalone right-click popups, and non-blocking `Task.Run` actions). Stream all data in 64-bit disk chunks (no 2 GB `MemoryStream`/`ReadAllBytes` limits), default hardware `System Lock` to `OFF` for cross-PC/any-port USB portability with `< 1 ms` native Win32 USB bus probing, and equip `<App>-Setup.exe` & `Uninstall.exe` with a Win32 Win10/11 `asInvoker` + `PerMonitorV2` DPI manifest, Explorer `Details` version info, pre-install `SHA-384` corruption check, `.bak` upgrade rollback, `Local User` vs. `Everyone` UAC scope, `LICENSE`/`NOTICE` viewer, live `0%–100%` progress bar with free-space readout, `WM_SETTINGCHANGE` `PATH` broadcast, `%TEMP%` self-cleaning folder removal, opt-in keyring deletion, and itemized Install/Uninstall completion popups."*
