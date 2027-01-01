# Master Prompt Template for Gemini 4 Carbon: Flush Desktop UI, Standalone Windows/Linux Binaries & Commercial Windows Installer/Uninstaller

Copy and paste the master prompt template below—filling in only the **`PROJECT VARIABLES`** block at the top—whenever you want **Gemini 4 Carbon** to build a ship-ready Windows (and cross-platform) desktop application, synchronous CLI, and commercial Windows Installer & Uninstaller without missing any UI, binary, compatibility, or installer standard.

---

## Master Copy-Paste Prompt for Gemini 4 Carbon

```text
PROJECT VARIABLES (FILL IN FOR THIS PROJECT):
- APP_NAME          : [e.g., QUBIT VAULT]
- EXE_NAME          : [e.g., QubitVault]           (produces <EXE_NAME>.exe & <EXE_NAME>-Setup.exe)
- CLI_ALIAS         : [e.g., qz]                   (produces <CLI_ALIAS>.exe on Windows & <CLI_ALIAS>-linux-x64 on Linux)
- VENDOR_NAME       : [e.g., CROW Innovations]
- VENDOR_URL        : [e.g., https://crowinnovations.com]
- VERSION           : [e.g., 1.0.0]
- LICENSE_TYPE      : [e.g., Apache-2.0]           (plus any required attribution notice in NOTICE)
- FILE_EXTENSIONS   : [e.g., .qz, .pqc7z — or "None" if the app does not register custom file types]
- TOOLBAR_ACTIONS   : [e.g., Add, Extract, Test | Browse, Checksum | USB vault, Keys, Tools]
- UI_WORKSPACE_MODE : [Variant A (Full-Width Utility Pages + Target Picker) OR Variant B (Split File-Explorer + 400px Task Pane)]
- OPTIONAL_MODULES  : [List only what applies — e.g., "Post-Quantum Archiving, Multi-USB RAID-0 Vaults" — omit anything not listed here!]

Build APP_NAME (by VENDOR_NAME) as a native cross-platform C# (.NET + Avalonia) desktop application, synchronous CLI (CLI_ALIAS), and commercial-grade Windows x64 Installer & Uninstaller. Strictly honor exact scope (implement ONLY the features requested for this project plus the universal UI, binary, and installer standards below—never invent unrequested tabs or domain features).

===============================================================================
PART 1 — DESKTOP UI & UX CONTRACT (FLUSH ZERO-BOX DESIGN, LIGHT/DARK MODE)
===============================================================================
1. 4-ROW SHELL GEOMETRY (STRICTLY NO CARD BOXES & NO DEAD GAPS):
   - Top Brand Header (~120–140 px tall, full width, #FFFFFF background in Light mode, 1px #DFE3ED bottom border):
     Display the panoramic brand banner flush-left/center, and place only compact utility controls on the far right: [Light/Dark Moon-Sun Icon], "Settings", and "About" (which opens a dedicated modal popup dialog showing VERSION, capability specs, VENDOR_URL, and LICENSE_TYPE / attribution).
   - Labeled Icon Action Toolbar (78 px tall, #FAFBFE background, 1px #DFE3ED bottom border):
     Horizontal toolbar of 84 px wide icon-over-label buttons (27 px crisp vector outline icons with distinct semantic accent colors + 13 px semibold labels below). Separate logical button groups with thin 38 px vertical 1px #DFE3ED dividers. Highlight the active toolbar tab with a soft lavender pill (#EEE9FF fill, #5326BA text, 7 px radius) and subtle hover/discover feedback.
     Toolbar commands: TOOLBAR_ACTIONS.
   - Main Workspace (Implement UI_WORKSPACE_MODE):
     * Variant A — Full-Width Flush Utility Pages + Explicit Target Picker + Bottom Selected-Targets Table (Default for Utilities & Tools):
       - NEVER pre-load a default user directory on startup (open cleanly with 0 targets selected).
       - Provide explicit "+ Select Directory..." and/or "+ Select File(s)..." buttons (plus drag-and-drop) at the top-right of the page header, and display chosen items in a structured bottom table (columns: Drive, Directory Location, Selected Folder / File Name(s), Files / Type, Total Size [right-aligned tabular-nums], Modified, Remove).
       - Use the full window width in balanced 2-column flush borderless sections separated ONLY by bold uppercase section titles and a thin 1px #DFE3ED horizontal rule — NEVER wrap sections inside square/rounded card boxes, and NEVER cram full forms into a narrow sidebar.
     * Variant B — Split File-Explorer + 400 px Right Contextual Task Pane (When Building a Live Folder Browser):
       - Left 1fr table (#FFFFFF): 48 px Breadcrumb + "Search files" bar, 37 px sortable #F7F8FC header ([Checkbox], Name, Type, Size, Modified), 48 px rows with 1px #EDF0F5 dividers (#F1EDFF selected fill), and a #F5F6FB selection summary bar.
       - Right 400 px Contextual Task Pane (#FAFBFE, 1px #DFE3ED left border, collapsing below 960 px): show only the active tool's primary 3–5 fields (36 px inputs/dropdowns, 1px #CCD3E1 border, 6 px radius), tuck advanced settings under borderless "▸ Options" disclosure links, and pin ONE full-width primary CTA button (#683AD7, 42 px height, 7 px radius).
   - Bottom Status & Attribution Bar (36–38 px tall, #F7F8FC background, 1px #DFE3ED top border):
     Left: "<APP_NAME> <VERSION>". Center: required license/creator attribution centered horizontally. Right: live verified status readout.

2. DIALOGS, LIVE PROGRESS MODALS, RIGHT-CLICK POPUPS & UI THREAD RESPONSIVENESS:
   - Modal Step Dialogs & Proper ShowDialog Awaiting: Collect passphrases/secrets (with confirm + show/hide toggle + Enter-key submission) and destructive confirmations in clean 420–480 px modal dialogs. ALWAYS `await dlg.ShowDialog(owner)` directly (never resolve a TaskCompletionSource inside `dlg.Closed` while discarding `_ = dlg.ShowDialog(owner)`, which races Win32 owner HWND re-enablement and drops sequential popups!). Use single-button ("OK" / "Done") dialogs for alerts/results, reserving two-button ("Cancel" + "Confirm") dialogs strictly for Yes/No choices.
   - Universal 0%–100% Progress & Completion Modal on Every Operation: Every create, extract, test, hash, keygen, benchmark, repair, or device operation MUST open an immediate 0%–100% progress modal (fed by real streaming byte/stage progress, with an instant-fill bar that never lags on fast < 20 ms jobs) that transitions in-place to "✓ 100% Complete" (or "✕ Failed" in red) and STAYS ON SCREEN displaying the full result/error summary until the user clicks "Done" or presses Enter.
   - Lightweight Standalone Right-Click Popups: Explorer/file-manager right-click quick actions (e.g., "Compute Hash", "Quick Action", "Test") MUST open a fast, compact standalone popup window (with its own inline 0%–100% progress bar) for that single file — never launch the heavy main dashboard for a quick single-file popup task.
   - Non-Blocking Async Execution: Run all file I/O, heavy processing, network/device probes, and cryptography on background worker threads (Task.Run) with disabled-button guards so the UI and animations never freeze.

3. LIGHT & DARK PALETTE TOKENS + TRUE 1:1 FONT SCALING:
   - Light Mode (Default): Canvas #FFFFFF, Pane/Toolbar #FAFBFE, Sub-bar/Footer #F7F8FC, Hairlines #DFE3ED, Row dividers #EDF0F5, Input border #CCD3E1, Primary ink #20283D, Secondary ink #58667F, Primary accent #683AD7 (hover #5324B4), Active/Note pill #EEE9FF (#4E319A text), Selected row #F1EDFF, Destructive red #DC2626.
   - Dark Mode (1-Click Header Moon/Sun Toggle): Canvas #0F1420, Pane/Toolbar #151C2C, Sub-bar/Footer #121826, Hairlines #253047, Row dividers #1C2538, Input border #33415E, Primary ink #EEF2FF, Secondary ink #94A3B8, Primary accent #7C4DFF, Active/Note pill #261E47, Selected row #221B40.
   - Map user font-size settings at true 1:1 pixel scale and prevent text clipping on headers, pills, and dropdowns.

===============================================================================
PART 2 — STANDALONE WINDOWS & LINUX BINARY ENGINEERING STANDARDS
===============================================================================
1. CLEAN SINGLE-FILE BINARIES, MULTI-SIZE ICON, MANIFEST & AV HYGIENE:
   - Produce ONLY self-contained single-file executables in dist/ (ZERO .bat, .cmd, .ps1, .sh, or .py wrapper scripts anywhere in the repo or dist/):
     * Windows Standalone GUI + CLI: <EXE_NAME>.exe
     * Windows Graphical & Silent Installer/Uninstaller: <EXE_NAME>-Setup.exe
     * Linux Standalone GUI + CLI + Self-Installer: <CLI_ALIAS>-linux-x64
   - Multi-Resolution Windows Icon (.ico): Embed a true multi-layer .ico containing 16, 24, 32, 48, 64, 128, and 256 px PNG-compressed frames on BOTH <EXE_NAME>.exe and <EXE_NAME>-Setup.exe so Taskbar, Alt-Tab, title bars, and Explorer Small/Large/Extra-Large icons are razor-sharp.
   - Main App Manifest & File Details: Embed full PE version info (Version, Company, Product, Copyright) AND a Windows 10/11 application manifest (asInvoker, PerMonitorV2 High-DPI, and longPathAware=true for > 260-char paths) on <EXE_NAME>.exe itself—not just the installer.
   - Antivirus False-Positive Prevention & Clean Paths: NEVER use UPX, binary packers, IL obfuscators, or RWX shellcode patterns that trigger heuristic Windows Defender quarantines on unsigned binaries. Strip all local machine/debug paths (-p:DebugType=None -p:DebugSymbols=false -p:Deterministic=true -p:PathMap=...) and handle missing/cleaned %TEMP%\.net single-file extraction directories gracefully.

2. PORTABLE MODE vs. INSTALLED MODE STATE ISOLATION:
   - NEVER write settings, logs, or temp files inside AppContext.BaseDirectory when installed under "C:\Program Files" or "/opt" (which fails with UnauthorizedAccessException for non-admin users).
   - Store user state in %LOCALAPPDATA%\<EXE_NAME> on Windows ($XDG_DATA_HOME/<cli> or ~/.local/share/<cli> on Linux, with safe %TEMP% fallbacks if HOME/LOCALAPPDATA are unset in containers/services). Support isolated portable local state ONLY when an explicit portable marker (e.g., portable.flag or self-contained USB vault folder) is present on a writable volume.

3. WINDOWS GUI vs. SYNCHRONOUS CONSOLE CLI SUBSYSTEM SPLIT:
   - Keep <EXE_NAME>.exe compiled as WINDOWS_GUI (WinExe) so desktop launches, Explorer right-click popups, and background watchers never flash a black console window.
   - Configure the installed Windows CLI binary (<CLI_ALIAS>.exe, with UTF-8 console encoding) as WINDOWS_CUI (PE Subsystem = 3) so PowerShell, CMD, and scripts wait synchronously, capture stdout/stderr without forcing pipes, read exact $LASTEXITCODE values, and support interactive hidden prompts just like 7z.exe or git.exe.
   - On Linux without $DISPLAY or $WAYLAND_DISPLAY (headless SSH), detect headless mode cleanly before starting X11/Wayland and print a clear CLI help hint instead of crashing.

4. UNLIMITED 64-BIT STREAMING & LOCKED-DOWN ENTERPRISE COMPATIBILITY:
   - Never load user files or large payloads via File.ReadAllBytes, in-memory MemoryStream buffers, or 32-bit int offsets; stream all file processing in 64-bit (long) disk chunks, staging temporary files in the destination directory so > 2 GB / multi-TB workloads never hit .NET's 2 GB array cap or fill C:\Temp.
   - Skip inaccessible/locked folders and symlink/junction reparse loops safely during recursive directory scans (IgnoreInaccessible = true, AttributesToSkip |= ReparsePoint).
   - Avoid spawning powershell.exe or wscript.exe at runtime for hardware/system queries when direct Win32 APIs exist (e.g., use non-admin Win32 DeviceIoControl IOCTL_STORAGE_QUERY_PROPERTY with desiredAccess=0 for < 1 ms drive/USB bus detection on AppLocker/WDAC corporate PCs).

5. [OPTIONAL MODULES — INCLUDE ONLY WHEN LISTED IN OPTIONAL_MODULES ABOVE]:
   - [If Post-Quantum Cryptography / Archiving Is Included]: Use NIST FIPS 203 ML-KEM hybrid key exchange (HKDF-SHA-384/512), FIPS 204 ML-DSA / FIPS 205 SLH-DSA signatures, Argon2id, and 256-bit AEAD (AES-256-GCM / ChaCha20-Poly1305) seeded via OS/hardware entropy conditioned through HKDF-SHA-512 -> NIST SP 800-90A HMAC_DRBG(SHA-512) matching each algorithm's exact seed format; support split volumes (.part001), compound streams (.tar.zst/.tar.gz/.gz), and streaming parity (.par).
   - [If Portable Multi-USB / Hardware Vaulting Is Included]: Default hardware "System Lock" to OFF (opt-in) so 1-to-N USB drives move across different PCs and any USB port order (re-anchoring by array UUID), auto-lock within 2 seconds on live drive unplug, heal interrupted writes via Copy-on-Write + encrypted journals, and embed both Windows (<EXE_NAME>.exe + Autorun.inf) and Linux (<EXE_NAME>) binaries onto the USB drives when space permits.

===============================================================================
PART 3 — COMMERCIAL WINDOWS INSTALLER & UNINSTALLER (<EXE_NAME>-Setup.exe & Uninstall.exe)
===============================================================================
Build <EXE_NAME>-Setup.exe as a pure native 64-bit (/platform:x64, PE Machine 0x8664) self-contained graphical & silent installer that also extracts a lightweight standalone Uninstall.exe (< 1 MB) into the target folder:

1. NATIVE x64 ARCHITECTURE, WIN32 MANIFEST & FILE DETAILS ("PROPERTIES -> DETAILS"):
   - Compile strictly with /platform:x64 so ProgramFiles resolves to "C:\Program Files" (never WOW64 "Program Files (x86)") and HKLM writes to native 64-bit registry keys.
   - Embed a Win32 application manifest (/win32manifest) declaring requestedExecutionLevel="asInvoker" (so Local User installs never demand admin rights), Windows 10/11 <supportedOS> compatibility GUIDs (eliminating false Windows Program Compatibility Assistant popups), PerMonitorV2 High-DPI awareness, and longPathAware=true.
   - Populate [assembly: AssemblyTitle, AssemblyDescription, AssemblyCompany, AssemblyProduct, AssemblyCopyright, AssemblyVersion, AssemblyFileVersion] so Explorer Properties -> Details and Task Manager show complete vendor/version metadata on both <EXE_NAME>-Setup.exe and Uninstall.exe (never 0.0.0.0).

2. LOCAL USER vs. EVERYONE SCOPE, CLI SWITCH CONTRACT & SAFE QUOTING:
   - Prompt clearly in the GUI between:
     * Local User Only (Default — %LOCALAPPDATA%\Programs\<EXE_NAME>, HKCU shell menus, User PATH, zero UAC/Admin required).
     * Everyone / All Users (C:\Program Files\<EXE_NAME>, HKLM shell menus, System PATH, elevates cleanly on Install/Uninstall click via Verb="runas").
   - Support standard automated/enterprise CLI switches on both <EXE_NAME>-Setup.exe and Uninstall.exe:
     --silent (or /S), --user, --system, --install-dir <path> (or /D=<path>), --uninstall (or /UNINSTALL), --no-registry, --no-path, --no-shortcuts, --purge-user-data, --log <filepath>, and --help (or /?), returning exit code 0 on success and non-zero exit codes on any validation, disk-space, integrity, UAC, or I/O failure (never log secrets in --log).
   - Set UseMnemonic = false on all WinForms labels/checkboxes/buttons so "&" is never swallowed, and normalize/escape trailing backslashes in directory arguments (QuoteArg) so CommandLineToArgvW never corrupts elevated CLI flags.

3. PRE-INSTALL SHA-384 INTEGRITY CHECK, SINGLE-INSTANCE GUARD & UPGRADE ROLLBACK:
   - Seal the embedded payload archive with a 48-byte SHA-384 footer digest and verify it in constant time BEFORE stopping running app instances or modifying any existing installed file (aborting safely if the download is truncated or corrupted).
   - Guard interactive GUI windows with a Local\ mutex (scoped strictly to interactive GUI mode so elevated --silent --system UAC child processes never deadlock).
   - Snapshot existing installed files to .bak backups before extraction (with retry backoff for transient antivirus file scans) and automatically roll back to the previous working files if any disk/extraction error occurs mid-upgrade.

4. LIVE ZERO-LAG 0%–100% PROGRESS BAR, DISK-SPACE CHECK & LICENSE VIEWER:
   - Organize the installer window using flush borderless sections + 1px hairline dividers (no bulky card boxes), showing required disk space vs. live target-drive free space and auto-detecting "New Install" vs. "Upgrade / Reinstall".
   - Include an "I accept the <LICENSE_TYPE> License Agreement" checkbox plus a clickable "View License & Attribution" link opening a scrollable modal with the embedded LICENSE (and NOTICE if applicable), and extract LICENSE/NOTICE into the install folder.
   - Run all install/uninstall work on a background thread (updating UI via BeginInvoke) with an instant-painted custom 0%–100% progress bar (avoiding Win32 msctls_progress32's 400 ms animation lag) and live step-by-step status text so the window never freezes.
   - In --silent CLI mode, never spawn persistent background watcher daemons inside the installer's process tree so Start-Process -Wait, Winget, SCCM, and CI pipelines exit immediately on completion.

5. COMPLETION POPUPS, STANDALONE Uninstall.exe & SELF-CLEANING %TEMP% BOUNCE:
   - Install Completion Popup: At 100%, display an itemized "Installation Complete" dialog (scope, target path, installed binaries including Uninstall.exe, registered Explorer menus/associations, PATH, and shortcuts), switch "Close" to "Finish", and ask "Would you like to launch <APP_NAME> now?" (Yes/No).
   - Dedicated Uninstall.exe & Windows Installed Apps Registration: Write the lightweight stub as <InstallDir>\Uninstall.exe, create a Start Menu "Uninstall <APP_NAME>" shortcut, register complete Windows Settings -> Installed Apps metadata (UninstallString, QuietUninstallString, DisplayName, DisplayVersion, Publisher, InstallLocation, InstallScope, InstallDate, DisplayIcon, EstimatedSize, URLInfoAbout, HelpLink, NoModify, NoRepair), and broadcast WM_SETTINGCHANGE ("Environment" with 1500 ms SMTO_ABORTIFHUNG timeout) so new terminals see PATH changes immediately without signing out.
   - Full Graphical & Self-Cleaning Uninstall Flow: When Uninstall.exe is launched from inside <InstallDir> (or from Windows Installed Apps), automatically bounce a temporary copy through %TEMP% so <InstallDir>\Uninstall.exe and the empty <InstallDir> folder can be deleted without Windows file-lock errors (while preserving any unrelated user files). Prompt for confirmation first (including an UNCHECKED-by-default "Also remove saved settings & local user data" option), run the 0%–100% removal progress bar, show an itemized "Uninstall Complete" popup listing every removed binary, shortcut, menu, PATH, and registry entry, and clean up the temporary %TEMP% uninstaller on exit.

===============================================================================
PART 4 — MANDATORY AUTOMATED VERIFICATION GATE BEFORE REPORTING DONE
===============================================================================
Do NOT report completion until automated tests and visual checks verify ALL of the following on the final Release build:
1. Binary & PE Header Verification: Confirm dist/ contains ONLY the clean single-file binaries (<EXE_NAME>.exe as WINDOWS_GUI, <EXE_NAME>-Setup.exe as 0x8664 AMD64 with populated FileVersionInfo & embedded Win10/11 manifest, and <CLI_ALIAS>-linux-x64).
2. Automated Installer & Corruption Round-Trip Test:
   - Run silent sandbox install -> verify <EXE_NAME>.exe, <CLI_ALIAS>.exe (WINDOWS_CUI synchronous stdout + exit code 0 without pipe), Uninstall.exe, and LICENSE exist.
   - Flip 1 bit in a copied installer's payload -> verify SHA-384 check aborts with non-zero exit code AND leaves the existing installed binaries 100% untouched.
   - Run silent uninstall -> verify all owned binaries and Uninstall.exe are removed while an unrelated user file in the directory and default user settings are preserved.
3. Visual Screenshot Inspection: Render screenshots of the main UI (Light & Dark modes), About modal, right-click popup, and <EXE_NAME>-Setup.exe window, and visually inspect every image to confirm zero boxes, zero text clipping, crisp alignment, and neutral non-personal paths.
4. OPSEC Binary & Diff Scan: Scan compiled binaries and git diffs to confirm 0 leaked local usernames (C:\Users\<name>), hostnames, local LAN IPs, .pdb debug paths, or secrets, and strip PNG metadata chunks (tEXt/iTXt/zTXt/tIME/EXIF) from all showcase screenshots.
```

---

## One-Paragraph Quick Steering Prompt (Short Form)

If you want to steer **Gemini 4 Carbon** in a single concise paragraph on a new Windows project:

> *"Build `[APP NAME]` as pure single-file x64 executables (`<Exe>.exe` `WINDOWS_GUI`, `<cli>.exe` synchronous `WINDOWS_CUI`, `<Exe>-Setup.exe` native `/platform:x64` installer + standalone `Uninstall.exe`, and `<cli>-linux-x64`—zero `.bat`/`.ps1`/`.sh`/`.py` scripts, zero UPX/obfuscators, 7-layer `16–256px` `.ico`, Win10/11 `asInvoker` + `PerMonitorV2` DPI + `longPathAware` manifests, and full Explorer `Details` version info on every `.exe`) using a **Daylight-First Flush Zero-Box UI** (`#FFFFFF` canvas, `#FAFBFE` 78 px colored-icon toolbar, `1px #DFE3ED` section hairlines with **zero card boxes**, `#683AD7` primary buttons, 1-click Light/Dark toggle, `About` modal popup, zero pre-loaded startup folder with explicit file/folder picker buttons + bottom target table, lightweight standalone right-click popups, `%LOCALAPPDATA%` state isolation, and non-blocking `Task.Run` actions with 64-bit disk streaming). Equip `<Exe>-Setup.exe` & `Uninstall.exe` with `Local User` vs. `Everyone` UAC scope, standard `--silent`/`--install-dir`/`--log` CLI flags with non-zero failure exit codes, pre-install `SHA-384` corruption check, single-instance guard, `.bak` upgrade rollback, `LICENSE` viewer, instant `0%–100%` progress bar with free-space readout, `WM_SETTINGCHANGE` `PATH` broadcast, `%TEMP%` self-cleaning folder removal, opt-in user-data purge, itemized Install/Uninstall completion popups, and full automated round-trip + visual screenshot + OPSEC binary path verification."*
