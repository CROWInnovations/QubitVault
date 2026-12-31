# Qubit Vault 2.0.3 · Native desktop redesign

Use QubitVault.html as the visual reference. Implement in the existing C# desktop framework on Windows and Linux. Keep the CLI, archive format, installer, shell integrations, crypto providers and removable-drive watcher intact. Never ship sample data, simulated actions or an embedded browser. Inspect current bindings and preserve all supported operations.

## Layout contract

- Use the compact app icon and wordmark. Put company links and Igor Pavlov attribution in About. Put themes, type scaling, PATH, shell registration and USB watcher controls in Settings.
- Use a 64 px header, 78 px labeled toolbar and 36 px status strip. Let the file list fill the left side. Give the active task 400 px on the right with independent scrolling, a pinned primary action and a 24 px inset. Collapse the pane to a drawer below 960 logical pixels. Keep focus visible and restore it on close.
- Use system sans 14 px, headings 21 px, section labels 15 px. White canvas, #FAFBFE pane, #DFE3ED separators, #20283D text, #58667F secondary text, #683AD7 primary action, #F1EDFF selection. Reserve red for irreversible actions. Retain existing theme choices.
- Start in the last valid folder with nothing selected. Support keyboard selection, drag and drop, sortable columns, back/up, editable path, search, folder navigation and archive double-click. Keep selection across task changes. Show hidden selection count when filtering. Never silently include filtered items.

## Route each command

| Command | Visible controls | Secondary controls |
|---|---|---|
| Add | Sources, output path and picker, format, compression level, access, test after creation | Method, dictionary, word size, solid block, threads, split, update, parity, SFX where supported |
| Extract | Archive, destination, path mode, collision policy | Per-file conflict preview |
| Browse | Contents in main list | Rename, update, delete with confirmation |
| Test / Checksum | Target and algorithm where applicable | Copy result, progress, cancel, errors |
| Keys | Purpose, label, compatible profile, destination | Import, recipient and signature selection where supported |
| Tools | Benchmark, parity repair | Show repair destination and result |
| USB vault | Refresh, device list, capacity, label, unlock existing or create | Quota, chaff, embedded app, hardware binding, TOTP, SSO |

## Security states

- Read actual format capabilities from the application. Keep .qz as default. Show key exchange, recipient, signature, cipher and KDF separately. Never infer active PQC from a filename or a password. Show what will actually be applied and require confirmation before dropping protections on format changes.
- Collect passphrase and confirmation in a dedicated step with reveal controls. Never persist secrets in drafts, telemetry or logs. Preserve nonsecret settings between tasks. Keep destructive options off by default.
- USB creation accepts 1–32 distinct devices. Display capacity, device identity and N of N requirement. Revalidate before commit. Show exact consequences for existing data, shredding, wipe and any self-destruct policy on a separate confirmation page. Disable commit on disconnect. Never enable destructive options through presets. Existing encrypted devices open only their login flow. Show missing members without listing protected contents.
- Disable invalid actions with a short reason. Announce progress and errors accessibly. Report verified results only after backend completion.

## Acceptance

Test at 1024×720, 1366×768 and 1920×1080, including 125% and 150% scaling. Verify keyboard access and long paths. Round-trip disposable archives, compare CLI and GUI settings, exercise missing keys, wrong passwords, cancellation and overwrite prompts. Simulate USB insertion, missing members and device swaps with disposable fixtures. Record screenshots and regression results before release.
