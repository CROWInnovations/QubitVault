# Changelog

All notable changes to **QUBIT VAULT (`QZip` · `qz`)** are documented in this file.

## [2.2.2] - 2026-12-31
### Fixed
- **Native x64 Installer Architecture (`/platform:x64`)**: Compiled `QubitVault-Setup.exe` as a native 64-bit (`0x8664`) Windows executable instead of WOW64 32-bit-preferred so **Everyone / All Users (`SYSTEM`)** always targets `C:\Program Files\QubitVault` and native 64-bit `HKLM` (never `C:\Program Files (x86)` or `WOW6432Node`) and cleanly stops running 64-bit `QubitVault.exe` background instances during upgrades.

## [2.2.1] - 2026-12-31
### Fixed & Improved
- **Local User vs Everyone Installer Prompt**: Clarified the `QubitVault-Setup.exe` scope prompt (`1. Install QUBIT VAULT for Local User or Everyone:` -> `Local User Only` vs `Everyone / All Users`), disabled WinForms mnemonic `&` consumption (`UseMnemonic = false`) so `&` renders cleanly in option labels, and hardened directory quoting (`NormalizeInstallDir` + `QuoteArg`) against trailing-backslash path escaping during UAC `--system` elevation.

## [2.2.0] - 2026-12-31
### Added
- **3D Animated USB & Quantum RAID-0 Topology Page**: Real-time 3D USB visualizer dynamically rendering the exact connected / RAID-0 USB count (`1` -> 1 centered 3D USB; `2..32` -> spaced 3D USB drives linked to a rotating 3D Quantum RAID-0 Core with streaming stripe pulses and collision-free `Drive`, `Device Name`, `Capacity`, and `Unique ID` plates), plus live open-vault security telemetry (`System Lock` hardware-ID authorization status, `Self-Destruct` bad-password & unauthorized-system wipe rules, 2FA/SSO status, and striped vault files).
- **USER vs SYSTEM Dual-Scope Installer & Shell Integration**: `QubitVault-Setup.exe` and `Settings` / `context-menu` now let operators choose **Current User (`USER` · `%LOCALAPPDATA%` / `HKCU`)** or **System-Wide (`SYSTEM` · `Program Files` / `HKLM` via UAC elevation)** across Windows and Linux (`~/.local` vs `/usr/local` & `/usr/share`).
- **Standalone Right-Click PQC Hash Popup Window**: Right-clicking a file or folder and selecting `Compute PQC Hash` (`--hash-file`) now opens a fast, compact standalone popup displaying `BLAKE3-256`, `SHA-384`, `SHA-512`, `SHA-256`, and `CRC-32` with instant hash verification instead of launching the full dashboard.
- **Full-Width Page Surface & Bottom Selected-Targets Table**: Removed pre-loaded startup directories and cramped narrow sidebars; pages now span the full window width while selected directories/files appear in a structured bottom table (`Drive`, `Directory Location`, `Selected Folder / File Name(s)`, `Files / Type`, `Total Size`, `Modified`).

## [2.1.0] - 2026-12-31
### Added
- **Split Explorer + Contextual Task Pane Desktop UI**: Native cross-platform Avalonia desktop interface opening in Daylight Violet Light Mode by default with a 1-click Header Moon/Sun Dark Mode toggle, panoramic QUBIT VAULT brand header, 78 px colored-icon command toolbar (`Add`, `Extract`, `Test`, `Browse`, `Checksum`, `USB vault`, `Keys`, `Tools`), live sortable file/archive browser, progressive-disclosure task pane, and centered Igor Pavlov Apache-2.0 attribution bar.
- **Dedicated Step Confirmation & Passphrase Modals**: Secrets are collected in dedicated modal dialogs (with reveal controls) without persisting in UI drafts or logs, alongside a dedicated Multi-USB Quantum RAID-0 confirmation step that revalidates connected member drives before commit.

## [2.0.0] - 2026-12-31
### Added
- **100% Pure Cross-Platform C# Engine (`QubitVault.exe` & `qz-linux-x64`)**: Complete NIST FIPS 203 (`ML-KEM-1024`/`768` hybrid with `ECDH-P384`/`X25519`), FIPS 204 (`ML-DSA-87`/`65` composite), FIPS 205 (`SLH-DSA-SHA2-128s`), `Argon2id` (64–256 MiB), Dual-Key Cascade `AES-256-GCM + ChaCha20-Poly1305`, dual `SHA-384 + BLAKE3` integrity digests, and `GF(2^8)` Reed-Solomon `.par` self-healing parity.
- **Self-Contained 1-to-32 Drive Multi-USB Quantum RAID-0 Vault**: Embeds `QubitVault.exe` directly onto every member USB drive, 3-pass shreds pre-existing cleartext files into encrypted RAID-0 stripes, enforces login-only access on any computer, and supports Hardware-ID PQC lock, TOTP 2FA, SSO, anti-forensic chaff, and silent self-destruct policies.
- **Full `7z`-Compatible `qz` CLI & Right-Click Shell Menus**: Supports `a, b, d, e, h, i, l, rn, t, u, x` across `.qz`, `.pqc7z`, `.7z`, `.zip`, `.tar.zst`, and `.tar`, plus Windows Explorer and Linux (Nautilus, Dolphin, Nemo) right-click menus.
