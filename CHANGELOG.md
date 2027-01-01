# Changelog

All notable changes to **QUBIT VAULT (`QZip` · `qz`)** are documented in this file.

## [2.3.1] - 2026-12-31
### Added & Hardened
- **Instant Auto-Lock on USB Unplug & Arbitrary-Port Re-Anchoring**: Active 2-second USB quorum watch across both the 3D Login Gate and the `USB vault` page immediately zeroizes the session master key in RAM and auto-locks the UI if any RAID-0 member USB drive is unplugged while open (waiting safely for any in-flight I/O call to unwind), and automatically re-anchors the array when the unplugged drive (even Drive `#1`!) is plugged back into **any** USB port or hub under a different drive letter.
- **Copy-on-Write Stripe Commits, Monotonic `index_seq` Consensus & Journal Auto-Healing**: Same-name file overwrites keep previous stripes intact until all `N` drives commit the new `index.vault`; unlocking automatically heals stale sibling `index.vault` copies and purges interrupted mid-yank orphan `.blk` files via an AEAD-encrypted `tx_pending.vault` journal without disturbing decoy chaff blocks.

## [2.3.0] - 2026-12-31
### Fixed & Upgraded
- **Conditioned NIST SP 800-90A DRBG & HKDF-SHA-512 PQC Seed Pipeline**: Replaced static un-reseeded `SecureRandom` instances with multi-source hardware/OS CSPRNG entropy (`BCryptGenRandom` + TPM/`RDSEED` on Windows; `getrandom(2)` + `/dev/hwrng` on Linux; plus optional `--qrng-seed-file` external Quantum RNG mixing) conditioned through an **RFC 5869 / NIST SP 800-56C `HKDF-SHA-512` cryptographic extractor** and a prediction-resistant **NIST SP 800-90A Rev.1 `HMAC_DRBG(SHA-512)` (256-bit strength)** with FIPS 140-3 continuous repetition health checks, generating exact algorithm-matched seeds (`512-bit / 64B d||z` for FIPS 203 ML-KEM KeyGen, `256-bit / 32B m` for ML-KEM Encaps, `256-bit / 32B xi` + `256-bit hedged rnd` for FIPS 204 ML-DSA, `384-bit / 48B` for FIPS 205 SLH-DSA-128s, and `256-bit / 32B` DEKs, salts, and RAID-0 shares).
- **Unlimited 64-Bit Disk Streaming Engine (Removed 2 GB & 256 MB Caps)**: Replaced in-memory `File.ReadAllBytes` / `MemoryStream` / `(int)offset` buffers across `.qz`, `.pqc7z`, `.zip`, `.tar`, `.tar.zst`, split multi-volume archives (`ConcatenatedReadStream`), and `.par` Reed-Solomon parity (`ReedSolomonGf256.EncodeStream` / `DecodeStream`) with single-pass 64-bit disk streaming so file and archive sizes have **no artificial limit** (bounded only by filesystem free space, like 7-Zip), staging temp streams in the destination folder so `C:` never overflows.
- **Cross-Computer Multi-USB RAID-0 Portability by Default**: Changed `System Lock (only open on this PC)` on the `USB vault` page to opt-in (`OFF` by default) so single-USB and 2–32 drive RAID-0 arrays move seamlessly between different computers, USB controllers/drivers, USB ports, and drive letters out of the box, and upgraded `CryptographicErase3Pass` to 64-bit 1 MB streaming passes for shredding pre-existing > 2 GB files on USB drives.
- **Non-Blocking Background UI Threads & Locked-Subfolder Resilience**: Moved archive, extraction, integrity verification, checksum, parity repair, and USB RAID-0 I/O onto background worker threads (`Task.Run`) so multi-gigabyte operations never freeze the desktop UI, and enabled `IgnoreInaccessible` + `ReparsePoint` skipping on recursive folder scans.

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
