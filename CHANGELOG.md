# Changelog

All notable changes to **QUBIT VAULT (`QZip` · `qz`)** are documented in this file.

## [2.1.0] - 2026-12-31
### Added
- **Split Explorer + Contextual Task Pane Desktop UI**: Native cross-platform Avalonia desktop interface opening in Daylight Violet Light Mode by default with a 1-click Header Moon/Sun Dark Mode toggle, panoramic QUBIT VAULT brand header, 78 px colored-icon command toolbar (`Add`, `Extract`, `Test`, `Browse`, `Checksum`, `USB vault`, `Keys`, `Tools`), live sortable file/archive browser, progressive-disclosure task pane, and centered Igor Pavlov Apache-2.0 attribution bar.
- **Dedicated Step Confirmation & Passphrase Modals**: Secrets are collected in dedicated modal dialogs (with reveal controls) without persisting in UI drafts or logs, alongside a dedicated Multi-USB Quantum RAID-0 confirmation step that revalidates connected member drives before commit.

## [2.0.0] - 2026-12-31
### Added
- **100% Pure Cross-Platform C# Engine (`QubitVault.exe` & `qz-linux-x64`)**: Complete NIST FIPS 203 (`ML-KEM-1024`/`768` hybrid with `ECDH-P384`/`X25519`), FIPS 204 (`ML-DSA-87`/`65` composite), FIPS 205 (`SLH-DSA-SHA2-128s`), `Argon2id` (64–256 MiB), Dual-Key Cascade `AES-256-GCM + ChaCha20-Poly1305`, dual `SHA-384 + BLAKE3` integrity digests, and `GF(2^8)` Reed-Solomon `.par` self-healing parity.
- **Self-Contained 1-to-32 Drive Multi-USB Quantum RAID-0 Vault**: Embeds `QubitVault.exe` directly onto every member USB drive, 3-pass shreds pre-existing cleartext files into encrypted RAID-0 stripes, enforces login-only access on any computer, and supports Hardware-ID PQC lock, TOTP 2FA, SSO, anti-forensic chaff, and silent self-destruct policies.
- **Full `7z`-Compatible `qz` CLI & Right-Click Shell Menus**: Supports `a, b, d, e, h, i, l, rn, t, u, x` across `.qz`, `.pqc7z`, `.7z`, `.zip`, `.tar.zst`, and `.tar`, plus Windows Explorer and Linux (Nautilus, Dolphin, Nemo) right-click menus.
