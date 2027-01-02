<div align="center">
  <img src="docs/images/qubit_vault_hero_banner.png" alt="QZip | QUBIT VAULT — 7-Zip with Post-Quantum Encryption" width="100%" />

  <p>
    <a href="https://crowinnovations.com"><img src="https://img.shields.io/badge/Engineered_by-CROW_Innovations-683AD7?style=flat-square" alt="CROW Innovations" /></a>
    <img src="https://img.shields.io/badge/Version-2.6.4-5324B4?style=flat-square" alt="Version 2.6.4" />
    <img src="https://img.shields.io/badge/NIST_PQC-FIPS_203_%7C_204_%7C_205-0F766E?style=flat-square" alt="NIST FIPS 203 204 205" />
    <img src="https://img.shields.io/badge/Platform-Windows_x64_%7C_Linux_x64-1D4ED8?style=flat-square" alt="Windows and Linux" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-334155?style=flat-square" alt="Apache-2.0 License" /></a>
  </p>

  <h3>Future-Proof 7-Zip (<code>.qz</code>) with Full NIST Post-Quantum Cryptography, PQC App Vault &amp; Self-Contained 1–32 Drive Multi-USB Quantum RAID-0 Vaults</h3>
</div>

**QZip (`QUBIT VAULT` · `qz`)** is a native cross-platform C# archiver, desktop application mini-vault, and portable multi-USB encryption suite built by **[CROW Innovations](https://crowinnovations.com)** to protect archives, sensitive apps, and removable drives against both modern classical attacks and *Harvest-Now, Decrypt-Later (HNDL)* quantum decryption.

> **Apache-2.0 Attribution & Shoutout:** Special credit and thanks go to **Igor Pavlov**, original creator of **[7-Zip](https://www.7-zip.org/)**. QZip (`QUBIT VAULT`) is an independent cross-platform Post-Quantum Cryptography archiver and Multi-USB Quantum RAID-0 suite engineered by **CROW Innovations**.

---

## Native Desktop Interface (Full-Width Pages, Button Target Picker & Light/Dark Mode)

**QZip (`QUBIT VAULT`)** opens cleanly with **no pre-loaded default directory**—pick any directory or file(s) via the top action buttons (or drag-and-drop) to inspect them in the structured bottom target table (`Drive`, `Directory Location`, `Selected Folder / File Name(s)`, `Files / Type`, `Total Size`, `Modified`), while right-clicking any file in Explorer or Linux opens an instant standalone **PQC Hash Popup Window**:

![QZip 2.6.0 Create Archive with Selected Targets](docs/images/ui_main_light.png)

| Right-Click Standalone PQC Hash Popup (`BLAKE3` / `SHA-384` / `CRC-32`) | Local User vs Everyone Installer Prompt (`QubitVault-Setup.exe`) |
| --- | --- |
| ![Standalone Right-Click PQC Hash Popup](docs/images/ui_pqc_hash_popup.png) | ![Local User vs Everyone Installer Prompt](docs/images/ui_installer_prompt.png) |

<details>
<summary><b>View Clean Startup, Dark Mode, PQC App Vault, Settings Scope &amp; About Popup Screenshots</b></summary>
<br />

![QZip 2.6.0 Clean Startup](docs/images/ui_clean_startup.png)

![QZip 2.6.0 Dark Mode](docs/images/ui_main_dark.png)

![QZip 2.6.0 PQC Application Mini-Vault Page](docs/images/ui_app_vault_page.png)

![QZip 2.6.0 Counter-Forensic Cleaner Page](docs/images/ui_cleaner_page.png)

![USER vs SYSTEM Integration Scope](docs/images/ui_settings_scope.png)

![About QZip 2.6.0](docs/images/ui_about_popup.png)
</details>

---

## PQC Application Mini-Vault ("App Shield" — Zero-Docker Desktop App Protection)

Right-click any installed desktop application shortcut (`.lnk` / `.desktop`) or `.exe` -> **`Lock Application in QZip App Vault...`** to seal sensitive messengers, notes, or wallets (such as Signal, Telegram, Obsidian, or Thunderbird) **and** their `AppData\Roaming` / `AppData\Local` databases inside an `ML-KEM-1024 + P-384 + ML-DSA-87 + Cascade AES-256-GCM/ChaCha20` container (`AppVaults\<AppName>_Vault_<id>\<AppName>.qvault`) and 3-pass shred cleartext files when closed:

| `QZip` PQC App Vault Management & `Force Stop & Seal` | Shortcut Unlock & 1-Click `Unvault & Restore` Gate |
| --- | --- |
| ![QZip App Vault Page](docs/images/ui_app_vault_page.png) | ![QZip Shortcut Unlock and Unvault Popup](docs/images/ui_app_unlock_popup.png) |

- **5 Unlock Options**: Choose **Passphrase Only** (`Argon2id` 64 MiB), **Windows Hello / PIN** (TPM PQC seal), **6-Digit Phone Authenticator Code Only** (offline scannable QR code cryptographically bound to this PC's Hardware TPM seal), or **Dual-Factor**.
- **Original App Icon + Corner QZip Lock Badge**: Keeps each application's recognizable icon overlaid with a crisp corner Qubit Vault USB shield badge.
- **Per-Process `TEMP` Isolation, Auto-Seal on Exit / `Win + L` & 1-Click Unvault**: Isolates `TEMP`/`TMP` strictly to the launched app process, re-seals automatically with zero password prompt via `P384-MLKEM1024` public key when the app closes or `Win + L` locks your screen, includes **`Force Stop & Seal`** for lingering background helpers/services, and lets you **`Unvault & Restore`** directly from the shortcut popup or right-click menu.

---

## Scale From 1 Portable USB Drive up to 32-Drive Quantum RAID-0

Turn **1 single flash drive** into a self-contained Post-Quantum vault—or combine **2 to 32 USB drives** into a unified **`N-of-N` Quantum RAID-0 array** limited only by your available USB ports and hubs:

![Scale From 1 Portable USB Vault up to 32-Drive Quantum RAID-0](docs/images/usb_scaling_1_to_32_drives.png)

- **Built Directly Into the USB Drive(s)**: Initializing a vault embeds `QubitVault.exe` directly onto every member USB drive—no software installation is needed when plugging into another PC.
- **Port-Order Independent**: Plug a 3-drive (or 12-drive) array into **any** USB ports in **any** order; QUBIT VAULT automatically discovers all sibling drives by cryptographic array UUID.
- **Strict Login-Only Gate**: Launching from an encrypted USB (or inserting the USBs on an installed PC) opens **only the 3D Login Gate**. Zero filenames and zero file contents are accessible until every required USB drive is attached and unlocked:

| 3D Animated Single-USB Topology (`1` Connected USB) | 3D Animated `3-of-3` Open Quantum RAID-0 + Live System-Lock & Self-Destruct Telemetry |
| --- | --- |
| ![3D Single USB Topology](docs/images/ui_usb_3d_single.png) | ![3D 3-of-3 Open Quantum RAID-0 Manager](docs/images/ui_usb_raid0_setup.png) |

<details>
<summary><b>View Standalone Built-In 3D USB Login Gate (Auto-Runs When Plugged Into Any PC)</b></summary>
<br />

![3D Quantum Lattice 3-of-3 USB Login Gate](docs/images/ui_3d_usb_login_gate.png)
</details>

---

## How Encrypted Quantum RAID-0 Spreads Data Across Multiple USBs

Before a single byte touches any USB drive, QUBIT VAULT compresses the payload, seals both **data and filenames** with NIST Post-Quantum Cryptography, 3-pass shreds pre-existing loose cleartext files off the USB drives, and slices the ciphertext into interleaved stripes (`S0, S1, S2, …`) distributed round-robin across every member drive:

![How Qubit Vault Encrypts and Spreads Stripes Across Multiple USB Drives](docs/images/quantum_raid0_striping_diagram.png)

- **All `N` Drives Attached + Valid Auth**: Stripes reassemble in memory, verify dual **`SHA-384` + `256-bit BLAKE3`** digests per stripe, and unlock your unified vault.
- **Any 1 Drive Missing**: Even if an attacker seizes `2 of 3` (or `31 of 32`) USB drives, neither the master key nor the interleaved ciphertext stream can be reconstructed—exposing **zero filenames and zero plaintext bytes**.

---

## Active Self-Destruct, Multi-Factor Hardware Locks & Self-Healing Parity

Every defense layer is operator-controlled so you can dial in the exact security posture you need:

![Multi-Layer Post-Quantum Security and Active Self-Destruct Failsafes](docs/images/defense_layers_and_self_destruct.png)

| Capability | How It Protects Your Data |
| --- | --- |
| **NIST Post-Quantum Core** | **FIPS 203** Hybrid `ECDH-P384 + ML-KEM-1024` (`HKDF-SHA-512`) & `X25519 + ML-KEM-768`; **FIPS 204** `ML-DSA-87 + ECDSA-P384` & `ML-DSA-65 + ECDSA-P384` (Post-2027 NIST `P-384+` compliant); **FIPS 205** stateless `SLH-DSA-SHA2-128s`. |
| **Dual-Key Cascade AEAD & KDF** | `Argon2id` (`64–256 MiB` RAM) + independent-key Cascade **`AES-256-GCM` + `ChaCha20-Poly1305`** with encrypted archive & vault filenames. |
| **4-Layer Unlock Controls** | Combine **Passphrase** + **Hardware-ID PQC Lock** (binds decryption to a specific PC's `ML-KEM-1024` identity) + **6-Digit TOTP Authenticator 2FA** + **SSO Identity**. |
| **Silent 3-Pass Self-Destruct** | Optional failsafes execute an immediate 3-pass cryptographic shred of vault headers and stripes on **max failed login attempts**, **first-fail countdown expiry**, **dead-man inactivity days**, or a **Panic / Duress Password**. |
| **Self-Healing `.par` & Chaff** | **`GF(2^8)` Reed-Solomon (`.par`)** recovery files heal corrupted bytes automatically, while optional **anti-forensic chaff blocks** disguise real vault utilization. |
| **Counter-Forensic `Cleaner` Suite** | Multi-pass unallocated **Drive Free-Space & Removable-Drive Wiper** (**US DoD 5220.22-M 3-Pass & 7-Pass ECE**, **Schneier 7-Pass**, **VSITR 7-Pass**, **Gutmann 35-Pass**, **NIST SP 800-88**, **1-Pass `0x00`**, and **2-Pass PQC Ephemeral Cipherstream** for SSD/NVMe wear-leveling FTL controllers), **NTFS `$MFT` resident record & `$I30` slack destroyer**, **4 KB cluster-slack + NTFS ADS file shredder** (`2000-01-01` MACB epoch reset + 3x cascading random rename), and **Host Forensic Trace Scrubber** (Recycle Bin `$I`/`$R`, Recent `.lnk`/JumpLists, Clipboard RAM, `%TEMP%`, Explorer `thumbcache`, and DNS cache) with `BLAKE3-256` sanitization receipts. |

---

## Releases & Quick Start

Download ready-to-run single-file binaries from **[GitHub Releases](../../releases)**:

1. **`QubitVault.exe`** *(Windows x64 Standalone)* — Zero-install Desktop GUI, full `7z`-compatible CLI (`QubitVault.exe a|x|l|t|h|...`), and self-embedding USB Vault engine.
2. **`QubitVault-Setup.exe`** *(Windows x64 Local User / Everyone Installer & Uninstaller)* — `SHA-384`-verified progress-bar installer (`Local User Only` in `%LOCALAPPDATA%\Programs\QubitVault` with no Admin required, or `Everyone` in `C:\Program Files\QubitVault` via UAC, with automatic upgrade scope-mismatch protection) that installs `QubitVault.exe`, adds the synchronous **`qz.exe` CLI to Windows `PATH`** (run `qz` anywhere in PowerShell or CMD just like `7z`), registers the Windows Explorer **`QZip (Qubit Vault)`** right-click menu across **files, shortcuts, folders, and drives in This PC** (including **`Lock Application in QZip App Vault...`**, **`Unvault Application from QZip...`**, **`Wipe Drive / Free Space... (Cleaner)`**, **`Add to .qz Archive`**, **`Open / Setup QZip Qubit Vault USB Drive`**, and the standalone PQC Hash popup), `.qz` file association, USB Vault insertion watcher, and dedicated **`Uninstall.exe`** (in Start Menu & Windows **Settings -> Installed apps**).
3. **`qz-linux-x64`** *(Linux x64 Standalone & Self-Installer)* — Run `./qz-linux-x64` for the Desktop GUI, `./qz-linux-x64 a|x|l|t|h|...` for the CLI, or `./qz-linux-x64 install` to register Nautilus / Dolphin / Nemo right-click menus and `~/.local/bin/qz` on `PATH`.

---

## `qz` Command-Line Reference (`7z`-Compatible on Both Windows & Linux)

Both **Windows** (`qz` / `qz.exe` in PowerShell & Command Prompt, installed automatically onto `PATH` by `QubitVault-Setup.exe`) and **Linux** (`qz` / `./qz-linux-x64` in Bash/Zsh) share the exact same `7z`-compatible verbs and Post-Quantum switches (`qz --help` / `qz --version`):

```powershell
# Compress a directory to .qz WITHOUT a password (just like 7-Zip, for fast space reduction + BLAKE3/SHA-384 integrity):
qz a backup_noscrt.qz ./Documents ./Report.pdf

# Interactive hidden password prompt ('-p', like 7-Zip) OR environment variable ('--passphrase-env', keeps secrets off argv):
qz a -p backup.qz ./Documents ./Report.pdf

$env:QZ_PW = "Replace-With-Strong-Passphrase"
qz a -tqz -mx5 -mm=ZSTD -md64m -mfb64 -ms2g -mmt=on -mhe=on -par --passphrase-env QZ_PW backup.qz ./Documents ./Report.pdf

# 7-Zip wildcard excludes (-x!), includes (-i!), @listfiles, technical listings (l -slt), and auto-rename existing (-aot):
qz a -x!*.tmp -x!node_modules -stl -bd -bso0 backup_clean.qz @targets.txt
qz l -slt --passphrase-env QZ_PW backup.qz
qz x -aot --passphrase-env QZ_PW backup.qz -o./Restored

# Classic formats (-tzip, -t7z, -ttar.zst, -ttar) & multi-volume split archives (-v100m):
qz a -tzip release.zip ./Documents
qz a -tqz -v100m --passphrase-env QZ_PW split_backup.qz ./LargeDataset

# List ('l'), Test integrity ('t'), Extract full paths ('x'), or Extract flat ('e'):
qz l --passphrase-env QZ_PW backup.qz
qz t --passphrase-env QZ_PW backup.qz
qz x --passphrase-env QZ_PW backup.qz -o./Restored
qz e --passphrase-env QZ_PW backup.qz -o./FlatOut -aou

# Update ('u'), Rename ('rn'), Delete ('d'), BLAKE3/SHA-384 Checksums ('h'), Info ('i'), or Benchmark ('b'):
qz u  --passphrase-env QZ_PW backup.qz ./Documents
qz rn --passphrase-env QZ_PW backup.qz Documents/old.txt Documents/new.txt
qz d  --passphrase-env QZ_PW backup.qz Documents/obsolete.txt
qz h -scrc* ./Report.pdf
qz i
qz b

# NIST FIPS 203/204/205 PQC Keygen, Recipient-Key Encryption & Reed-Solomon (.par) Self-Healing:
qz keygen --kind KEM --profile P384-MLKEM1024 --out-prefix ./alice_kem
qz keygen --kind SIG --profile MLDSA87-ECDSAP384 --out-prefix ./alice_sig
qz a -tqz --recipient-pub ./alice_kem.pub.json --signer-priv ./alice_sig.priv.json signed.qz ./Report.pdf
qz repair-parity -i backup.qz

# Scan removable USB drives & initialize / store / list / extract a 1..32-drive Quantum RAID-0 USB Vault from CLI:
qz usb-scan
qz usb-init --drives E:\ F:\ G:\ --label "FIELD-RAID0" --passphrase-env QZ_PW
qz usb-store --vault-root E:\ --passphrase-env QZ_PW -i ./Documents ./Report.pdf
qz usb-list --vault-root E:\ --passphrase-env QZ_PW
qz usb-extract --vault-root E:\ --passphrase-env QZ_PW -o ./RestoredVault
Remove-Item Env:\QZ_PW

# Counter-Forensic File/Folder Shredder & Drive Free-Space / $MFT Slack Wiper:
qz shred --standard DOD-3PASS -i ./SensitiveDocs ./OldKey.bin
qz shred --standard GUTMANN-35 -i ./ClassifiedArchive.zip
qz wipe-free-space --target E:\ --standard PQC-SSD

# Silent / Automated Windows Install & Uninstall (PowerShell / CMD / Scripts):
QubitVault-Setup.exe --silent --user
QubitVault-Setup.exe --silent --system
Uninstall.exe --uninstall --silent
```

---

## Build & Verify From Source (.NET 9)

```bash
# Run the full cross-platform cryptographic, CLI, USB RAID-0 & headless UI test suite:
dotnet test dotnet/Pqc7Zip.Tests/Pqc7Zip.Tests.csproj

# Package clean single-file Windows & Linux deliverables into dist/:
dotnet run --project dotnet/Pqc7Zip.Packager/Pqc7Zip.Packager.csproj -c Release
```

---

## License, Attribution & Commercial / Government Use

Licensed under the **[Apache License, Version 2.0](LICENSE)** (`SPDX-License-Identifier: Apache-2.0`) · Copyright © 2026–2027 **[CROW Innovations](https://crowinnovations.com)**.

- **Free for Personal, Enterprise & Government Use**: Individuals, corporations, commercial products, and government/defense agencies worldwide may freely use, deploy, integrate, and redistribute QUBIT VAULT with an explicit royalty-free patent grant (**Apache-2.0 Section 3**).
- **Mandatory Creator Credit (`NOTICE` — Section 4(d)) & Brand Protection (Section 6)**: Any redistribution or derivative work (in source or compiled binary form) must retain the accompanying **[NOTICE](NOTICE)** attribution crediting **[CROW Innovations](https://crowinnovations.com)** as the creator of **QUBIT VAULT (`QZip` · `qz`)** alongside original **7-Zip** creator **Igor Pavlov** ([7-zip.org](https://www.7-zip.org/)). Trade names and marks (`CROW Innovations`, `QUBIT VAULT`, `QZip`) remain reserved under Section 6.
- **Citation**: Researchers, whitepapers, and government technical reports can cite this software directly via GitHub's **"Cite this repository"** button ([CITATION.cff](CITATION.cff)).
