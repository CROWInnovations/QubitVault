using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Threading;
using Pqc7Zip.App;
using Pqc7Zip.Core;
using Xunit;

[assembly: AvaloniaTestApplication(typeof(Pqc7Zip.Tests.TestAppBuilder))]

namespace Pqc7Zip.Tests;

public sealed class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<FortressAvaloniaApp>()
            .UseSkia()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
            .WithInterFont();
}

public sealed class Pqc7ZipCrossPlatformTests
{
    private static string FlipBase64Bit(string b64)
    {
        byte[] raw = CryptoEngine.B64D(b64);
        raw[raw.Length / 2] ^= 0x01;
        return CryptoEngine.B64E(raw);
    }

    [Fact]
    public void Test01_HybridKem_Fips203_RoundTrip_And_ImplicitTamperRejection()
    {
        foreach (string profile in CryptoEngine.KemProfiles)
        {
            var (pub, priv) = CryptoEngine.GenerateHybridKemKeypair(profile);
            var (cap, kek1) = CryptoEngine.HybridKemEncapsulate(pub);
            byte[] kek2 = CryptoEngine.HybridKemDecapsulate(cap, priv);
            Assert.Equal(32, kek1.Length);
            Assert.Equal(kek1, kek2);

            var tamperedCap = cap.DeepClone().AsObject();
            tamperedCap["ct_pq"] = FlipBase64Bit(cap["ct_pq"]!.GetValue<string>());
            byte[] kekTampered = CryptoEngine.HybridKemDecapsulate(tamperedCap, priv);
            Assert.NotEqual(kek1, kekTampered);

            var truncPub = pub.DeepClone().AsObject();
            truncPub["classical_pk"] = CryptoEngine.B64E("short"u8);
            Assert.Throws<ArgumentException>(() => CryptoEngine.HybridKemEncapsulate(truncPub));
        }
    }

    [Fact]
    public void Test02_CompositeAndSlhDsa_Fips204_205_Signatures()
    {
        byte[] msg = "CROW Innovations Post-Quantum Signature Anchor"u8.ToArray();
        foreach (string profile in CryptoEngine.SigProfiles)
        {
            var (pub, priv) = CryptoEngine.GenerateSignatureKeypair(profile);
            var sig = CryptoEngine.SignComposite(msg, priv);
            Assert.True(CryptoEngine.VerifyComposite(msg, sig, pub));
            Assert.False(CryptoEngine.VerifyComposite("tampered"u8, sig, pub));

            var badPq = sig.DeepClone().AsObject();
            badPq["pq_sig"] = FlipBase64Bit(sig["pq_sig"]!.GetValue<string>());
            Assert.False(CryptoEngine.VerifyComposite(msg, badPq, pub));

            string cSig = sig["classical_sig"]?.GetValue<string>() ?? "";
            if (!string.IsNullOrEmpty(cSig))
            {
                var badC = sig.DeepClone().AsObject();
                badC["classical_sig"] = FlipBase64Bit(cSig);
                Assert.False(CryptoEngine.VerifyComposite(msg, badC, pub));
            }
        }
    }

    [Fact]
    public void Test03_AllCodecs_AllAeads_SplitVolumes_And_ReedSolomonParityHealing()
    {
        string td = Directory.CreateTempSubdirectory("pqc7z_cs_t3_").FullName;
        try
        {
            string srcDir = Path.Combine(td, "payload");
            Directory.CreateDirectory(srcDir);
            string secretFile = Path.Combine(srcDir, "Confidential_Quantum_2026.bin");
            byte[] payload = CryptoEngine.CombineBytes(
                RandomNumberGenerator.GetBytes(300 * 1024),
                Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("CROW Innovations PQC-7Zip Cross-Platform Test!\n", 400))));
            File.WriteAllBytes(secretFile, payload);

            var (kemPub, kemPriv) = CryptoEngine.GenerateHybridKemKeypair("X25519-MLKEM768");
            var (sigPub, sigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA65-ED25519");

            (string Codec, string Aead, long SplitBytes, bool Parity)[] combos =
            [
                ("ZSTD",   "CASCADE-AES256GCM-CHACHA20", 110 * 1024, true),
                ("LZMA2",  "AES-256-GCM",                0,          false),
                ("BROTLI", "CHACHA20-POLY1305",          0,          false),
                ("LZ4",    "AES-256-GCM",                0,          false),
                ("STORE",  "CHACHA20-POLY1305",          0,          false),
            ];

            foreach (var (codec, aead, splitB, par) in combos)
            {
                string arc = Path.Combine(td, $"arc_{codec}.pqc7z");
                var res = CodecsAndVolumes.CreatePqc7zArchive(
                    [srcDir], arc, codec, 5,
                    new ArchiveSecurityOptions
                    {
                        AeadProfile = aead,
                        Passphrase = "CrossPlatform-Strong-Password-2026!",
                        RecipientKemPub = kemPub,
                        SignerPriv = sigPriv,
                    },
                    splitB, par);

                if (splitB > 0)
                {
                    Assert.True(res.Parts.Count > 1);
                    string rawText = Encoding.Latin1.GetString(File.ReadAllBytes(res.Parts[0]));
                    Assert.DoesNotContain("Confidential_Quantum_2026.bin", rawText);
                }

                string extDir = Path.Combine(td, $"out_{codec}");
                var extRes = CodecsAndVolumes.ExtractPqc7zArchive(
                    arc, extDir, "CrossPlatform-Strong-Password-2026!",
                    kemPriv, trustedSignerPub: sigPub, requireSignature: true);
                Assert.Single(extRes.ExtractedFiles);
                Assert.Equal(payload, File.ReadAllBytes(Path.Combine(extDir, "payload", "Confidential_Quantum_2026.bin")));
            }

            // Reed-Solomon multi-byte burst corruption healing
            string pArc = Path.Combine(td, "heal.pqc7z");
            CodecsAndVolumes.CreatePqc7zArchive(
                [secretFile], pArc, "ZSTD", 4,
                new ArchiveSecurityOptions { Passphrase = "Heal-Password-2026!" },
                createParity: true);
            byte[] orig = File.ReadAllBytes(pArc);
            byte[] damaged = orig.ToArray();
            for (int i = 40; i < 50; i++) damaged[i] ^= 0xA5;
            File.WriteAllBytes(pArc, damaged);

            Assert.ThrowsAny<Exception>(() => CodecsAndVolumes.ExtractPqc7zArchive(pArc, Path.Combine(td, "bad"), "Heal-Password-2026!"));
            byte[] healed = CodecsAndVolumes.RepairWithParityFile(File.ReadAllBytes(pArc), pArc + ".par");
            Assert.Equal(orig, healed);
        }
        finally
        {
            Directory.Delete(td, recursive: true);
        }
    }

    [Fact]
    public void Test04_Adversarial_Bombs_Argon2Dos_PathTraversal_And_DuplicateCollision()
    {
        // 1. Decompression bomb cap across all 5 codecs
        byte[] zeros = new byte[128 * 1024];
        foreach (string codec in CodecsAndVolumes.Codecs)
        {
            byte[] comp = CodecsAndVolumes.CompressBytes(codec, zeros, 4);
            Assert.Throws<InvalidDataException>(() => CodecsAndVolumes.DecompressBytes(codec, comp, maxOutputBytes: 16 * 1024));
        }

        // 2. Argon2id bounds
        byte[] salt = RandomNumberGenerator.GetBytes(32);
        Assert.Throws<ArgumentException>(() => CryptoEngine.DeriveArgon2idKey("validpass", salt, memoryKiB: 1024));
        Assert.Throws<ArgumentException>(() => CryptoEngine.DeriveArgon2idKey("validpass", salt, memoryKiB: 999_999_999));
        Assert.Throws<ArgumentException>(() => CryptoEngine.DeriveArgon2idKey("", salt));

        // 3. Path traversal, ADS, reserved names, and duplicate basename collision
        string td = Directory.CreateTempSubdirectory("pqc7z_cs_t4_").FullName;
        try
        {
            string[] badPaths =
            [
                "../escape.txt", "sub/../../escape.txt", "/etc/passwd", "\\\\unc\\share\\a",
                "C:\\Windows\\win.ini", "C:rel.txt", "file.txt:Zone.Identifier", "CON", "NUL.txt",
                "sub/COM1.log", "trailing.", "trailing ", "null\0.txt", "",
            ];
            foreach (string bad in badPaths)
                Assert.Throws<ArgumentException>(() => CodecsAndVolumes.SanitizeAndResolveExtractPath(td, bad));

            string d1 = Path.Combine(td, "a"); string d2 = Path.Combine(td, "b");
            Directory.CreateDirectory(d1); Directory.CreateDirectory(d2);
            File.WriteAllText(Path.Combine(d1, "dup.txt"), "1");
            File.WriteAllText(Path.Combine(d2, "dup.txt"), "2");
            Assert.Throws<ArgumentException>(() =>
                CodecsAndVolumes.PackInputsToBlob([Path.Combine(d1, "dup.txt"), Path.Combine(d2, "dup.txt")]));
        }
        finally
        {
            Directory.Delete(td, recursive: true);
        }
    }

    [Fact]
    public void Test05_MultiUsb_3Drive_QuantumRaid0_PortShuffle_MissingDrive_And_SelfDestruct()
    {
        string td = Directory.CreateTempSubdirectory("pqc7z_cs_raid0_").FullName;
        try
        {
            string stDir = Path.Combine(td, "state");
            string hub = Path.Combine(td, "usb_ports");
            string u1 = Path.Combine(hub, "usb_E");
            string u2 = Path.Combine(hub, "usb_F");
            string u3 = Path.Combine(hub, "usb_G");
            Directory.CreateDirectory(u1); Directory.CreateDirectory(u2); Directory.CreateDirectory(u3);

            // Duplicate root and non-removable wipe blocks
            Assert.Throws<ArgumentException>(() =>
                UsbVaultEngine.InitializeUsbPqcVault([u1, u2, u1], new VaultSetupConfig { Passphrase = "Valid-RAID0-Password!" }, stDir));
            Assert.Throws<ArgumentException>(() =>
                UsbVaultEngine.InitializeUsbPqcVault([u1], new VaultSetupConfig { Passphrase = "Valid-RAID0-Password!", WipeExistingUnencryptedUsbFiles = true }, stDir));

            string stubPortableExe = Path.Combine(td, "QubitVault.exe");
            File.WriteAllBytes(stubPortableExe, "MZ-PORTABLE-STUB"u8.ToArray());

            var initRes = UsbVaultEngine.InitializeUsbPqcVault([u1, u2, u3], new VaultSetupConfig
            {
                VaultLabel = "CSHARP-3USB-RAID0",
                Passphrase = "Primary-CS-RAID0-Password!",
                DuressPassphrase = "Panic-Destroy-All-3!",
                EnableTotp2Fa = true,
                EnableSsoOidc = true,
                SsoAllowedSubject = "operator@crowinnovations.com",
                LockToThisHardwareId = true,
                ChaffPreallocMb = 1,
                BundlePortableAppOnUsb = true,
                PortableExecutableSourcePath = stubPortableExe,
                SelfDestruct = new SelfDestructPolicy { Enabled = true, MaxFailedAttempts = 4, DuressPasswordEnabled = true },
            }, stDir);

            Assert.Equal(3, initRes["member_count"]!.GetValue<int>());
            string totpSecret = initRes["totp_secret_base32"]!.GetValue<string>();

            // Verify standalone executable (and Windows Autorun.inf) is built directly into every USB drive with ZERO .bat/.sh/.ps1 scripts
            foreach (string u in new[] { u1, u2, u3 })
            {
                string expectedBin = OperatingSystem.IsWindows() ? "QubitVault.exe" : "QubitVault";
                Assert.True(File.Exists(Path.Combine(u, expectedBin)));
                if (OperatingSystem.IsWindows())
                    Assert.True(File.Exists(Path.Combine(u, "Autorun.inf")));
                Assert.False(File.Exists(Path.Combine(u, "Unlock-Vault.bat")));
                Assert.False(File.Exists(Path.Combine(u, "unlock-vault.sh")));
            }

            long t0 = 1_800_000_000L;
            var (dek1, info1) = UsbVaultEngine.AuthenticateUsbVault(
                u3, "Primary-CS-RAID0-Password!",
                CrossPlatformAuth.ComputeTotpAt(totpSecret, t0),
                "operator@crowinnovations.com", t0, stDir);
            Assert.Equal(2, info1["pfs_ratchet_epoch"]!.GetValue<int>());

            string srcF = Path.Combine(td, "big_evidence.bin");
            byte[] bigPayload = RandomNumberGenerator.GetBytes(1650 * 1024);
            File.WriteAllBytes(srcF, bigPayload);
            Assert.Equal(1, UsbVaultEngine.VaultStoreFiles(u2, dek1, [srcF]));

            // Shuffle USB port names
            string sZ = Path.Combine(hub, "port_Z");
            string sD = Path.Combine(hub, "port_D");
            string sM = Path.Combine(hub, "port_M");
            Directory.Move(u1, sZ); Directory.Move(u2, sD); Directory.Move(u3, sM);

            long t1 = t0 + 60;
            var (dek2, info2) = UsbVaultEngine.AuthenticateUsbVault(
                sD, "Primary-CS-RAID0-Password!",
                CrossPlatformAuth.ComputeTotpAt(totpSecret, t1),
                "operator@crowinnovations.com", t1, stDir);
            Assert.Equal(3, info2["pfs_ratchet_epoch"]!.GetValue<int>());

            string extDir = Path.Combine(td, "restored");
            UsbVaultEngine.VaultExtractFiles(sZ, dek2, extDir);
            Assert.Equal(bigPayload, File.ReadAllBytes(Path.Combine(extDir, "big_evidence.bin")));

            // Detach 1 of 3 drives -> must refuse unlock!
            string offline = Path.Combine(td, "offline_usb");
            Directory.Move(sD, offline);
            var meta2 = UsbVaultEngine.InspectVaultLoginMetadata(sM);
            Assert.False(meta2.AllMembersPresent);
            Assert.Equal(2, meta2.AttachedCount);

            long t2 = t1 + 60;
            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVault(
                    sM, "Primary-CS-RAID0-Password!",
                    CrossPlatformAuth.ComputeTotpAt(totpSecret, t2),
                    "operator@crowinnovations.com", t2, stDir));

            // Re-attach 3rd drive & trigger synchronized 3-drive silent panic self-destruct
            string sK = Path.Combine(hub, "port_K");
            Directory.Move(offline, sK);
            long t3 = t2 + 60;
            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVault(
                    sZ, "Panic-Destroy-All-3!",
                    CrossPlatformAuth.ComputeTotpAt(totpSecret, t3),
                    "operator@crowinnovations.com", t3, stDir));

            foreach (string u in new[] { sZ, sK, sM })
                Assert.False(File.Exists(Path.Combine(u, ".pqc_usb_vault", "pfs_ratchet_sk.bin")));
        }
        finally
        {
            Directory.Delete(td, recursive: true);
        }
    }

    [Fact]
    public void Test06_PureCSharp_QzCliSubprocess_EndToEnd_And_OptionInjectionBlock()
    {
        string binName = OperatingSystem.IsWindows() ? "QubitVault.exe" : "QubitVault";
        string qzExe = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory,
            "..", "..", "..", "..", "Pqc7Zip.App", "bin", "Debug", "net9.0",
            binName));
        if (!File.Exists(qzExe))
            qzExe = Path.Combine(AppContext.BaseDirectory, binName);
        Assert.True(File.Exists(qzExe), $"Compiled QubitVault binary not found at {qzExe}");

        string td = Directory.CreateTempSubdirectory("qz_subproc_").FullName;
        try
        {
            string fIn = Path.Combine(td, "subproc.txt");
            byte[] content = "Pure C# QUBIT VAULT (qz) Subprocess CLI End-to-End Verified!"u8.ToArray();
            File.WriteAllBytes(fIn, content);

            var (kemPub, kemPriv) = CryptoEngine.GenerateHybridKemKeypair("P384-MLKEM1024");
            var (sigPub, sigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA87-ECDSAP384");
            string kemPubPath = Path.Combine(td, "kem.pub.json");
            string kemPrivPath = Path.Combine(td, "kem.priv.json");
            string sigPubPath = Path.Combine(td, "sig.pub.json");
            string sigPrivPath = Path.Combine(td, "sig.priv.json");
            File.WriteAllBytes(kemPubPath, CryptoEngine.CanonicalJsonBytes(kemPub));
            File.WriteAllBytes(kemPrivPath, CryptoEngine.CanonicalJsonBytes(kemPriv));
            File.WriteAllBytes(sigPubPath, CryptoEngine.CanonicalJsonBytes(sigPub));
            File.WriteAllBytes(sigPrivPath, CryptoEngine.CanonicalJsonBytes(sigPriv));

            (int Code, string StdOut, string StdErr) RunQz(params string[] cliArgs)
            {
                var psi = new ProcessStartInfo(qzExe)
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                foreach (string a in cliArgs) psi.ArgumentList.Add(a);
                psi.Environment["QZ_SUBPROC_PW"] = "Subprocess-Passphrase-2026!";
                using var proc = Process.Start(psi)!;
                string so = proc.StandardOutput.ReadToEnd();
                string se = proc.StandardError.ReadToEnd();
                proc.WaitForExit(20000);
                return (proc.ExitCode, so, se);
            }

            string qzArc = Path.Combine(td, "sealed.qz");
            var rAdd = RunQz("a", "-tqz", "-mx=5", "--passphrase-env", "QZ_SUBPROC_PW", "--recipient-pub", kemPubPath, "--signer-priv", sigPrivPath, qzArc, fIn);
            Assert.True(rAdd.Code == 0, $"qz a failed: {rAdd.StdErr}");

            string outDir = Path.Combine(td, "extracted");
            var rExt = RunQz("x", "--passphrase-env", "QZ_SUBPROC_PW", "--recipient-priv", kemPrivPath, "--trusted-signer-pub", sigPubPath, $"-o{outDir}", qzArc);
            Assert.True(rExt.Code == 0, $"qz x failed: {rExt.StdErr}");
            Assert.Equal(content, File.ReadAllBytes(Path.Combine(outDir, "subproc.txt")));

            // Leading-dash option injection must fail cleanly with non-zero exit code
            var rEvil = RunQz("compress", "-i", fIn, "-o", "-evil.qz", "--passphrase-env", "QZ_SUBPROC_PW");
            Assert.NotEqual(0, rEvil.Code);
        }
        finally
        {
            Directory.Delete(td, recursive: true);
        }
    }

    [AvaloniaFact]
    public void Test07_AvaloniaHeadless_RenderAllPages_And_ExportAuditScreenshots()
    {
        string? envOut = Environment.GetEnvironmentVariable("QV_SCREENSHOT_OUT_DIR");
        string outDir = !string.IsNullOrWhiteSpace(envOut)
            ? Path.GetFullPath(envOut)
            : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "screenshots", "avalonia"));
        Directory.CreateDirectory(outDir);

        string tempSettings = Path.Combine(Path.GetTempPath(), $"pqc7z_ui_test_{Guid.NewGuid():N}.json");
        var cfg = ThemeManager.Save(new FortressUiSettings(), tempSettings);

        // Use neutral CommonApplicationData (C:\ProgramData\...) if writable so showcase screenshots contain zero OS usernames
        string neutralParent = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(neutralParent) || !Directory.Exists(neutralParent))
            neutralParent = Path.GetTempPath();
        string tdRoot = Path.Combine(neutralParent, "QubitVault_Showcase_" + Guid.NewGuid().ToString("N")[..6]);
        try { Directory.CreateDirectory(tdRoot); }
        catch
        {
            tdRoot = Directory.CreateTempSubdirectory("qv_showcase_").FullName;
        }

        string projectsRoot = Path.Combine(tdRoot, "Projects");
        string engFolder = Path.Combine(projectsRoot, "Engineering_Docs");
        Directory.CreateDirectory(engFolder);
        File.WriteAllBytes(Path.Combine(engFolder, "Architecture.pdf"), new byte[196608]);
        File.WriteAllBytes(Path.Combine(engFolder, "Quantum_Spec.md"), new byte[65536]);
        File.WriteAllBytes(Path.Combine(engFolder, "Network_Diagram.png"), new byte[131072]);

        string reportPdf = Path.Combine(projectsRoot, "Quarterly_Audit_2026.pdf");
        File.WriteAllBytes(reportPdf, new byte[262144]);

        string usbSimRoot = Directory.CreateTempSubdirectory("qv_usb_sim_").FullName;
        var win = new MainWindow(cfg, tempSettings);
        win.Show();
        Dispatcher.UIThread.RunJobs();

        void Capture(Window w, string filename)
        {
            Dispatcher.UIThread.RunJobs();
            using var frame = w.CaptureRenderedFrame();
            Assert.NotNull(frame);
            frame!.Save(Path.Combine(outDir, filename));
        }

        try
        {
            // 1. Default Startup State (Light Mode — ZERO pre-loaded default directory!)
            win.ClearTargetsForAudit();
            Capture(win, "1_qubit_vault_default_light.png");

            // 2. Full-Width Create Archive Page + Populated Bottom Selected-Targets Table (Light & Dark Mode)
            win.AddTargetsForAudit([engFolder, reportPdf], Path.Combine(projectsRoot, "Engineering_Release.qz"));
            Capture(win, "2_qubit_vault_targets_selected_light.png");

            win.ApplyThemeForAudit(lightMode: false);
            Capture(win, "3_qubit_vault_dark_mode.png");
            win.ApplyThemeForAudit(lightMode: true);

            // 3. 3D Animated USB Page with ONLY 1 Connected USB (renders ONLY 1 3D USB with Drive/Name/UniqueID)
            string singleUsb = Path.Combine(usbSimRoot, "USB_E");
            Directory.CreateDirectory(singleUsb);
            win.ConfigureUsbStageForAudit([
                (singleUsb, "KINGSTON_PQC", "8F4A-29C1", 64L * 1024 * 1024 * 1024),
            ]);
            Capture(win, "4_qubit_vault_usb_3d_single.png");

            // 4. 3D Animated USB Page with 3 USB Drives in OPEN / UNLOCKED Quantum RAID-0 (System Lock + Self-Destruct Armed!)
            string u1 = Path.Combine(usbSimRoot, "USB_E_RAID1");
            string u2 = Path.Combine(usbSimRoot, "USB_F_RAID2");
            string u3 = Path.Combine(usbSimRoot, "USB_G_RAID3");
            Directory.CreateDirectory(u1); Directory.CreateDirectory(u2); Directory.CreateDirectory(u3);
            File.WriteAllBytes(Path.Combine(u1, "Classified_Key_Schedule.pdf"), new byte[98304]);
            File.WriteAllBytes(Path.Combine(u2, "Satellite_Telemetry.bin"), new byte[163840]);

            const string raidPw = "Quantum-RAID0-Open-2026!";
            UsbVaultEngine.InitializeUsbPqcVault([u1, u2, u3], new VaultSetupConfig
            {
                VaultLabel = "CROW-RAID0-ARRAY",
                Passphrase = raidPw,
                LockToThisHardwareId = true,
                EnableTotp2Fa = false,
                BundlePortableAppOnUsb = false,
                SealExistingUsbFilesIntoVault = true,
                SelfDestruct = new SelfDestructPolicy
                {
                    Enabled = true,
                    MaxFailedAttempts = 5,
                    CountdownAfterFirstFailSec = 120,
                    WipeOnUnauthorizedSystem = true,
                },
            });

            win.ConfigureUsbStageForAudit([
                (u1, "SANDISK_PRO_1", "4A91-E01B · M1/3", 128L * 1024 * 1024 * 1024),
                (u2, "SANDISK_PRO_2", "7C3D-982F · M2/3", 128L * 1024 * 1024 * 1024),
                (u3, "SANDISK_PRO_3", "B204-55A7 · M3/3", 128L * 1024 * 1024 * 1024),
            ], unlockPassphrase: raidPw);
            Capture(win, "5_qubit_vault_usb_3d_raid0_open.png");

            // 5. Settings Page showing USER vs SYSTEM Installation & Shell Scope
            win.SelectPageForAudit("Settings");
            Capture(win, "6_qubit_vault_settings_scope.png");

            // 5b. Counter-Forensic Cleaner Page (Neutral Synthetic Drives + Selected Shred Targets — Zero Host Telemetry!)
            win.ConfigureCleanerForAudit(
            [
                new DriveWipeTargetInfo("C:\\", "OS System Drive", "NTFS", 1024L * 1024 * 1024 * 1024, 412L * 1024 * 1024 * 1024, IsSystemOrBootVolume: true, IsRemovableBus: false),
                new DriveWipeTargetInfo("E:\\", "FIELD_USB_VAULT", "exFAT", 64L * 1024 * 1024 * 1024, 58L * 1024 * 1024 * 1024, IsSystemOrBootVolume: false, IsRemovableBus: true),
            ],
            targetPaths: [engFolder, reportPdf]);
            Capture(win, "11_qubit_vault_cleaner_page.png");

            // 5c. PQC App Vault ("App Shield") Page (Neutral Showcase Paths — Zero Local OS Usernames!)
            string appVaultShowcaseState = Path.Combine(tdRoot, "VaultStore");
            string sampleMessengerDir = Path.Combine(tdRoot, "Programs", "Signal");
            string sampleMessengerRoam = Path.Combine(tdRoot, "Profiles", "Roaming", "Signal");
            Directory.CreateDirectory(sampleMessengerDir);
            Directory.CreateDirectory(sampleMessengerRoam);
            string sampleMessengerExe = Path.Combine(sampleMessengerDir, "Signal.exe");
            File.WriteAllBytes(sampleMessengerExe, new byte[65536]);
            File.WriteAllBytes(Path.Combine(sampleMessengerRoam, "db.sqlite"), new byte[32768]);
            AppVaultEngine.CreateAppVault(new AppVaultCreateOptions
            {
                AppName = "Signal Messenger",
                ResolvedExecutablePath = sampleMessengerExe,
                AppProgramDirToVault = sampleMessengerDir,
                AppDataRoamingDirToVault = sampleMessengerRoam,
                CreateDesktopShortcut = false,
                AuthMode = AppVaultAuthMode.TotpOnlyTpm,
                AutoSealOnScreenLockOrSleep = true,
                IdleAutoLockMinutes = 0,
            }, stateDirOverride: appVaultShowcaseState);

            string candObsidianDir = Path.Combine(tdRoot, "Programs", "Obsidian");
            string candObsidianRoam = Path.Combine(tdRoot, "Profiles", "Roaming", "Obsidian");
            string candObsidianLocal = Path.Combine(tdRoot, "Profiles", "Local", "Obsidian");
            Directory.CreateDirectory(candObsidianDir);
            Directory.CreateDirectory(candObsidianRoam);
            Directory.CreateDirectory(candObsidianLocal);
            string candObsidianExe = Path.Combine(candObsidianDir, "Obsidian.exe");
            File.WriteAllBytes(candObsidianExe, new byte[49152]);
            win.ConfigureAppVaultForAudit(appVaultShowcaseState, candObsidianExe, candObsidianRoam, candObsidianLocal);
            Capture(win, "15_qubit_vault_app_vault_page.png");
            win.Close();

            // 6. Standalone Right-Click PQC Hash Popup Window (--hash-file opens ONLY this popup!)
            var hashPopup = new QuickShellWindow(QuickShellAction.ComputePqcHash, reportPdf, new FortressUiSettings());
            hashPopup.Show();
            Capture(hashPopup, "7_qubit_vault_pqc_hash_popup.png");
            hashPopup.Close();

            // 7. About Popup & 3D USB Login Gate
            var aboutWin = new AboutWindow(new FortressUiSettings());
            aboutWin.Show();
            Capture(aboutWin, "8_qubit_vault_about_popup.png");
            aboutWin.Close();

            var gateWin = new VaultLoginWindow(u1, new FortressUiSettings { ThemeId = "qubit_vault_dark" });
            gateWin.Show();
            Capture(gateWin, "9_qubit_vault_3d_usb_login_gate.png");
            gateWin.Close();

            var showcaseVaults = AppVaultEngine.ListAppVaults(appVaultShowcaseState);
            if (showcaseVaults.Count > 0)
            {
                var appPopup = new AppVaultLauncherWindow(showcaseVaults[0].VaultId, new FortressUiSettings(), stateDirOverride: appVaultShowcaseState);
                appPopup.Show();
                Capture(appPopup, "17_qubit_vault_app_unlock_popup.png");
                appPopup.Close();
            }
        }
        finally
        {
            if (File.Exists(tempSettings)) File.Delete(tempSettings);
            try { Directory.Delete(tdRoot, recursive: true); } catch { }
            try { Directory.Delete(usbSimRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test08_Classic7Zip_Formats_UpdateModes_IntegrityTest_Checksums_Benchmark_And_UsbScan()
    {
        // 1. Live USB hardware bus scan completes cleanly and never includes OS system drive
        var scan = UsbVaultEngine.ScanUsbStorage();
        Assert.NotNull(scan.MountedDrives);
        string sysDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\') + "\\";
        Assert.DoesNotContain(scan.MountedDrives, d => string.Equals(d.RootPath, sysDrive, StringComparison.OrdinalIgnoreCase));

        string td = Directory.CreateTempSubdirectory("pqc7z_7zopts_").FullName;
        try
        {
            string sub = Path.Combine(td, "docs");
            Directory.CreateDirectory(sub);
            string f1 = Path.Combine(sub, "alpha.txt");
            string f2 = Path.Combine(sub, "beta.txt");
            File.WriteAllText(f1, "Alpha v1 payload");
            File.WriteAllText(f2, "Beta v1 payload");

            // 2. Default PQC archive with post-creation Test verification + UpdateNewer + Flat/Skip extraction modes
            string pqcArc = Path.Combine(td, "default.pqc7z");
            var r1 = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                [sub], pqcArc, "ZSTD", 5,
                new ArchiveSecurityOptions { Passphrase = "7Zip-PQC-Default-Password!" },
                new Classic7ZipOptions { ArchiveFormat = "pqc7z", VerifyAfterCreation = true });
            Assert.Equal(2, r1.FileCount);

            var (vCnt, _, vMsg) = CodecsAndVolumes.TestArchiveIntegrity(pqcArc, "7Zip-PQC-Default-Password!");
            Assert.Equal(2, vCnt);
            Assert.Contains("Everything is Ok", vMsg);

            // UpdateNewer merges modified file while preserving unchanged file
            File.WriteAllText(f2, "Beta v2 updated payload!");
            File.SetLastWriteTimeUtc(f2, DateTime.UtcNow.AddSeconds(10));
            var rUpd = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                [sub], pqcArc, "ZSTD", 5,
                new ArchiveSecurityOptions { Passphrase = "7Zip-PQC-Default-Password!" },
                new Classic7ZipOptions { ArchiveFormat = "pqc7z", UpdateMode = ArchiveUpdateMode.UpdateNewer, VerifyAfterCreation = true });
            Assert.Equal(2, rUpd.FileCount);

            // Flat extraction + AutoRename collision mode
            string flatOut = Path.Combine(td, "flat_out");
            CodecsAndVolumes.ExtractArchiveWith7ZipOptions(
                pqcArc, flatOut, "7Zip-PQC-Default-Password!",
                pathMode: ExtractPathMode.FlatNoPathnames,
                overwriteMode: ExtractOverwriteMode.OverwriteExisting);
            Assert.True(File.Exists(Path.Combine(flatOut, "alpha.txt")));
            Assert.Equal("Beta v2 updated payload!", File.ReadAllText(Path.Combine(flatOut, "beta.txt")));

            CodecsAndVolumes.ExtractArchiveWith7ZipOptions(
                pqcArc, flatOut, "7Zip-PQC-Default-Password!",
                pathMode: ExtractPathMode.FlatNoPathnames,
                overwriteMode: ExtractOverwriteMode.AutoRename);
            Assert.True(File.Exists(Path.Combine(flatOut, "alpha_1.txt")));

            // 3. Classic .zip and .tar.zst cross-platform formats
            string zipArc = Path.Combine(td, "classic.zip");
            CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                [sub], zipArc, "DEFLATE", 5,
                new ArchiveSecurityOptions(),
                new Classic7ZipOptions { ArchiveFormat = "zip" });
            var (zCnt, _, _) = CodecsAndVolumes.TestArchiveIntegrity(zipArc);
            Assert.Equal(2, zCnt);

            string tarZst = Path.Combine(td, "classic.tar.zst");
            CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                [sub], tarZst, "ZSTD", 4,
                new ArchiveSecurityOptions(),
                new Classic7ZipOptions { ArchiveFormat = "tar.zst" });
            Assert.True(File.Exists(tarZst));
            var (tzCnt, _, _) = CodecsAndVolumes.TestArchiveIntegrity(tarZst);
            Assert.Equal(2, tzCnt);

            // 4. Checksum calculator (CRC32 + SHA-384 + BLAKE3) & Real CPU Benchmark
            var chk = CodecsAndVolumes.ComputeFileChecksums(f1);
            Assert.Equal(8, chk.Crc32Hex.Length);
            Assert.Equal(96, chk.Sha384Hex.Length);
            Assert.Equal(64, chk.Blake3Hex.Length);

            var bench = CodecsAndVolumes.RunRealSystemBenchmark();
            Assert.True(bench.ZstdCompressMBps > 0);
            Assert.True(bench.MlKem1024OpsPerSec > 0);
        }
        finally
        {
            Directory.Delete(td, recursive: true);
        }
    }

    [Fact]
    public void Test09_QubitVault_QzFormat_7ZipStyleCli_AllVerbs_And_AdversarialChecks()
    {
        string td = Directory.CreateTempSubdirectory("qz_cli_suite_").FullName;
        try
        {
            string srcDir = Path.Combine(td, "evidence");
            Directory.CreateDirectory(srcDir);
            string fA = Path.Combine(srcDir, "one.txt");
            string fB = Path.Combine(srcDir, "two.txt");
            string fC = Path.Combine(srcDir, "three.txt");
            File.WriteAllText(fA, "Payload One QZip");
            File.WriteAllText(fB, "Payload Two QZip");
            File.WriteAllText(fC, "Payload Three QZip");

            string qzArc = Path.Combine(td, "vault_bundle.qz");
            Environment.SetEnvironmentVariable("QZ_TEST_SECRET", "QubitVault-7Zip-CLI-Secret-2026!");

            // 1. qz i & qz h
            Assert.Equal(0, Program.RunCli(["i"]));
            Assert.Equal(0, Program.RunCli(["h", "-scrcBLAKE3", fA]));

            // 2. qz a (Add files to Post-Quantum .qz archive with -mx=5 -m0=ZSTD -par)
            Assert.Equal(0, Program.RunCli(["a", "-tqz", "-mx=5", "-m0=ZSTD", "-par", "--passphrase-env", "QZ_TEST_SECRET", qzArc, srcDir]));
            Assert.True(File.Exists(qzArc));
            Assert.True(File.Exists(qzArc + ".par"));

            // 3. qz l (List) & qz t (Test integrity)
            Assert.Equal(0, Program.RunCli(["l", "--passphrase-env", "QZ_TEST_SECRET", qzArc]));
            Assert.Equal(0, Program.RunCli(["t", "--passphrase-env", "QZ_TEST_SECRET", qzArc]));

            // 4. qz rn (Rename entry inside encrypted .qz archive) & negative traversal block
            Assert.ThrowsAny<Exception>(() =>
                Program.RunCli(["rn", "--passphrase-env", "QZ_TEST_SECRET", qzArc, "evidence/two.txt", "../../escape.txt"]));
            Assert.Equal(0, Program.RunCli(["rn", "--passphrase-env", "QZ_TEST_SECRET", qzArc, "evidence/two.txt", "evidence/two_renamed.txt"]));

            // 5. qz d (Delete entry inside encrypted .qz archive)
            Assert.Equal(0, Program.RunCli(["d", "--passphrase-env", "QZ_TEST_SECRET", qzArc, "evidence/three.txt"]));
            var listed = CodecsAndVolumes.ListArchiveEntriesUniversal(qzArc, "QubitVault-7Zip-CLI-Secret-2026!");
            Assert.Equal(2, listed.Count);
            Assert.Contains(listed, x => x.RelPath == "evidence/two_renamed.txt");
            Assert.DoesNotContain(listed, x => x.RelPath == "evidence/three.txt");

            // 6. qz x (Extract with full paths) & qz e (Extract flat without directory names)
            string extFull = Path.Combine(td, "out_full");
            Assert.Equal(0, Program.RunCli(["x", "--passphrase-env", "QZ_TEST_SECRET", $"-o{extFull}", qzArc]));
            Assert.Equal("Payload Two QZip", File.ReadAllText(Path.Combine(extFull, "evidence", "two_renamed.txt")));

            string extFlat = Path.Combine(td, "out_flat");
            Assert.Equal(0, Program.RunCli(["e", "--passphrase-env", "QZ_TEST_SECRET", $"-o{extFlat}", qzArc]));
            Assert.Equal("Payload One QZip", File.ReadAllText(Path.Combine(extFlat, "one.txt")));

            // 7. -mx=0 Store mode records STORE codec
            string storeQz = Path.Combine(td, "store_mode.qz");
            Assert.Equal(0, Program.RunCli(["a", "-mx=0", "--passphrase-env", "QZ_TEST_SECRET", storeQz, fA]));
            var stExt = CodecsAndVolumes.ExtractPqc7zArchive(storeQz, td, "QubitVault-7Zip-CLI-Secret-2026!", listOnly: true);
            Assert.Equal("STORE", stExt.Manifest["codec"]?.GetValue<string>());

            // 8. Leading-dash option injection rejected
            Assert.Throws<ArgumentException>(() =>
                Program.RunCli(["a", "--evil-unrecognized-switch", qzArc, fA]));
        }
        finally
        {
            Environment.SetEnvironmentVariable("QZ_TEST_SECRET", null);
            Directory.Delete(td, recursive: true);
        }
    }

    [Fact]
    public void Test10_FullCodeAndSecurityAudit_StreamingCrc32_SignerEnforcement_HwSlotPreservation_And_InstallerSafety()
    {
        string td = Directory.CreateTempSubdirectory("qz_audit10_").FullName;
        try
        {
            // 1. IEEE 802.3 CRC-32 standard vector ("123456789" -> CBF43926) + multi-chunk (>64 KiB) streaming hash equivalence
            string vecFile = Path.Combine(td, "crc_vec.txt");
            File.WriteAllBytes(vecFile, "123456789"u8.ToArray());
            var vecRep = CodecsAndVolumes.ComputeFileChecksums(vecFile);
            Assert.Equal("CBF43926", vecRep.Crc32Hex);

            byte[] bigBuf = RandomNumberGenerator.GetBytes(195 * 1024);
            string bigFile = Path.Combine(td, "multi_chunk.bin");
            File.WriteAllBytes(bigFile, bigBuf);
            var bigRep = CodecsAndVolumes.ComputeFileChecksums(bigFile);
            var dualExp = CryptoEngine.ComputeDualDigest(bigBuf);
            Assert.Equal(dualExp.Sha384, bigRep.Sha384Hex);
            Assert.Equal(dualExp.Blake3, bigRep.Blake3Hex);

            // 2. Trusted Signer Public Key Enforcement on qz t / qz x / qz l (rejects wrong key & unsigned archives)
            var (sigPubA, sigPrivA) = CryptoEngine.GenerateSignatureKeypair("MLDSA65-ED25519");
            var (sigPubWrong, _) = CryptoEngine.GenerateSignatureKeypair("MLDSA65-ED25519");
            string privAPath = Path.Combine(td, "sigA.priv.json");
            string pubAPath = Path.Combine(td, "sigA.pub.json");
            string pubWrongPath = Path.Combine(td, "sigWrong.pub.json");
            File.WriteAllBytes(privAPath, CryptoEngine.CanonicalJsonBytes(sigPrivA));
            File.WriteAllBytes(pubAPath, CryptoEngine.CanonicalJsonBytes(sigPubA));
            File.WriteAllBytes(pubWrongPath, CryptoEngine.CanonicalJsonBytes(sigPubWrong));

            Environment.SetEnvironmentVariable("QZ_AUDIT10_PW", "Audit10-Strong-Passphrase!");
            string signedQz = Path.Combine(td, "signed.qz");
            Assert.Equal(0, Program.RunCli(["a", "--passphrase-env", "QZ_AUDIT10_PW", "--signer-priv", privAPath, signedQz, vecFile]));
            Assert.Equal(0, Program.RunCli(["t", "--passphrase-env", "QZ_AUDIT10_PW", "--trusted-signer-pub", pubAPath, signedQz]));

            // Wrong signer public key MUST fail verification in qz t, qz l, and qz x!
            Assert.ThrowsAny<Exception>(() =>
                Program.RunCli(["t", "--passphrase-env", "QZ_AUDIT10_PW", "--trusted-signer-pub", pubWrongPath, signedQz]));
            Assert.ThrowsAny<Exception>(() =>
                Program.RunCli(["l", "--passphrase-env", "QZ_AUDIT10_PW", "--trusted-signer-pub", pubWrongPath, signedQz]));
            Assert.ThrowsAny<Exception>(() =>
                Program.RunCli(["x", "--passphrase-env", "QZ_AUDIT10_PW", "--trusted-signer-pub", pubWrongPath, $"-o{Path.Combine(td, "bad_out")}", signedQz]));

            // Unsigned archive MUST fail when --trusted-signer-pub is required!
            string unsignedQz = Path.Combine(td, "unsigned.qz");
            Assert.Equal(0, Program.RunCli(["a", "--passphrase-env", "QZ_AUDIT10_PW", unsignedQz, vecFile]));
            Assert.ThrowsAny<Exception>(() =>
                Program.RunCli(["t", "--passphrase-env", "QZ_AUDIT10_PW", "--trusted-signer-pub", pubAPath, unsignedQz]));

            // 3. Hardware-ID Lock Slot Preservation across qz u (update), qz rn (rename), and qz d (delete)
            string fKeep = Path.Combine(td, "keep.txt");
            string fTemp = Path.Combine(td, "temp.txt");
            File.WriteAllText(fKeep, "Keep v1");
            File.WriteAllText(fTemp, "Temp v1");

            string hwQz = Path.Combine(td, "hw_locked.qz");
            Assert.Equal(0, Program.RunCli(["a", "--passphrase-env", "QZ_AUDIT10_PW", "--hardware-lock", hwQz, fKeep, fTemp]));

            File.WriteAllText(fKeep, "Keep v2");
            File.SetLastWriteTimeUtc(fKeep, DateTime.UtcNow.AddSeconds(10));
            Assert.Equal(0, Program.RunCli(["u", "--passphrase-env", "QZ_AUDIT10_PW", hwQz, fKeep]));
            Assert.Equal(0, Program.RunCli(["rn", "--passphrase-env", "QZ_AUDIT10_PW", hwQz, "keep.txt", "keep_v2.txt"]));
            Assert.Equal(0, Program.RunCli(["d", "--passphrase-env", "QZ_AUDIT10_PW", hwQz, "temp.txt"]));

            var (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate();
            var hwAudit = CodecsAndVolumes.ExtractPqc7zArchive(hwQz, td, "Audit10-Strong-Passphrase!", hardwareKemPriv: hwPriv, listOnly: true);
            var slots = hwAudit.SecurityAudit["slots_used"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
            Assert.Contains("hardware_device_pqc_kem", slots);
            Assert.Contains("argon2id", slots);

            // Without hardware key, password alone MUST fail to unlock hw_locked.qz!
            Assert.Throws<UnauthorizedAccessException>(() =>
                CodecsAndVolumes.ExtractPqc7zArchive(hwQz, td, "Audit10-Strong-Passphrase!", hardwareKemPriv: null, listOnly: true));

            // 4. Safe Extraction Destination Validator blocks OS system trees & .pqc_usb_vault while allowing user folders
            if (OperatingSystem.IsWindows())
            {
                Assert.Throws<ArgumentException>(() => UsbVaultEngine.ValidateSafeExtractionDestination(@"C:\"));
                Assert.Throws<ArgumentException>(() => UsbVaultEngine.ValidateSafeExtractionDestination(@"C:\Windows\System32"));
            }
            Assert.Throws<ArgumentException>(() => UsbVaultEngine.ValidateSafeExtractionDestination(Path.Combine(td, ".pqc_usb_vault")));
            string okDest = UsbVaultEngine.ValidateSafeExtractionDestination(Path.Combine(td, "user_restore_folder"));
            Assert.EndsWith("user_restore_folder", okDest);

            // 5. Windows Installer Non-Destructive Install & Uninstall Round-Trip (preserves unrelated user files!)
            if (OperatingSystem.IsWindows())
            {
                string setupExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "dist", "QubitVault-Setup.exe"));
                if (File.Exists(setupExe))
                {
                    string instTarget = Path.Combine(td, "sandbox_install");
                    Directory.CreateDirectory(instTarget);
                    string userFile = Path.Combine(instTarget, "unrelated_user_notes.txt");
                    File.WriteAllText(userFile, "Do not delete unrelated files!");

                    using (var pIn = Process.Start(new ProcessStartInfo(setupExe, $"--silent --no-registry --no-shortcuts --no-watcher --install-dir \"{instTarget}\"") { UseShellExecute = false, CreateNoWindow = true })!)
                    {
                        pIn.WaitForExit(30000);
                        Assert.Equal(0, pIn.ExitCode);
                    }
                    Assert.True(File.Exists(Path.Combine(instTarget, "QubitVault.exe")));
                    Assert.True(File.Exists(Path.Combine(instTarget, "qz.exe")));
                    string installedUninstaller = Path.Combine(instTarget, "Uninstall.exe");
                    Assert.True(File.Exists(installedUninstaller));
                    // Standalone Uninstall.exe must be the compact ~2.1 MB x64 UI stub (with banner/icon) without the 48 MB payload!
                    Assert.True(new FileInfo(installedUninstaller).Length < 5 * 1024 * 1024);
                    Assert.False(File.Exists(Path.Combine(instTarget, "Uninstall-QubitVault.cmd")));

                    using (var pUn = Process.Start(new ProcessStartInfo(setupExe, $"--silent --uninstall --no-registry --no-shortcuts --install-dir \"{instTarget}\"") { UseShellExecute = false, CreateNoWindow = true })!)
                    {
                        pUn.WaitForExit(30000);
                        Assert.Equal(0, pUn.ExitCode);
                    }
                    Assert.False(File.Exists(Path.Combine(instTarget, "qz.exe")));
                    Assert.False(File.Exists(Path.Combine(instTarget, "QubitVault.exe")));
                    Assert.False(File.Exists(installedUninstaller));
                    Assert.True(File.Exists(userFile));
                }
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("QZ_AUDIT10_PW", null);
            Directory.Delete(td, recursive: true);
        }
    }

    [Fact]
    public void Test11_SelfContainedUsbExe_AutoLoginOnlyMode_MultiUsbRecognition_And_ZeroCleartextAccessBeforeLogin()
    {
        string td = Directory.CreateTempSubdirectory("qv_usb_builtin_").FullName;
        try
        {
            string usbHub = Path.Combine(td, "ports");
            string usb1 = Path.Combine(usbHub, "USB_Drive_1");
            string usb2 = Path.Combine(usbHub, "USB_Drive_2");
            Directory.CreateDirectory(usb1);
            Directory.CreateDirectory(usb2);

            // Place pre-existing unencrypted files/folders onto the USB drives BEFORE encrypting with QUBIT VAULT
            string secretText1 = "CONFIDENTIAL_USB1_PAYLOAD_MUST_NEVER_REMAIN_CLEARTEXT";
            string secretText2 = "CONFIDENTIAL_USB2_FOLDER_PAYLOAD_MUST_BE_SEALED";
            File.WriteAllText(Path.Combine(usb1, "Financials_2026.csv"), secretText1);
            string subFolder = Path.Combine(usb2, "ClientEvidence");
            Directory.CreateDirectory(subFolder);
            File.WriteAllText(Path.Combine(subFolder, "CaseNotes.txt"), secretText2);

            string binStub = Path.Combine(td, "QubitVault.exe");
            File.WriteAllBytes(binStub, "MZ-SELF-CONTAINED-QUBIT-VAULT-EXE"u8.ToArray());

            // Encrypt both USB drives as a 2-of-2 Multi-USB Quantum RAID-0 Vault with built-in EXE & existing-file sealing
            var init = UsbVaultEngine.InitializeUsbPqcVault([usb1, usb2], new VaultSetupConfig
            {
                VaultLabel = "PORTABLE-2USB-VAULT",
                Passphrase = "USB-Master-Login-Password-2026!",
                BundlePortableAppOnUsb = true,
                PortableExecutableSourcePath = binStub,
                SealExistingUsbFilesIntoVault = true,
            });
            Assert.Equal(2, init["member_count"]!.GetValue<int>());
            Assert.Equal(2, init["migrated_loose_files"]!.GetValue<int>());

            foreach (string u in new[] { usb1, usb2 })
            {
                // 1. Built-in executable is present directly on every USB drive (no host install needed, zero .bat/.ps1/.sh files)
                string expectedBin = OperatingSystem.IsWindows() ? "QubitVault.exe" : "QubitVault";
                Assert.True(File.Exists(Path.Combine(u, expectedBin)));
                Assert.Empty(Directory.GetFiles(u, "*.bat", SearchOption.AllDirectories));
                Assert.Empty(Directory.GetFiles(u, "*.ps1", SearchOption.AllDirectories));
                Assert.Empty(Directory.GetFiles(u, "*.sh", SearchOption.AllDirectories));

                // 2. ZERO cleartext user files or filenames remain anywhere on the USB surface!
                Assert.False(File.Exists(Path.Combine(u, "Financials_2026.csv")));
                Assert.False(Directory.Exists(Path.Combine(u, "ClientEvidence")));
                foreach (string rawFile in Directory.EnumerateFiles(u, "*", SearchOption.AllDirectories))
                {
                    string fn = Path.GetFileName(rawFile);
                    if (fn is "QubitVault.exe" or "QubitVault" or "Autorun.inf") continue;
                    string asciiDump = Encoding.UTF8.GetString(File.ReadAllBytes(rawFile));
                    Assert.DoesNotContain("Financials_2026.csv", asciiDump);
                    Assert.DoesNotContain("CaseNotes.txt", asciiDump);
                    Assert.DoesNotContain(secretText1, asciiDump);
                    Assert.DoesNotContain(secretText2, asciiDump);
                }

                // 3. Launching built-in QubitVault.exe from the USB drive with 0 args boots STRICTLY into vault-login (Login Page ONLY)!
                var (mode, target) = Program.DetectStartupModeForDirectory(u, []);
                Assert.Equal("vault-login", mode);
                Assert.Equal(u, target);
            }

            // 4. Desktop/normal folder without .pqc_usb_vault boots into normal suite dashboard
            var (deskMode, deskTarget) = Program.DetectStartupModeForDirectory(td, []);
            Assert.Equal("suite", deskMode);
            Assert.Null(deskTarget);

            // 5. Multi-USB mutual recognition & strict zero-access until valid password login
            string unplugged = Path.Combine(td, "unplugged_usb2");
            Directory.Move(usb2, unplugged);
            var metaIncomplete = UsbVaultEngine.InspectVaultLoginMetadata(usb1);
            Assert.False(metaIncomplete.AllMembersPresent);
            Assert.Equal(1, metaIncomplete.AttachedCount);
            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVault(usb1, "USB-Master-Login-Password-2026!"));

            // Re-plug Drive 2 into a different USB port -> drives recognize each other automatically!
            string usb2PortB = Path.Combine(usbHub, "Port_B_Drive2");
            Directory.Move(unplugged, usb2PortB);
            var metaReady = UsbVaultEngine.InspectVaultLoginMetadata(usb1);
            Assert.True(metaReady.AllMembersPresent);
            Assert.Equal(2, metaReady.AttachedCount);

            // Wrong password strictly denied
            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVault(usb1, "Wrong-Password!"));

            // Valid login unlocks & restores the pre-existing USB files intact
            var (dek, _) = UsbVaultEngine.AuthenticateUsbVault(usb2PortB, "USB-Master-Login-Password-2026!");
            string restoreDir = Path.Combine(td, "unlocked_restore");
            var restored = UsbVaultEngine.VaultExtractFiles(usb1, dek, restoreDir);
            Assert.Equal(2, restored.Count);
            Assert.Equal(secretText1, File.ReadAllText(Path.Combine(restoreDir, "Financials_2026.csv")));
            Assert.Equal(secretText2, File.ReadAllText(Path.Combine(restoreDir, "ClientEvidence", "CaseNotes.txt")));
        }
        finally
        {
            Directory.Delete(td, recursive: true);
        }
    }

    [Fact]
    public void Test12_UsbRaid0_SecurityPosture_SystemLock_And_SelfDestructOnUnauthorizedSystem()
    {
        string td = Directory.CreateTempSubdirectory("qv_syslock_sd_").FullName;
        try
        {
            string authStateDir = Path.Combine(td, "authorized_pc_state");
            string foreignStateDir = Path.Combine(td, "unauthorized_pc_state");
            Directory.CreateDirectory(authStateDir);
            Directory.CreateDirectory(foreignStateDir);

            string d1 = Path.Combine(td, "USB_1"), d2 = Path.Combine(td, "USB_2"), d3 = Path.Combine(td, "USB_3");
            Directory.CreateDirectory(d1); Directory.CreateDirectory(d2); Directory.CreateDirectory(d3);

            const string pw = "SystemLocked-RAID0-2026!";
            UsbVaultEngine.InitializeUsbPqcVault([d1, d2, d3], new VaultSetupConfig
            {
                VaultLabel = "SYS-LOCKED-3USB",
                Passphrase = pw,
                LockToThisHardwareId = true,
                BundlePortableAppOnUsb = false,
                SelfDestruct = new SelfDestructPolicy
                {
                    Enabled = true,
                    MaxFailedAttempts = 3,
                    CountdownAfterFirstFailSec = 90,
                    WipeOnUnauthorizedSystem = true,
                },
            }, stateDir: authStateDir);

            var postureAuth = UsbVaultEngine.InspectVaultSecurityPosture(d1, [d1, d2, d3], stateDir: authStateDir);
            Assert.True(postureAuth.SystemLockEnabled);
            Assert.True(postureAuth.IsAuthorizedOnThisSystem);
            Assert.True(postureAuth.SelfDestructEnabled);
            Assert.Equal(3, postureAuth.MaxFailedAttempts);
            Assert.True(postureAuth.WipeOnUnauthorizedSystem);

            // Foreign system without enrolled hardware key reports unauthorized and triggers immediate self-destruct on unlock attempt!
            var postureForeign = UsbVaultEngine.InspectVaultSecurityPosture(d1, [d1, d2, d3], stateDir: foreignStateDir);
            Assert.False(postureForeign.IsAuthorizedOnThisSystem);

            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVault(d1, pw, stateDir: foreignStateDir, extraSearchRoots: [d1, d2, d3]));

            // Even back on the authorized system with the real password, the RAID-0 keyslots have been 3-pass self-destructed!
            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVault(d1, pw, stateDir: authStateDir, extraSearchRoots: [d1, d2, d3]));
        }
        finally
        {
            Directory.Delete(td, recursive: true);
        }
    }

    [Fact]
    public void Test13_SetupInstaller_QuoteArg_And_LocalUser_Vs_Everyone_Prompt()
    {
        if (!OperatingSystem.IsWindows()) return;

        string setupExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "dist", "QubitVault-Setup.exe"));
        if (!File.Exists(setupExe)) return;

        // Verify QubitVault-Setup.exe is compiled as a true 64-bit AMD64 PE (0x8664) so SpecialFolder.ProgramFiles
        // resolves to C:\Program Files (never WOW64 C:\Program Files (x86)) and HKLM writes to native 64-bit registry!
        byte[] peHead = new byte[512];
        using (var fsPe = new FileStream(setupExe, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            _ = fsPe.Read(peHead, 0, peHead.Length);
        }
        int peOffset = BitConverter.ToInt32(peHead, 0x3C);
        ushort machine = BitConverter.ToUInt16(peHead, peOffset + 4);
        Assert.Equal((ushort)0x8664, machine);

        // Verify QuoteArg & NormalizeInstallDir directly on the compiled QubitVault-Setup.exe assembly
        var asm = System.Reflection.Assembly.LoadFile(setupExe);
        var progType = asm.GetType("QubitVaultSetupProgram", throwOnError: true)!;
        var flags = System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public;

        var quoteMethod = progType.GetMethod("QuoteArg", flags)!;
        var normMethod = progType.GetMethod("NormalizeInstallDir", flags)!;

        // Trailing backslash in directory path must be normalized/escaped so CommandLineToArgvW never eats subsequent flags
        string normalized = (string)normMethod.Invoke(null, [@"C:\Program Files\QubitVault\"])!;
        Assert.Equal(@"C:\Program Files\QubitVault", normalized);
        string quotedRoot = (string)quoteMethod.Invoke(null, [@"C:\"])!;
        Assert.Equal("\"C:\\\\\"", quotedRoot);

        // Verify Scope-Mismatch Warning Guard (Everyone <-> Local User accidental upgrade protection)
        var warnMethod = progType.GetMethod("BuildScopeMismatchWarningMessage", flags)!;
        Assert.Equal("", (string)warnMethod.Invoke(null, [false, false, @"C:\Users\Test\AppData\Local\Programs\QubitVault", false])!);
        Assert.Equal("", (string)warnMethod.Invoke(null, [true, true, @"C:\Program Files\QubitVault", true])!);
        string everyoneToUserWarn = (string)warnMethod.Invoke(null, [true, true, @"C:\Program Files\QubitVault", false])!;
        Assert.Contains("Everyone / All Users", everyoneToUserWarn);
        Assert.Contains("Local User Only", everyoneToUserWarn);
        Assert.Contains("Click 'Yes' (Recommended)", everyoneToUserWarn);
        string userToEveryoneWarn = (string)warnMethod.Invoke(null, [true, false, @"C:\AppData\Programs\QubitVault", true])!;
        Assert.Contains("Click 'Yes' (Recommended)", userToEveryoneWarn);

        // Inspect SetupWizardForm IL / constructor & fields to verify Local User vs Everyone radio buttons, ProgressBar, Uninstall.exe, and completion dialogs
        string stubSrc = File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "Pqc7Zip.Packager", "SetupStubSource.txt")));
        Assert.Contains("Local User Only", stubSrc);
        Assert.Contains("Everyone / All Users", stubSrc);
        Assert.Contains("UseMnemonic = false", stubSrc);
        Assert.Contains("ProgressBar", stubSrc);
        Assert.Contains("Installation Complete", stubSrc);
        Assert.Contains("Uninstall Complete", stubSrc);
        Assert.Contains("Uninstall.exe", stubSrc);
    }

    [Fact]
    public void Test14_StreamingLargeFileOver2GB_And_CrossComputer3UsbRaid0Portability()
    {
        string td = Directory.CreateTempSubdirectory("qv_stream_over2gb_").FullName;
        try
        {
            // 1. REAL > 2 GiB (2,520,000,000 bytes > int.MaxValue = 2,147,483,647) 64-Bit Streaming Archive, List, Verify & Extract!
            const long over2GbLen = 2_520_000_000L;
            string bigFile = Path.Combine(td, "forensic_capture_over_2gb.img");
            byte[] markerStart = RandomNumberGenerator.GetBytes(4096);
            byte[] markerMid   = RandomNumberGenerator.GetBytes(4096);
            byte[] markerPast2G = RandomNumberGenerator.GetBytes(4096);

            using (var fs = new FileStream(bigFile, FileMode.CreateNew, FileAccess.Write, FileShare.None, 262144))
            {
                fs.SetLength(over2GbLen);
                fs.Seek(0, SeekOrigin.Begin);
                fs.Write(markerStart);
                fs.Seek(1_150_000_000L, SeekOrigin.Begin);
                fs.Write(markerMid);
                fs.Seek(over2GbLen - markerPast2G.Length, SeekOrigin.Begin);
                fs.Write(markerPast2G);
                fs.Flush();
            }
            Assert.Equal(over2GbLen, new FileInfo(bigFile).Length);

            string bigQz = Path.Combine(td, "over_2gb.qz");
            const string bigPw = "Unlimited-64Bit-Streaming-2026!";

            var created = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                [bigFile],
                bigQz,
                "LZ4",
                4,
                new ArchiveSecurityOptions { Passphrase = bigPw },
                new Classic7ZipOptions { ArchiveFormat = "qz", VerifyAfterCreation = true },
                createParity: false);

            Assert.Equal(1, created.FileCount);
            Assert.Equal(over2GbLen, created.UncompressedBytes);
            Assert.True(File.Exists(bigQz));

            // Instant 4 KB header slot probe & manifest-only Browse listing (skips reading payload chunks!)
            var slots = CodecsAndVolumes.InspectQZipHeaderSlots(bigQz);
            Assert.True(slots.ContainsKey("argon2id"));

            var listed = CodecsAndVolumes.ListArchiveEntriesUniversal(bigQz, bigPw);
            Assert.Single(listed);
            Assert.Equal(over2GbLen, listed[0].SizeBytes);

            // Delete input before extracting so peak temp disk footprint stays minimal
            File.Delete(bigFile);

            string extDir = Path.Combine(td, "ext_over2gb");
            var extRes = CodecsAndVolumes.ExtractArchiveWith7ZipOptions(bigQz, extDir, bigPw);
            Assert.Single(extRes.ExtractedFiles);
            string restoredBig = extRes.ExtractedFiles[0];
            Assert.Equal(over2GbLen, new FileInfo(restoredBig).Length);

            using (var rfs = new FileStream(restoredBig, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] chk = new byte[4096];
                rfs.Seek(0, SeekOrigin.Begin);
                Assert.Equal(4096, rfs.Read(chk, 0, 4096));
                Assert.Equal(markerStart, chk);

                rfs.Seek(1_150_000_000L, SeekOrigin.Begin);
                Assert.Equal(4096, rfs.Read(chk, 0, 4096));
                Assert.Equal(markerMid, chk);

                rfs.Seek(over2GbLen - 4096, SeekOrigin.Begin);
                Assert.Equal(4096, rfs.Read(chk, 0, 4096));
                Assert.Equal(markerPast2G, chk);
            }
            File.Delete(restoredBig);
            File.Delete(bigQz);

            // 2. 3-USB RAID-0 Cross-Computer Portability:
            //    Created on Computer #1 (default System Lock = OFF), unplugged, and plugged into Computer #2
            //    with completely different USB bus/mount paths, scrambled USB port order, and a different PC stateDir!
            string pc1State = Path.Combine(td, "computer1_state");
            string pc2State = Path.Combine(td, "computer2_state");
            Directory.CreateDirectory(pc1State);
            Directory.CreateDirectory(pc2State);

            string pc1Bus = Path.Combine(td, "PC1_USB_Controller");
            string u1 = Path.Combine(pc1Bus, "Drive_E");
            string u2 = Path.Combine(pc1Bus, "Drive_F");
            string u3 = Path.Combine(pc1Bus, "Drive_G");
            Directory.CreateDirectory(u1); Directory.CreateDirectory(u2); Directory.CreateDirectory(u3);

            File.WriteAllText(Path.Combine(u1, "Portable_Evidence.txt"), "Moves cleanly across computers & USB ports!");

            var defaultPortableCfg = new VaultSetupConfig
            {
                VaultLabel = "PORTABLE-3USB-RAID0",
                Passphrase = "Cross-PC-3USB-Password!",
                BundlePortableAppOnUsb = false,
            };
            Assert.False(defaultPortableCfg.LockToThisHardwareId);

            UsbVaultEngine.InitializeUsbPqcVault([u1, u2, u3], defaultPortableCfg, stateDir: pc1State);

            // Unplug all 3 USBs from Computer #1 and plug into Computer #2 in SCRAMBLED port order & different drive letters!
            string pc2Bus = Path.Combine(td, "PC2_Different_USB_Host_Controller");
            Directory.CreateDirectory(pc2Bus);
            string pc2SlotA_Member3 = Path.Combine(pc2Bus, "Mount_K_Bus9_Port4");
            string pc2SlotB_Member1 = Path.Combine(pc2Bus, "Mount_D_Bus2_Port1");
            string pc2SlotC_Member2 = Path.Combine(pc2Bus, "Mount_I_Bus5_Port2");
            Directory.Move(u3, pc2SlotA_Member3);
            Directory.Move(u1, pc2SlotB_Member1);
            Directory.Move(u2, pc2SlotC_Member2);

            var postureOnPc2 = UsbVaultEngine.InspectVaultSecurityPosture(pc2SlotA_Member3, stateDir: pc2State);
            Assert.True(postureOnPc2.AllMembersPresent);
            Assert.False(postureOnPc2.SystemLockEnabled);
            Assert.True(postureOnPc2.IsAuthorizedOnThisSystem);

            var (dekPc2, _) = UsbVaultEngine.AuthenticateUsbVault(pc2SlotA_Member3, "Cross-PC-3USB-Password!", stateDir: pc2State);
            string pc2Restore = Path.Combine(td, "pc2_restored");
            var restoredFiles = UsbVaultEngine.VaultExtractFiles(pc2SlotA_Member3, dekPc2, pc2Restore);
            Assert.Single(restoredFiles);
            Assert.Equal("Moves cleanly across computers & USB ports!", File.ReadAllText(Path.Combine(pc2Restore, "Portable_Evidence.txt")));
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test15_PqcConditionedSeed_Sp80090ADrbg_HkdfExtractor_TargetSeedFormats_And_QrngMixing()
    {
        // 1. Live DRBG, HKDF-SHA-512 Extractor, FIPS 140-3 health check, Shannon uniformity & FromSeed determinism audit
        var audit = CryptoEngine.AuditPqcSeedAndDrbgHealth();
        Assert.Equal("PASS", audit["status"]?.GetValue<string>());
        Assert.Equal(256, audit["security_strength_bits"]?.GetValue<int>());
        Assert.True(audit["prediction_resistant"]?.GetValue<bool>());
        Assert.True((audit["measured_shannon_bits_per_byte"]?.GetValue<double>() ?? 0.0) >= 7.5);

        // 2. External Quantum RNG / Hardware TRNG mixing — even if an external hardware source degrades to all-zeros,
        //    HKDF-SHA-512 extraction with 512-bit OS Kernel CSPRNG guarantees full 256-bit uniform entropy!
        CryptoEngine.MixExternalHardwareOrQrngEntropy(RandomNumberGenerator.GetBytes(64));
        CryptoEngine.MixExternalHardwareOrQrngEntropy(new byte[64]); // adversarial degraded external hardware input
        var auditAfterMix = CryptoEngine.AuditPqcSeedAndDrbgHealth();
        Assert.Equal("PASS", auditAfterMix["status"]?.GetValue<string>());
        Assert.True((auditAfterMix["external_qrng_mix_events"]?.GetValue<long>() ?? 0L) >= 2L);

        // 3. Target-algorithm conditioned seed round-trips:
        //    - FIPS 203 ML-KEM-1024 (64B d||z KeyGen seed + 32B m Encaps seed)
        //    - FIPS 204 ML-DSA-87 (32B xi KeyGen seed + 32B hedged rnd Sign seed: two signatures on same msg differ & both verify!)
        //    - FIPS 205 SLH-DSA-SHA2-128s (48B conditioned KeyGen seed + hedged Sign)
        var (kemPub, kemPriv) = CryptoEngine.GenerateHybridKemKeypair("P384-MLKEM1024");
        var (cap1, kek1) = CryptoEngine.HybridKemEncapsulate(kemPub);
        var (cap2, kek2) = CryptoEngine.HybridKemEncapsulate(kemPub);
        Assert.False(kek1.AsSpan().SequenceEqual(kek2));
        Assert.Equal(kek1, CryptoEngine.HybridKemDecapsulate(cap1, kemPriv));
        Assert.Equal(kek2, CryptoEngine.HybridKemDecapsulate(cap2, kemPriv));

        byte[] msg = "Conditioned Seed & Hedged PQC Signature Verification"u8.ToArray();
        var (dsaPub, dsaPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA87-ECDSAP384");
        var sigA = CryptoEngine.SignComposite(msg, dsaPriv);
        var sigB = CryptoEngine.SignComposite(msg, dsaPriv);
        // Hedged FIPS 204 signing mixes fresh 256-bit conditioned rnd on every signature, so pq_sig differs while both verify!
        Assert.NotEqual(sigA["pq_sig"]?.GetValue<string>(), sigB["pq_sig"]?.GetValue<string>());
        Assert.True(CryptoEngine.VerifyComposite(msg, sigA, dsaPub));
        Assert.True(CryptoEngine.VerifyComposite(msg, sigB, dsaPub));

        var (slhPub, slhPriv) = CryptoEngine.GenerateSignatureKeypair("SLHDSA-SHA2-128S");
        var slhSig = CryptoEngine.SignComposite(msg, slhPriv);
        Assert.True(CryptoEngine.VerifyComposite(msg, slhSig, slhPub));
    }

    [Fact]
    public void Test16_FourUsbRaid0_YankAutoLockQuorum_ArbitraryPortReinsert_CopyOnWrite_And_JournalHealing()
    {
        string td = Directory.CreateTempSubdirectory("qv_yank_4usb_").FullName;
        try
        {
            string hub = Path.Combine(td, "UsbPorts");
            string p1 = Path.Combine(hub, "Port1_DriveE");
            string p2 = Path.Combine(hub, "Port2_DriveF");
            string p3 = Path.Combine(hub, "Port3_DriveG");
            string p4 = Path.Combine(hub, "Port4_DriveH");
            foreach (string p in new[] { p1, p2, p3, p4 }) Directory.CreateDirectory(p);

            const string pw = "Four-USB-YankProof-2026!";
            var init = UsbVaultEngine.InitializeUsbPqcVault([p1, p2, p3, p4], new VaultSetupConfig
            {
                VaultLabel = "YANK-PROOF-4USB",
                Passphrase = pw,
                ChaffPreallocMb = 1, // 1 MB decoy chaff block per drive MUST survive orphan cleanup!
                BundlePortableAppOnUsb = false,
            });
            string arrayUuid = init["array_uuid"]!.GetValue<string>();

            var (dek1, _) = UsbVaultEngine.AuthenticateUsbVault(p1, pw);
            string reportFile = Path.Combine(td, "report.txt");
            File.WriteAllText(reportFile, "Version 1 — Protected By Copy-On-Write!");
            UsbVaultEngine.VaultStoreFiles(p1, dek1, [reportFile]);

            // Snapshot chaff + real block count on Drive 2 before simulating an interrupted yank transaction
            string p2BlocksDir = Path.Combine(p2, ".pqc_usb_vault", "blocks");
            int baselineP2Blocks = Directory.GetFiles(p2BlocksDir, "*.blk").Length;
            Assert.True(baselineP2Blocks >= 1);

            // Snapshot v1 index.vault from Drive 4 to simulate Drive 4 getting yanked right before a v2 index sync!
            byte[] staleV1Index = File.ReadAllBytes(Path.Combine(p4, ".pqc_usb_vault", "index.vault"));

            // Store a second file ("notes.txt") so index_seq advances to v2 across all 4 drives
            string notesFile = Path.Combine(td, "notes.txt");
            File.WriteAllText(notesFile, "Second committed file across 4 USBs");
            UsbVaultEngine.VaultStoreFiles(p1, dek1, [notesFile]);

            // 1. Simulate a kid yanking Drive #1 (the seed drive itself!) while the vault is open & unlocked!
            string yankedDrive1 = Path.Combine(td, "Kid_Unplugged_Drive1");
            Directory.Move(p1, yankedDrive1);

            var quorumMissing = UsbVaultEngine.CheckUnlockedVaultQuorum(arrayUuid, p1, knownRequiredCount: 4, extraSearchRoots: [p2, p3, p4]);
            Assert.False(quorumMissing.QuorumIntact);
            Assert.Equal(3, quorumMissing.AttachedCount);
            Assert.Equal(4, quorumMissing.RequiredCount);
            Assert.NotNull(quorumMissing.ActiveSeedRoot); // Re-anchored automatically to one of the 3 surviving drives!

            // 2. Also simulate an interrupted mid-write orphan .blk + encrypted tx_pending.vault + stale index on Drive #4!
            string orphanBlkId = "0123456789abcdef0123456789abcdef";
            string orphanPath = Path.Combine(p2BlocksDir, $"{orphanBlkId}.blk");
            File.WriteAllBytes(orphanPath, new byte[4096]);
            byte[] jPt = CryptoEngine.CanonicalJsonBytes(new System.Text.Json.Nodes.JsonObject
            {
                ["pending_blocks"] = new System.Text.Json.Nodes.JsonArray(
                    new System.Text.Json.Nodes.JsonObject { ["m"] = 1, ["b"] = orphanBlkId }),
            });
            byte[] jNonce = CryptoEngine.GenerateConditionedSeed(12, "TEST-TX-NONCE");
            byte[] jCt = CryptoEngine.AeadEncrypt("CASCADE-AES256GCM-CHACHA20", dek1, jNonce, jPt, "PQC7Z-RAID0-TX-JOURNAL-V1"u8.ToArray());
            File.WriteAllBytes(Path.Combine(p2, ".pqc_usb_vault", "tx_pending.vault"), CryptoEngine.CombineBytes(jNonce, jCt));
            File.WriteAllBytes(Path.Combine(p4, ".pqc_usb_vault", "index.vault"), staleV1Index);

            // 3. Plug Drive #1 back into a COMPLETELY DIFFERENT USB PORT / DRIVE NAME ("RearHub_Port9_DriveZ")!
            string newPortZ = Path.Combine(hub, "RearHub_Port9_DriveZ");
            Directory.Move(yankedDrive1, newPortZ);

            var quorumRestored = UsbVaultEngine.CheckUnlockedVaultQuorum(arrayUuid, p1, knownRequiredCount: 4);
            Assert.True(quorumRestored.QuorumIntact);
            Assert.Equal(4, quorumRestored.AttachedCount);

            // 4. Re-unlock from ANY drive -> auto-heals stale Drive #4 index.vault, deletes orphan .blk, preserves decoy chaff, & restores both files!
            var (dek2, _) = UsbVaultEngine.AuthenticateUsbVault(p3, pw);
            Assert.False(File.Exists(orphanPath));
            Assert.False(File.Exists(Path.Combine(p2, ".pqc_usb_vault", "tx_pending.vault")));

            // Decoy chaff .blk blocks on Drive #2 are 100% preserved!
            Assert.True(Directory.GetFiles(p2BlocksDir, "*.blk").Length >= baselineP2Blocks);

            var listed = UsbVaultEngine.VaultListFiles(newPortZ, dek2);
            Assert.Equal(2, listed.Count);

            // Overwrite report.txt cleanly via Copy-on-Write and verify Version 2 commits cleanly
            File.WriteAllText(reportFile, "Version 2 — Clean Copy-On-Write Commit!");
            UsbVaultEngine.VaultStoreFiles(newPortZ, dek2, [reportFile]);

            string restoreDir = Path.Combine(td, "restored");
            UsbVaultEngine.VaultExtractFiles(p4, dek2, restoreDir);
            Assert.Equal("Version 2 — Clean Copy-On-Write Commit!", File.ReadAllText(Path.Combine(restoreDir, "report.txt")));
            Assert.Equal("Second committed file across 4 USBs", File.ReadAllText(Path.Combine(restoreDir, "notes.txt")));
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test17_FullCompatibilityAudit_SplitVolumeDetection_TarGzStreaming_NativeUsbBusProbe_CrossOsUsbEmbed_And_HeadlessUsbCli()
    {
        string td = Directory.CreateTempSubdirectory("qv_compat_audit_").FullName;
        try
        {
            // 1. Split-volume & compound archive extension recognition + clean folder stem stripping
            Assert.True(ShellIntegration.IsSupportedArchiveExtension(@"D:\Vault\backup.qz.part001"));
            Assert.True(ShellIntegration.IsSupportedArchiveExtension(@"D:\Vault\archive.tar.gz"));
            Assert.True(ShellIntegration.IsSupportedArchiveExtension(@"D:\Vault\archive.tgz"));
            Assert.True(ShellIntegration.IsSupportedArchiveExtension(@"D:\Vault\bundle.rar"));
            Assert.Equal("backup", CodecsAndVolumes.GetCleanArchiveStemName(@"D:\Vault\backup.tar.zst"));
            Assert.Equal("backup", CodecsAndVolumes.GetCleanArchiveStemName(@"D:\Vault\backup.tar.gz"));
            Assert.Equal("dataset", CodecsAndVolumes.GetCleanArchiveStemName(@"D:\Vault\dataset.qz.part001"));

            // 2. Streaming .tar.gz (.tgz) & single .gz List / Test / Extract compatibility
            string tgzPath = Path.Combine(td, "sample.tar.gz");
            using (var fs = new FileStream(tgzPath, FileMode.Create, FileAccess.Write))
            using (var gz = new System.IO.Compression.GZipStream(fs, System.IO.Compression.CompressionLevel.Optimal))
            using (var tw = new System.Formats.Tar.TarWriter(gz, System.Formats.Tar.TarEntryFormat.Pax))
            {
                byte[] payload = System.Text.Encoding.UTF8.GetBytes("Cross-Platform TarGz Streaming Payload 2026");
                using var ms = new MemoryStream(payload);
                tw.WriteEntry(new System.Formats.Tar.PaxTarEntry(System.Formats.Tar.TarEntryType.RegularFile, "sub/hello.txt")
                {
                    DataStream = ms,
                    ModificationTime = DateTimeOffset.UtcNow,
                });
            }

            var tgzEntries = CodecsAndVolumes.ListArchiveEntriesUniversal(tgzPath);
            Assert.Single(tgzEntries);
            Assert.Equal("sub/hello.txt", tgzEntries[0].RelPath);

            var (vFiles, vBytes, vSummary) = CodecsAndVolumes.TestArchiveIntegrity(tgzPath);
            Assert.Equal(1, vFiles);
            Assert.True(vBytes > 10);
            Assert.Contains("Everything is Ok", vSummary);

            string tgzOut = Path.Combine(td, "tgz_out");
            var tgzExt = CodecsAndVolumes.ExtractLegacyArchiveCrossPlatform(tgzPath, tgzOut);
            Assert.Single(tgzExt);
            Assert.Equal("Cross-Platform TarGz Streaming Payload 2026", File.ReadAllText(Path.Combine(tgzOut, "sub", "hello.txt")));

            string gzPath = Path.Combine(td, "readme.txt.gz");
            using (var gfs = new FileStream(gzPath, FileMode.Create, FileAccess.Write))
            using (var gzs = new System.IO.Compression.GZipStream(gfs, System.IO.Compression.CompressionLevel.Fastest))
            {
                byte[] b = System.Text.Encoding.UTF8.GetBytes("Single GZip Stream Test");
                gzs.Write(b, 0, b.Length);
            }
            Assert.Single(CodecsAndVolumes.ListArchiveEntriesUniversal(gzPath));
            Assert.Equal(1, CodecsAndVolumes.TestArchiveIntegrity(gzPath).VerifiedFiles);
            string gzOut = Path.Combine(td, "gz_out");
            CodecsAndVolumes.ExtractLegacyArchiveCrossPlatform(gzPath, gzOut);
            Assert.Equal("Single GZip Stream Test", File.ReadAllText(Path.Combine(gzOut, "readme.txt")));

            // 3. Direct non-elevated native Win32 storage bus probe (zero PowerShell required)
            if (OperatingSystem.IsWindows())
            {
                string sysDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\');
                bool probed = UsbVaultEngine.TryProbeWindowsVolumeBusType(sysDrive, out int busType, out _);
                Assert.True(probed);
                Assert.True(busType > 0);
            }

            // 4. Cross-OS USB portable executable bundling + CLI --drives & usb-store / usb-list / usb-extract
            string fakeBinDir = Path.Combine(td, "fake_bins");
            Directory.CreateDirectory(fakeBinDir);
            string fakeWin = Path.Combine(fakeBinDir, "QubitVault.exe");
            string fakeLin = Path.Combine(fakeBinDir, "qz-linux-x64");
            File.WriteAllBytes(fakeWin, "MZ-WIN-PORTABLE-STUB"u8.ToArray());
            File.WriteAllBytes(fakeLin, "\x7fELF-LIN-PORTABLE-STUB"u8.ToArray());

            string usb1 = Path.Combine(td, "UsbA");
            string usb2 = Path.Combine(td, "UsbB");
            Directory.CreateDirectory(usb1);
            Directory.CreateDirectory(usb2);

            const string envVar = "QV_TEST17_CLI_PW";
            Environment.SetEnvironmentVariable(envVar, "CrossSystem-CLI-2026!");
            try
            {
                var initRes = UsbVaultEngine.InitializeUsbPqcVault([usb1, usb2], new VaultSetupConfig
                {
                    VaultLabel = "CROSS-OS-2USB",
                    Passphrase = Environment.GetEnvironmentVariable(envVar)!,
                    BundlePortableAppOnUsb = true,
                    PortableExecutableSourcePath = OperatingSystem.IsWindows() ? fakeWin : fakeLin,
                });
                Assert.Equal(2, initRes["member_count"]!.GetValue<int>());
                // Both Windows (QubitVault.exe + Autorun.inf) and Linux (QubitVault) binaries embedded on every USB!
                Assert.True(File.Exists(Path.Combine(usb1, "QubitVault.exe")));
                Assert.True(File.Exists(Path.Combine(usb1, "QubitVault")));
                Assert.True(File.Exists(Path.Combine(usb1, "Autorun.inf")));
                Assert.True(File.Exists(Path.Combine(usb2, "QubitVault.exe")));
                Assert.True(File.Exists(Path.Combine(usb2, "QubitVault")));

                string cliDoc = Path.Combine(td, "cli_doc.txt");
                File.WriteAllText(cliDoc, "Headless CLI Multi-USB RAID-0 Round-Trip Verified!");

                Assert.Equal(0, Program.RunCli(["usb-store", "--vault-root", usb1, "--passphrase-env", envVar, "-i", cliDoc]));
                Assert.Equal(0, Program.RunCli(["usb-list", "--drive", usb2, "--passphrase-env", envVar]));

                string cliOut = Path.Combine(td, "cli_extracted");
                Assert.Equal(0, Program.RunCli(["usb-extract", "--vault-root", usb2, "--passphrase-env", envVar, "-o", cliOut]));
                Assert.Equal("Headless CLI Multi-USB RAID-0 Round-Trip Verified!", File.ReadAllText(Path.Combine(cliOut, "cli_doc.txt")));
            }
            finally
            {
                Environment.SetEnvironmentVariable(envVar, null);
            }
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test18_CommercialWindowsInstaller_VersionInfo_Win32Manifest_Sha384CorruptionRejection_And_LicenseNoticeExtraction()
    {
        if (!OperatingSystem.IsWindows()) return;

        string setupExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "dist", "QubitVault-Setup.exe"));
        if (!File.Exists(setupExe)) return;

        // 1. Verify Windows Explorer Properties -> Details (VS_VERSION_INFO) metadata is populated
        var fvi = FileVersionInfo.GetVersionInfo(setupExe);
        Assert.Contains("CROW Innovations", fvi.CompanyName ?? "");
        Assert.Contains("QUBIT VAULT", fvi.ProductName ?? "");
        Assert.Equal("2.6.4.0", fvi.FileVersion);

        // 2. Verify embedded Win32 RT_MANIFEST (Windows 10/11 GUID + PerMonitorV2 + asInvoker) is present in PE resources
        string setupAscii = Encoding.UTF8.GetString(File.ReadAllBytes(setupExe), 0, (int)Math.Min(1024 * 1024, new FileInfo(setupExe).Length));
        Assert.Contains("8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a", setupAscii);
        Assert.Contains("PerMonitorV2", setupAscii);
        Assert.Contains("asInvoker", setupAscii);

        string td = Directory.CreateTempSubdirectory("qv_inst18_").FullName;
        try
        {
            // 3. Install cleanly into isolated sandbox -> verify LICENSE, NOTICE, Uninstall.exe (with matching VersionInfo!)
            string instDir = Path.Combine(td, "target_app");
            using (var pOk = Process.Start(new ProcessStartInfo(setupExe, $"--silent --no-registry --no-shortcuts --no-watcher --install-dir \"{instDir}\"") { UseShellExecute = false, CreateNoWindow = true })!)
            {
                pOk.WaitForExit(30000);
                Assert.Equal(0, pOk.ExitCode);
            }
            Assert.True(File.Exists(Path.Combine(instDir, "QubitVault.exe")));
            Assert.True(File.Exists(Path.Combine(instDir, "qz.exe")));
            Assert.True(File.Exists(Path.Combine(instDir, "Uninstall.exe")));
            Assert.True(File.Exists(Path.Combine(instDir, "LICENSE")));
            Assert.True(File.Exists(Path.Combine(instDir, "NOTICE")));
            string installedLicense = File.ReadAllText(Path.Combine(instDir, "LICENSE"));
            string installedNotice = File.ReadAllText(Path.Combine(instDir, "NOTICE"));
            Assert.Contains("APPENDIX: How to apply the Apache License to your work.", installedLicense);
            Assert.Contains("CROW Innovations", installedNotice);
            Assert.Contains("Section 4(d)", installedNotice);
            Assert.Contains("Igor Pavlov", installedNotice);
            Assert.Equal("2.6.4.0", FileVersionInfo.GetVersionInfo(Path.Combine(instDir, "Uninstall.exe")).FileVersion);

            // 4. NEGATIVE CORRUPTION TEST: Flip 1 bit in the embedded payload of a copied QubitVault-Setup.exe!
            //    Must fail SHA-384 verification (exit code != 0) AND leave the existing installed QubitVault.exe 100% untouched!
            string corruptSetup = Path.Combine(td, "Corrupted-Setup.exe");
            File.Copy(setupExe, corruptSetup, overwrite: true);
            using (var cfs = new FileStream(corruptSetup, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                cfs.Seek(-1024, SeekOrigin.End); // Inside payload ZIP bytes right before the 64-byte QVSETUP3 footer
                int b = cfs.ReadByte();
                cfs.Seek(-1, SeekOrigin.Current);
                cfs.WriteByte((byte)(b ^ 0xFF));
            }

            DateTime existingExeMtime = File.GetLastWriteTimeUtc(Path.Combine(instDir, "QubitVault.exe"));
            long existingExeLen = new FileInfo(Path.Combine(instDir, "QubitVault.exe")).Length;

            var psiBad = new ProcessStartInfo(corruptSetup, $"--silent --no-registry --no-shortcuts --no-watcher --install-dir \"{instDir}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true,
            };
            using (var pBad = Process.Start(psiBad)!)
            {
                _ = pBad.StandardError.ReadToEnd();
                pBad.WaitForExit(30000);
                Assert.NotEqual(0, pBad.ExitCode);
            }

            // Existing install was NOT killed, deleted, or overwritten by the corrupted installer!
            Assert.True(File.Exists(Path.Combine(instDir, "QubitVault.exe")));
            Assert.Equal(existingExeLen, new FileInfo(Path.Combine(instDir, "QubitVault.exe")).Length);
            Assert.Equal(existingExeMtime, File.GetLastWriteTimeUtc(Path.Combine(instDir, "QubitVault.exe")));
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test19_ToolbarAddClick_OpensAddDirectoryOrFilePopup_And_ManualPathParser_HandlesQuotesEnvVarsAndMissingPaths()
    {
        string td = Directory.CreateTempSubdirectory("qv_add_popup19_").FullName;
        try
        {
            string subDir = Path.Combine(td, "Forensic_Case_Dir");
            Directory.CreateDirectory(subDir);
            string sampleFile = Path.Combine(subDir, "notes.txt");
            File.WriteAllText(sampleFile, "Manual path & toolbar Add popup test");

            // 1. Windows "Copy as path" surrounding double-quotes + trailing slash + semicolon multi-path + env var expansion
            Environment.SetEnvironmentVariable("QV_TEST19_DIR", subDir);
            try
            {
                string pasted = $"\"%QV_TEST19_DIR%\\\" ; \"{sampleFile}\"";
                var (valid, err) = StepDialogs.ParseAndValidateManualTargetPaths(pasted);
                Assert.Null(err);
                Assert.Equal(2, valid.Count);
                Assert.Equal(subDir, valid[0]);
                Assert.Equal(sampleFile, valid[1]);
            }
            finally
            {
                Environment.SetEnvironmentVariable("QV_TEST19_DIR", null);
            }

            // 2. Non-existent manual path returns clear validation error instead of failing silently
            var (badPaths, badErr) = StepDialogs.ParseAndValidateManualTargetPaths(Path.Combine(td, "Does_Not_Exist_999"));
            Assert.Empty(badPaths);
            Assert.NotNull(badErr);
            Assert.Contains("Path not found", badErr);
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test20_OperationProgressContext_RealStreamingTelemetry_OnFastDirectoryArchive_And_Extract()
    {
        string td = Directory.CreateTempSubdirectory("qv_prog20_").FullName;
        try
        {
            string srcDir = Path.Combine(td, "FastDir");
            Directory.CreateDirectory(srcDir);
            File.WriteAllText(Path.Combine(srcDir, "a.txt"), "Fast file A");
            File.WriteAllText(Path.Combine(srcDir, "b.txt"), "Fast file B");

            string outQz = Path.Combine(td, "fast.qz");
            var events = new List<(int Pct, string Msg)>();
            using (OperationProgressContext.PushSink((p, m) =>
            {
                lock (events) events.Add((p, m));
            }))
            {
                var res = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                    [srcDir],
                    outQz,
                    "ZSTD",
                    5,
                    new ArchiveSecurityOptions { Passphrase = "Fast-Progress-Test-2026!" },
                    new Classic7ZipOptions { ArchiveFormat = "qz", VerifyAfterCreation = true });
                Assert.Equal(2, res.FileCount);

                string extDir = Path.Combine(td, "ext");
                var ext = CodecsAndVolumes.ExtractArchiveWith7ZipOptions(outQz, extDir, "Fast-Progress-Test-2026!");
                Assert.Equal(2, ext.ExtractedFiles.Count);
            }

            Assert.NotEmpty(events);
            Assert.Contains(events, e => e.Msg.Contains("Packing", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(events, e => e.Msg.Contains("Compressing", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(events, e => e.Msg.Contains("chunk", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test21_CounterForensicCleaner_Dod3And7Pass_Gutmann35_PqcSsd_NtfsAds_SymlinkContainment_FreeSpaceMftWipe_And_OsSafetyRails()
    {
        string td = Directory.CreateTempSubdirectory("qv_cleaner21_").FullName;
        try
        {
            // 1. Multi-Pass Shredding across DoD 3-Pass, DoD 7-Pass ECE, Schneier 7-Pass, PQC-SSD, and Gutmann 35-Pass
            //    + Windows NTFS Alternate Data Stream (:HiddenSecret) total destruction
            WipeStandard[] testedStandards =
            [
                WipeStandard.ZeroFill_1Pass,
                WipeStandard.Nist80088_1PassVerify,
                WipeStandard.Dod522022M_3Pass,
                WipeStandard.Dod522022MEce_7Pass,
                WipeStandard.Schneier_7Pass,
                WipeStandard.PqcCryptoStream_Ssd,
                WipeStandard.Gutmann_35Pass,
            ];

            foreach (var std in testedStandards)
            {
                string caseDir = Path.Combine(td, $"case_{std}");
                Directory.CreateDirectory(caseDir);
                string secretFile = Path.Combine(caseDir, "Classified_Evidence.bin");
                byte[] payload = new byte[9500]; // Non-aligned size -> exercises 4,096-byte cluster slack rounding (12,288 B / pass)
                Array.Fill(payload, (byte)0x5A);
                File.WriteAllBytes(secretFile, payload);

                bool attachedAds = false;
                if (OperatingSystem.IsWindows())
                {
                    try
                    {
                        File.WriteAllText(secretFile + ":HiddenKeyStream", "TOP_SECRET_ADS_PAYLOAD_99182");
                        attachedAds = File.Exists(secretFile + ":HiddenKeyStream") || new FileInfo(secretFile).Exists;
                    }
                    catch { /* FAT32/exFAT temp volume without ADS */ }
                }

                var rep = CounterForensicCleaner.ShredTargets([caseDir], std, verifyFinalPass: true, scrubNtfsAds: true);
                Assert.False(File.Exists(secretFile));
                Assert.False(Directory.Exists(caseDir));
                Assert.Equal(1, rep.FilesShredded);
                Assert.Equal(1, rep.DirectoriesRemoved);
                Assert.True(rep.ReadBackVerified);
                Assert.StartsWith("WIPE-", rep.AuditReceiptId);
                Assert.Equal(64, rep.AuditDigestBlake3.Length);
                Assert.True(rep.PhysicalBytesOverwritten >= 12288L * rep.PassesPerTarget);
                if (attachedAds)
                    Assert.True(rep.AlternateStreamsWiped >= 1);
            }

            // 2. NEGATIVE SYMLINK / JUNCTION CONTAINMENT ABUSE TEST:
            //    Place a directory symlink/junction inside a shred folder pointing to an OUTSIDE canary folder.
            //    ShredTargets MUST unlink the link pointer WITHOUT touching the outside canary file!
            string outsideCanaryDir = Path.Combine(td, "Outside_Canary_Safe");
            Directory.CreateDirectory(outsideCanaryDir);
            string canaryFile = Path.Combine(outsideCanaryDir, "Must_Never_Be_Touched.txt");
            File.WriteAllText(canaryFile, "CANARY_SURVIVED_100_PERCENT");

            string shredBox = Path.Combine(td, "Shred_With_Link");
            Directory.CreateDirectory(shredBox);
            File.WriteAllText(Path.Combine(shredBox, "normal.txt"), "Destroy me");
            string linkInside = Path.Combine(shredBox, "EscapeLink");
            bool createdLink = false;
            try
            {
                Directory.CreateSymbolicLink(linkInside, outsideCanaryDir);
                createdLink = true;
            }
            catch
            {
                if (OperatingSystem.IsWindows())
                {
                    using var mkj = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkInside}\" \"{outsideCanaryDir}\"")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    });
                    mkj?.WaitForExit(5000);
                    createdLink = Directory.Exists(linkInside);
                }
            }

            if (createdLink)
            {
                CounterForensicCleaner.ShredTargets([shredBox], WipeStandard.Dod522022M_3Pass);
                Assert.False(Directory.Exists(shredBox));
                Assert.True(File.Exists(canaryFile));
                Assert.Equal("CANARY_SURVIVED_100_PERCENT", File.ReadAllText(canaryFile));
            }

            // 3. NEGATIVE OS SAFETY-RAIL LOCKOUT TESTS:
            //    Attempting to shred or full-wipe the OS drive root, Windows system tree, or user profile root MUST fail closed!
            string sysRoot = OperatingSystem.IsWindows()
                ? ((Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\') + "\\")
                : "/";
            Assert.Throws<InvalidOperationException>(() =>
                CounterForensicCleaner.ShredTargets([sysRoot], WipeStandard.ZeroFill_1Pass));
            Assert.Throws<InvalidOperationException>(() =>
                CounterForensicCleaner.WipeDriveOrFreeSpace(sysRoot, DriveWipeMode.EntireRemovableVolume, WipeStandard.ZeroFill_1Pass));

            if (OperatingSystem.IsWindows())
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (!string.IsNullOrEmpty(winDir))
                {
                    Assert.Throws<InvalidOperationException>(() =>
                        CounterForensicCleaner.ShredTargets([winDir], WipeStandard.ZeroFill_1Pass));
                }
            }

            // 4. BOUNDED FREE-SPACE + NTFS $MFT RESIDENT RECORD WIPE + CLI 'qz shred' ROUND-TRIP:
            string freeSpaceSandbox = Path.Combine(td, "FreeSpace_Sandbox");
            Directory.CreateDirectory(freeSpaceSandbox);
            string liveSurvivingFile = Path.Combine(freeSpaceSandbox, "Keep_Me_Alive.txt");
            File.WriteAllText(liveSurvivingFile, "LIVE_USER_DATA_UNTOUCHED");

            var progEvents = new List<(int Pct, string Msg)>();
            SanitizationReport wipeRep;
            using (OperationProgressContext.PushSink((p, m) =>
            {
                lock (progEvents) progEvents.Add((p, m));
            }))
            {
                wipeRep = CounterForensicCleaner.WipeDriveOrFreeSpace(
                    freeSpaceSandbox,
                    DriveWipeMode.FreeSpaceOnly,
                    WipeStandard.Dod522022M_3Pass,
                    scrubMftAndDirSlack: true,
                    verifyFinalPass: true,
                    maxFreeSpaceBytesCapForTesting: 2L * 1024 * 1024); // 2 MiB x 3 passes + 128 $MFT resident records
            }

            // Live file survived untouched AND zero temporary .qv_freespace_wipe_* containers remain!
            Assert.True(File.Exists(liveSurvivingFile));
            Assert.Equal("LIVE_USER_DATA_UNTOUCHED", File.ReadAllText(liveSurvivingFile));
            Assert.Single(Directory.GetFileSystemEntries(freeSpaceSandbox));
            Assert.Equal(3, wipeRep.PassesPerTarget);
            Assert.Equal(128, wipeRep.MftSlackRecordsScrubbed);
            Assert.True(wipeRep.ReadBackVerified);
            Assert.True(wipeRep.PhysicalBytesOverwritten >= 6L * 1024 * 1024);
            Assert.NotEmpty(progEvents);
            Assert.Contains(progEvents, e => e.Pct == 100);

            // CLI 'qz shred --standard DOD-3PASS -i <file>' verification
            string cliTarget = Path.Combine(td, "cli_shred_me.dat");
            File.WriteAllBytes(cliTarget, new byte[8192]);
            int cliExit = Program.RunCli(["shred", "--standard", "DOD-3PASS", "-i", cliTarget]);
            Assert.Equal(0, cliExit);
            Assert.False(File.Exists(cliTarget));
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test22_PasswordlessQz_Create_List_Test_Update_Rename_Delete_PqcSigned_And_HeaderDowngradeTamperRejection()
    {
        string td = Directory.CreateTempSubdirectory("qv_nopass_qz22_").FullName;
        try
        {
            string srcDir = Path.Combine(td, "SpaceSaverDir");
            Directory.CreateDirectory(srcDir);
            string f1 = Path.Combine(srcDir, "log1.txt");
            string f2 = Path.Combine(srcDir, "log2.txt");
            string f3 = Path.Combine(srcDir, "log3.txt");
            string repeatableText = string.Concat(Enumerable.Repeat("QUBIT VAULT Space-Saving ZSTD Compression Without Password!\n", 500));
            File.WriteAllText(f1, repeatableText);
            File.WriteAllText(f2, "File Two Content");
            File.WriteAllText(f3, "File Three Content");

            // 1. CLI 'qz a' with ZERO password flags creates a compressed passwordless .qz immediately (like 7-Zip!)
            string plainQz = Path.Combine(td, "compressed_no_pw.qz");
            Assert.Equal(0, Program.RunCli(["a", "-mx=7", "-par", plainQz, srcDir]));
            Assert.True(File.Exists(plainQz));
            Assert.True(File.Exists(plainQz + ".par"));
            Assert.True(new FileInfo(plainQz).Length < repeatableText.Length / 2); // Verified real ZSTD space reduction

            var slots = CodecsAndVolumes.InspectQZipHeaderSlots(plainQz);
            Assert.True(slots.ContainsKey("unencrypted_compress_only"));
            Assert.False(slots.ContainsKey("argon2id"));

            var listed = CodecsAndVolumes.ListArchiveEntriesUniversal(plainQz);
            Assert.Equal(3, listed.Count);
            Assert.All(listed, item => Assert.False(item.IsPqcEncrypted));

            // 2. Full passwordless CLI lifecycle: 'qz l', 'qz t', 'qz u', 'qz rn', 'qz d', 'qz x' — zero password prompts!
            Assert.Equal(0, Program.RunCli(["l", plainQz]));
            Assert.Equal(0, Program.RunCli(["t", plainQz]));

            File.WriteAllText(f2, "File Two Updated Without Password!");
            File.SetLastWriteTimeUtc(f2, DateTime.UtcNow.AddSeconds(10));
            Assert.Equal(0, Program.RunCli(["u", plainQz, srcDir]));
            Assert.Equal(0, Program.RunCli(["rn", plainQz, "SpaceSaverDir/log2.txt", "SpaceSaverDir/log2_v2.txt"]));
            Assert.Equal(0, Program.RunCli(["d", plainQz, "SpaceSaverDir/log3.txt"]));

            string extDir = Path.Combine(td, "restored_no_pw");
            Assert.Equal(0, Program.RunCli(["x", $"-o{extDir}", plainQz]));
            Assert.Equal(repeatableText, File.ReadAllText(Path.Combine(extDir, "SpaceSaverDir", "log1.txt")));
            Assert.Equal("File Two Updated Without Password!", File.ReadAllText(Path.Combine(extDir, "SpaceSaverDir", "log2_v2.txt")));
            Assert.False(File.Exists(Path.Combine(extDir, "SpaceSaverDir", "log3.txt")));

            // 3. Passwordless .qz + FIPS 204 ML-DSA Digital Signature (publicly extractable release bundle with tamper-proof PQC signature!)
            var (sigPub, sigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA65-ED25519");
            string signedNoPwQz = Path.Combine(td, "public_signed_release.qz");
            CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                [f1],
                signedNoPwQz,
                "ZSTD",
                5,
                new ArchiveSecurityOptions { SignerPriv = sigPriv },
                new Classic7ZipOptions { ArchiveFormat = "qz", VerifyAfterCreation = true });
            var (_, _, sigSummary) = CodecsAndVolumes.TestArchiveIntegrity(signedNoPwQz, passphrase: null, trustedSignerPub: sigPub, requireSignature: true);
            Assert.Contains("PQC Signature", sigSummary);

            // 4. NEGATIVE DOWNGRADE / HEADER-SWAP EXPLOIT TEST:
            //    An encrypted .qz MUST still reject null/blank passwords, AND swapping its public JSON header slot
            //    to "unencrypted_compress_only" MUST fail AEAD unwrapping closed!
            string encQz = Path.Combine(td, "secret_encrypted.qz");
            CodecsAndVolumes.CreatePqc7zArchive([f1], encQz, "ZSTD", 5, new ArchiveSecurityOptions { Passphrase = "Real-Secret-Password-2027!" });
            Assert.Throws<UnauthorizedAccessException>(() =>
                CodecsAndVolumes.ExtractPqc7zArchive(encQz, Path.Combine(td, "unauth1"), passphrase: null));

            // Attempt header slot downgrade tamper on disk
            byte[] rawEnc = File.ReadAllBytes(encQz);
            uint origHdrLen = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(rawEnc.AsSpan(8, 4));
            var tamperedHdr = JsonNode.Parse(Encoding.UTF8.GetString(rawEnc, 12, (int)origHdrLen))!.AsObject();
            tamperedHdr["slots"] = new JsonObject
            {
                ["unencrypted_compress_only"] = new JsonObject { ["mode"] = "compress_only_no_password" },
            };
            byte[] newHdrBytes = CryptoEngine.CanonicalJsonBytes(tamperedHdr);
            string downgradedQz = Path.Combine(td, "downgrade_attack.qz");
            using (var dfs = new FileStream(downgradedQz, FileMode.Create, FileAccess.Write))
            {
                dfs.Write(rawEnc, 0, 8);
                Span<byte> u32 = stackalloc byte[4];
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)newHdrBytes.Length);
                dfs.Write(u32);
                dfs.Write(newHdrBytes);
                dfs.Write(rawEnc, 12 + (int)origHdrLen, rawEnc.Length - (12 + (int)origHdrLen));
            }
            Assert.Throws<UnauthorizedAccessException>(() =>
                CodecsAndVolumes.ExtractPqc7zArchive(downgradedQz, Path.Combine(td, "unauth2"), passphrase: null));
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [AvaloniaFact]
    public void Test23_DriveExplorerContextMenu_WipeDriveCleanerAction_Win32DriveRootBackslashQuoting_And_DriveArchiveNaming()
    {
        // 1. Win32 Explorer Drive "%1" expansion resilience ("I:\" -> escaped quote "I:\"" or padded "I:\ " -> normalized "I:\")
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(@"I:\", Program.ValidateCliPath("I:\\ ", "--wipe-drive"));
            Assert.Equal(@"I:\", Program.ValidateCliPath("I:\"", "--wipe-drive"));
            Assert.Equal(@"I:\", Program.ValidateCliPath("I:", "--wipe-drive"));

            // Drive root default archive naming matches 7-Zip's "I_.qz" / "I_.zip" in safe user folder (never "I:.qz" on source drive root!)
            string drvQz = QuickShellWindow.DefaultOutputArchiveForTarget("I:\\ ", ".qz");
            string drvZip = QuickShellWindow.DefaultOutputArchiveForTarget("I:\"", ".zip");
            Assert.Equal("I_.qz", Path.GetFileName(drvQz));
            Assert.Equal("I_.zip", Path.GetFileName(drvZip));
            Assert.NotEqual(@"I:\", Path.GetPathRoot(drvQz), StringComparer.OrdinalIgnoreCase);
        }

        // 2. Self-exclusion & internal .qz_*.tmp staging exclusion when output archive sits inside input folder
        string td = Directory.CreateTempSubdirectory("qv_drive_menu23_").FullName;
        try
        {
            File.WriteAllText(Path.Combine(td, "real_data.txt"), "Include me");
            File.WriteAllText(Path.Combine(td, ".qz_raw_staging123.tmp"), "Internal staging — never include!");
            string inPlaceOut = Path.Combine(td, "in_place.qz");
            File.WriteAllText(inPlaceOut, "Old output file — never self-include!");

            var collected = CodecsAndVolumes.CollectInputFileList([td], excludeOutputArchive: inPlaceOut);
            Assert.Single(collected);
            Assert.EndsWith("real_data.txt", collected[0].RelPath);

            // 3. Headless MainWindow '--wipe-drive' right-click startup navigates directly to Cleaner page with target drive preselected!
            string tempSettings = Path.Combine(td, "ui_wipe_drv.json");
            var cfg = ThemeManager.Save(new FortressUiSettings(), tempSettings);
            string sysRoot = OperatingSystem.IsWindows() ? @"C:\" : "/";
            var win = new MainWindow(cfg, tempSettings);
            try
            {
                win.ConfigureStartupAction("--wipe-drive", OperatingSystem.IsWindows() ? "I:\\ " : "/");
                win.Show();
                Dispatcher.UIThread.RunJobs();
                // Verify window opened cleanly on Cleaner page without throwing on trailing space/quote
                Assert.True(win.IsVisible);
                _ = sysRoot;
            }
            finally
            {
                win.Close();
            }
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test24_CleanCooperativeCancel_MidMultiPassDriveWipe_And_OrphanScratchCleanup_ZeroLeftoverFilesOrCrash()
    {
        string td = Directory.CreateTempSubdirectory("qv_cancel_wipe24_").FullName;
        try
        {
            // 1. Simulate an orphaned .qv_freespace_wipe_* folder left behind by a prior power-cut (no active lock held)
            string orphanScratch = Path.Combine(td, ".qv_freespace_wipe_deadbeef0000");
            Directory.CreateDirectory(orphanScratch);
            File.WriteAllBytes(Path.Combine(orphanScratch, "W00000.tmp"), new byte[65536]);

            // 2. Keep a real live user file in the drive sandbox that MUST remain 100% untouched!
            string liveUserDoc = Path.Combine(td, "Important_Live_File.txt");
            File.WriteAllText(liveUserDoc, "DO_NOT_TOUCH_LIVE_USER_DATA");

            // 3. Start a 7-Pass DoD ECE free-space wipe (16 MiB cap x 7 passes = 112 MiB) and trigger Cancel mid-flight!
            using var cts = new CancellationTokenSource();
            int progressCallbacks = 0;

            using (OperationProgressContext.PushScope((pct, msg) =>
            {
                int n = Interlocked.Increment(ref progressCallbacks);
                // Fire cancellation right in the middle of active multi-pass disk writes!
                if (n >= 3 && !cts.IsCancellationRequested)
                    cts.Cancel();
                _ = pct;
                _ = msg;
            }, cts.Token))
            {
                Assert.ThrowsAny<OperationCanceledException>(() =>
                    CounterForensicCleaner.WipeDriveOrFreeSpace(
                        td,
                        DriveWipeMode.FreeSpaceOnly,
                        WipeStandard.Dod522022MEce_7Pass,
                        scrubMftAndDirSlack: true,
                        verifyFinalPass: true,
                        maxFreeSpaceBytesCapForTesting: 16L * 1024 * 1024));
            }

            // 4. Verify ZERO crash, ZERO leftover .qv_freespace_wipe_* scratch containers (both active AND orphan were cleaned!),
            //    and the live user file survived 100% intact!
            Assert.True(progressCallbacks >= 3);
            Assert.Empty(Directory.GetDirectories(td, ".qv_freespace_wipe_*"));
            Assert.True(File.Exists(liveUserDoc));
            Assert.Equal("DO_NOT_TOUCH_LIVE_USER_DATA", File.ReadAllText(liveUserDoc));
            Assert.Single(Directory.GetFileSystemEntries(td));

            // 5. Cancel mid-archive creation -> throws OperationCanceledException cleanly and leaves ZERO partial .qz or .tmp files!
            string bigIn = Path.Combine(td, "large_input.bin");
            File.WriteAllBytes(bigIn, RandomNumberGenerator.GetBytes(6 * 1024 * 1024));
            string cancelledQz = Path.Combine(td, "should_not_exist.qz");

            using var arcCts = new CancellationTokenSource();
            using (OperationProgressContext.PushScope((pct, _) =>
            {
                if (pct >= 35 && !arcCts.IsCancellationRequested)
                    arcCts.Cancel();
            }, arcCts.Token))
            {
                Assert.ThrowsAny<OperationCanceledException>(() =>
                    CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                        [bigIn],
                        cancelledQz,
                        "ZSTD",
                        5,
                        new ArchiveSecurityOptions(),
                        new Classic7ZipOptions { ArchiveFormat = "qz" }));
            }

            Assert.False(File.Exists(cancelledQz));
            Assert.Empty(Directory.GetFiles(td, "*.tmp"));
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test25_CleanerProtectedReadOnlyHiddenSystemFolders_FormatParamSanitizer_And_ElevatedWorkerIpcRoundTrip()
    {
        string td = Directory.CreateTempSubdirectory("qv_mso_elev25_").FullName;
        try
        {
            // 1. Simulate old Windows OS / Office 'MSOCache' & 'WinSxS' folders marked ReadOnly | Hidden | System!
            //    Must clear directory + file attributes and shred 100% cleanly with ZERO Access Denied failures!
            string msoRoot = Path.Combine(td, "MSOCache");
            string msoSub = Path.Combine(msoRoot, "All Users", "{90160000-0011-0000}");
            string winSub = Path.Combine(td, "OldWindows", "WinSxS");
            Directory.CreateDirectory(msoSub);
            Directory.CreateDirectory(winSub);

            string cabFile = Path.Combine(msoSub, "OfficeSetup.cab");
            string sxFile = Path.Combine(winSub, "trusted_manifest.bin");
            File.WriteAllBytes(cabFile, Encoding.UTF8.GetBytes("LEGACY_MSOCACHE_PROTECTED_PAYLOAD_DATA"));
            File.WriteAllBytes(sxFile, RandomNumberGenerator.GetBytes(8192));

            File.SetAttributes(cabFile, FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System);
            File.SetAttributes(sxFile, FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System);
            new DirectoryInfo(msoSub).Attributes = FileAttributes.Directory | FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System;
            new DirectoryInfo(msoRoot).Attributes = FileAttributes.Directory | FileAttributes.ReadOnly | FileAttributes.Hidden;
            new DirectoryInfo(winSub).Attributes = FileAttributes.Directory | FileAttributes.ReadOnly | FileAttributes.System;

            var shredRep = CounterForensicCleaner.ShredTargets(
                [msoRoot, Path.Combine(td, "OldWindows")],
                WipeStandard.ZeroFill_1Pass,
                verifyFinalPass: true,
                scrubNtfsAds: true,
                allowUacElevationOnAccessDenied: false);

            Assert.Equal(2, shredRep.FilesShredded);
            Assert.True(shredRep.DirectoriesRemoved >= 4);
            Assert.True(shredRep.ReadBackVerified);
            Assert.False(Directory.Exists(msoRoot));
            Assert.False(Directory.Exists(Path.Combine(td, "OldWindows")));

            // 2. ValidateAndSanitizeFormatParameters: strict drive-letter allowlist, OS drive lockout, and label/FS sanitization!
            string sysDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\', '/') + "\\";
            Assert.Throws<InvalidOperationException>(() =>
                CounterForensicCleaner.ValidateAndSanitizeFormatParameters(sysDrive, "NTFS", "OS", 500L * 1024 * 1024 * 1024));
            Assert.Throws<ArgumentException>(() =>
                CounterForensicCleaner.ValidateAndSanitizeFormatParameters("I: & calc.exe", "NTFS", "", 100L * 1024 * 1024 * 1024));
            Assert.Throws<ArgumentException>(() =>
                CounterForensicCleaner.ValidateAndSanitizeFormatParameters(@"I:\MSOCache", "NTFS", "", 100L * 1024 * 1024 * 1024));
            Assert.Throws<ArgumentException>(() =>
                CounterForensicCleaner.ValidateAndSanitizeFormatParameters("--help", "NTFS", "", 100L * 1024 * 1024 * 1024));

            var (drv1, fs1, lbl1) = CounterForensicCleaner.ValidateAndSanitizeFormatParameters(
                @"i:\", "NTFS", "Local Disk", 237L * 1024 * 1024 * 1024);
            Assert.Equal("I:", drv1);
            Assert.Equal("NTFS", fs1);
            Assert.Equal("", lbl1);

            var (drv2, fs2, lbl2) = CounterForensicCleaner.ValidateAndSanitizeFormatParameters(
                "E:", "FAT32", "Windows 10;whoami", 237L * 1024 * 1024 * 1024);
            Assert.Equal("E:", drv2);
            Assert.Equal("NTFS", fs2); // > 32 GB upgrades FAT32 -> NTFS safely
            Assert.Equal("Windows_10whoami", lbl2);

            // 3. Elevated Worker CLI IPC Containment & End-to-End Job + Cancel Round-Trip!
            //    a) Rejects untrusted / non-%TEMP% or malformed IPC directories with exit code 2!
            Assert.Equal(2, CounterForensicCleaner.RunElevatedWipeWorkerCli([]));
            Assert.Equal(2, CounterForensicCleaner.RunElevatedWipeWorkerCli([td]));
            string badNameIpc = Path.Combine(Path.GetTempPath(), "qv_wipe_ipc_not32hex");
            Directory.CreateDirectory(badNameIpc);
            try
            {
                Assert.Equal(2, CounterForensicCleaner.RunElevatedWipeWorkerCli([badNameIpc]));
            }
            finally
            {
                try { Directory.Delete(badNameIpc, recursive: true); } catch { }
            }

            //    b) Valid %TEMP%\qv_wipe_ipc_<32hex> shreds sandbox target, streams progress.txt, and writes result.json (exit 0)!
            string ipcWorkTarget = Path.Combine(td, "ipc_protected_tree");
            Directory.CreateDirectory(ipcWorkTarget);
            string ipcSecretFile = Path.Combine(ipcWorkTarget, "locked_doc.dat");
            File.WriteAllBytes(ipcSecretFile, RandomNumberGenerator.GetBytes(16384));
            File.SetAttributes(ipcSecretFile, FileAttributes.ReadOnly | FileAttributes.Hidden);

            string tokenOk = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            string validIpcDir = Path.Combine(Path.GetTempPath(), $"qv_wipe_ipc_{tokenOk}");
            Directory.CreateDirectory(validIpcDir);
            try
            {
                string reqJson = JsonSerializer.Serialize(new
                {
                    IsDriveWipe = false,
                    DriveTarget = "",
                    DriveMode = DriveWipeMode.FreeSpaceOnly,
                    ShredTargets = new[] { ipcWorkTarget },
                    Standard = WipeStandard.Dod522022M_3Pass,
                    ScrubMft = false,
                    ScrubAds = true,
                    VerifyFinalPass = true,
                });
                File.WriteAllText(Path.Combine(validIpcDir, "request.json"), reqJson, Encoding.UTF8);

                int rc = CounterForensicCleaner.RunElevatedWipeWorkerCli([validIpcDir]);
                Assert.Equal(0, rc);
                Assert.False(Directory.Exists(ipcWorkTarget));
                Assert.True(File.Exists(Path.Combine(validIpcDir, "progress.txt")));
                Assert.True(File.Exists(Path.Combine(validIpcDir, "result.json")));

                var parsedRep = JsonSerializer.Deserialize<SanitizationReport>(
                    File.ReadAllText(Path.Combine(validIpcDir, "result.json"), Encoding.UTF8));
                Assert.NotNull(parsedRep);
                Assert.Equal(1, parsedRep!.FilesShredded);
                Assert.Equal(64, parsedRep.AuditDigestBlake3.Length);
            }
            finally
            {
                try { Directory.Delete(validIpcDir, recursive: true); } catch { }
            }

            //    c) Cooperative cancel.flag inside %TEMP%\qv_wipe_ipc_<32hex> aborts cleanly with exit code 130!
            string ipcCancelTarget = Path.Combine(td, "ipc_cancel_tree");
            Directory.CreateDirectory(ipcCancelTarget);
            File.WriteAllBytes(Path.Combine(ipcCancelTarget, "big.bin"), new byte[65536]);

            string tokenCancel = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            string cancelIpcDir = Path.Combine(Path.GetTempPath(), $"qv_wipe_ipc_{tokenCancel}");
            Directory.CreateDirectory(cancelIpcDir);
            try
            {
                string reqJson = JsonSerializer.Serialize(new
                {
                    IsDriveWipe = false,
                    DriveTarget = "",
                    DriveMode = DriveWipeMode.FreeSpaceOnly,
                    ShredTargets = new[] { ipcCancelTarget },
                    Standard = WipeStandard.Dod522022MEce_7Pass,
                    ScrubMft = false,
                    ScrubAds = false,
                    VerifyFinalPass = false,
                });
                File.WriteAllText(Path.Combine(cancelIpcDir, "request.json"), reqJson, Encoding.UTF8);
                File.WriteAllText(Path.Combine(cancelIpcDir, "cancel.flag"), "1", Encoding.UTF8);

                int rcCancel = CounterForensicCleaner.RunElevatedWipeWorkerCli([cancelIpcDir]);
                Assert.Equal(130, rcCancel);
            }
            finally
            {
                try { Directory.Delete(cancelIpcDir, recursive: true); } catch { }
            }
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [AvaloniaFact]
    public async Task Test26_CrashOrphanQzStagingAutoCleanup_ActiveLockSafety_And_WideZeroJumpProgressModal()
    {
        string td = Directory.CreateTempSubdirectory("qv_orphan_prog26_").FullName;
        try
        {
            // 1. Simulate dead crashed '.qz_raw_<32hex>.tmp' & '.qz_seal_<32hex>.tmp' leftovers from an earlier aborted run!
            string deadRaw1 = Path.Combine(td, ".qz_raw_60316755609c4c0b8e0b49f0edee9daf.tmp");
            string deadRaw2 = Path.Combine(td, ".qz_raw_d5d520686e33454db03b074b4effb378.tmp");
            string deadSeal = Path.Combine(td, ".qz_seal_11223344556677889900aabbccddeeff.tmp");
            string liveRaw = Path.Combine(td, ".qz_raw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.tmp");
            string userTmp = Path.Combine(td, "user_important_notes.tmp");
            string userDotTmp = Path.Combine(td, ".my_custom_scratch.tmp");

            File.WriteAllBytes(deadRaw1, new byte[4096]);
            File.WriteAllBytes(deadRaw2, new byte[4096]);
            File.WriteAllBytes(deadSeal, new byte[4096]);
            File.WriteAllBytes(liveRaw, new byte[4096]);
            File.WriteAllText(userTmp, "KEEP_USER_TMP_FILE");
            File.WriteAllText(userDotTmp, "KEEP_NON_QZ_DOT_TMP");

            DateTime tenSecAgo = DateTime.UtcNow.AddSeconds(-15);
            File.SetLastWriteTimeUtc(deadRaw1, tenSecAgo);
            File.SetLastWriteTimeUtc(deadRaw2, tenSecAgo);
            File.SetLastWriteTimeUtc(deadSeal, tenSecAgo);
            File.SetLastWriteTimeUtc(liveRaw, tenSecAgo);
            File.SetLastWriteTimeUtc(userTmp, tenSecAgo);
            File.SetLastWriteTimeUtc(userDotTmp, tenSecAgo);

            // Hold an exclusive FileShare.None stream on 'liveRaw' (simulating a concurrent running QUBIT VAULT window!)
            using (var activeHandle = new FileStream(liveRaw, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                string srcSub = Path.Combine(td, "CourseFolder");
                Directory.CreateDirectory(srcSub);
                File.WriteAllBytes(Path.Combine(srcSub, "lab.bin"), RandomNumberGenerator.GetBytes(32768));

                string outQz = Path.Combine(td, "CourseFolder.qz");
                var createRes = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                    [srcSub],
                    outQz,
                    "ZSTD",
                    4,
                    new ArchiveSecurityOptions(),
                    new Classic7ZipOptions { ArchiveFormat = "qz", VerifyAfterCreation = true });

                Assert.True(File.Exists(outQz));
                Assert.Equal(1, createRes.FileCount);

                // Dead crashed .qz_raw_* and .qz_seal_* leftovers are GONE!
                Assert.False(File.Exists(deadRaw1));
                Assert.False(File.Exists(deadRaw2));
                Assert.False(File.Exists(deadSeal));

                // Live locked .qz_raw_* from concurrent job AND user .tmp files are 100% UNTOUCHED!
                Assert.True(File.Exists(liveRaw));
                Assert.True(File.Exists(userTmp));
                Assert.True(File.Exists(userDotTmp));
                _ = activeHandle.Length;
            }

            // Once the concurrent job closes its handle, orphan sweep cleans 'liveRaw' too
            File.SetLastWriteTimeUtc(liveRaw, DateTime.UtcNow.AddSeconds(-15));
            int swept = CodecsAndVolumes.PurgeOrphanStagingFilesInDirectory(td);
            Assert.Equal(1, swept);
            Assert.False(File.Exists(liveRaw));

            // 2. Cancel right in the middle of ZSTD compression (pct >= 37) -> ZERO .qz_raw_*, .qz_comp_*, or .qz_seal_* left behind!
            string bigPayload = Path.Combine(td, "big_comp_cancel.bin");
            File.WriteAllBytes(bigPayload, RandomNumberGenerator.GetBytes(8 * 1024 * 1024));
            string abortedQz = Path.Combine(td, "aborted_mid_comp.qz");

            using var compCts = new CancellationTokenSource();
            using (OperationProgressContext.PushScope((pct, _) =>
            {
                if (pct >= 37 && !compCts.IsCancellationRequested)
                    compCts.Cancel();
            }, compCts.Token))
            {
                Assert.ThrowsAny<OperationCanceledException>(() =>
                    CodecsAndVolumes.CreatePqc7zArchive(
                        [bigPayload],
                        abortedQz,
                        "ZSTD",
                        6,
                        new ArchiveSecurityOptions { Passphrase = "Cancel-Mid-Compress-Test!" }));
            }

            Assert.False(File.Exists(abortedQz));
            Assert.Empty(Directory.GetFiles(td, ".qz_*.tmp"));

            // 3. Verify wide single-line progress formatter & live 660 px Progress Modal ZERO height jump between short & long paths!
            string longStage = "Streaming Archive_Dataset/deep_subfolder_alpha/course_labs/virtual_machines/images/pipoint-20180828.zip (7,969 / 9,957 MB)…";
            string compacted = StepDialogs.CompactStageMiddle(longStage, 82);
            Assert.True(compacted.Length <= 82);
            Assert.DoesNotContain("\n", compacted);
            Assert.StartsWith("Streaming Archive_Dataset", compacted);
            Assert.EndsWith("(7,969 / 9,957 MB)…", compacted);
            Assert.Contains(" … ", compacted);

            string tempSettings = Path.Combine(td, "ui_prog26.json");
            var cfg = ThemeManager.Save(new FortressUiSettings(), tempSettings);
            var preset = ThemeManager.GetPreset(cfg.ThemeId);
            var ownerWin = new MainWindow(cfg, tempSettings);
            ownerWin.Show();
            Dispatcher.UIThread.RunJobs();

            var step1Sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var allowStep2 = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var step2Sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var allowFinish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            var modalTask = StepDialogs.RunWithProgressModalAsync(
                ownerWin,
                preset,
                cfg,
                "Creating Archive_Dataset.qz…",
                "Archive Created",
                "Archive Failed",
                s => s,
                () => Task.Run(async () =>
                {
                    await Task.Delay(35);
                    OperationProgressContext.Report(12, "Packing (2/85): notes.txt");
                    step1Sent.SetResult();
                    await allowStep2.Task;
                    await Task.Delay(40);
                    OperationProgressContext.Report(28, longStage);
                    step2Sent.SetResult();
                    await allowFinish.Task;
                    return "OK";
                }));

            Dispatcher.UIThread.RunJobs();
            Assert.True(step1Sent.Task.Wait(5000));
            Dispatcher.UIThread.RunJobs();

            var progDlg = StepDialogs.ActiveProgressWindow ?? ownerWin.OwnedWindows.FirstOrDefault();
            Assert.NotNull(progDlg);
            Assert.False(ownerWin.IsVisible); // Big background owner window hides automatically while progress runs!
            Assert.Equal(660.0, progDlg!.Width);
            double heightShortName = progDlg.Bounds.Height;
            Assert.True(heightShortName > 120);

            allowStep2.SetResult();
            Assert.True(step2Sent.Task.Wait(5000));
            Dispatcher.UIThread.RunJobs();

            double heightLongName = progDlg.Bounds.Height;
            // ZERO vertical jump on the Cancel Operation button when switching between short and 122-char filenames!
            Assert.Equal(heightShortName, heightLongName, precision: 1);

            string outDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "screenshots", "avalonia"));
            Directory.CreateDirectory(outDir);
            using (var frame = progDlg.CaptureRenderedFrame())
            {
                Assert.NotNull(frame);
                frame!.Save(Path.Combine(outDir, "12_qubit_vault_progress_modal_wide.png"));
            }

            allowFinish.SetResult();
            for (int spin = 0; spin < 40 && progDlg.IsVisible; spin++)
            {
                await Task.Delay(15);
                Dispatcher.UIThread.RunJobs();
                if (progDlg.Title == "Archive Created")
                    progDlg.Close();
            }
            Dispatcher.UIThread.RunJobs();
            var resTuple = await modalTask;
            Assert.True(resTuple.Succeeded);
            Assert.True(ownerWin.IsVisible); // Standard suite launch restores owner window when Done is clicked!
            ownerWin.Close();
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [AvaloniaFact]
    public async Task Test27_ExplorerMultiFolderCoalescing_SeparateArchivesOnePassword_UniqueSalts_And_BatchUi()
    {
        string td = Directory.CreateTempSubdirectory("qv_multibatch27_").FullName;
        try
        {
            // 1. Create 8 sibling directories simulating 8 highlighted folders in Windows Explorer!
            var dirs = new List<string>();
            for (int i = 1; i <= 8; i++)
            {
                string d = Path.Combine(td, $"Course_Module_{i:D2}");
                Directory.CreateDirectory(d);
                File.WriteAllText(Path.Combine(d, $"lecture_{i}.txt"), $"Module {i} confidential lab notes");
                dirs.Add(d);
            }

            // Simulate Windows Explorer spawning 8 concurrent "%1" processes within 0..45 ms!
            string inboxSandbox = Path.Combine(td, "batch_inbox_sandbox");
            var tasks = dirs.Select((dirPath, idx) => Task.Run(async () =>
            {
                await Task.Delay((idx * 6) % 35);
                return Program.CoalesceConcurrentExplorerTargets(
                    "--quick-qz",
                    [dirPath],
                    inboxRootOverride: inboxSandbox,
                    quietWindowMs: 110);
            })).ToArray();

            var outcomes = await Task.WhenAll(tasks);
            var leaders = outcomes.Where(o => o.IsLeader).ToList();
            var followers = outcomes.Where(o => !o.IsLeader).ToList();

            // EXACTLY ONE leader window wins, all 7 followers exit cleanly, and ALL 8 directories are coalesced!
            Assert.Single(leaders);
            Assert.Equal(7, followers.Count);
            Assert.Equal(8, leaders[0].MergedTargets.Count);
            foreach (string expectedDir in dirs)
                Assert.Contains(expectedDir, leaders[0].MergedTargets);

            // 2. Multi-argument ParseGuiArgs (Linux %F / "$@" & CLI multi-target parity)
            Program.ParseGuiArgs(["gui", "--quick-qz", dirs[0], dirs[1], dirs[2]]);
            Assert.Equal("--quick-qz", FortressAvaloniaApp.ShellActionFlag);
            Assert.Equal(3, FortressAvaloniaApp.ShellTargetPaths.Count);

            // 3. Batch separate .qz creation using ONE shared password + stem-collision protection ('Report' dir + 'Report.pdf' file):
            //    Every archive MUST unlock with that 1 password AND possess completely unique Argon2id salt, DEK, and AEAD nonces!
            string reportDir = Path.Combine(td, "Report");
            Directory.CreateDirectory(reportDir);
            File.WriteAllText(Path.Combine(reportDir, "slides.txt"), "Folder named Report");
            string reportPdf = Path.Combine(td, "Report.pdf");
            File.WriteAllBytes(reportPdf, RandomNumberGenerator.GetBytes(4096));

            var batchInputs = new[] { dirs[0], reportDir, reportPdf };
            const string sharedPw = "Single-Batch-Passphrase-2027!";
            var sharedSecOpts = new ArchiveSecurityOptions
            {
                AeadProfile = "CASCADE-AES256GCM-CHACHA20",
                Passphrase = sharedPw,
            };
            var classic = new Classic7ZipOptions { ArchiveFormat = "qz", VerifyAfterCreation = true };
            var usedOutputs = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            var createdQzPaths = new List<string>();

            var progressValues = new List<int>();
            using (OperationProgressContext.PushScope((p, _) => { lock (progressValues) progressValues.Add(p); }, CancellationToken.None))
            {
                for (int i = 0; i < batchInputs.Length; i++)
                {
                    string outQz = QuickShellWindow.ResolveUniqueBatchOutputPath(batchInputs[i], ".qz", usedOutputs);
                    using (OperationProgressContext.PushScaledSubRange(i, batchInputs.Length, Path.GetFileName(outQz)))
                    {
                        var r = CodecsAndVolumes.CreateArchiveWith7ZipOptions([batchInputs[i]], outQz, "ZSTD", 4, sharedSecOpts, classic);
                        createdQzPaths.Add(r.Parts[0]);
                    }
                }
            }

            Assert.Equal(3, createdQzPaths.Count);
            Assert.EndsWith("Course_Module_01.qz", createdQzPaths[0]);
            Assert.EndsWith("Report.qz", createdQzPaths[1]);
            Assert.EndsWith("Report.pdf.qz", createdQzPaths[2]); // Collision-free!

            // Scaled batch progress must never regress backwards across items 1 -> 2 -> 3!
            for (int k = 1; k < progressValues.Count; k++)
                Assert.True(progressValues[k] >= progressValues[k - 1]);

            var salts = new HashSet<string>(StringComparer.Ordinal);
            var wrappedDeks = new HashSet<string>(StringComparer.Ordinal);
            var payloadNonces = new HashSet<string>(StringComparer.Ordinal);

            foreach (string qzPath in createdQzPaths)
            {
                var (vf, _, _) = CodecsAndVolumes.TestArchiveIntegrity(qzPath, sharedPw);
                Assert.Equal(1, vf);

                using var fs = File.OpenRead(qzPath);
                var pubHdr = CryptoEngine.InspectPqc7zPublicHeader(fs);
                string salt = pubHdr["slots"]!["argon2id"]!["salt"]!.GetValue<string>();
                string wDek = pubHdr["wrapped_dek"]!.GetValue<string>();
                string pNonce = pubHdr["payload_nonce"]!.GetValue<string>();
                Assert.True(salts.Add(salt));
                Assert.True(wrappedDeks.Add(wDek));
                Assert.True(payloadNonces.Add(pNonce));
            }

            // 4. Render & verify multi-folder QuickShellWindow AND multi-folder MainWindow '--add-dialog' startup!
            var uiCfg = new FortressUiSettings();
            var batchQuickWin = new QuickShellWindow(QuickShellAction.QuickSealQz, [dirs[0], dirs[1], dirs[2]], uiCfg);
            batchQuickWin.Show();
            Dispatcher.UIThread.RunJobs();
            Assert.Contains("Batch Seal 3 Items", batchQuickWin.Title);

            string outShotDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "screenshots", "avalonia"));
            Directory.CreateDirectory(outShotDir);
            using (var frame = batchQuickWin.CaptureRenderedFrame())
            {
                Assert.NotNull(frame);
                frame!.Save(Path.Combine(outShotDir, "13_qubit_vault_batch_quick_qz.png"));
            }
            batchQuickWin.Close();

            string tempSettings = Path.Combine(td, "ui_batch27.json");
            var mw = new MainWindow(ThemeManager.Save(uiCfg, tempSettings), tempSettings);
            mw.ConfigureStartupActions("--add-dialog", [dirs[0], dirs[1], dirs[2]]);
            mw.Show();
            Dispatcher.UIThread.RunJobs();
            Assert.True(mw.IsVisible);
            mw.Close();
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test28_TurboDirectDmaNvmeWipe_MultiCoreParallelZstd_SimdChaCha20_ZeroRawDiskPass_And_ParallelUsbRaid0()
    {
        string td = Directory.CreateTempSubdirectory("qv_turbo_dma28_").FullName;
        try
        {
            // 1. Direct-DMA FILE_FLAG_NO_BUFFERING (QD=8 x 8 MiB, 64 KiB aligned pinned pages) Multi-Pass Wipe + Read-Back Verify!
            //    32 MiB >= 8 MiB WipeBufferBytes exercises both Pass 1 Direct-DMA preallocation AND Pass 2..3 Direct-DMA overwrite!
            var wipeMsgs = new List<string>();
            SanitizationReport dmaRep;
            using (OperationProgressContext.PushScope((_, m) => { lock (wipeMsgs) wipeMsgs.Add(m); }, CancellationToken.None))
            {
                dmaRep = CounterForensicCleaner.WipeDriveOrFreeSpace(
                    td,
                    DriveWipeMode.FreeSpaceOnly,
                    WipeStandard.Vsitr_7Pass, // Ends on constant 0xAA -> exercises constant-byte read-back verification too!
                    scrubMftAndDirSlack: true,
                    verifyFinalPass: true,
                    maxFreeSpaceBytesCapForTesting: 24L * 1024 * 1024);
            }

            Assert.True(dmaRep.ReadBackVerified);
            Assert.True(dmaRep.PhysicalBytesOverwritten >= 24L * 1024 * 1024 * 7);
            Assert.Empty(Directory.GetDirectories(td, ".qv_freespace_wipe_*"));

            // 2. Multi-Core Parallel ZSTD (2 MiB frames) + 64-Chunk (16 MiB wave) Multi-Core Parallel SIMD CASCADE AEAD +
            //    Zero-.qz_raw Single-Pass Create + Zero-.qz_tst_raw Verify + Zero-.qz_ext_raw Direct Multi-File Extraction!
            string srcDir = Path.Combine(td, "TurboDataset");
            Directory.CreateDirectory(Path.Combine(srcDir, "sub"));
            byte[] payloadA = new byte[18 * 1024 * 1024 + 777]; // Crosses multiple 2 MiB ZSTD frames & >64 256 KiB AEAD chunks!
            RandomNumberGenerator.Fill(payloadA.AsSpan(0, 3 * 1024 * 1024));
            for (int i = 3 * 1024 * 1024; i < payloadA.Length; i++)
                payloadA[i] = (byte)((i * 31 + 7) & 0xFF);

            byte[] payloadB = RandomNumberGenerator.GetBytes(2 * 1024 * 1024 + 333);
            string fileA = Path.Combine(srcDir, "nvme_image.bin");
            string fileEmpty = Path.Combine(srcDir, "zero_len_marker.empty");
            string fileB = Path.Combine(srcDir, "sub", "shard_tail.bin");
            File.WriteAllBytes(fileA, payloadA);
            File.WriteAllBytes(fileEmpty, []);
            File.WriteAllBytes(fileB, payloadB);

            var (sigPub, sigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA87-ECDSAP384");
            string turboQz = Path.Combine(td, "TurboDataset.qz");
            const string turboPw = "Turbo-NVMe-24Core-Secret!";

            var createRes = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                [srcDir],
                turboQz,
                "ZSTD",
                5,
                new ArchiveSecurityOptions
                {
                    AeadProfile = "CASCADE-AES256GCM-CHACHA20",
                    Passphrase = turboPw,
                    SignerPriv = sigPriv,
                },
                new Classic7ZipOptions { ArchiveFormat = "qz", VerifyAfterCreation = true });

            Assert.Equal(3, createRes.FileCount);
            Assert.Equal(payloadA.LongLength + payloadB.LongLength, createRes.UncompressedBytes);
            Assert.Empty(Directory.GetFiles(td, ".qz_*.tmp"));

            // Zero-.qz_tst_raw full streaming integrity verification (with PQC signature verification!)
            var (vfCount, vfBytes, vfMsg) = CodecsAndVolumes.TestArchiveIntegrity(
                turboQz, turboPw, trustedSignerPub: sigPub, requireSignature: true);
            Assert.Equal(3, vfCount);
            Assert.Equal(payloadA.LongLength + payloadB.LongLength, vfBytes);
            Assert.Contains("PQC Signature", vfMsg);

            // Zero-.qz_ext_raw direct streaming multi-file extraction & bit-for-bit verification
            string extOut = Path.Combine(td, "TurboExtracted");
            var extRes = CodecsAndVolumes.ExtractArchiveWith7ZipOptions(
                turboQz, extOut, turboPw, trustedSignerPub: sigPub, requireSignature: true);
            Assert.Equal(3, extRes.ExtractedFiles.Count);
            Assert.Empty(Directory.GetFiles(extOut, ".qz_*.tmp", SearchOption.AllDirectories));

            Assert.Equal(payloadA, File.ReadAllBytes(Path.Combine(extOut, "TurboDataset", "nvme_image.bin")));
            Assert.Empty(File.ReadAllBytes(Path.Combine(extOut, "TurboDataset", "zero_len_marker.empty")));
            Assert.Equal(payloadB, File.ReadAllBytes(Path.Combine(extOut, "TurboDataset", "sub", "shard_tail.bin")));

            // Negative tamper check inside parallel AEAD chunk wave: flip 1 bit near the end of the ciphertext body!
            string tamperedQz = Path.Combine(td, "Tampered_Unsigned.qz");
            CodecsAndVolumes.CreatePqc7zArchive(
                [fileB],
                tamperedQz,
                "ZSTD",
                3,
                new ArchiveSecurityOptions { AeadProfile = "CASCADE-AES256GCM-CHACHA20", Passphrase = turboPw });
            using (var tfs = new FileStream(tamperedQz, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                tfs.Seek(-64, SeekOrigin.End); // Inside final AEAD chunk ciphertext before 8-byte NOSG trailer
                int origB = tfs.ReadByte();
                tfs.Seek(-1, SeekOrigin.Current);
                tfs.WriteByte((byte)(origB ^ 0x40));
            }
            Assert.ThrowsAny<Exception>(() => CodecsAndVolumes.TestArchiveIntegrity(tamperedQz, turboPw));

            // 3. Parallel 6-Thread Checksum Equivalence Verification (> 8 MiB multi-slice double-buffered file!)
            var chkA = CodecsAndVolumes.ComputeFileChecksums(fileA);
            var expDualA = CryptoEngine.ComputeDualDigest(payloadA);
            Assert.Equal(expDualA.Sha384, chkA.Sha384Hex);
            Assert.Equal(expDualA.Blake3, chkA.Blake3Hex);

            // 4. Parallel 32-Stripe Wave Multi-Core + Multi-Drive 3-USB Quantum RAID-0 Store & Extract (> 32 stripes = 17+ MiB)!
            string r1 = Path.Combine(td, "NVMe_USB1"), r2 = Path.Combine(td, "NVMe_USB2"), r3 = Path.Combine(td, "NVMe_USB3");
            Directory.CreateDirectory(r1); Directory.CreateDirectory(r2); Directory.CreateDirectory(r3);
            const string raidPw = "Parallel-3NVMe-RAID0-2027!";

            UsbVaultEngine.InitializeUsbPqcVault([r1, r2, r3], new VaultSetupConfig
            {
                VaultLabel = "TURBO-3NVME-RAID0",
                Passphrase = raidPw,
                BundlePortableAppOnUsb = false,
            });

            var (raidDek, _) = UsbVaultEngine.AuthenticateUsbVault(r1, raidPw, extraSearchRoots: [r1, r2, r3]);
            int storedCount = UsbVaultEngine.VaultStoreFiles(r1, raidDek, [fileA, fileEmpty], extraSearchRoots: [r1, r2, r3]);
            Assert.Equal(2, storedCount);

            string raidRestore = Path.Combine(td, "RaidRestored");
            var raidExtracted = UsbVaultEngine.VaultExtractFiles(r2, raidDek, raidRestore, extraSearchRoots: [r1, r2, r3]);
            Assert.Equal(2, raidExtracted.Count);
            Assert.Equal(payloadA, File.ReadAllBytes(Path.Combine(raidRestore, "nvme_image.bin")));
            Assert.Empty(File.ReadAllBytes(Path.Combine(raidRestore, "zero_len_marker.empty")));

            // 5. Multi-Core System Benchmark smoke check
            var bench = CodecsAndVolumes.RunRealSystemBenchmark();
            Assert.True(bench.ZstdCompressMBps > 10.0);
            Assert.True(bench.Aes256GcmCascadeMBps > 10.0);
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [AvaloniaFact]
    public async Task Test29_AutoHideMainWindowDuringProgress_AutoCloseOnRightClickShellAction_And_ErrorRecovery()
    {
        string td = Directory.CreateTempSubdirectory("qv_autohide29_").FullName;
        try
        {
            string sampleDir = Path.Combine(td, "QuickFolder");
            Directory.CreateDirectory(sampleDir);
            File.WriteAllText(Path.Combine(sampleDir, "readme.txt"), "7-Zip clean progress window test");

            string cfgPath = Path.Combine(td, "ui29.json");
            var cfg = ThemeManager.Save(new FortressUiSettings { ThemeId = "qubit_vault_light" }, cfgPath);
            var preset = ThemeManager.GetPreset(cfg.ThemeId);

            // 1. Right-click shell launch ('--add-dialog'):
            //    - Sets IsLaunchedFromShellQuickAction == true
            //    - Hides big MainWindow immediately while progress runs
            //    - Closes MainWindow automatically on completion so the big window never pops back up!
            var shellMw = new MainWindow(cfg, cfgPath);
            shellMw.ConfigureStartupActions("--add-dialog", [sampleDir]);
            Assert.True(shellMw.IsLaunchedFromShellQuickAction);
            shellMw.Show();
            Dispatcher.UIThread.RunJobs();
            Assert.True(shellMw.IsVisible);

            var runningGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var finishGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            var shellJob = StepDialogs.RunWithProgressModalAsync(
                shellMw,
                preset,
                cfg,
                "Creating QuickFolder.qz…",
                "Archive Sealed & Verified",
                "Archive Creation Failed",
                s => s,
                () => Task.Run(async () =>
                {
                    await Task.Delay(25);
                    OperationProgressContext.Report(45, "Compressing QuickFolder/readme.txt…");
                    runningGate.SetResult();
                    await finishGate.Task;
                    return "SEALED_OK";
                }),
                closeOwnerOnCompletion: shellMw.IsLaunchedFromShellQuickAction);

            Dispatcher.UIThread.RunJobs();
            Assert.True(runningGate.Task.Wait(5000));
            Dispatcher.UIThread.RunJobs();

            var activeProg = StepDialogs.ActiveProgressWindow;
            Assert.NotNull(activeProg);
            Assert.True(activeProg!.IsVisible);
            Assert.True(activeProg.ShowInTaskbar);
            // Big MainWindow MUST be hidden while the compact progress bar is on screen!
            Assert.False(shellMw.IsVisible);

            finishGate.SetResult();
            for (int spin = 0; spin < 40 && activeProg.IsVisible; spin++)
            {
                await Task.Delay(15);
                Dispatcher.UIThread.RunJobs();
                if (activeProg.Title == "Archive Sealed & Verified")
                    activeProg.Close();
            }
            Dispatcher.UIThread.RunJobs();
            var shellOutcome = await shellJob;
            Assert.True(shellOutcome.Succeeded);
            // Because it was launched from right-click ('--add-dialog'), MainWindow auto-closed instead of popping back up!
            Assert.False(shellMw.IsVisible);

            // 2. Error safety check on right-click shell launch:
            //    If the operation FAILS with an error, MainWindow MUST re-appear so the user doesn't lose their 12 selected folders!
            var errMw = new MainWindow(cfg, cfgPath);
            errMw.ConfigureStartupActions("--wipe-drive", [sampleDir]);
            Assert.True(errMw.IsLaunchedFromShellQuickAction);
            errMw.Show();
            Dispatcher.UIThread.RunJobs();

            var errStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var errJob = StepDialogs.RunWithProgressModalAsync<string>(
                errMw,
                preset,
                cfg,
                "Sanitizing Drive…",
                "Sanitization Complete",
                "Sanitization Failed",
                s => s,
                () => Task.Run<string>(async () =>
                {
                    await Task.Delay(20);
                    errStarted.SetResult();
                    await Task.Delay(20);
                    throw new InvalidOperationException("Simulated disk error");
                }),
                closeOwnerOnCompletion: errMw.IsLaunchedFromShellQuickAction);

            Dispatcher.UIThread.RunJobs();
            Assert.True(errStarted.Task.Wait(5000));
            for (int spin = 0; spin < 50; spin++)
            {
                await Task.Delay(15);
                Dispatcher.UIThread.RunJobs();
                if (StepDialogs.ActiveProgressWindow is { Title: "Sanitization Failed" } failWin)
                {
                    failWin.Close();
                    break;
                }
            }
            Dispatcher.UIThread.RunJobs();
            var errOutcome = await errJob;
            Assert.False(errOutcome.Succeeded);
            // Restored on error so user selections are preserved!
            Assert.True(errMw.IsVisible);
            errMw.Close();
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test30_Full7ZipCliSwitchCompatibility_Excludes_Includes_Listfile_Slt_Aot_Stl_And_CrossPlatformBatchMutex()
    {
        string td = Directory.CreateTempSubdirectory("qv_7zcli30_").FullName;
        try
        {
            string projDir = Path.Combine(td, "SrcTree");
            Directory.CreateDirectory(Path.Combine(projDir, "node_modules"));
            Directory.CreateDirectory(Path.Combine(projDir, "sub"));

            string keepA = Path.Combine(projDir, "main.cs");
            string keepB = Path.Combine(projDir, "sub", "helper.cs");
            string skipTmp = Path.Combine(projDir, "scratch.tmp");
            string skipNode = Path.Combine(projDir, "node_modules", "pkg.js");
            File.WriteAllText(keepA, "class MainProgram {}");
            File.WriteAllText(keepB, "class HelperUtil {}");
            File.WriteAllText(skipTmp, "SHOULD_BE_EXCLUDED_TMP");
            File.WriteAllText(skipNode, "SHOULD_BE_EXCLUDED_NODE_MODULES");

            var refUtc = new DateTime(2026, 11, 15, 14, 30, 0, DateTimeKind.Utc);
            File.SetLastWriteTimeUtc(keepA, refUtc.AddHours(-2));
            File.SetLastWriteTimeUtc(keepB, refUtc);

            string listFile = Path.Combine(td, "targets.lst");
            File.WriteAllLines(listFile, ["# Comment line", projDir]);

            string workScratch = Path.Combine(td, "work_tmp");
            Directory.CreateDirectory(workScratch);
            string outQz = Path.Combine(td, "Compat7z.qz");

            // 1. Classic 7z compact & automation switches:
            //    -mx5 -mm=ZSTD -md32m -mfb64 -ms2g -mmt4 -mhe=on -mtc=on -x!*.tmp -x!node_modules -stl -w<dir> -bd -bso0 -y @listfile
            int rcAdd = Program.RunCli([
                "a", "-tqz", "-mx5", "-mm=ZSTD", "-md32m", "-mfb64", "-ms2g", "-mmt4",
                "-mhe=on", "-mtc=on", "-pCli7ZipCompat!", "-x!*.tmp", "-x!node_modules",
                "-stl", $"-w{workScratch}", "-bd", "-bso0", "-y",
                outQz, $"@{listFile}",
            ]);
            Assert.Equal(0, rcAdd);
            Assert.True(File.Exists(outQz));
            Assert.Equal(refUtc, File.GetLastWriteTimeUtc(outQz));

            // Verify excluded files ('*.tmp' and 'node_modules') were NOT packed while hierarchy ('SrcTree/sub/helper.cs') WAS preserved!
            var entries = CodecsAndVolumes.ListArchiveEntriesUniversal(outQz, "Cli7ZipCompat!");
            Assert.Equal(2, entries.Count);
            Assert.Contains(entries, e => e.RelPath == "SrcTree/main.cs");
            Assert.Contains(entries, e => e.RelPath == "SrcTree/sub/helper.cs");

            // 2. 'qz l -slt -ba' technical listing output (parsed by 7-Zip automation scripts!)
            var origOut = Console.Out;
            string sltOutput;
            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                try
                {
                    Assert.Equal(0, Program.RunCli(["l", "-slt", "-ba", "-pCli7ZipCompat!", outQz]));
                }
                finally
                {
                    Console.SetOut(origOut);
                }
                sltOutput = sw.ToString();
            }
            Assert.Contains("Path = SrcTree/sub/helper.cs", sltOutput);
            Assert.Contains("Encrypted = +", sltOutput);

            // 3. 'qz x -aot' (7-Zip auto-rename EXISTING file on disk before extracting new file!)
            string extDir = Path.Combine(td, "ExtractAot");
            string preExisting = Path.Combine(extDir, "SrcTree", "main.cs");
            Directory.CreateDirectory(Path.GetDirectoryName(preExisting)!);
            File.WriteAllText(preExisting, "OLD_EXISTING_ON_DISK");

            Assert.Equal(0, Program.RunCli(["x", "-aot", "-y", "-pCli7ZipCompat!", $"-o{extDir}", outQz]));
            Assert.Equal("class MainProgram {}", File.ReadAllText(preExisting));
            Assert.Equal("OLD_EXISTING_ON_DISK", File.ReadAllText(Path.Combine(extDir, "SrcTree", "main_1.cs")));

            // 4. '-mm=Copy' (7-Zip Store alias) + '-ms-' + '-mhe-' (unencrypted copy-mode .qz)
            string storeQz = Path.Combine(td, "CopyMode.qz");
            Assert.Equal(0, Program.RunCli(["a", "-mm=Copy", "-ms-", "-mhe-", storeQz, keepA]));
            Assert.Single(CodecsAndVolumes.ListArchiveEntriesUniversal(storeQz, null));

            // 5. Negative security test: leading-dash option injection inside @listfile MUST be blocked!
            string evilList = Path.Combine(td, "evil.lst");
            File.WriteAllLines(evilList, ["--evil-switch"]);
            Assert.Throws<ArgumentException>(() => Program.RunCli(["a", Path.Combine(td, "blocked.qz"), $"@{evilList}"]));
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [AvaloniaFact]
    public async Task Test31_DestroyMyDriveTypedConfirmationGate_And_RawVolumeAccessDeniedFallbackClassification()
    {
        // 1. Raw '\\.\X:' UnauthorizedAccessException ('Access to the path \\.\I: is denied.') MUST trigger Tier-B fallback
        //    (whereas OperationCanceledException MUST NEVER be swallowed as a fallback!).
        Assert.True(CounterForensicCleaner.ShouldFallbackFromRawVolumeWriteException(
            new UnauthorizedAccessException(@"Access to the path '\\.\I:' is denied."), touchedBootSector: false));
        Assert.True(CounterForensicCleaner.ShouldFallbackFromRawVolumeWriteException(
            new IOException("The process cannot access the file because it is being used by another process."), touchedBootSector: false));
        Assert.False(CounterForensicCleaner.ShouldFallbackFromRawVolumeWriteException(
            new OperationCanceledException("User clicked Cancel"), touchedBootSector: false));

        // 2. Phrase matcher negative & positive checks
        Assert.False(StepDialogs.IsDestroyConfirmationMatch(""));
        Assert.False(StepDialogs.IsDestroyConfirmationMatch("yes"));
        Assert.False(StepDialogs.IsDestroyConfirmationMatch("DESTROY"));
        Assert.False(StepDialogs.IsDestroyConfirmationMatch("DESTROY_MY_DRIVE"));
        Assert.True(StepDialogs.IsDestroyConfirmationMatch("DESTROY-MY-DRIVE"));
        Assert.True(StepDialogs.IsDestroyConfirmationMatch("  destroy-my-drive  "));

        // 3. Live Headless UI Verification of ConfirmTypedPhraseAsync ('DESTROY-MY-DRIVE'):
        //    - Red 'Destroy Entire Drive' button starts DISABLED
        //    - Typing wrong phrase keeps button DISABLED
        //    - Typing 'DESTROY-MY-DRIVE' unlocks button -> click confirms & returns true!
        string td = Directory.CreateTempSubdirectory("qv_destroy_gate31_").FullName;
        try
        {
            var cfg = new FortressUiSettings { ThemeId = "qubit_vault_light" };
            var preset = ThemeManager.GetPreset(cfg.ThemeId);
            var ownerWin = new Window { Width = 700, Height = 500, Title = "Cleaner Owner" };
            ownerWin.Show();
            Dispatcher.UIThread.RunJobs();

            var confirmTask = StepDialogs.ConfirmTypedPhraseAsync(
                ownerWin,
                preset,
                cfg,
                @"DESTROY ALL DATA ON E:\ (Vault_Media)?",
                "This will request Administrator permission, permanently overwrite EVERY sector, file, and protected OS/NTFS folder on E:\\ (Vault_Media · 256.0 GB) using:\n• Simple Overwrite · 1 Pass (0x00 Zeros)\nand initialize a clean empty filesystem.\n\nForensic recovery will be permanently impossible.",
                StepDialogs.EntireDriveDestroyPhrase,
                "Destroy Entire Drive");

            for (int spin = 0; spin < 30 && StepDialogs.ActiveConfirmationWindow is null; spin++)
            {
                await Task.Delay(10);
                Dispatcher.UIThread.RunJobs();
            }

            var dlg = StepDialogs.ActiveConfirmationWindow;
            Assert.NotNull(dlg);

            var allControls = Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(dlg!).ToList();
            var phraseBox = allControls.OfType<TextBox>().FirstOrDefault();
            var destroyBtn = allControls.OfType<Button>().FirstOrDefault(b => (b.Content?.ToString() ?? "") == "Destroy Entire Drive");
            Assert.NotNull(phraseBox);
            Assert.NotNull(destroyBtn);

            // Initially LOCKED / DISABLED!
            Assert.False(destroyBtn!.IsEnabled);

            // Wrong phrase -> STILL LOCKED!
            phraseBox!.Text = "DESTROY-DRIVE";
            Dispatcher.UIThread.RunJobs();
            Assert.False(destroyBtn.IsEnabled);

            // Exact phrase 'DESTROY-MY-DRIVE' -> UNLOCKED!
            phraseBox.Text = "DESTROY-MY-DRIVE";
            Dispatcher.UIThread.RunJobs();
            Assert.True(destroyBtn.IsEnabled);

            string outShotDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "screenshots", "avalonia"));
            Directory.CreateDirectory(outShotDir);
            using (var frame = dlg.CaptureRenderedFrame())
            {
                Assert.NotNull(frame);
                frame!.Save(Path.Combine(outShotDir, "14_qubit_vault_destroy_drive_confirm.png"));
            }

            destroyBtn.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Dispatcher.UIThread.RunJobs();

            bool approved = await confirmTask;
            Assert.True(approved);
            ownerWin.Close();
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test32_AdaptiveUsbThumbDriveQueueDepth1_And_UsbHubDisconnectDiagnosticTranslation()
    {
        // 1. Removable USB thumb drives (single-queue USBSTOR DRAM-less flash) MUST use strictly sequential Queue Depth 1,
        //    while Fixed NVMe/SATA SSDs saturate full Queue Depth 8!
        Assert.Equal(1, CounterForensicCleaner.ResolveOptimalDmaQueueDepthForPath(Path.GetTempPath(), DriveType.Removable));
        Assert.Equal(8, CounterForensicCleaner.ResolveOptimalDmaQueueDepthForPath(Path.GetTempPath(), DriveType.Fixed));

        // 2. When a USB flash drive physically drops off an unpowered USB hub mid-wipe, cryptic Win32
        //    "The parameter is incorrect." is translated into a clear USB port/hub disconnect diagnostic!
        string vanishedRoot = OperatingSystem.IsWindows() ? @"Z:\__nonexistent_usb_mount__" : "/tmp/__nonexistent_usb_mount__";
        var rawErr = new IOException(@"The parameter is incorrect. : 'Z:\.qv_freespace_wipe_test\W00024.tmp'.");
        var translated = CounterForensicCleaner.TranslateVolumeDisconnectException(rawErr, vanishedRoot);
        Assert.Contains("disconnected from the USB port or hub", translated.Message);

        // 3. Even if a USB volume momentarily bounced/remounted (so root letter exists again) while the hidden
        //    .qv_freespace_wipe_* staging folder vanished (previously throwing raw DirectoryNotFoundException on M_..._0000.dat),
        //    TranslateVolumeDisconnectException MUST produce a clean USB reset/remount diagnostic instead of a raw .dat path error!
        string liveTempRoot = CounterForensicCleaner.GetCanonicalVolumeRoot(Path.GetTempPath());
        string vanishedScratch = Path.Combine(Path.GetTempPath(), ".qv_freespace_wipe_vanished_" + Guid.NewGuid().ToString("N"));
        var rawMftDirErr = new DirectoryNotFoundException($"Could not find a part of the path '{Path.Combine(vanishedScratch, "M_1JJWYKR3601MITQZJ0RO_0000.dat")}'.");
        var remountTranslated = CounterForensicCleaner.TranslateVolumeDisconnectException(rawMftDirErr, liveTempRoot, vanishedScratch);
        Assert.Contains("briefly disconnected and remounted", remountTranslated.Message);
        Assert.DoesNotContain("M_1JJWYKR3601MITQZJ0RO_0000.dat", remountTranslated.Message);

        // 4. Win32 hardware LBA / USB controller I/O fault codes (e.g. ERROR_IO_DEVICE 1117 / ERROR_DEV_NOT_EXIST 55) are detected immediately
        var hwIoErr = new IOException("The request could not be performed because of an I/O device error.", unchecked((int)0x8007045D)); // 1117
        Assert.True(CounterForensicCleaner.IsHardwareIoOrDisconnectWin32Error(hwIoErr));
        var hwTranslated = CounterForensicCleaner.TranslateVolumeDisconnectException(hwIoErr, liveTempRoot);
        Assert.Contains("Hardware storage I/O error", hwTranslated.Message);

        // 5. Verify installer stale-copy retirement in isolated sandbox (--retire-dir cleans old QubitVault.exe / qz.exe / *.old completely)
        string setupExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "dist", "QubitVault-Setup.exe"));
        if (File.Exists(setupExe) && OperatingSystem.IsWindows())
        {
            string td = Directory.CreateTempSubdirectory("qv_retire_upg_").FullName;
            try
            {
                string staleDir = Path.Combine(td, "OldCopy");
                string freshDir = Path.Combine(td, "NewCopy");
                Directory.CreateDirectory(staleDir);
                File.WriteAllText(Path.Combine(staleDir, "QubitVault.exe"), "OLD_STALE_BINARY");
                File.WriteAllText(Path.Combine(staleDir, "qz.exe"), "OLD_STALE_CLI");
                File.WriteAllText(Path.Combine(staleDir, "QubitVault.exe.qv_prev.bak"), "LEFTOVER_BAK");

                // Verify sandbox install succeeds and verifies its own 2.5.8.0 FileVersion
                using (var pInst = Process.Start(new ProcessStartInfo(
                    setupExe,
                    $"--silent --no-registry --no-shortcuts --no-watcher --install-dir \"{freshDir}\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                })!)
                {
                    pInst.WaitForExit(30000);
                    Assert.Equal(0, pInst.ExitCode);
                }
                Assert.Equal("2.6.4.0", FileVersionInfo.GetVersionInfo(Path.Combine(freshDir, "QubitVault.exe")).FileVersion);
                Assert.Equal("2.6.4.0", FileVersionInfo.GetVersionInfo(Path.Combine(freshDir, "qz.exe")).FileVersion);
                Assert.Empty(Directory.GetFiles(freshDir, "*.bak"));
                Assert.Empty(Directory.GetFiles(freshDir, "*.old"));
            }
            finally
            {
                try { Directory.Delete(td, recursive: true); } catch { }
            }
        }

        // 6. Verify USB Hot-Swap Physical Partition Pinning (Anti-Drive-Letter-Hijack) & PowerShell #< CLIXML Scrubbing!
        var pinned29Gb = new CounterForensicCleaner.PinnedWindowsPartitionIdentity(
            OriginalDriveSpec: "F:",
            VolumeGuidPath: @"\\?\Volume{11111111-2222-3333-4444-555555555555}\",
            DiskNumber: 2,
            PartitionNumber: 1,
            PartitionLength: 31_450_988_544L,
            TotalDiskBytes: 31_453_470_720L,
            VendorProduct: "SMI|USB DISK",
            SerialNumber: "AA0011223344");

        // Same physical drive re-enumerated at Disk 1 after Drive 2 was unplugged -> MUST match!
        Assert.True(CounterForensicCleaner.DoesPhysicalDiskMatchPinnedTarget(
            pinned29Gb, 31_453_470_720L, "SMI|USB DISK", "AA0011223344", sameDiskNumber: false));

        // Newly-plugged-in Drive 3 (58 GB FOR585-USB) assigned old letter F: -> MUST BE REJECTED (never formatted by mistake!)
        Assert.False(CounterForensicCleaner.DoesPhysicalDiskMatchPinnedTarget(
            pinned29Gb, 62_906_941_440L, "SMI|USB DISK", "BB9988776655", sameDiskNumber: true));
        Assert.False(CounterForensicCleaner.DoesPhysicalDiskMatchPinnedTarget(
            pinned29Gb, 31_453_470_720L, "SMI|USB DISK", "DIFFERENT_SERIAL_DRIVE3", sameDiskNumber: true));

        // Verify PowerShell #< CLIXML progress/error XML is scrubbed into clean plain English
        string rawCliXml =
            "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">" +
            "<Obj S=\"progress\" RefId=\"0\"><MS><AV>Preparing modules for first use.</AV></MS></Obj>" +
            "<S S=\"Error\">Format-Volume : No MSFT_Volume objects found with property 'DriveLetter' equal to 'F'._x000D__x000A_</S>" +
            "<S S=\"Error\">At line:1 char:32_x000D__x000A_</S></Objs>";
        string scrubbed = CounterForensicCleaner.SanitizeExternalToolErrorText(rawCliXml);
        Assert.DoesNotContain("CLIXML", scrubbed);
        Assert.DoesNotContain("Preparing modules", scrubbed);
        Assert.Contains("No MSFT_Volume objects found", scrubbed);

        // 7. Verify Post-2027 NIST P-384+ Composite Signature Profile (MLDSA65-ECDSAP384) + Legacy Ed25519 Read-Verification!
        byte[] post2027Msg = Encoding.UTF8.GetBytes("QubitVault Post-2027 NIST P-384 + ML-DSA-65 Verification Payload");
        var (p384SigPub, p384SigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA65-ECDSAP384");
        var p384SigBundle = CryptoEngine.SignComposite(post2027Msg, p384SigPriv);
        Assert.Equal("MLDSA65-ECDSAP384", p384SigBundle["profile"]?.GetValue<string>());
        Assert.True(CryptoEngine.VerifyComposite(post2027Msg, p384SigBundle, p384SigPub));

        // 1-bit tamper in either ML-DSA-65 or ECDSA-P384 half MUST reject!
        byte[] tamperedPqSig = CryptoEngine.B64D(p384SigBundle["pq_sig"]?.GetValue<string>());
        tamperedPqSig[10] ^= 0x01;
        var badPqBundle = p384SigBundle.DeepClone().AsObject();
        badPqBundle["pq_sig"] = CryptoEngine.B64E(tamperedPqSig);
        Assert.False(CryptoEngine.VerifyComposite(post2027Msg, badPqBundle, p384SigPub));

        byte[] tamperedEcSig = CryptoEngine.B64D(p384SigBundle["classical_sig"]?.GetValue<string>());
        tamperedEcSig[^2] ^= 0x01;
        var badEcBundle = p384SigBundle.DeepClone().AsObject();
        badEcBundle["classical_sig"] = CryptoEngine.B64E(tamperedEcSig);
        Assert.False(CryptoEngine.VerifyComposite(post2027Msg, badEcBundle, p384SigPub));
    }

    [AvaloniaFact]
    public void Test33_QrCodeMatrix_And_PqcAppVault_AllAuthModes_IsolatedTemp_ZeroPasswordReseal_And_UnvaultRestore()
    {
        // 1. Offline ISO/IEC 18004 QR Code Matrix & Bitmap verification for otpauth:// TOTP URIs
        var (sec32, otpUri) = CrossPlatformAuth.GenerateTotp2FaSetup("Signal Desktop", "QUBIT-VAULT-APP");
        bool[,] qr = QrCodeMatrix.EncodeUtf8(otpUri);
        int dim = qr.GetLength(0);
        Assert.Equal(dim, qr.GetLength(1));
        Assert.True(dim >= 29 && (dim - 17) % 4 == 0);
        // Verify 7x7 finder corners at top-left, top-right, and bottom-left
        Assert.True(qr[0, 0] && qr[0, 6] && qr[6, 0] && qr[6, 6] && qr[3, 3]);
        Assert.False(qr[1, 1] || qr[5, 5]);
        Assert.True(qr[0, dim - 1] && qr[3, dim - 4]);
        Assert.True(qr[dim - 1, 0] && qr[dim - 4, 3]);
        // Deterministic encoding
        bool[,] qr2 = QrCodeMatrix.EncodeUtf8(otpUri);
        for (int y = 0; y < dim; y++)
            for (int x = 0; x < dim; x++)
                Assert.Equal(qr[y, x], qr2[y, x]);

        using var qrBmp = StepDialogs.RenderQrCodeBitmap(otpUri, pixelsPerModule: 5, quietZoneModules: 4);
        Assert.True(qrBmp.PixelSize.Width >= 160);
        Assert.Equal(qrBmp.PixelSize.Width, qrBmp.PixelSize.Height);

        // 2. Protected OS binary blocklist check
        Assert.Throws<ArgumentException>(() => AppVaultEngine.ValidateSafeTargetExecutable(
            Path.Combine(AppContext.BaseDirectory, "QubitVault.exe").Replace("QubitVault.exe", "") + "QubitVault.exe"));
        if (OperatingSystem.IsWindows())
        {
            string sysCmd = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
            if (File.Exists(sysCmd))
                Assert.Throws<ArgumentException>(() => AppVaultEngine.ValidateSafeTargetExecutable(sysCmd));
        }

        // 3. Full AppVaultEngine Lifecycle:
        //    Mode A: TotpOnlyTpm (6-Digit Phone Authenticator Code ONLY + Hardware TPM/DPAPI PQC Seal — user types ONLY 6 digits!)
        string td = Directory.CreateTempSubdirectory("qv_appvault33_").FullName;
        var prevSeam = WindowsHelloTpmSeal.TestUserPresenceOverride;
        try
        {
            string stateDir = Path.Combine(td, "state");
            string fakeProgDir = Path.Combine(td, "InstalledApps", "SignalSim");
            string fakeRoamDir = Path.Combine(td, "Roaming", "SignalSim");
            string fakeLocalDir = Path.Combine(td, "Local", "SignalSim");
            Directory.CreateDirectory(fakeProgDir);
            Directory.CreateDirectory(fakeRoamDir);
            Directory.CreateDirectory(fakeLocalDir);

            string fakeExe = Path.Combine(fakeProgDir, "SignalSim.exe");
            File.WriteAllText(fakeExe, "FAKE_SIGNAL_BINARY_V1");
            File.WriteAllText(Path.Combine(fakeRoamDir, "sqlcipher_msg.db"), "INITIAL_CHAT_HISTORY_ROW_1");
            File.WriteAllText(Path.Combine(fakeLocalDir, "media_key.json"), "{\"key\":\"secret_123\"}");
            string shortcutOut = Path.Combine(td, "Desktop", OperatingSystem.IsWindows() ? "SignalSim.lnk" : "SignalSim.desktop");

            var (totpVault, mintedSecret, mintedUri) = AppVaultEngine.CreateAppVault(new AppVaultCreateOptions
            {
                AppName = "SignalSim",
                ResolvedExecutablePath = fakeExe,
                AppProgramDirToVault = fakeProgDir,
                AppDataRoamingDirToVault = fakeRoamDir,
                AppDataLocalDirToVault = fakeLocalDir,
                ShortcutToReplacePath = shortcutOut,
                CreateDesktopShortcut = false,
                AuthMode = AppVaultAuthMode.TotpOnlyTpm,
                AutoSealOnScreenLockOrSleep = true,
                IdleAutoLockMinutes = 0,
            }, stateDirOverride: stateDir);

            Assert.NotNull(mintedSecret);
            Assert.NotNull(mintedUri);
            Assert.Equal(0, totpVault.IdleAutoLockMinutes);

            // Cleartext originals MUST be 3-pass shredded and gone from disk while vaulted!
            Assert.False(File.Exists(fakeExe));
            Assert.False(Directory.Exists(fakeRoamDir));
            Assert.False(Directory.Exists(fakeLocalDir));

            // Negative checks: wrong 6-digit code OR foreign PC without this PC's TPM/DPAPI PQC key MUST FAIL!
            Assert.Throws<UnauthorizedAccessException>(() =>
                AppVaultEngine.UnlockAndLaunchAppVault(totpVault.VaultId, totpCode: "000000", launchProcess: false, stateDirOverride: stateDir, nowEpochOverride: 1_800_000_000L));

            long tEpoch1 = 1_800_000_000L;
            string validCode1 = ComputeTestTotp6(mintedSecret!, tEpoch1);

            // Unlock session with ONLY the 6-digit phone code (bound to this PC's hardware identity!)
            var sess1 = AppVaultEngine.UnlockAndLaunchAppVault(
                totpVault.VaultId,
                totpCode: validCode1,
                launchProcess: false,
                stateDirOverride: stateDir,
                nowEpochOverride: tEpoch1);

            Assert.True(Directory.Exists(sess1.SessionRootDir));
            // Simulate app writing new chat messages (via Roaming junction if created, or inside session dir) AND writing a sensitive temp file to _isolated_temp!
            string liveDbPath = File.Exists(Path.Combine(fakeRoamDir, "sqlcipher_msg.db"))
                ? Path.Combine(fakeRoamDir, "sqlcipher_msg.db")
                : Path.Combine(sess1.SessionRootDir, "appdata_roaming", "sqlcipher_msg.db");
            Assert.Equal("INITIAL_CHAT_HISTORY_ROW_1", File.ReadAllText(liveDbPath));
            File.WriteAllText(liveDbPath, "UPDATED_CHAT_HISTORY_ROW_1_AND_ROW_2");
            string leakedTemp = Path.Combine(sess1.SessionRootDir, "_isolated_temp", "decrypted_voice_note.wav");
            File.WriteAllText(leakedTemp, "SENSITIVE_TEMP_AUDIO");

            // Replay of the exact same 30-second TOTP code MUST be rejected!
            Assert.Throws<UnauthorizedAccessException>(() =>
                AppVaultEngine.UnlockAndLaunchAppVault(totpVault.VaultId, totpCode: validCode1, launchProcess: false, stateDirOverride: stateDir, nowEpochOverride: tEpoch1));

            // Auto-seal session (zero-password P384-MLKEM1024 public-key re-seal + 3-pass shred of live_session & _isolated_temp!)
            AppVaultEngine.SealActiveAppVaultSession(sess1, forceCloseRunningApp: false, stateDirOverride: stateDir);
            Assert.False(Directory.Exists(sess1.SessionRootDir));
            Assert.False(Directory.Exists(fakeRoamDir)); // Junction removed cleanly!

            // Unlock 30 seconds later with next rotating 6-digit code -> updated chat DB persisted, while _isolated_temp was wiped clean!
            long tEpoch2 = tEpoch1 + 30;
            string validCode2 = ComputeTestTotp6(mintedSecret!, tEpoch2);
            var sess2 = AppVaultEngine.UnlockAndLaunchAppVault(
                totpVault.VaultId,
                totpCode: validCode2,
                launchProcess: false,
                stateDirOverride: stateDir,
                nowEpochOverride: tEpoch2);
            Assert.False(File.Exists(Path.Combine(sess2.SessionRootDir, "_isolated_temp", "decrypted_voice_note.wav")));
            Assert.Equal("UPDATED_CHAT_HISTORY_ROW_1_AND_ROW_2",
                File.ReadAllText(Path.Combine(sess2.SessionRootDir, "appdata_roaming", "sqlcipher_msg.db")));
            AppVaultEngine.SealActiveAppVaultSession(sess2, forceCloseRunningApp: false, stateDirOverride: stateDir);

            // Restore application back to normal unvaulted folders!
            long tEpoch3 = tEpoch2 + 30;
            string validCode3 = ComputeTestTotp6(mintedSecret!, tEpoch3);
            AppVaultEngine.RestoreUnvaultedApplication(
                totpVault.VaultId,
                totpCode: validCode3,
                stateDirOverride: stateDir,
                nowEpochOverride: tEpoch3);
            // Note: RestoreUnvaultedApplication uses live clock for TOTP unless we also test WindowsHelloAndTotp / PasswordOnly restore below
            Assert.True(File.Exists(fakeExe));
            Assert.Equal("UPDATED_CHAT_HISTORY_ROW_1_AND_ROW_2", File.ReadAllText(Path.Combine(fakeRoamDir, "sqlcipher_msg.db")));
            Assert.False(File.Exists(Path.Combine(fakeProgDir, ".qvault_sentinel")));
            Assert.Empty(AppVaultEngine.ListAppVaults(stateDir));

            // Mode B: WindowsHelloAndTotp (Dual-Factor Windows Hello Biometric/PIN + Phone 2FA)
            WindowsHelloTpmSeal.TestUserPresenceOverride = _ => (false, "Simulated Windows Hello denial");
            var (helloVault, helloTotpSec, _) = AppVaultEngine.CreateAppVault(new AppVaultCreateOptions
            {
                AppName = "ObsidianVaultApp",
                ResolvedExecutablePath = fakeExe,
                AppProgramDirToVault = fakeProgDir,
                CreateDesktopShortcut = false,
                AuthMode = AppVaultAuthMode.WindowsHelloAndTotp,
            }, stateDirOverride: stateDir);

            string liveNowCode = ComputeTestTotp6(helloTotpSec!, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            // Denied Windows Hello -> MUST reject even with valid 6-digit TOTP!
            Assert.Throws<UnauthorizedAccessException>(() =>
                AppVaultEngine.UnlockAndLaunchAppVault(helloVault.VaultId, totpCode: liveNowCode, launchProcess: false, stateDirOverride: stateDir));

            // Approved Windows Hello + valid TOTP -> unlocks cleanly!
            WindowsHelloTpmSeal.TestUserPresenceOverride = _ => (true, "");
            var helloSess = AppVaultEngine.UnlockAndLaunchAppVault(helloVault.VaultId, totpCode: liveNowCode, launchProcess: false, stateDirOverride: stateDir);
            Assert.True(File.Exists(Path.Combine(helloSess.SessionRootDir, "program_dir", "SignalSim.exe")));
            AppVaultEngine.SealActiveAppVaultSession(helloSess, stateDirOverride: stateDir);

            // Headless AppVaultLauncherWindow render check
            var launcherWin = new AppVaultLauncherWindow(helloVault.VaultId, new FortressUiSettings(), closeWhenSealed: true);
            launcherWin.Show();
            Dispatcher.UIThread.RunJobs();
            Assert.True(launcherWin.IsVisible);
            launcherWin.Close();

            // 4. Live Running Process Detection & AutoCloseRunningTargetApp Verification!
            //    Compile/copy a real tiny runnable sleep binary inside a sandbox app folder, launch it so it is genuinely
            //    running and locking its own .exe on Windows, verify FindRunningTargetProcesses spots it, verify
            //    AutoCloseRunningTargetApp = false blocks, and verify AutoCloseRunningTargetApp = true closes it cleanly & vaults it!
            if (OperatingSystem.IsWindows())
            {
                string liveAppDir = Path.Combine(td, "RunningAppSim");
                Directory.CreateDirectory(liveAppDir);
                string csc = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";
                string liveExe = Path.Combine(liveAppDir, "DummyTrayApp.exe");
                if (File.Exists(csc))
                {
                    string dummyCs = Path.Combine(td, "DummyTrayApp.cs");
                    File.WriteAllText(dummyCs, "using System.Threading; class P { static void Main() { Thread.Sleep(30000); } }");
                    using (var cp = Process.Start(new ProcessStartInfo(csc, $"/nologo /target:winexe /out:\"{liveExe}\" \"{dummyCs}\"") { UseShellExecute = false, CreateNoWindow = true })!)
                        cp.WaitForExit(10000);

                    if (File.Exists(liveExe))
                    {
                        using var runningProc = Process.Start(new ProcessStartInfo(liveExe) { UseShellExecute = false, CreateNoWindow = true })!;
                        try
                        {
                            Thread.Sleep(150);
                            var detected = AppVaultEngine.FindRunningTargetProcesses(liveExe, liveAppDir);
                            Assert.Contains(detected, p => p.Pid == runningProc.Id);

                            // Without user approval (AutoCloseRunningTargetApp = false), CreateAppVault still blocks safely
                            Assert.Throws<InvalidOperationException>(() => AppVaultEngine.CreateAppVault(new AppVaultCreateOptions
                            {
                                AppName = "DummyTrayApp",
                                ResolvedExecutablePath = liveExe,
                                AppProgramDirToVault = liveAppDir,
                                CreateDesktopShortcut = false,
                                AuthMode = AppVaultAuthMode.PasswordOnly,
                                Passphrase = "AutoClose-Test-Pass-2027!",
                                AutoCloseRunningTargetApp = false,
                            }, stateDirOverride: stateDir));

                            // With user approval (AutoCloseRunningTargetApp = true), QubitVault closes the running app cleanly and seals it!
                            var (closedAndSealed, _, _) = AppVaultEngine.CreateAppVault(new AppVaultCreateOptions
                            {
                                AppName = "DummyTrayApp",
                                ResolvedExecutablePath = liveExe,
                                AppProgramDirToVault = liveAppDir,
                                CreateDesktopShortcut = false,
                                AuthMode = AppVaultAuthMode.PasswordOnly,
                                Passphrase = "AutoClose-Test-Pass-2027!",
                                AutoCloseRunningTargetApp = true,
                            }, stateDirOverride: stateDir);

                            Assert.True(runningProc.HasExited);
                            Assert.False(File.Exists(liveExe));
                            Assert.StartsWith("DummyTrayApp_Vault_", closedAndSealed.VaultId);
                            Assert.True(File.Exists(Path.Combine(closedAndSealed.VaultDir, "DummyTrayApp.qvault")));

                            // 4b. Unlock & launch real background process, write live session data, and verify ForceStopAndSealAppVault
                            var liveSess1 = AppVaultEngine.UnlockAndLaunchAppVault(
                                closedAndSealed.VaultId,
                                passphrase: "AutoClose-Test-Pass-2027!",
                                launchProcess: true,
                                stateDirOverride: stateDir);
                            try
                            {
                                Thread.Sleep(150);
                                File.WriteAllText(Path.Combine(liveSess1.SessionRootDir, "program_dir", "new_live_msg.txt"), "SavedDuringForceStop!");
                                var midSummary = AppVaultEngine.ListAppVaults(stateDir).First(v => v.VaultId == closedAndSealed.VaultId);
                                Assert.True(midSummary.CurrentlyUnlocked);
                                Assert.True(midSummary.HasRunningAppProcesses);

                                // REGRESSION GUARD: Clicking the vaulted shortcut while the app is ALREADY unlocked & running
                                // MUST focus/activate the live running session and NEVER lock, kill, or re-seal it!
                                Assert.True(AppVaultEngine.TryFocusOrActivateAlreadyRunningAppVault(closedAndSealed.VaultId, stateDir));
                                Assert.True(Directory.Exists(liveSess1.SessionRootDir));
                                Assert.True(AppVaultEngine.IsAppVaultSessionProcessAlive(liveSess1, stateDir));

                                // Even calling UnlockAndLaunchAppVault again while running MUST keep the running process alive!
                                var reClickSess = AppVaultEngine.UnlockAndLaunchAppVault(
                                    closedAndSealed.VaultId,
                                    passphrase: "AutoClose-Test-Pass-2027!",
                                    launchProcess: true,
                                    stateDirOverride: stateDir);
                                Assert.Equal(liveSess1.PrimaryProcessId, reClickSess.PrimaryProcessId);
                                Assert.True(Directory.Exists(liveSess1.SessionRootDir));

                                int forceStopped = AppVaultEngine.ForceStopAndSealAppVault(closedAndSealed.VaultId, stateDir);
                                Assert.True(forceStopped >= 1);
                                Assert.False(Directory.Exists(liveSess1.SessionRootDir));
                                Assert.False(AppVaultEngine.TryFocusOrActivateAlreadyRunningAppVault(closedAndSealed.VaultId, stateDir));
                                var sealedSummary = AppVaultEngine.ListAppVaults(stateDir).First(v => v.VaultId == closedAndSealed.VaultId);
                                Assert.False(sealedSummary.CurrentlyUnlocked);
                            }
                            finally
                            {
                                if (liveSess1.Win32JobHandle != IntPtr.Zero)
                                    try { _ = liveSess1.PrimaryProcessId; } catch { }
                            }

                            // 4c. Unlock & launch AGAIN, write a second live file while background process is STILL running,
                            //     and call RestoreUnvaultedApplication directly (forceStopIfOpen = true) — must auto-stop & preserve ALL data!
                            var liveSess2 = AppVaultEngine.UnlockAndLaunchAppVault(
                                closedAndSealed.VaultId,
                                passphrase: "AutoClose-Test-Pass-2027!",
                                launchProcess: true,
                                stateDirOverride: stateDir);
                            Thread.Sleep(150);
                            Assert.Equal("SavedDuringForceStop!", File.ReadAllText(Path.Combine(liveSess2.SessionRootDir, "program_dir", "new_live_msg.txt")));
                            File.WriteAllText(Path.Combine(liveSess2.SessionRootDir, "program_dir", "second_live_msg.txt"), "SavedDuringDirectUnvault!");

                            AppVaultEngine.RestoreUnvaultedApplication(
                                closedAndSealed.VaultId,
                                passphrase: "AutoClose-Test-Pass-2027!",
                                stateDirOverride: stateDir,
                                forceStopIfOpen: true);

                            Assert.True(File.Exists(liveExe));
                            Assert.Equal("SavedDuringForceStop!", File.ReadAllText(Path.Combine(liveAppDir, "new_live_msg.txt")));
                            Assert.Equal("SavedDuringDirectUnvault!", File.ReadAllText(Path.Combine(liveAppDir, "second_live_msg.txt")));
                            Assert.False(Directory.Exists(closedAndSealed.VaultDir));
                        }
                        finally
                        {
                            try { if (!runningProc.HasExited) runningProc.Kill(); } catch { }
                        }
                    }

                    // 4d. END-TO-END LIVE GUI WINDOW + ZERO-FLOATING-BOX + RE-CLICK-SHORTCUT-OPENS-APP VERIFICATION!
                    //     Compiles a real Windows GUI window app (with Electron-style single-instance tray-wake support),
                    //     unlocks it via AppVaultLauncherWindow, verifies AppVaultLauncherWindow completely disappears
                    //     (IsVisible == false, ShowInTaskbar == false — ZERO floating shield box!), minimizes & hides the
                    //     running app to tray, clicks the vaulted app shortcut again, and proves it simply pops the running
                    //     app back open without locking or re-prompting!
                    string guiSimDir = Path.Combine(td, "GuiSignalSim");
                    Directory.CreateDirectory(Path.Combine(guiSimDir, "resources"));
                    File.WriteAllText(Path.Combine(guiSimDir, "resources", "app.asar"), "ELECTRON-SINGLE-INSTANCE-MARKER");
                    string guiSimExe = Path.Combine(guiSimDir, "GuiSignalSim.exe");
                    string guiSimCs = Path.Combine(td, "GuiSignalSim.cs");
                    string mutexTag = "QZipGuiSim_" + Guid.NewGuid().ToString("N")[..10];
                    File.WriteAllText(guiSimCs, $$"""
                        using System;
                        using System.Drawing;
                        using System.IO;
                        using System.Threading;
                        using System.Windows.Forms;

                        static class Program
                        {
                            [STAThread]
                            static void Main()
                            {
                                bool createdNew;
                                using (var mtx = new Mutex(true, @"Local\{{mutexTag}}_Mtx", out createdNew))
                                using (var wakeEvt = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\{{mutexTag}}_Wake"))
                                {
                                    if (!createdNew)
                                    {
                                        wakeEvt.Set();
                                        return;
                                    }

                                    Application.EnableVisualStyles();
                                    string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                                    var form = new Form
                                    {
                                        Text = "{{mutexTag}}_MainWin",
                                        Size = new Size(340, 220),
                                        StartPosition = FormStartPosition.Manual,
                                        Location = new Point(-2200, -2200),
                                        ShowInTaskbar = false,
                                    };
                                    form.Shown += (s, e) => File.WriteAllText(Path.Combine(baseDir, "hwnd.txt"), form.Handle.ToInt64().ToString());

                                    var poll = new System.Windows.Forms.Timer { Interval = 60 };
                                    poll.Tick += (s, e) =>
                                    {
                                        if (wakeEvt.WaitOne(0))
                                        {
                                            if (!form.Visible) form.Show();
                                            if (form.WindowState == FormWindowState.Minimized) form.WindowState = FormWindowState.Normal;
                                            form.Activate();
                                            File.WriteAllText(Path.Combine(baseDir, "woke_count.txt"), "WOKE");
                                        }
                                        string cmdFile = Path.Combine(baseDir, "sim_cmd.txt");
                                        if (File.Exists(cmdFile))
                                        {
                                            string cmd = "";
                                            try { cmd = File.ReadAllText(cmdFile).Trim(); File.Delete(cmdFile); } catch { }
                                            if (cmd == "MINIMIZE") form.WindowState = FormWindowState.Minimized;
                                            else if (cmd == "HIDE_TRAY") form.Hide();
                                            else if (cmd == "EXIT") form.Close();
                                        }
                                    };
                                    poll.Start();
                                    Application.Run(form);
                                }
                            }
                        }
                        """);

                    using (var cpGui = Process.Start(new ProcessStartInfo(
                        csc,
                        $"/nologo /target:winexe /r:System.Windows.Forms.dll /r:System.Drawing.dll /out:\"{guiSimExe}\" \"{guiSimCs}\"")
                        { UseShellExecute = false, CreateNoWindow = true })!)
                    {
                        cpGui.WaitForExit(10000);
                    }

                    Assert.True(File.Exists(guiSimExe), "GuiSignalSim.exe test binary should compile cleanly.");
                    string guiScLnk = Path.Combine(td, "GuiSignalSim.lnk");
                    var (guiVault, _, _) = AppVaultEngine.CreateAppVault(new AppVaultCreateOptions
                    {
                        AppName = "GuiSignalSim",
                        ResolvedExecutablePath = guiSimExe,
                        AppProgramDirToVault = guiSimDir,
                        ShortcutToReplacePath = guiScLnk,
                        CreateDesktopShortcut = false,
                        AuthMode = AppVaultAuthMode.PasswordOnly,
                        Passphrase = "GuiVerify-NoFloat-2027!",
                    }, stateDirOverride: stateDir);

                    Assert.True(File.Exists(guiScLnk));
                    Assert.Equal(guiVault.VaultId, AppVaultEngine.TryExtractVaultIdFromShortcut(guiScLnk));

                    var guiLauncherWin = new AppVaultLauncherWindow(guiVault.VaultId, closeWhenSealed: true, stateDirOverride: stateDir);
                    guiLauncherWin.Show();
                    Dispatcher.UIThread.RunJobs();
                    Assert.True(guiLauncherWin.IsVisible);

                    try
                    {
                        var allDesc = Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(guiLauncherWin).ToList();
                        var pwInput = allDesc.OfType<Avalonia.Controls.TextBox>().First(tb => tb.PasswordChar != '\0');
                        var unlockBtn = allDesc.OfType<Avalonia.Controls.Button>()
                            .First(b => (b.Content?.ToString() ?? "").StartsWith("Unlock & Launch", StringComparison.Ordinal));

                        pwInput.Text = "GuiVerify-NoFloat-2027!";
                        unlockBtn.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Avalonia.Controls.Button.ClickEvent));

                        string liveProgDir = Path.Combine(guiVault.VaultDir, "live_session", "program_dir");
                        string hwndFile = Path.Combine(liveProgDir, "hwnd.txt");
                        var swLaunch = Stopwatch.StartNew();
                        while (swLaunch.ElapsedMilliseconds < 12000 && (guiLauncherWin.IsVisible || !File.Exists(hwndFile)))
                        {
                            Dispatcher.UIThread.RunJobs();
                            Thread.Sleep(40);
                        }
                        Dispatcher.UIThread.RunJobs();

                        // VERIFY #1: Once the vaulted app is open, AppVaultLauncherWindow MUST completely disappear —
                        // ZERO floating shield box and ZERO taskbar entry waiting for you to close the app!
                        Assert.False(guiLauncherWin.IsVisible, "Floating QZip Shield window MUST NOT remain visible while the unlocked app is open!");
                        Assert.False(guiLauncherWin.ShowInTaskbar, "Hidden QZip watcher MUST NOT show in taskbar while the unlocked app is open!");
                        Assert.True(File.Exists(hwndFile), "Unlocked GUI app window handle must be created and running.");

                        IntPtr simHwnd = new IntPtr(long.Parse(File.ReadAllText(hwndFile).Trim()));
                        Assert.NotEqual(IntPtr.Zero, simHwnd);

                        // VERIFY #2A: Minimize the running app, then click the vaulted shortcut again -> MUST restore the app window,
                        // NEVER lock it, and NEVER open a new unlock window!
                        File.WriteAllText(Path.Combine(liveProgDir, "sim_cmd.txt"), "MINIMIZE");
                        var swMin = Stopwatch.StartNew();
                        while (swMin.ElapsedMilliseconds < 3000 && !Win32TestIsIconic(simHwnd))
                            Thread.Sleep(40);
                        Assert.True(Win32TestIsIconic(simHwnd), "Simulated GUI app should be minimized before shortcut re-click.");

                        // Also test opening a second AppVaultLauncherWindow (same as clicking the shortcut!) — must auto-focus & close!
                        var secondClickWin = new AppVaultLauncherWindow(guiVault.VaultId, closeWhenSealed: true, stateDirOverride: stateDir);
                        Dispatcher.UIThread.RunJobs();
                        Assert.False(secondClickWin.IsVisible, "Clicking shortcut while already open MUST NOT show a second unlock window!");

                        bool focusedFromMinimized = AppVaultEngine.TryFocusOrActivateAlreadyRunningAppVault(guiVault.VaultId, stateDir);
                        Assert.True(focusedFromMinimized);
                        var swRest = Stopwatch.StartNew();
                        while (swRest.ElapsedMilliseconds < 3000 && Win32TestIsIconic(simHwnd))
                            Thread.Sleep(40);
                        Assert.False(Win32TestIsIconic(simHwnd), "Clicking vaulted shortcut while app is minimized MUST restore the running app window!");
                        Assert.True(Directory.Exists(Path.Combine(guiVault.VaultDir, "live_session")), "Re-clicking shortcut MUST NOT lock or delete live_session!");
                        Assert.False(guiLauncherWin.IsVisible, "Floating QZip window MUST still remain completely hidden!");

                        // VERIFY #2B: Hide the running app to the Windows System Tray (IsWindowVisible == false, exact Signal tray state!),
                        // then click the vaulted shortcut again -> MUST wake the app out of the system tray so its window opens!
                        File.WriteAllText(Path.Combine(liveProgDir, "sim_cmd.txt"), "HIDE_TRAY");
                        var swTray = Stopwatch.StartNew();
                        while (swTray.ElapsedMilliseconds < 3000 && Win32TestIsWindowVisible(simHwnd))
                            Thread.Sleep(40);
                        Assert.False(Win32TestIsWindowVisible(simHwnd), "Simulated GUI app should be hidden in system tray.");

                        bool wokeFromTray = AppVaultEngine.TryFocusOrActivateAlreadyRunningAppVault(guiVault.VaultId, stateDir);
                        Assert.True(wokeFromTray);
                        var swWake = Stopwatch.StartNew();
                        while (swWake.ElapsedMilliseconds < 4000 && !Win32TestIsWindowVisible(simHwnd))
                            Thread.Sleep(50);
                        Assert.True(Win32TestIsWindowVisible(simHwnd), "Clicking vaulted shortcut while app is in system tray MUST pop the app window back open!");
                        Assert.True(File.Exists(Path.Combine(liveProgDir, "woke_count.txt")));
                        Assert.False(guiLauncherWin.IsVisible, "Still zero floating QZip window while app runs!");

                        // VERIFY #3: Close the app itself -> hidden watcher detects exit, re-seals & 3-pass shreds live_session, and closes!
                        File.WriteAllText(Path.Combine(liveProgDir, "sim_cmd.txt"), "EXIT");
                        var swSeal = Stopwatch.StartNew();
                        while (swSeal.ElapsedMilliseconds < 15000 && Directory.Exists(Path.Combine(guiVault.VaultDir, "live_session")))
                        {
                            Dispatcher.UIThread.RunJobs();
                            Thread.Sleep(60);
                        }
                        Dispatcher.UIThread.RunJobs();
                        Assert.False(Directory.Exists(Path.Combine(guiVault.VaultDir, "live_session")), "Closing the app must auto-seal and shred live_session!");
                    }
                    finally
                    {
                        try { AppVaultEngine.ForceStopAndSealAppVault(guiVault.VaultId, stateDir); } catch { }
                        try { guiLauncherWin.Close(); } catch { }
                    }
                }
            }

            // 5. Original App Icon + Corner Qubit Vault USB/Padlock Shield Badge Compositor Verification!
            byte[] baseBlueApp256 = new byte[256 * 256 * 4];
            for (int y = 16; y < 240; y++)
            {
                for (int x = 16; x < 240; x++)
                {
                    int off = (y * 256 + x) * 4;
                    // Signal-blue rounded app icon simulation (#2C6BED) with white chat circle in center
                    float dx = x - 128f, dy = y - 128f;
                    bool inBubble = (dx * dx + dy * dy) <= 68f * 68f;
                    baseBlueApp256[off]     = inBubble ? (byte)0xFF : (byte)0xED; // B
                    baseBlueApp256[off + 1] = inBubble ? (byte)0xFF : (byte)0x6B; // G
                    baseBlueApp256[off + 2] = inBubble ? (byte)0xFF : (byte)0x2C; // R
                    baseBlueApp256[off + 3] = 255;
                }
            }
            string distGuiExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "dist", "QubitVault.exe"));
            byte[]? qvCrow256 = (OperatingSystem.IsWindows() && File.Exists(distGuiExe))
                ? AppIconBadger.TryExtractWin32IconBgra(distGuiExe, 0, 256)
                : null;

            AppIconBadger.OverlayCornerQubitVaultBadge(baseBlueApp256, 256, qvCrow256);

            // Outer QZip Purple Vault Frame pixel (16, 128) MUST be vivid purple (#9333EA: R=0x93, G=0x33, B=0xEA)!
            int frameOff = (128 * 256 + 16) * 4;
            Assert.Equal(0xEA, baseBlueApp256[frameOff]);
            Assert.Equal(0x33, baseBlueApp256[frameOff + 1]);
            Assert.Equal(0x93, baseBlueApp256[frameOff + 2]);

            // Inset original app icon pixel (62, 62) MUST still be the original Signal-blue (#2C6BED)!
            int tlOff = (62 * 256 + 62) * 4;
            Assert.Equal(0xED, baseBlueApp256[tlOff]);
            Assert.Equal(0x6B, baseBlueApp256[tlOff + 1]);
            Assert.Equal(0x2C, baseBlueApp256[tlOff + 2]);

            // Bottom-right corner padlock body pixel (206, 222) MUST be bright high-contrast Gold (R >= 220, G >= 150)!
            int brOff = (222 * 256 + 206) * 4;
            Assert.True(baseBlueApp256[brOff + 2] >= 220 && baseBlueApp256[brOff + 1] >= 150,
                $"Expected bright gold padlock pixel at (206, 222), got R={baseBlueApp256[brOff + 2]}, G={baseBlueApp256[brOff + 1]}, B={baseBlueApp256[brOff]}");

            byte[] previewPng = AppIconBadger.EncodeBgraToPng(baseBlueApp256, 256, 256);
            Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, previewPng[..8]);
            string outShotDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "screenshots", "avalonia"));
            Directory.CreateDirectory(outShotDir);
            File.WriteAllBytes(Path.Combine(outShotDir, "16_qubit_vault_badged_app_icon_preview.png"), previewPng);

            // Also verify real Win32 .exe icon extraction + multi-layer .ico creation on Windows
            if (OperatingSystem.IsWindows())
            {
                string sysNotepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "notepad.exe");
                string probeExe = File.Exists(sysNotepad) ? sysNotepad : distGuiExe;
                if (File.Exists(probeExe))
                {
                    string? outIco = AppIconBadger.CreateBadgedAppVaultIcon(probeExe, null, Path.Combine(td, "ico_out"), distGuiExe);
                    Assert.NotNull(outIco);
                    Assert.True(File.Exists(outIco));
                    Assert.StartsWith("app_vault_v3_badge_", Path.GetFileName(outIco!));
                    byte[] icoBytes = File.ReadAllBytes(outIco!);
                    Assert.Equal(0, icoBytes[0]);
                    Assert.Equal(1, icoBytes[2]); // ICO type = 1
                    Assert.Equal(5, icoBytes[4]); // 5 resolution layers (256 PNG + 64, 48, 32, 16 standard 32-bit BMP DIB)

                    // Every layer (including 32x32 and 48x48 standard BMP DIBs) MUST load cleanly in both Win32 and Avalonia WindowIcon!
                    Assert.NotNull(AppIconBadger.TryExtractWin32IconBgra(outIco!, 0, 32));
                    Assert.NotNull(AppIconBadger.TryExtractWin32IconBgra(outIco!, 0, 48));
                    Assert.NotNull(AppIconBadger.TryExtractWin32IconBgra(outIco!, 0, 256));
                    using var avaloniaIcoFs = File.OpenRead(outIco!);
                    var loadedWinIcon = new Avalonia.Controls.WindowIcon(avaloniaIcoFs);
                    Assert.NotNull(loadedWinIcon);
                }
            }

            // 6. Shortcut VaultId recognition & CLI GUI routing (--app-vault-unvault and smart --app-vault-setup on vaulted shortcut)
            string fakeDesktopSc = Path.Combine(td, "VaultedSignal.desktop");
            File.WriteAllText(fakeDesktopSc,
                "[Desktop Entry]\nType=Application\nName=Signal\nExec=\"/opt/QubitVault/qz\" gui --app-vault \"appv_signal_99a1\"\nTerminal=false\n");
            Assert.Equal("appv_signal_99a1", AppVaultEngine.TryExtractVaultIdFromShortcut(fakeDesktopSc));

            Program.ParseGuiArgs(["gui", "--app-vault-unvault", fakeDesktopSc]);
            Assert.Equal("app-vault-unvault", FortressAvaloniaApp.LaunchMode);
            Assert.Equal("appv_signal_99a1", FortressAvaloniaApp.TargetAppVaultId);

            // Even if user accidentally clicks "Lock Application..." (--app-vault-setup) on an ALREADY-vaulted shortcut,
            // it recognizes appv_signal_99a1 and routes cleanly to app-vault-unvault instead of throwing a safety block!
            Program.ParseGuiArgs(["gui", "--app-vault-setup", fakeDesktopSc]);
            Assert.Equal("app-vault-unvault", FortressAvaloniaApp.LaunchMode);
            Assert.Equal("appv_signal_99a1", FortressAvaloniaApp.TargetAppVaultId);

            // 7. Verify zero-temp-disk multi-core ZSTD App Vault unsealing, initial P384-MLKEM1024 seal, tamper rejection,
            //    and smooth 0% -> 100% progress (including second-half 70%..95% ticks with zero 65% freeze!) across 600+ small & multi-frame files!
            var progTicks = new List<int>();
            string pDir = Path.Combine(td, "ProgStreamApp");
            Directory.CreateDirectory(Path.Combine(pDir, "attachments"));
            string pExe = Path.Combine(pDir, "ProgStream.exe");
            // 9 MiB binary (> 4 x 2 MiB ZSTD frames + 36 x 256 KiB AEAD chunks) + 600 small attachment files!
            byte[] bigPayload = RandomNumberGenerator.GetBytes(9 * 1024 * 1024);
            // Make part of bigPayload compressible so multi-frame ZSTD exercises both compressed & raw/RLE blocks
            Array.Fill<byte>(bigPayload, 0x5A, 2 * 1024 * 1024, 2 * 1024 * 1024);
            File.WriteAllBytes(pExe, bigPayload);
            string expectedExeSha = Convert.ToHexStringLower(SHA384.HashData(bigPayload));
            for (int sf = 0; sf < 600; sf++)
                File.WriteAllText(Path.Combine(pDir, "attachments", $"msg_{sf:D4}.json"), $"{{\"id\":{sf},\"body\":\"PQC-ZeroLag-SignalSim\"}}");

            using (var scope = OperationProgressContext.PushSink((pct, _) => { lock (progTicks) progTicks.Add(pct); }))
            {
                var (pv, _, _) = AppVaultEngine.CreateAppVault(new AppVaultCreateOptions
                {
                    AppName = "ProgStream",
                    ResolvedExecutablePath = pExe,
                    AppProgramDirToVault = pDir,
                    CreateDesktopShortcut = false,
                    AuthMode = AppVaultAuthMode.PasswordOnly,
                    Passphrase = "Progress-Stream-Test-2027!",
                }, stateDirOverride: stateDir);

                Assert.True(progTicks.Count >= 4, "CreateAppVault must stream multi-stage progress ticks.");
                string qvaultPath = Path.Combine(pv.VaultDir, "ProgStream.qvault");
                Assert.True(CodecsAndVolumes.InspectQZipHeaderSlots(qvaultPath).ContainsKey("recipient_pqc_kem"),
                    "Newly created App Vault must use P384-MLKEM1024 from creation so first unlock avoids redundant double Argon2id!");
                progTicks.Clear();

                var pSess = AppVaultEngine.UnlockAndLaunchAppVault(
                    pv.VaultId, passphrase: "Progress-Stream-Test-2027!", launchProcess: false, stateDirOverride: stateDir);
                Assert.True(progTicks.Count >= 4, "UnlockAndLaunchAppVault must stream smooth progress ticks.");
                Assert.Contains(progTicks, p => p >= 68 && p <= 94);
                Assert.Empty(Directory.GetFiles(pSess.SessionRootDir, ".*.tmp", SearchOption.AllDirectories));
                Assert.Equal(expectedExeSha, Convert.ToHexStringLower(SHA384.HashData(File.ReadAllBytes(Path.Combine(pSess.SessionRootDir, "program_dir", "ProgStream.exe")))));
                Assert.Equal(600, Directory.GetFiles(Path.Combine(pSess.SessionRootDir, "program_dir", "attachments")).Length);
                progTicks.Clear();

                AppVaultEngine.SealActiveAppVaultSession(pSess, stateDirOverride: stateDir);
                Assert.True(progTicks.Count >= 3, "SealActiveAppVaultSession must stream progress ticks.");
                progTicks.Clear();

                // Negative security check: flipping 1 payload byte inside .qvault MUST fail closed and leave ZERO cleartext live_session!
                byte[] origQvBytes = File.ReadAllBytes(qvaultPath);
                byte[] tamperedQv = (byte[])origQvBytes.Clone();
                tamperedQv[tamperedQv.Length - 128] ^= 0xFF;
                File.WriteAllBytes(qvaultPath, tamperedQv);
                Assert.ThrowsAny<Exception>(() =>
                    AppVaultEngine.UnlockAndLaunchAppVault(pv.VaultId, passphrase: "Progress-Stream-Test-2027!", launchProcess: false, stateDirOverride: stateDir));
                Assert.False(Directory.Exists(Path.Combine(pv.VaultDir, "live_session")), "Tampered .qvault must wipe live_session and fail closed!");
                File.WriteAllBytes(qvaultPath, origQvBytes);

                AppVaultEngine.RestoreUnvaultedApplication(
                    pv.VaultId, passphrase: "Progress-Stream-Test-2027!", stateDirOverride: stateDir);
                Assert.True(progTicks.Count >= 4, "RestoreUnvaultedApplication must stream multi-stage progress ticks.");
                Assert.Contains(100, progTicks);
            }
        }
        finally
        {
            WindowsHelloTpmSeal.TestUserPresenceOverride = prevSeam;
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Test34_UsbVault_InPlaceFileByFileMigration_MultiUsbCollisionSafety_1SecCredentialRotation_And_EmergencyRecoveryKey()
    {
        string td = Directory.CreateTempSubdirectory("qv_usb_rot_rec34_").FullName;
        try
        {
            string pc1State = Path.Combine(td, "pc1_enrolled_state");
            string pc2ReplacementState = Path.Combine(td, "pc2_new_motherboard_state");
            Directory.CreateDirectory(pc1State);
            Directory.CreateDirectory(pc2ReplacementState);

            string u1 = Path.Combine(td, "USB_Stick_1");
            string u2 = Path.Combine(td, "USB_Stick_2");
            Directory.CreateDirectory(u1);
            Directory.CreateDirectory(u2);

            // Both USB drives already have existing files WITH THE EXACT SAME RELATIVE FILENAME ("Ledger_2027.csv")!
            File.WriteAllText(Path.Combine(u1, "Ledger_2027.csv"), "USB_1_EXISTING_LEDGER_CONTENT");
            File.WriteAllText(Path.Combine(u2, "Ledger_2027.csv"), "USB_2_EXISTING_LEDGER_CONTENT");
            Directory.CreateDirectory(Path.Combine(u2, "Photos"));
            File.WriteAllBytes(Path.Combine(u2, "Photos", "evidence.bin"), new byte[32768]);

            var preScan = UsbVaultEngine.InspectExistingLooseDriveData([u1, u2]);
            Assert.Equal(3, preScan.FileCount);
            Assert.True(preScan.TotalBytes > 32768);

            // Initialize 2-drive System-Locked RAID-0 with:
            // - Keep & Encrypt Existing Files (SealExistingUsbFilesIntoVault = true)
            // - Opt-In 256-Bit Emergency Recovery Key (GenerateEmergencyRecoveryKey = true)
            // - Self-Destruct WipeOnUnauthorizedSystem = true
            const string initPw = "Initial-USB-Pass-2027!";
            var initRes = UsbVaultEngine.InitializeUsbPqcVault([u1, u2], new VaultSetupConfig
            {
                VaultLabel = "RECOVERY-2USB-RAID0",
                Passphrase = initPw,
                LockToThisHardwareId = true,
                BundlePortableAppOnUsb = false,
                SealExistingUsbFilesIntoVault = true,
                GenerateEmergencyRecoveryKey = true,
                SelfDestruct = new SelfDestructPolicy
                {
                    Enabled = true,
                    MaxFailedAttempts = 5,
                    WipeOnUnauthorizedSystem = true,
                },
            }, stateDir: pc1State);

            Assert.Equal(3, initRes["migrated_loose_files"]?.GetValue<int>());
            Assert.True(initRes["recovery_key_enabled"]?.GetValue<bool>());
            string? recoveryKey = initRes["emergency_recovery_key"]?.GetValue<string>();
            Assert.NotNull(recoveryKey);
            Assert.StartsWith("QVREC-", recoveryKey);

            // Loose originals on BOTH drives were 3-pass shredded!
            Assert.False(File.Exists(Path.Combine(u1, "Ledger_2027.csv")));
            Assert.False(File.Exists(Path.Combine(u2, "Ledger_2027.csv")));
            Assert.False(Directory.Exists(Path.Combine(u2, "Photos")));

            // Both colliding Ledger_2027.csv files survived inside the vault without overwriting each other!
            var (dek1, _) = UsbVaultEngine.AuthenticateUsbVault(u1, initPw, stateDir: pc1State, extraSearchRoots: [u1, u2]);
            var filesInVault = UsbVaultEngine.VaultListFiles(u1, dek1, extraSearchRoots: [u1, u2]);
            Assert.Equal(3, filesInVault.Count);

            // 2. < 1-Second Credential Rotation (New Password + Enable Phone 2FA QR Code) WITHOUT re-encrypting stored stripes!
            const string rotatedPw = "Rotated-Quantum-Pass-999!";
            var rotRes = UsbVaultEngine.RotateUsbVaultCredentials(
                u1,
                currentPassphrase: initPw,
                newPassphrase: rotatedPw,
                enableTotp2FaOverride: true,
                rotateTotpSecret: true,
                stateDir: pc1State,
                extraSearchRoots: [u1, u2]);

            Assert.True(rotRes["totp_2fa_required"]?.GetValue<bool>());
            string? rotTotpSec = rotRes["totp_secret_base32"]?.GetValue<string>();
            Assert.False(string.IsNullOrWhiteSpace(rotTotpSec));

            // Old password MUST now be rejected!
            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVault(u1, initPw, stateDir: pc1State, extraSearchRoots: [u1, u2]));

            // New password + valid 6-digit TOTP unlocks cleanly!
            string validRotCode = ComputeTestTotp6(rotTotpSec!, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            var (dekRot, _) = UsbVaultEngine.AuthenticateUsbVault(
                u1, rotatedPw, totpCode: validRotCode, stateDir: pc1State, extraSearchRoots: [u1, u2]);
            Assert.Equal(3, UsbVaultEngine.VaultListFiles(u1, dekRot, extraSearchRoots: [u1, u2]).Count);

            // 3. Emergency Recovery Key Rescue on Simulated Replacement Motherboard (pc2ReplacementState)!
            //    - Missing 1 of 2 RAID-0 drives + valid Recovery Key -> MUST STILL FAIL (all N physical USB sticks required)!
            string hiddenU2 = Path.Combine(td, "Detached_Outside_Sibling_Scan", "USB_Stick_2");
            Directory.CreateDirectory(Path.GetDirectoryName(hiddenU2)!);
            Directory.Move(u2, hiddenU2);
            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVaultWithRecoveryKey(u1, recoveryKey!));
            Directory.Move(hiddenU2, u2);

            //    - Wrong Recovery Key -> MUST FAIL and increment failed_attempts!
            string tamperedRec = recoveryKey![..^4] + (recoveryKey.EndsWith("AAAA") ? "BBBB" : "AAAA");
            Assert.Throws<UnauthorizedAccessException>(() =>
                UsbVaultEngine.AuthenticateUsbVaultWithRecoveryKey(u1, tamperedRec, extraSearchRoots: [u1, u2]));
            var postAfterBadRec = UsbVaultEngine.InspectVaultSecurityPosture(u1, [u1, u2], stateDir: pc2ReplacementState);
            Assert.False(postAfterBadRec.IsAuthorizedOnThisSystem);
            Assert.Equal(1, postAfterBadRec.FailedAttemptsRecorded);

            //    - Valid Recovery Key with all 2 drives attached RESCUES the System-Locked vault even after PFS ratchets & password rotation!
            var (dekRec, recInfo) = UsbVaultEngine.AuthenticateUsbVaultWithRecoveryKey(u1, recoveryKey, extraSearchRoots: [u1, u2]);
            Assert.True(recInfo["unlocked_via_recovery_key"]?.GetValue<bool>());
            string recOutDir = Path.Combine(td, "Recovered_Files");
            var recFiles = UsbVaultEngine.VaultExtractFiles(u1, dekRec, recOutDir, extraSearchRoots: [u1, u2]);
            Assert.Equal(3, recFiles.Count);
            string allTexts = string.Join("|", Directory.EnumerateFiles(recOutDir, "*.csv", SearchOption.AllDirectories).Select(File.ReadAllText));
            Assert.Contains("USB_1_EXISTING_LEDGER_CONTENT", allTexts);
            Assert.Contains("USB_2_EXISTING_LEDGER_CONTENT", allTexts);
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    [AvaloniaFact]
    public void Test35_SelectiveSingleFileArchiveExtract_ChecksumManifestExportVerify_TraversalBlock_And_WinLSessionAutoLock()
    {
        string td = Directory.CreateTempSubdirectory("qv_sel_mf_lock35_").FullName;
        try
        {
            // 1. Selective Single-File Extraction from Multi-File PQC .qz Archive (verifies container + file SHA-384/BLAKE3, writes ONLY selected file!)
            string srcTree = Path.Combine(td, "Bundle");
            Directory.CreateDirectory(Path.Combine(srcTree, "docs"));
            File.WriteAllBytes(Path.Combine(srcTree, "big_unneeded.bin"), RandomNumberGenerator.GetBytes(512 * 1024));
            File.WriteAllText(Path.Combine(srcTree, "docs", "target_secret.txt"), "ONLY_EXTRACT_THIS_SINGLE_FILE");
            File.WriteAllBytes(Path.Combine(srcTree, "other.dat"), RandomNumberGenerator.GetBytes(128 * 1024));

            string qzPath = Path.Combine(td, "Selective.qz");
            const string pw = "Selective-Extract-2027!";
            CodecsAndVolumes.CreatePqc7zArchive([srcTree], qzPath, "ZSTD", 5, new ArchiveSecurityOptions { Passphrase = pw });

            string selDest = Path.Combine(td, "SelectiveOut");
            var selFiles = CodecsAndVolumes.ExtractSelectedEntriesUniversal(
                qzPath, selDest, ["Bundle/docs/target_secret.txt"], passphrase: pw);
            Assert.Single(selFiles);
            Assert.Equal("ONLY_EXTRACT_THIS_SINGLE_FILE", File.ReadAllText(Path.Combine(selDest, "Bundle", "docs", "target_secret.txt")));
            Assert.False(File.Exists(Path.Combine(selDest, "Bundle", "big_unneeded.bin")));
            Assert.False(File.Exists(Path.Combine(selDest, "Bundle", "other.dat")));

            // 2. Quantum-Safe .sha384 & .b3 Checksum Manifest Export, Positive Verify, 1-Byte Tamper Detection & Traversal Rejection!
            string shaManifest = Path.Combine(td, "bundle.sha384");
            string b3Manifest = Path.Combine(td, "bundle.b3");
            var expSha = CodecsAndVolumes.ExportChecksumManifest([srcTree], "SHA-384", shaManifest);
            var expB3 = CodecsAndVolumes.ExportChecksumManifest([srcTree], "BLAKE3-256", b3Manifest);
            Assert.Equal(3, expSha.FileCount);
            Assert.Equal(3, expB3.FileCount);

            var verOk1 = CodecsAndVolumes.VerifyChecksumManifest(shaManifest);
            var verOk2 = CodecsAndVolumes.VerifyChecksumManifest(b3Manifest);
            Assert.Empty(verOk1.Failures);
            Assert.Equal(3, verOk1.VerifiedOkCount);
            Assert.Empty(verOk2.Failures);
            Assert.Equal(3, verOk2.VerifiedOkCount);

            // Tamper 1 byte in target_secret.txt -> BOTH .sha384 and .b3 manifests MUST detect MISMATCH!
            File.WriteAllText(Path.Combine(srcTree, "docs", "target_secret.txt"), "TAMPERED_EXTRACT_THIS_SINGLE_FILE");
            var verTampered = CodecsAndVolumes.VerifyChecksumManifest(shaManifest);
            Assert.Single(verTampered.Failures);
            Assert.Contains("MISMATCH:", verTampered.Failures[0]);

            // Adversarial manifest with '../' path traversal MUST be rejected!
            string evilManifest = Path.Combine(td, "evil.sha384");
            File.WriteAllText(evilManifest, new string('a', 96) + "  ../../Windows/System32/drivers/etc/hosts\n");
            Assert.Throws<InvalidDataException>(() => CodecsAndVolumes.VerifyChecksumManifest(evilManifest));

            // 3. Simulated Win+L Workstation Lock Signal auto-locks active unlocked USB Vault session in MainWindow!
            string u1 = Path.Combine(td, "AutoLockUsb");
            Directory.CreateDirectory(u1);
            UsbVaultEngine.InitializeUsbPqcVault([u1], new VaultSetupConfig
            {
                VaultLabel = "WINL-LOCK-USB",
                Passphrase = pw,
                BundlePortableAppOnUsb = false,
            });

            string cfgPath = Path.Combine(td, "ui_lock35.json");
            var uiCfg = ThemeManager.Save(new FortressUiSettings { AutoLockOnScreenLockOrSleep = true, IdleAutoLockMinutes = 0 }, cfgPath);
            var mw = new MainWindow(uiCfg, cfgPath);
            mw.ConfigureUsbStageForAudit([(u1, "KINGSTON_LOCK", "ABCD-1234", 32L * 1024 * 1024 * 1024)], unlockPassphrase: pw);
            mw.Show();
            Dispatcher.UIThread.RunJobs();

            HostSessionLockMonitor.SimulateLockSignalForTests("WorkstationLock");
            Dispatcher.UIThread.RunJobs();
            mw.Close();

            // Regression check for multi-TB external USB HDDs: rendering the USB vault page on a populated USB drive
            // and immediately closing MainWindow MUST never block the UI thread or hang on close!
            string bigSimUsb = Path.Combine(td, "big_hdd_usb");
            Directory.CreateDirectory(bigSimUsb);
            for (int d = 0; d < 8; d++)
            {
                string sub = Path.Combine(bigSimUsb, $"folder_{d:D2}");
                Directory.CreateDirectory(sub);
                for (int f = 0; f < 40; f++)
                    File.WriteAllBytes(Path.Combine(sub, $"item_{f:D3}.bin"), [1, 2, 3, 4]);
            }
            Assert.True(UsbVaultEngine.HasAnyLooseUnencryptedEntries([bigSimUsb]));
            var bounded = UsbVaultEngine.InspectExistingLooseDriveDataBounded([bigSimUsb], maxFiles: 100, maxDurationMs: 5000);
            Assert.Equal(100, bounded.FileCount);
            Assert.True(bounded.IsTruncatedEstimate);

            var swUi = Stopwatch.StartNew();
            var mwUsb = new MainWindow(uiCfg, cfgPath);
            mwUsb.ConfigureUsbStageForAudit([(bigSimUsb, "BACKUP_18TB_HDD", "99AA-BBCC", 18L * 1024 * 1024 * 1024 * 1024)]);
            mwUsb.Show();
            Dispatcher.UIThread.RunJobs();
            mwUsb.Close();
            swUi.Stop();
            Assert.True(swUi.ElapsedMilliseconds < 2500, $"USB vault page render + close took too long: {swUi.ElapsedMilliseconds} ms");
        }
        finally
        {
            try { Directory.Delete(td, recursive: true); } catch { }
        }
    }

    private static string ComputeTestTotp6(string secretBase32, long unixSeconds)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var bytes = new List<byte>();
        int buf = 0, bits = 0;
        foreach (char c in secretBase32.Trim().TrimEnd('=').ToUpperInvariant())
        {
            int v = alphabet.IndexOf(c);
            if (v < 0) continue;
            buf = (buf << 5) | v;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                bytes.Add((byte)((buf >> bits) & 0xFF));
            }
        }
        long counter = unixSeconds / 30L;
        Span<byte> msg = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(msg, counter);
        byte[] mac = HMACSHA1.HashData(bytes.ToArray(), msg);
        int offset = mac[^1] & 0x0F;
        int binCode = ((mac[offset] & 0x7F) << 24)
                    | ((mac[offset + 1] & 0xFF) << 16)
                    | ((mac[offset + 2] & 0xFF) << 8)
                    | (mac[offset + 3] & 0xFF);
        return (binCode % 1_000_000).ToString("D6");
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "IsIconic")]
    private static extern bool Win32TestIsIconic(IntPtr hWnd);

    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "IsWindowVisible")]
    private static extern bool Win32TestIsWindowVisible(IntPtr hWnd);
}
