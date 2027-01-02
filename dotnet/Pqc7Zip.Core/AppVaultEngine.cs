using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Pqc7Zip.Core;

public enum AppVaultAuthMode
{
    PasswordOnly,
    WindowsHelloTpm,
    TotpOnlyTpm,
    PasswordAndTotp,
    WindowsHelloAndTotp,
}

public sealed record AppVaultCandidateInspection(
    string AppName,
    string ResolvedExecutablePath,
    string ExecutableRelativeWithinAppDir,
    string AppProgramDir,
    string LaunchArguments,
    string? OriginalShortcutPath,
    string? DetectedAppDataRoamingDir,
    string? DetectedAppDataLocalDir,
    long EstimatedTotalBytes,
    int EstimatedFileCount,
    bool IsElectronOrChromiumApp);

public sealed record AppVaultSummary(
    string VaultId,
    string AppName,
    AppVaultAuthMode AuthMode,
    string VaultDir,
    string ShortcutLauncherPath,
    bool AutoSealOnScreenLockOrSleep,
    int IdleAutoLockMinutes,
    bool CurrentlyUnlocked,
    long EncryptedPayloadBytes,
    string CreatedAtUtc,
    string LastSealedAtUtc,
    bool HasRunningAppProcesses = false);

public sealed record AppVaultCreateOptions
{
    public string AppName { get; init; } = "";
    public string ResolvedExecutablePath { get; init; } = "";
    public string? AppProgramDirToVault { get; init; }
    public string? AppDataRoamingDirToVault { get; init; }
    public string? AppDataLocalDirToVault { get; init; }
    public string LaunchArguments { get; init; } = "";
    public string? ShortcutToReplacePath { get; init; }
    public bool CreateDesktopShortcut { get; init; } = true;
    public AppVaultAuthMode AuthMode { get; init; } = AppVaultAuthMode.PasswordOnly;
    public string Passphrase { get; init; } = "";
    public string? PreGeneratedTotpSecretBase32 { get; init; }
    public bool AutoSealOnScreenLockOrSleep { get; init; } = true;
    public int IdleAutoLockMinutes { get; init; } = 0; // Default 0 = OFF (no annoying 5-minute nag while working!)
    public int Argon2MemoryKiB { get; init; } = 65536;
    public bool AutoCloseRunningTargetApp { get; init; }
}

public sealed record AppVaultActiveSession(
    string VaultId,
    string AppName,
    string SessionRootDir,
    string LaunchedExePath,
    int PrimaryProcessId,
    IntPtr Win32JobHandle,
    IReadOnlyList<(string OriginalPath, string SessionSubfolder)> ActiveFolderLinks,
    bool AutoSealOnScreenLockOrSleep,
    int IdleAutoLockMinutes);

/// <summary>
/// Post-Quantum Application Mini-Vault Engine ("App Shield") for Desktop Messengers & Sensitive Apps (e.g., Signal,
/// Telegram, Obsidian, Thunderbird, Crypto Wallets).
/// - Seals an installed app's binary folder and/or its AppData\Roaming + AppData\Local profiles inside a PQC-encrypted
///   container (P-384 + ML-KEM-1024 + ML-DSA-87 + Cascade AES-256-GCM/ChaCha20) and 3-pass shreds cleartext originals.
/// - Supports Password, Windows Hello (TPM/SSO), 6-Digit Phone Authenticator 2FA Only (cryptographically bound to
///   Hardware TPM/DPAPI so offline 6-digit brute-force is impossible!), or Dual-Factor unlock.
/// - Launches the unlocked app with private per-process TEMP / TMP / APPDATA / LOCALAPPDATA environment variables
///   (affecting ZERO other apps on the PC!), optional --user-data-dir / folder junction redirection, and Win32 Job Object
///   child-process tracking, then atomically re-seals (.qvault.new -> .qvault) and 3-pass shreds the session directory on exit or screen lock.
/// </summary>
public static class AppVaultEngine
{
    public static string GetAppVaultsRootDir(string? stateDirOverride = null)
    {
        string root = Path.Combine(stateDirOverride ?? CrossPlatformAuth.DefaultUserStateDir, "AppVaults");
        Directory.CreateDirectory(root);
        return root;
    }

    public static IReadOnlyList<AppVaultSummary> ListAppVaults(string? stateDirOverride = null)
    {
        string root = GetAppVaultsRootDir(stateDirOverride);
        var list = new List<AppVaultSummary>();
        if (!Directory.Exists(root)) return list;

        foreach (string dir in Directory.EnumerateDirectories(root).OrderBy(d => d, StringComparer.OrdinalIgnoreCase))
        {
            string metaPath = Path.Combine(dir, "app_vault_meta.json");
            if (!File.Exists(metaPath)) continue;
            try
            {
                var meta = JsonNode.Parse(File.ReadAllText(metaPath))?.AsObject();
                if (meta is null) continue;
                string vid = meta["vault_id"]?.GetValue<string>() ?? Path.GetFileName(dir);
                string name = meta["app_name"]?.GetValue<string>() ?? vid;
                Enum.TryParse<AppVaultAuthMode>(meta["auth_mode"]?.GetValue<string>(), ignoreCase: true, out var mode);
                string qvPath = ResolvePayloadQvaultPath(dir, meta);
                long sz = File.Exists(qvPath) ? new FileInfo(qvPath).Length : 0L;
                bool unlocked = Directory.Exists(Path.Combine(dir, "live_session"));
                bool hasProcs = unlocked && FindRunningVaultProcesses(dir, meta).Count > 0;

                list.Add(new AppVaultSummary(
                    vid,
                    name,
                    mode,
                    dir,
                    meta["shortcut_path"]?.GetValue<string>() ?? "",
                    meta["auto_seal_on_lock"]?.GetValue<bool>() ?? true,
                    meta["idle_autolock_minutes"]?.GetValue<int>() ?? 0,
                    unlocked,
                    sz,
                    meta["created_at_utc"]?.GetValue<string>() ?? "",
                    meta["last_sealed_at_utc"]?.GetValue<string>() ?? "",
                    hasProcs));
            }
            catch { /* skip malformed */ }
        }
        return list;
    }

    /// <summary>
    /// Resolves a Windows .lnk shortcut, Linux .desktop launcher, or direct executable binary, validates it is not a
    /// critical OS system binary, and auto-discovers matching AppData\Roaming and AppData\Local profile folders.
    /// </summary>
    public static AppVaultCandidateInspection InspectCandidateApplication(string shortcutOrBinaryPath)
    {
        if (string.IsNullOrWhiteSpace(shortcutOrBinaryPath))
            throw new ArgumentException("Select an application shortcut (.lnk) or executable (.exe).");

        string fullInput = Path.GetFullPath(shortcutOrBinaryPath.Trim().Trim('"').Trim());
        if (!File.Exists(fullInput))
            throw new FileNotFoundException($"Application target not found: {fullInput}");

        string resolvedExe = fullInput;
        string launchArgs = "";
        string? origShortcut = null;

        if (OperatingSystem.IsWindows() && fullInput.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            origShortcut = fullInput;
            var (lnkTarget, lnkArgs) = ResolveWindowsLnkShortcut(fullInput);
            if (string.IsNullOrWhiteSpace(lnkTarget) || !File.Exists(lnkTarget))
                throw new InvalidOperationException($"Could not resolve a valid executable from shortcut: {fullInput}");
            resolvedExe = Path.GetFullPath(lnkTarget);
            launchArgs = lnkArgs;
        }
        else if (!OperatingSystem.IsWindows() && fullInput.EndsWith(".desktop", StringComparison.OrdinalIgnoreCase))
        {
            origShortcut = fullInput;
            foreach (string line in File.ReadLines(fullInput))
            {
                if (line.StartsWith("Exec=", StringComparison.Ordinal))
                {
                    string rawExec = line["Exec=".Length..].Trim();
                    string exeTok = rawExec.StartsWith('"')
                        ? rawExec[1..rawExec.IndexOf('"', 1)]
                        : rawExec.Split(' ', 2)[0];
                    if (File.Exists(exeTok)) resolvedExe = Path.GetFullPath(exeTok);
                    break;
                }
            }
        }

        ValidateSafeTargetExecutable(resolvedExe);

        string appDir = Path.GetDirectoryName(resolvedExe)
            ?? throw new ArgumentException("Cannot determine application directory.");
        string exeStem = Path.GetFileNameWithoutExtension(resolvedExe);
        string folderName = Path.GetFileName(appDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));

        // Clean friendly name (e.g. "Signal" from Signal.exe or signal-desktop)
        string appName = origShortcut is not null
            ? Path.GetFileNameWithoutExtension(origShortcut)
            : exeStem;

        bool isElectron = File.Exists(Path.Combine(appDir, "resources", "app.asar"))
            || File.Exists(Path.Combine(appDir, "chrome_100_percent.pak"))
            || File.Exists(Path.Combine(appDir, "icudtl.dat"));

        // Auto-discover matching AppData\Roaming and AppData\Local profile directories
        string? roamHit = null;
        string? localHit = null;
        var searchTokens = new[] { appName, exeStem, folderName.Replace("-desktop", "", StringComparison.OrdinalIgnoreCase) }
            .Where(s => !string.IsNullOrWhiteSpace(s) && s.Length >= 3)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (OperatingSystem.IsWindows())
        {
            string roamBase = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string localBase = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            roamHit = FindMatchingProfileSubfolder(roamBase, searchTokens, excludeDir: appDir);
            localHit = FindMatchingProfileSubfolder(localBase, searchTokens, excludeDir: appDir);
        }
        else
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            roamHit = FindMatchingProfileSubfolder(Path.Combine(home, ".config"), searchTokens, excludeDir: appDir);
            localHit = FindMatchingProfileSubfolder(Path.Combine(home, ".local", "share"), searchTokens, excludeDir: appDir);
        }

        var (bytesA, countA) = EstimateTreeSizeBounded(appDir);
        var (bytesR, countR) = roamHit is not null ? EstimateTreeSizeBounded(roamHit) : (0L, 0);
        var (bytesL, countL) = localHit is not null ? EstimateTreeSizeBounded(localHit) : (0L, 0);

        return new AppVaultCandidateInspection(
            appName,
            resolvedExe,
            Path.GetFileName(resolvedExe),
            appDir,
            launchArgs,
            origShortcut,
            roamHit,
            localHit,
            bytesA + bytesR + bytesL,
            countA + countR + countL,
            isElectron);
    }

    public static void ValidateSafeTargetExecutable(string exePath)
    {
        string full = Path.GetFullPath(exePath);
        if (!File.Exists(full))
            throw new FileNotFoundException($"Executable not found: {full}");

        string fn = Path.GetFileName(full);
        if (fn.Equals("QubitVault.exe", StringComparison.OrdinalIgnoreCase) ||
            fn.Equals("qz.exe", StringComparison.OrdinalIgnoreCase) ||
            fn.Equals("qz-linux-x64", StringComparison.OrdinalIgnoreCase) ||
            fn.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) ||
            fn.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
            fn.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
            fn.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"SAFETY BLOCK: Cannot place Qubit Vault or core OS shell binary '{fn}' inside an App Vault.");
        }

        if (OperatingSystem.IsWindows())
        {
            string winDir = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows))
                .TrimEnd('\\') + "\\";
            if (full.StartsWith(winDir, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException($"SAFETY BLOCK: Refusing protected Windows system binary {full}.");
        }
        else
        {
            foreach (string sysPrefix in new[] { "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/lib/" })
            {
                if (full.StartsWith(sysPrefix, StringComparison.Ordinal))
                    throw new ArgumentException($"SAFETY BLOCK: Refusing protected OS binary {full}.");
            }
        }
    }

    /// <summary>
    /// Creates a new Post-Quantum App Vault: packs the selected application binary folder and/or AppData folders into
    /// an ML-KEM-1024 + P-384 + ML-DSA-87 + Cascade AEAD container, verifies SHA-384/BLAKE3 digests, 3-pass shreds
    /// the original cleartext files, and writes a password/Hello/2FA-gated shortcut launcher.
    /// </summary>
    public static (AppVaultSummary Summary, string? TotpSecretBase32, string? TotpOtpAuthUri) CreateAppVault(
        AppVaultCreateOptions opts,
        string? stateDirOverride = null)
    {
        ValidateSafeTargetExecutable(opts.ResolvedExecutablePath);

        bool needPw = opts.AuthMode is AppVaultAuthMode.PasswordOnly or AppVaultAuthMode.PasswordAndTotp;
        bool needHello = opts.AuthMode is AppVaultAuthMode.WindowsHelloTpm or AppVaultAuthMode.WindowsHelloAndTotp;
        bool needTotp = opts.AuthMode is AppVaultAuthMode.TotpOnlyTpm or AppVaultAuthMode.PasswordAndTotp or AppVaultAuthMode.WindowsHelloAndTotp;
        bool needHwTpm = needHello || opts.AuthMode == AppVaultAuthMode.TotpOnlyTpm;

        if (needPw && (string.IsNullOrEmpty(opts.Passphrase) || opts.Passphrase.Length < 8))
            throw new ArgumentException("App Vault passphrase must be at least 8 characters.");

        // Check if target app (or any helper inside its binary/AppData folders) is actively running
        string exeStem = Path.GetFileNameWithoutExtension(opts.ResolvedExecutablePath);
        string cleanName = string.IsNullOrWhiteSpace(opts.AppName) ? exeStem : opts.AppName.Trim();
        if (opts.AutoCloseRunningTargetApp)
        {
            OperationProgressContext.Report(5, $"Closing running '{cleanName}' background processes cleanly…");
            CloseRunningTargetApplication(
                opts.ResolvedExecutablePath,
                opts.AppProgramDirToVault,
                opts.AppDataRoamingDirToVault,
                opts.AppDataLocalDirToVault);
        }
        else
        {
            EnsureTargetAppNotCurrentlyRunning(
                opts.ResolvedExecutablePath,
                exeStem,
                opts.AppProgramDirToVault,
                opts.AppDataRoamingDirToVault,
                opts.AppDataLocalDirToVault);
        }

        var treesToVault = new List<(string Role, string SourceDir)>();
        if (!string.IsNullOrWhiteSpace(opts.AppProgramDirToVault) && Directory.Exists(opts.AppProgramDirToVault))
            treesToVault.Add(("program_dir", Path.GetFullPath(opts.AppProgramDirToVault)));
        if (!string.IsNullOrWhiteSpace(opts.AppDataRoamingDirToVault) && Directory.Exists(opts.AppDataRoamingDirToVault))
            treesToVault.Add(("appdata_roaming", Path.GetFullPath(opts.AppDataRoamingDirToVault)));
        if (!string.IsNullOrWhiteSpace(opts.AppDataLocalDirToVault) && Directory.Exists(opts.AppDataLocalDirToVault))
        {
            string fullLocal = Path.GetFullPath(opts.AppDataLocalDirToVault);
            if (!treesToVault.Any(t => IsSameOrSubPath(fullLocal, t.SourceDir) || IsSameOrSubPath(t.SourceDir, fullLocal)))
                treesToVault.Add(("appdata_local", fullLocal));
        }

        if (treesToVault.Count == 0)
            throw new ArgumentException("At least one application binary or AppData directory must be selected to seal.");

        // Pre-flight check that no file in the selected trees is held open by another process BEFORE modifying anything!
        foreach (var (_, dir) in treesToVault)
            VerifyDirectoryTreeNotLockedOpen(dir);

        string safeSlug = new string(cleanName
            .Select(c => char.IsWhiteSpace(c) ? '_' : c)
            .Where(c => char.IsLetterOrDigit(c) || c is '-' or '_')
            .Take(28)
            .ToArray())
            .Trim('_', '-');
        if (string.IsNullOrEmpty(safeSlug)) safeSlug = "App";
        string vaultId = $"{safeSlug}_Vault_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}";
        string payloadFileName = $"{safeSlug}.qvault";

        string vaultDir = Path.Combine(GetAppVaultsRootDir(stateDirOverride), vaultId);
        Directory.CreateDirectory(vaultDir);
        LockDirectoryToCurrentUserOnly(vaultDir);

        OperationProgressContext.Report(10, $"Deriving Post-Quantum ML-KEM-1024 + P-384 & ML-DSA-87 keys for '{cleanName}'…");

        string? totpSecret = null;
        string? totpUri = null;
        if (needTotp)
        {
            if (!string.IsNullOrWhiteSpace(opts.PreGeneratedTotpSecretBase32))
            {
                totpSecret = opts.PreGeneratedTotpSecretBase32.Trim().ToUpperInvariant();
                totpUri = $"otpauth://totp/QUBIT-VAULT:{Uri.EscapeDataString(cleanName)}?secret={totpSecret}&issuer=QUBIT-VAULT&digits=6&period=30";
            }
            else
            {
                (totpSecret, totpUri) = CrossPlatformAuth.GenerateTotp2FaSetup(cleanName, "QUBIT-VAULT-APP");
            }
        }

        byte[] vaultDek = CryptoEngine.GenerateConditionedSeed(32, $"APP-VAULT-MASTER-DEK|{vaultId}");
        byte[] pwSalt = CryptoEngine.GenerateConditionedSeed(32, $"APP-VAULT-ARGON2-SALT|{vaultId}");
        byte[] combSalt = CryptoEngine.GenerateConditionedSeed(32, $"APP-VAULT-COMB-SALT|{vaultId}");
        var (sigPub, sigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA87-ECDSAP384", vaultId);

        JsonObject? hwCapsule = null;
        JsonObject resealPub;
        JsonObject resealPriv;
        if (needHwTpm)
        {
            var hwRec = CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity(stateDirOverride);
            var hwKemPub = hwRec["certificate"]!["kem_public"]!.AsObject();
            var (cap, kHw) = CryptoEngine.HybridKemEncapsulate(hwKemPub);
            hwCapsule = cap;
            (resealPub, resealPriv) = SealAppVaultKeyslot(vaultDir, vaultId, opts.AuthMode, vaultDek, opts.Passphrase, opts.Argon2MemoryKiB, pwSalt, combSalt, hwCapsule, kHw, totpSecret, sigPriv);
            CryptoEngine.Zeroize(kHw);
        }
        else
        {
            (resealPub, resealPriv) = SealAppVaultKeyslot(vaultDir, vaultId, opts.AuthMode, vaultDek, opts.Passphrase, opts.Argon2MemoryKiB, pwSalt, combSalt, null, null, totpSecret, sigPriv);
        }

        // Preserve app icon in vaultDir so the shortcut keeps the app's authentic icon even after the original binary is shredded!
        string savedIconPath = TryPreserveApplicationIcon(opts.ResolvedExecutablePath, opts.ShortcutToReplacePath, vaultDir);

        string stagingPackRoot = Path.Combine(vaultDir, "_pack_stage");
        Directory.CreateDirectory(stagingPackRoot);
        try
        {
            OperationProgressContext.Report(12, $"Staging '{cleanName}' files into PQC App Vault…");
            for (int ti = 0; ti < treesToVault.Count; ti++)
            {
                var (role, srcDir) = treesToVault[ti];
                int lo = 12 + (ti * 14) / Math.Max(1, treesToVault.Count);
                int hi = 12 + ((ti + 1) * 14) / Math.Max(1, treesToVault.Count);
                using var copyRange = OperationProgressContext.PushSubRange(lo, hi);
                string dstRoleDir = Path.Combine(stagingPackRoot, role);
                CopyDirectoryRecursive(srcDir, dstRoleDir, $"Staging '{cleanName}'", checkCancel: true);
            }
            // Ensure at least 1 sentinel marker exists so even empty newly-created AppData folders seal cleanly
            File.WriteAllText(Path.Combine(stagingPackRoot, treesToVault[0].Role, ".qvault_sentinel"), "QUBIT-VAULT-APP-V1", Encoding.UTF8);

            string payloadQvault = Path.Combine(vaultDir, payloadFileName);
            using (var sealRange = OperationProgressContext.PushSubRange(26, 70, $"Encrypting '{cleanName}'"))
            {
                SealStagingTreeToEncryptedPayload(stagingPackRoot, payloadQvault, resealPub);
            }

            // Verify round-trip container integrity BEFORE shredding a single original file!
            OperationProgressContext.Report(71, "Verifying SHA-384 + BLAKE3 PQC container integrity before shredding cleartext…");
            using (var verRange = OperationProgressContext.PushSubRange(71, 79, "Verifying container digests"))
            {
                VerifyEncryptedPayloadIntegrity(payloadQvault, resealPriv);
            }

            string exeRelInProg = !string.IsNullOrWhiteSpace(opts.AppProgramDirToVault)
                ? Path.GetRelativePath(Path.GetFullPath(opts.AppProgramDirToVault), Path.GetFullPath(opts.ResolvedExecutablePath))
                : "";

            string shortcutOut = ResolveOutputShortcutPath(opts, cleanName, vaultDir);
            string origFullExe = Path.GetFullPath(opts.ResolvedExecutablePath);

            // Discover any companion Windows shortcuts (Desktop, OneDrive\Desktop, Pinned Taskbar, Start Menu)
            // pointing to the same target executable so Taskbar & Start Menu icons stay 100% synchronized!
            var companionShortcuts = (OperatingSystem.IsWindows() && string.IsNullOrEmpty(stateDirOverride))
                ? DiscoverCompanionWindowsShortcutsForExe(origFullExe, cleanName, shortcutOut)
                : [];
            var companionJson = new JsonArray(companionShortcuts.Select(p => (JsonNode)p).ToArray());

            var meta = new JsonObject
            {
                ["v"] = 1,
                ["vault_id"] = vaultId,
                ["app_name"] = cleanName,
                ["payload_file"] = payloadFileName,
                ["auth_mode"] = opts.AuthMode.ToString(),
                ["argon2_memory_kib"] = opts.Argon2MemoryKiB,
                ["pw_salt_b64"] = CryptoEngine.B64E(pwSalt),
                ["comb_salt_b64"] = CryptoEngine.B64E(combSalt),
                ["signer_public"] = sigPub,
                ["reseal_kem_public"] = resealPub.DeepClone(),
                ["original_exe_path"] = origFullExe,
                ["exe_rel_in_program_dir"] = exeRelInProg,
                ["launch_arguments"] = opts.LaunchArguments ?? "",
                ["vaulted_program_dir"] = treesToVault.FirstOrDefault(t => t.Role == "program_dir").SourceDir ?? "",
                ["vaulted_appdata_roaming"] = treesToVault.FirstOrDefault(t => t.Role == "appdata_roaming").SourceDir ?? "",
                ["vaulted_appdata_local"] = treesToVault.FirstOrDefault(t => t.Role == "appdata_local").SourceDir ?? "",
                ["icon_path"] = savedIconPath,
                ["shortcut_path"] = shortcutOut,
                ["companion_shortcuts"] = companionJson,
                ["auto_seal_on_lock"] = opts.AutoSealOnScreenLockOrSleep,
                ["idle_autolock_minutes"] = Math.Max(0, opts.IdleAutoLockMinutes),
                ["last_totp_counter"] = null,
                ["created_at_utc"] = DateTime.UtcNow.ToString("O"),
                ["last_sealed_at_utc"] = DateTime.UtcNow.ToString("O"),
            };
            CodecsAndVolumes.AtomicWrite(
                Path.Combine(vaultDir, "app_vault_meta.json"),
                Encoding.UTF8.GetBytes(meta.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));

            // Now that payload.qvault is SHA-384 + BLAKE3 verified on disk, 3-pass shred the cleartext originals!
            OperationProgressContext.Report(80, "3-pass shredding unencrypted application & AppData files…");
            for (int ti = 0; ti < treesToVault.Count; ti++)
            {
                var (_, srcDir) = treesToVault[ti];
                int lo = 80 + (ti * 18) / Math.Max(1, treesToVault.Count);
                int hi = 80 + ((ti + 1) * 18) / Math.Max(1, treesToVault.Count);
                using var shredRange = OperationProgressContext.PushSubRange(lo, hi);
                ShredDirectoryTree3Pass(srcDir, $"3-pass shredding '{cleanName}' cleartext");
            }

            // Write shortcut launcher (.lnk on Windows / .desktop on Linux) + synchronize companion Taskbar/Start Menu shortcuts!
            WriteAppVaultShortcut(shortcutOut, vaultId, cleanName, savedIconPath, companionShortcuts);

            OperationProgressContext.Report(98, $"'{cleanName}' sealed inside PQC App Vault.");
            var summary = ListAppVaults(stateDirOverride).First(v => v.VaultId == vaultId);
            return (summary, totpSecret, totpUri);
        }
        finally
        {
            CryptoEngine.Zeroize(vaultDek);
            resealPriv.Clear();
            try { if (Directory.Exists(stagingPackRoot)) ShredDirectoryTree3Pass(stagingPackRoot); } catch { }
        }
    }

    /// <summary>
    /// If <paramref name="vaultId"/> is ALREADY unlocked with one or more running processes, immediately brings its
    /// existing window to the foreground (or triggers Electron/Chromium single-instance activation to pop it out of the
    /// Windows System Tray!) and returns <c>true</c> — NEVER locking, killing, or re-prompting for credentials!
    /// </summary>
    public static bool TryFocusOrActivateAlreadyRunningAppVault(string vaultId, string? stateDirOverride = null)
    {
        if (string.IsNullOrWhiteSpace(vaultId))
            return false;

        string vaultDir = Path.Combine(GetAppVaultsRootDir(stateDirOverride), vaultId);
        string metaPath = Path.Combine(vaultDir, "app_vault_meta.json");
        string sessionDir = Path.Combine(vaultDir, "live_session");
        if (!File.Exists(metaPath) || !Directory.Exists(sessionDir))
            return false;
        if (File.Exists(Path.Combine(sessionDir, ".unpacking_in_progress")))
            return false;

        JsonObject? meta;
        try { meta = JsonNode.Parse(File.ReadAllText(metaPath))?.AsObject(); }
        catch { return false; }
        if (meta is null)
            return false;

        var running = FindRunningVaultProcesses(vaultDir, meta);
        if (running.Count == 0)
            return false;

        if (OperatingSystem.IsWindows())
        {
            bool focusedWindow = false;
            var pidSet = new HashSet<int>(running.Select(r => r.Pid));

            foreach (var (pid, _, _) in running)
            {
                try
                {
                    using var p = Process.GetProcessById(pid);
                    if (!p.HasExited && p.MainWindowHandle != IntPtr.Zero && IsRealFocusableAppWindow(p.MainWindowHandle))
                    {
                        FocusWin32WindowHandle(p.MainWindowHandle, pid);
                        focusedWindow = true;
                    }
                }
                catch { }
            }

            if (!focusedWindow)
            {
                // Check visible top-level non-tool windows belonging to any of the running vault PIDs
                try
                {
                    EnumWindows((hWnd, _) =>
                    {
                        if (hWnd != IntPtr.Zero && IsRealFocusableAppWindow(hWnd))
                        {
                            GetWindowThreadProcessId(hWnd, out uint wPid);
                            if (pidSet.Contains((int)wPid))
                            {
                                FocusWin32WindowHandle(hWnd, (int)wPid);
                                focusedWindow = true;
                            }
                        }
                        return true;
                    }, IntPtr.Zero);
                }
                catch { }
            }

            if (!focusedWindow)
            {
                // Minimized to System Tray (MainWindowHandle == 0): for Electron/Chromium apps (Signal, Telegram, Discord,
                // Slack, Obsidian), invoking the unpacked session executable triggers Electron's SingleInstanceLock wake
                // callback so the running tray instance pops its window right to the front!
                string origProg = meta["vaulted_program_dir"]?.GetValue<string>() ?? "";
                string exeToRun = !string.IsNullOrEmpty(origProg)
                    ? Path.Combine(sessionDir, "program_dir", meta["exe_rel_in_program_dir"]?.GetValue<string>() ?? "")
                    : (meta["original_exe_path"]?.GetValue<string>() ?? "");
                string exeDir = Path.GetDirectoryName(exeToRun) ?? "";
                bool isSingleInstanceElectron = !string.IsNullOrEmpty(exeDir) &&
                    (File.Exists(Path.Combine(exeDir, "resources", "app.asar")) ||
                     File.Exists(Path.Combine(exeDir, "icudtl.dat")) ||
                     File.Exists(Path.Combine(exeDir, "chrome_100_percent.pak")));

                if (isSingleInstanceElectron && File.Exists(exeToRun))
                {
                    try
                    {
                        string sessTemp = Path.Combine(sessionDir, "_isolated_temp");
                        Directory.CreateDirectory(sessTemp);
                        var psi = new ProcessStartInfo(exeToRun)
                        {
                            WorkingDirectory = exeDir,
                            UseShellExecute = false,
                        };
                        string extraArgs = meta["launch_arguments"]?.GetValue<string>() ?? "";
                        if (!string.IsNullOrWhiteSpace(extraArgs))
                            psi.Arguments = extraArgs;
                        psi.Environment["TEMP"] = sessTemp;
                        psi.Environment["TMP"] = sessTemp;
                        psi.Environment["TMPDIR"] = sessTemp;
                        Process.Start(psi);
                    }
                    catch { }
                }
            }
        }

        return true;
    }

    /// <summary>
    /// Authenticates the operator (Password, Windows Hello TPM, 6-Digit Phone 2FA + TPM, or Dual-Factor),
    /// unpacks into a locked-down current-user-only non-indexed session directory, binds temporary AppData junctions
    /// and private per-process TEMP/TMP/APPDATA environment variables (touching ZERO other apps on the PC!),
    /// and launches the app inside a tracked Win32 Job Object.
    /// </summary>
    public static AppVaultActiveSession UnlockAndLaunchAppVault(
        string vaultId,
        string passphrase = "",
        string totpCode = "",
        bool windowsHelloAlreadyVerified = false,
        IntPtr parentHwnd = default,
        bool launchProcess = true,
        string? stateDirOverride = null,
        long? nowEpochOverride = null)
    {
        OperationProgressContext.Report(4, "Verifying App Vault PQC keyslot & credentials…");
        byte[] dek = AuthenticateAppVaultDek(vaultId, passphrase, totpCode, windowsHelloAlreadyVerified, parentHwnd, stateDirOverride, nowEpochOverride, out var meta, out string vaultDir);
        GCHandle? pin = WindowsHelloTpmSeal.TryPinBufferInRam(dek);

        string appNameForProg = meta["app_name"]?.GetValue<string>() ?? vaultId;
        string sessionDir = Path.Combine(vaultDir, "live_session");
        var createdLinks = new List<(string OriginalPath, string SessionSubfolder)>();
        try
        {
            if (Directory.Exists(sessionDir))
            {
                // CRITICAL: If the vaulted app is ALREADY unlocked and running, NEVER kill or re-seal it!
                // Focus/activate the running app and return its active session handle cleanly.
                if (!File.Exists(Path.Combine(sessionDir, ".unpacking_in_progress")))
                {
                    var alreadyRunning = FindRunningVaultProcesses(vaultDir, meta);
                    if (alreadyRunning.Count > 0)
                    {
                        if (launchProcess)
                            TryFocusOrActivateAlreadyRunningAppVault(vaultId, stateDirOverride);

                        string origRoamExisting = meta["vaulted_appdata_roaming"]?.GetValue<string>() ?? "";
                        string origLocalExisting = meta["vaulted_appdata_local"]?.GetValue<string>() ?? "";
                        string origProgExisting = meta["vaulted_program_dir"]?.GetValue<string>() ?? "";
                        var existingLinks = new List<(string OriginalPath, string SessionSubfolder)>();
                        if (!string.IsNullOrEmpty(origRoamExisting))
                            existingLinks.Add((origRoamExisting, Path.Combine(sessionDir, "appdata_roaming")));
                        if (!string.IsNullOrEmpty(origLocalExisting))
                            existingLinks.Add((origLocalExisting, Path.Combine(sessionDir, "appdata_local")));

                        string existingExe = !string.IsNullOrEmpty(origProgExisting)
                            ? Path.Combine(sessionDir, "program_dir", meta["exe_rel_in_program_dir"]?.GetValue<string>() ?? "")
                            : (meta["original_exe_path"]?.GetValue<string>() ?? alreadyRunning[0].ExecutablePath);

                        OperationProgressContext.Report(100, $"'{appNameForProg}' is already unlocked & active.");
                        return new AppVaultActiveSession(
                            vaultId,
                            appNameForProg,
                            sessionDir,
                            existingExe,
                            alreadyRunning[0].Pid,
                            IntPtr.Zero,
                            existingLinks,
                            meta["auto_seal_on_lock"]?.GetValue<bool>() ?? true,
                            meta["idle_autolock_minutes"]?.GetValue<int>() ?? 0);
                    }
                }

                // Only seal & clean up when 0 running processes remain (orphaned dead session from a crash/power loss)!
                using var prevRange = OperationProgressContext.PushSubRange(14, 34, "Saving previous orphaned session");
                ForceStopAndSealAppVault(vaultId, stateDirOverride);
            }

            OperationProgressContext.ThrowIfCancellationRequested();
            Directory.CreateDirectory(sessionDir);
            LockDirectoryToCurrentUserOnly(sessionDir);
            MarkDirectoryNotContentIndexed(sessionDir);

            string unpackMarker = Path.Combine(sessionDir, ".unpacking_in_progress");
            File.WriteAllText(unpackMarker, DateTime.UtcNow.ToString("O"), Encoding.UTF8);
            string payloadQvault = ResolvePayloadQvaultPath(vaultDir, meta);
            OperationProgressContext.Report(18, $"Decrypting & unpacking '{appNameForProg}' into isolated session…");
            using (var unsealRange = OperationProgressContext.PushSubRange(18, 90, $"Unsealing '{appNameForProg}'"))
            {
                UnsealEncryptedPayloadToSessionDir(payloadQvault, sessionDir, dek);
            }
            OperationProgressContext.ThrowIfCancellationRequested();
            try { if (File.Exists(unpackMarker)) File.Delete(unpackMarker); } catch { }
            try { File.WriteAllText(Path.Combine(sessionDir, ".shield_pid"), Environment.ProcessId.ToString(), Encoding.UTF8); } catch { }
            OperationProgressContext.Report(93, $"Binding isolated TEMP & AppData junctions for '{appNameForProg}'…");

            // Create private per-process isolated TEMP, APPDATA, and LOCALAPPDATA roots inside the session vault
            string sessTemp = Path.Combine(sessionDir, "_isolated_temp");
            string sessRoamEnv = Path.Combine(sessionDir, "_env_roaming");
            string sessLocalEnv = Path.Combine(sessionDir, "_env_local");
            Directory.CreateDirectory(sessTemp);
            Directory.CreateDirectory(sessRoamEnv);
            Directory.CreateDirectory(sessLocalEnv);

            string origRoam = meta["vaulted_appdata_roaming"]?.GetValue<string>() ?? "";
            string origLocal = meta["vaulted_appdata_local"]?.GetValue<string>() ?? "";
            string origProg = meta["vaulted_program_dir"]?.GetValue<string>() ?? "";

            // Link specific app's Roaming/Local subfolder via NTFS junction / POSIX symlink ONLY while unlocked
            // so apps calling SHGetKnownFolderPath still write strictly inside sessionDir while other PC apps are 100% unaffected!
            string sessRoamApp = Path.Combine(sessionDir, "appdata_roaming");
            if (!string.IsNullOrEmpty(origRoam))
            {
                Directory.CreateDirectory(sessRoamApp);
                if (TryCreateDirectoryJunctionOrSymlink(origRoam, sessRoamApp))
                    createdLinks.Add((origRoam, sessRoamApp));
            }

            string sessLocalApp = Path.Combine(sessionDir, "appdata_local");
            if (!string.IsNullOrEmpty(origLocal))
            {
                Directory.CreateDirectory(sessLocalApp);
                if (TryCreateDirectoryJunctionOrSymlink(origLocal, sessLocalApp))
                    createdLinks.Add((origLocal, sessLocalApp));
            }

            string exeToRun = !string.IsNullOrEmpty(origProg)
                ? Path.Combine(sessionDir, "program_dir", meta["exe_rel_in_program_dir"]?.GetValue<string>() ?? "")
                : (meta["original_exe_path"]?.GetValue<string>() ?? "");

            // Auto-upgrade any pre-existing App Vault shortcut that uses an unbadged fallback or older v1/v2 badge
            string curIcon = meta["icon_path"]?.GetValue<string>() ?? "";
            if (File.Exists(exeToRun) && (!File.Exists(curIcon) || !Path.GetFileName(curIcon).StartsWith("app_vault_v3_badge_", StringComparison.OrdinalIgnoreCase)))
            {
                string? upgradedBadge = AppIconBadger.CreateBadgedAppVaultIcon(exeToRun, null, vaultDir);
                if (!string.IsNullOrEmpty(upgradedBadge) && File.Exists(upgradedBadge))
                {
                    meta["icon_path"] = upgradedBadge;
                    CodecsAndVolumes.AtomicWrite(
                        Path.Combine(vaultDir, "app_vault_meta.json"),
                        Encoding.UTF8.GetBytes(meta.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));
                    string scPath = meta["shortcut_path"]?.GetValue<string>() ?? "";
                    var comps = (meta["companion_shortcuts"] as JsonArray)?
                        .Select(n => n?.GetValue<string>() ?? "")
                        .Where(s => !string.IsNullOrWhiteSpace(s))
                        .ToList();
                    if (!string.IsNullOrEmpty(scPath) && File.Exists(scPath))
                        WriteAppVaultShortcut(scPath, vaultId, meta["app_name"]?.GetValue<string>() ?? vaultId, upgradedBadge, comps);
                }
            }

            int pid = 0;
            IntPtr jobHandle = IntPtr.Zero;

            if (launchProcess)
            {
                if (!File.Exists(exeToRun))
                    throw new FileNotFoundException($"Vaulted executable missing inside session container: {exeToRun}");

                var psi = new ProcessStartInfo(exeToRun)
                {
                    WorkingDirectory = Path.GetDirectoryName(exeToRun) ?? sessionDir,
                    UseShellExecute = false,
                };

                string extraArgs = meta["launch_arguments"]?.GetValue<string>() ?? "";
                if (!string.IsNullOrWhiteSpace(extraArgs))
                    psi.Arguments = extraArgs;

                // Per-process ONLY environment redirection — zero effect on any other process on the OS!
                psi.Environment["TEMP"] = sessTemp;
                psi.Environment["TMP"] = sessTemp;
                psi.Environment["TMPDIR"] = sessTemp;
                if (createdLinks.Count == 0 && Directory.Exists(sessRoamApp))
                {
                    // Fallback if junction blocked by custom mount: map child's APPDATA directly
                    string appLeaf = !string.IsNullOrEmpty(origRoam) ? Path.GetFileName(origRoam) : meta["app_name"]!.GetValue<string>();
                    TryCreateDirectoryJunctionOrSymlink(Path.Combine(sessRoamEnv, appLeaf), sessRoamApp);
                    psi.Environment["APPDATA"] = sessRoamEnv;
                }

                var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {Path.GetFileName(exeToRun)}.");
                pid = proc.Id;
                jobHandle = TryAssignProcessToWin32Job(proc.Handle);
            }

            return new AppVaultActiveSession(
                vaultId,
                meta["app_name"]?.GetValue<string>() ?? vaultId,
                sessionDir,
                exeToRun,
                pid,
                jobHandle,
                createdLinks,
                meta["auto_seal_on_lock"]?.GetValue<bool>() ?? true,
                meta["idle_autolock_minutes"]?.GetValue<int>() ?? 0);
        }
        catch
        {
            foreach (var (orig, _) in createdLinks) RemoveJunctionOrSymlinkOnly(orig);
            if (File.Exists(Path.Combine(sessionDir, ".unpacking_in_progress")))
            {
                try { Directory.Delete(sessionDir, recursive: true); } catch { }
            }
            throw;
        }
        finally
        {
            WindowsHelloTpmSeal.ZeroizeAndUnpin(dek, ref pin);
        }
    }

    /// <summary>
    /// Terminates any remaining child processes in the app's Job Object (if forceCloseApp is true), removes temporary
    /// folder junctions, atomically re-encrypts any updated files into payload.qvault.new -> payload.qvault (using the
    /// vault's recipient ML-KEM-1024 public key so NO password re-entry is required to lock!), and 3-pass shreds the
    /// entire live_session + isolated TEMP folder!
    /// </summary>
    public static void SealActiveAppVaultSession(
        AppVaultActiveSession session,
        bool forceCloseRunningApp = false,
        string? stateDirOverride = null)
    {
        string vaultDir = Path.Combine(GetAppVaultsRootDir(stateDirOverride), session.VaultId);
        string metaPath = Path.Combine(vaultDir, "app_vault_meta.json");
        var meta = JsonNode.Parse(File.ReadAllText(metaPath))!.AsObject();

        if (forceCloseRunningApp)
        {
            TerminateSessionProcesses(session);
        }

        // Remove junctions FIRST (without deleting target directory contents yet!)
        foreach (var (orig, _) in session.ActiveFolderLinks)
            RemoveJunctionOrSymlinkOnly(orig);

        if (session.Win32JobHandle != IntPtr.Zero && OperatingSystem.IsWindows())
        {
            try { CloseWin32Handle(session.Win32JobHandle); } catch { }
        }

        if (Directory.Exists(session.SessionRootDir))
        {
            // Wipe isolated TEMP inside session BEFORE re-sealing so temp attachments aren't bloated forever
            string sessTemp = Path.Combine(session.SessionRootDir, "_isolated_temp");
            if (Directory.Exists(sessTemp))
            {
                using var tmpShredRange = OperationProgressContext.PushSubRange(8, 20);
                ShredDirectoryTree3Pass(sessTemp, "Shredding isolated TEMP");
            }
            foreach (string envD in new[] { "_env_roaming", "_env_local" })
            {
                string p = Path.Combine(session.SessionRootDir, envD);
                if (Directory.Exists(p))
                {
                    foreach (string sub in Directory.EnumerateFileSystemEntries(p))
                        RemoveJunctionOrSymlinkOnly(sub);
                    try { Directory.Delete(p, recursive: true); } catch { }
                }
            }

            // Re-encrypt updated app state using the vault's public P384-MLKEM1024 re-seal key (zero password needed to lock!)
            var resealKemPub = meta["reseal_kem_public"]?.AsObject();
            bool unpackIncomplete = File.Exists(Path.Combine(session.SessionRootDir, ".unpacking_in_progress"));
            if (resealKemPub is not null && !unpackIncomplete)
            {
                string qvaultPath = ResolvePayloadQvaultPath(vaultDir, meta);
                string qvaultNew = qvaultPath + ".new";
                var opts = new ArchiveSecurityOptions
                {
                    AeadProfile = "CASCADE-AES256GCM-CHACHA20",
                    RecipientKemPub = resealKemPub,
                };
                var subDirsToSave = Directory.EnumerateDirectories(session.SessionRootDir).ToList();
                if (subDirsToSave.Count > 0)
                {
                    File.WriteAllText(Path.Combine(subDirsToSave[0], ".qvault_sentinel"), "QUBIT-VAULT-APP-V1", Encoding.UTF8);
                    using (var sealRange = OperationProgressContext.PushSubRange(20, 72, $"Re-encrypting '{session.AppName}'"))
                    {
                        CodecsAndVolumes.CreatePqc7zArchive(subDirsToSave, qvaultNew, "ZSTD", level: 4, opts);
                    }
                    File.Move(qvaultNew, qvaultPath, overwrite: true);
                }
            }

            // 3-pass shred every file in live_session!
            using (var shredRange = OperationProgressContext.PushSubRange(72, 99))
            {
                ShredDirectoryTree3Pass(session.SessionRootDir, $"3-pass shredding '{session.AppName}' session");
            }
        }

        meta["last_sealed_at_utc"] = DateTime.UtcNow.ToString("O");
        CodecsAndVolumes.AtomicWrite(metaPath, Encoding.UTF8.GetBytes(meta.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));
        OperationProgressContext.Report(100, $"'{session.AppName}' sealed & shredded.");
    }

    /// <summary>
    /// Forces any running processes, background tray helpers, associated Windows services, or stale shield watchers
    /// for <paramref name="vaultId"/> to stop cleanly, removes temporary AppData junctions, atomically re-seals
    /// any open live_session changes back into the PQC .qvault container (using reseal_kem_public — zero password needed!),
    /// and 3-pass shreds live_session so the vault is 100% SEALED and ready for removal/unvaulting.
    /// </summary>
    public static int ForceStopAndSealAppVault(string vaultId, string? stateDirOverride = null)
    {
        string vaultDir = Path.Combine(GetAppVaultsRootDir(stateDirOverride), vaultId);
        string metaPath = Path.Combine(vaultDir, "app_vault_meta.json");
        if (!File.Exists(metaPath))
            throw new FileNotFoundException($"App Vault metadata not found for '{vaultId}'.");

        var meta = JsonNode.Parse(File.ReadAllText(metaPath))!.AsObject();
        string sessionDir = Path.Combine(vaultDir, "live_session");

        // 1. If a separate AppVaultLauncherWindow shield process is still watching this session, close it first so it doesn't race
        string shieldPidFile = Path.Combine(sessionDir, ".shield_pid");
        if (File.Exists(shieldPidFile))
        {
            try
            {
                if (int.TryParse(File.ReadAllText(shieldPidFile).Trim(), out int sPid) &&
                    sPid > 4 && sPid != Environment.ProcessId)
                {
                    using var sp = Process.GetProcessById(sPid);
                    string spName = sp.ProcessName ?? "";
                    if (!sp.HasExited &&
                        (spName.Equals("QubitVault", StringComparison.OrdinalIgnoreCase) ||
                         spName.Equals("qz", StringComparison.OrdinalIgnoreCase) ||
                         spName.Equals("qz-linux-x64", StringComparison.OrdinalIgnoreCase)))
                    {
                        sp.Kill();
                        sp.WaitForExit(1500);
                    }
                }
            }
            catch { }
        }

        string origExe = meta["original_exe_path"]?.GetValue<string>() ?? "";
        string origProg = meta["vaulted_program_dir"]?.GetValue<string>() ?? "";
        string origRoam = meta["vaulted_appdata_roaming"]?.GetValue<string>() ?? "";
        string origLocal = meta["vaulted_appdata_local"]?.GetValue<string>() ?? "";
        string sessExe = (!string.IsNullOrEmpty(origProg) && Directory.Exists(sessionDir))
            ? Path.Combine(sessionDir, "program_dir", meta["exe_rel_in_program_dir"]?.GetValue<string>() ?? "")
            : origExe;

        // 2. Stop any associated Windows background services whose binary resides inside the app's folders or live_session
        int stoppedCount = TryStopAssociatedWindowsServices(origExe, sessionDir, origProg, origRoam, origLocal);

        // 3. Gracefully close -> force-kill any running processes inside live_session, program_dir, or AppData folders
        string probeExe = !string.IsNullOrWhiteSpace(sessExe) ? sessExe : (!string.IsNullOrWhiteSpace(origExe) ? origExe : Path.Combine(vaultDir, "app.exe"));
        stoppedCount += CloseRunningTargetApplication(
            probeExe,
            Directory.Exists(sessionDir) ? sessionDir : origProg,
            origRoam,
            origLocal);
        if (!string.IsNullOrWhiteSpace(origExe) && !string.Equals(probeExe, origExe, StringComparison.OrdinalIgnoreCase))
        {
            stoppedCount += CloseRunningTargetApplication(origExe, origProg, origRoam, origLocal);
        }

        // 4. Remove AppData junctions FIRST (before touching live_session contents!), then re-seal & 3-pass shred live_session!
        var links = new List<(string OriginalPath, string SessionSubfolder)>();
        if (!string.IsNullOrWhiteSpace(origRoam)) links.Add((origRoam, Path.Combine(sessionDir, "appdata_roaming")));
        if (!string.IsNullOrWhiteSpace(origLocal)) links.Add((origLocal, Path.Combine(sessionDir, "appdata_local")));
        if (!string.IsNullOrWhiteSpace(origProg)) links.Add((origProg, Path.Combine(sessionDir, "program_dir")));

        var syntheticSession = new AppVaultActiveSession(
            vaultId,
            meta["app_name"]?.GetValue<string>() ?? vaultId,
            sessionDir,
            probeExe,
            0,
            IntPtr.Zero,
            links,
            true,
            0);

        SealActiveAppVaultSession(syntheticSession, forceCloseRunningApp: false, stateDirOverride: stateDirOverride);
        return stoppedCount;
    }

    /// <summary>
    /// Authenticates and permanently restores a vaulted application back to its original unencrypted folders and shortcut.
    /// Automatically stops &amp; seals any open session or lingering background service/process first so zero user data is lost.
    /// </summary>
    public static void RestoreUnvaultedApplication(
        string vaultId,
        string passphrase = "",
        string totpCode = "",
        bool windowsHelloAlreadyVerified = false,
        IntPtr parentHwnd = default,
        string? stateDirOverride = null,
        long? nowEpochOverride = null,
        bool forceStopIfOpen = true)
    {
        OperationProgressContext.Report(3, "Verifying App Vault PQC credentials…");
        byte[] dek = AuthenticateAppVaultDek(vaultId, passphrase, totpCode, windowsHelloAlreadyVerified, parentHwnd, stateDirOverride, nowEpochOverride, out var meta, out string vaultDir);
        string appName = meta["app_name"]?.GetValue<string>() ?? vaultId;
        string liveSess = Path.Combine(vaultDir, "live_session");
        string tmpRestore = Path.Combine(vaultDir, "_restore_stage");
        try
        {
            if (Directory.Exists(liveSess) || FindRunningVaultProcesses(vaultDir, meta).Count > 0)
            {
                if (!forceStopIfOpen)
                {
                    throw new InvalidOperationException(
                        $"'{appName}' is currently unlocked and running. Close '{appName}' first so its latest session changes seal cleanly before unvaulting.");
                }
                OperationProgressContext.Report(10, $"Stopping '{appName}' background processes & saving open session…");
                using var stopRange = OperationProgressContext.PushSubRange(10, 36, $"Stopping & saving '{appName}'");
                ForceStopAndSealAppVault(vaultId, stateDirOverride);
            }

            OperationProgressContext.ThrowIfCancellationRequested();
            if (Directory.Exists(tmpRestore)) Directory.Delete(tmpRestore, recursive: true);
            Directory.CreateDirectory(tmpRestore);
            using (var unpackRange = OperationProgressContext.PushSubRange(36, 68, $"Decrypting '{appName}'"))
            {
                UnsealEncryptedPayloadToSessionDir(ResolvePayloadQvaultPath(vaultDir, meta), tmpRestore, dek);
            }
            OperationProgressContext.ThrowIfCancellationRequested();

            var restorePairs = new[]
            {
                ("program_dir", "vaulted_program_dir"),
                ("appdata_roaming", "vaulted_appdata_roaming"),
                ("appdata_local", "vaulted_appdata_local"),
            };
            for (int ri = 0; ri < restorePairs.Length; ri++)
            {
                var (sub, metaKey) = restorePairs[ri];
                string src = Path.Combine(tmpRestore, sub);
                string dst = meta[metaKey]?.GetValue<string>() ?? "";
                if (Directory.Exists(src) && !string.IsNullOrWhiteSpace(dst))
                {
                    int lo = 68 + (ri * 18) / restorePairs.Length;
                    int hi = 68 + ((ri + 1) * 18) / restorePairs.Length;
                    using var cpRange = OperationProgressContext.PushSubRange(lo, hi);
                    RemoveJunctionOrSymlinkOnly(dst);
                    CopyDirectoryRecursive(src, dst, $"Restoring '{appName}' files", checkCancel: false);
                    string sent = Path.Combine(dst, ".qvault_sentinel");
                    try { if (File.Exists(sent)) File.Delete(sent); } catch { }
                }
            }

            string sc = meta["shortcut_path"]?.GetValue<string>() ?? "";
            string origExe = meta["original_exe_path"]?.GetValue<string>() ?? "";
            string origArgs = meta["launch_arguments"]?.GetValue<string>() ?? "";
            var allShortcutsToRestore = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            if (!string.IsNullOrWhiteSpace(sc))
                allShortcutsToRestore.Add(sc);
            if (meta["companion_shortcuts"] is JsonArray compArr)
            {
                foreach (var node in compArr)
                {
                    string? cp = node?.GetValue<string>();
                    if (!string.IsNullOrWhiteSpace(cp))
                        allShortcutsToRestore.Add(cp);
                }
            }
            if (OperatingSystem.IsWindows() && string.IsNullOrEmpty(stateDirOverride))
            {
                foreach (string extraLnk in DiscoverWindowsShortcutsPointingToVault(vaultId))
                    allShortcutsToRestore.Add(extraLnk);
            }

            foreach (string scTarget in allShortcutsToRestore)
            {
                if (string.IsNullOrEmpty(scTarget) || !File.Exists(scTarget))
                    continue;

                if (OperatingSystem.IsWindows() && File.Exists(origExe) && scTarget.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && !IsSameOrSubPath(scTarget, vaultDir))
                {
                    WriteWindowsLnkShortcut(scTarget, origExe, origArgs, Path.GetDirectoryName(origExe) ?? "", origExe, $"Launch {appName}");
                    NotifyWindowsShellItemUpdated(scTarget);
                }
                else if (!OperatingSystem.IsWindows() && File.Exists(origExe) && scTarget.EndsWith(".desktop", StringComparison.OrdinalIgnoreCase) && !IsSameOrSubPath(scTarget, vaultDir))
                {
                    string execCmd = string.IsNullOrWhiteSpace(origArgs) ? $"\"{origExe}\"" : $"\"{origExe}\" {origArgs}";
                    string desktopTxt =
                        "[Desktop Entry]\n" +
                        "Type=Application\n" +
                        $"Name={appName}\n" +
                        $"Exec={execCmd}\n" +
                        $"Icon={origExe}\n" +
                        "Terminal=false\n";
                    CodecsAndVolumes.AtomicWrite(scTarget, Encoding.UTF8.GetBytes(desktopTxt));
                    try
                    {
                        File.SetUnixFileMode(scTarget,
                            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                    }
                    catch { }
                }
                else
                {
                    try { File.Delete(scTarget); } catch { }
                }
            }
            if (OperatingSystem.IsWindows())
            {
                try { SHChangeNotify(0x08000000, 0x3000, IntPtr.Zero, IntPtr.Zero); } catch { }
            }

            using (var shredVaultRange = OperationProgressContext.PushSubRange(87, 99))
            {
                ShredDirectoryTree3Pass(vaultDir, $"Removing '{appName}' vault container");
            }
            OperationProgressContext.Report(100, $"Restored '{appName}' back to normal storage.");
        }
        catch
        {
            try { if (Directory.Exists(tmpRestore)) Directory.Delete(tmpRestore, recursive: true); } catch { }
            throw;
        }
        finally
        {
            CryptoEngine.Zeroize(dek);
        }
    }

    public static bool IsAppVaultSessionProcessAlive(AppVaultActiveSession session, string? stateDirOverride = null)
    {
        if (session.Win32JobHandle != IntPtr.Zero && OperatingSystem.IsWindows())
        {
            if (TryGetWin32JobActiveProcessCount(session.Win32JobHandle, out uint activeCount) && activeCount > 0)
                return true;
        }
        if (session.PrimaryProcessId > 0)
        {
            try
            {
                using var p = Process.GetProcessById(session.PrimaryProcessId);
                if (!p.HasExited)
                    return true;
            }
            catch { }
        }

        // Fallback: check if any process inside live_session (e.g. respawned Electron/updater child) is still active
        try
        {
            string vaultDir = Path.Combine(GetAppVaultsRootDir(stateDirOverride), session.VaultId);
            string metaPath = Path.Combine(vaultDir, "app_vault_meta.json");
            if (File.Exists(metaPath) && Directory.Exists(session.SessionRootDir))
            {
                var meta = JsonNode.Parse(File.ReadAllText(metaPath))?.AsObject();
                if (meta is not null && FindRunningVaultProcesses(vaultDir, meta).Count > 0)
                    return true;
            }
        }
        catch { }

        return false;
    }

    // =========================================================================
    // INTERNAL CRYPTOGRAPHIC KEYSLOT & P384-MLKEM1024 ZERO-PASSWORD RE-SEAL
    // =========================================================================

    private static (JsonObject ResealPub, JsonObject ResealPriv) SealAppVaultKeyslot(
        string vaultDir,
        string vaultId,
        AppVaultAuthMode mode,
        byte[] vaultDek,
        string passphrase,
        int argon2MemKiB,
        byte[] pwSalt,
        byte[] combSalt,
        JsonObject? hwCapsule,
        byte[]? kHw,
        string? totpSecretB32,
        JsonObject sigPriv)
    {
        JsonObject? _ = hwCapsule;
        // Generate a dedicated P384-MLKEM1024 keypair for zero-password auto-resealing on Win+L / App Close:
        // - reseal_kem_public stays in app_vault_meta.json (public key ONLY — can encrypt on close, CANNOT decrypt!)
        // - reseal_kem_private is encrypted INSIDE keyslot.bin under the user's Password / Windows Hello / 2FA+TPM!
        var (resealPub, resealPriv) = CryptoEngine.GenerateHybridKemKeypair("P384-MLKEM1024", $"appvault-reseal-{vaultId}");

        var factors = new List<(string Label, byte[] Secret)>();
        if (mode is AppVaultAuthMode.PasswordOnly or AppVaultAuthMode.PasswordAndTotp)
        {
            factors.Add(("argon2id", CryptoEngine.DeriveArgon2idKey(passphrase, pwSalt, argon2MemKiB, 3)));
        }
        if (kHw is not null)
        {
            factors.Add(("hw_tpm_pqc_kem", kHw.ToArray()));
        }

        byte[] packed = CryptoEngine.PackLengthPrefixedFactors(factors);
        byte[] kek = CryptoEngine.HkdfDerive(packed, combSalt, Encoding.UTF8.GetBytes($"pqc7z-app-vault-kek-v1|{vaultId}|{mode}"), 32, useSha512: true);
        CryptoEngine.Zeroize(packed);
        foreach (var (_, s) in factors) CryptoEngine.Zeroize(s);

        var inner = new JsonObject
        {
            ["vault_id"] = vaultId,
            ["dek_b64"] = CryptoEngine.B64E(vaultDek),
            ["reseal_kem_private"] = resealPriv.DeepClone(),
            ["totp_secret_b32"] = totpSecretB32 ?? "",
        };
        byte[] nonce = CryptoEngine.GenerateConditionedSeed(12, $"APP-VAULT-SLOT-NONCE|{vaultId}");
        var slot = new JsonObject
        {
            ["v"] = 1,
            ["vault_id"] = vaultId,
            ["auth_mode"] = mode.ToString(),
            ["nonce"] = CryptoEngine.B64E(nonce),
            ["hw_capsule"] = hwCapsule,
            ["reseal_kem_public"] = resealPub,
        };
        byte[] aad = CryptoEngine.CanonicalJsonBytes(slot);
        byte[] ct = CryptoEngine.AeadEncrypt("CASCADE-AES256GCM-CHACHA20", kek, nonce, CryptoEngine.CanonicalJsonBytes(inner), aad);
        CryptoEngine.Zeroize(kek);

        slot["ciphertext"] = CryptoEngine.B64E(ct);
        var sig = CryptoEngine.SignComposite(CryptoEngine.CanonicalJsonBytes(slot), sigPriv);
        var env = new JsonObject { ["slot"] = slot, ["signature"] = sig };
        CodecsAndVolumes.AtomicWrite(Path.Combine(vaultDir, "keyslot.bin"), CryptoEngine.CanonicalJsonBytes(env));
        return (resealPub, resealPriv);
    }

    private static byte[] AuthenticateAppVaultDek(
        string vaultId,
        string passphrase,
        string totpCode,
        bool windowsHelloAlreadyVerified,
        IntPtr parentHwnd,
        string? stateDirOverride,
        long? nowEpochOverride,
        out JsonObject meta,
        out string vaultDir)
    {
        vaultDir = Path.Combine(GetAppVaultsRootDir(stateDirOverride), vaultId);
        string metaPath = Path.Combine(vaultDir, "app_vault_meta.json");
        string slotPath = Path.Combine(vaultDir, "keyslot.bin");
        if (!File.Exists(metaPath) || !File.Exists(slotPath))
            throw new FileNotFoundException($"App Vault '{vaultId}' not found.");

        meta = JsonNode.Parse(File.ReadAllText(metaPath))!.AsObject();
        var env = JsonNode.Parse(File.ReadAllText(slotPath))!.AsObject();
        var slot = env["slot"]!.AsObject();
        var sig = env["signature"]!.AsObject();

        var aadObj = slot.DeepClone().AsObject();
        string ctB64 = aadObj["ciphertext"]!.GetValue<string>();
        var slotForSig = slot.DeepClone().AsObject();
        if (!CryptoEngine.VerifyComposite(CryptoEngine.CanonicalJsonBytes(slotForSig), sig, meta["signer_public"]!.AsObject()))
            throw new UnauthorizedAccessException("App Vault ML-DSA-87 signature verification failed (tampered keyslot).");

        Enum.TryParse<AppVaultAuthMode>(meta["auth_mode"]?.GetValue<string>(), ignoreCase: true, out var mode);
        bool needPw = mode is AppVaultAuthMode.PasswordOnly or AppVaultAuthMode.PasswordAndTotp;
        bool needHello = mode is AppVaultAuthMode.WindowsHelloTpm or AppVaultAuthMode.WindowsHelloAndTotp;
        bool needTotp = mode is AppVaultAuthMode.TotpOnlyTpm or AppVaultAuthMode.PasswordAndTotp or AppVaultAuthMode.WindowsHelloAndTotp;
        bool needHwTpm = needHello || mode == AppVaultAuthMode.TotpOnlyTpm;

        if (needHello && !windowsHelloAlreadyVerified)
        {
            var (okHello, errHello) = WindowsHelloTpmSeal.PromptWindowsHelloOrOsUserVerification(
                meta["app_name"]?.GetValue<string>() ?? vaultId, parentHwnd);
            if (!okHello)
                throw new UnauthorizedAccessException(errHello);
        }

        var factors = new List<(string Label, byte[] Secret)>();
        if (needPw)
        {
            if (string.IsNullOrEmpty(passphrase))
                throw new UnauthorizedAccessException("Passphrase is required to unlock this App Vault.");
            byte[] pwSalt = CryptoEngine.B64D(meta["pw_salt_b64"]?.GetValue<string>(), 64);
            int mem = meta["argon2_memory_kib"]?.GetValue<int>() ?? 65536;
            factors.Add(("argon2id", CryptoEngine.DeriveArgon2idKey(passphrase, pwSalt, mem, 3)));
        }
        if (needHwTpm)
        {
            var (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(stateDirOverride);
            byte[] kHw = CryptoEngine.HybridKemDecapsulate(slot["hw_capsule"]!.AsObject(), hwPriv);
            factors.Add(("hw_tpm_pqc_kem", kHw));
        }

        byte[] combSalt = CryptoEngine.B64D(meta["comb_salt_b64"]?.GetValue<string>(), 64);
        byte[] packed = CryptoEngine.PackLengthPrefixedFactors(factors);
        byte[] kek = CryptoEngine.HkdfDerive(packed, combSalt, Encoding.UTF8.GetBytes($"pqc7z-app-vault-kek-v1|{vaultId}|{mode}"), 32, useSha512: true);
        CryptoEngine.Zeroize(packed);
        foreach (var (_, s) in factors) CryptoEngine.Zeroize(s);

        aadObj.Remove("ciphertext");
        byte[] innerPlain;
        try
        {
            innerPlain = CryptoEngine.AeadDecrypt(
                "CASCADE-AES256GCM-CHACHA20",
                kek,
                CryptoEngine.B64D(slot["nonce"]?.GetValue<string>(), 32),
                CryptoEngine.B64D(ctB64, 65536),
                CryptoEngine.CanonicalJsonBytes(aadObj));
        }
        catch (Exception ex)
        {
            throw new UnauthorizedAccessException("Invalid credentials or unauthorized hardware.", ex);
        }
        finally
        {
            CryptoEngine.Zeroize(kek);
        }

        var inner = JsonNode.Parse(Encoding.UTF8.GetString(innerPlain))!.AsObject();
        CryptoEngine.Zeroize(innerPlain);

        if (needTotp)
        {
            string totpSecret = inner["totp_secret_b32"]?.GetValue<string>() ?? "";
            long? lastCtr = meta["last_totp_counter"]?.GetValue<long?>();
            var (okTotp, usedCtr) = CrossPlatformAuth.VerifyTotpCode(totpSecret, totpCode, lastCtr, nowEpochOverride);
            if (!okTotp)
                throw new UnauthorizedAccessException("Invalid or replayed 6-digit Authenticator 2FA code.");
            meta["last_totp_counter"] = usedCtr;
        }

        // Persist reseal_kem_public in meta if not yet saved, and keep reseal_kem_private temporarily in memory ONLY when decrypting an auto-resealed payload!
        if (meta["reseal_kem_public"] is null && slot["reseal_kem_public"] is JsonNode pubNode)
        {
            meta["reseal_kem_public"] = pubNode.DeepClone();
        }
        CodecsAndVolumes.AtomicWrite(metaPath, Encoding.UTF8.GetBytes(meta.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));

        // Store serialized reseal_kem_private joined behind 32-byte initial DEK so UnsealEncryptedPayloadToSessionDir can open either initial DEK or auto-resealed KEM container!
        byte[] initDek = CryptoEngine.B64D(inner["dek_b64"]?.GetValue<string>(), 64);
        byte[] resealPrivBytes = CryptoEngine.CanonicalJsonBytes(inner["reseal_kem_private"]!.AsObject());
        byte[] bundle = new byte[4 + initDek.Length + resealPrivBytes.Length];
        BinaryPrimitives.WriteInt32BigEndian(bundle.AsSpan(0, 4), initDek.Length);
        Buffer.BlockCopy(initDek, 0, bundle, 4, initDek.Length);
        Buffer.BlockCopy(resealPrivBytes, 0, bundle, 4 + initDek.Length, resealPrivBytes.Length);
        CryptoEngine.Zeroize(initDek);
        CryptoEngine.Zeroize(resealPrivBytes);
        return bundle;
    }

    private static string ResolvePayloadQvaultPath(string vaultDir, JsonObject? meta)
    {
        string? configured = meta?["payload_file"]?.GetValue<string>();
        if (!string.IsNullOrWhiteSpace(configured) && Path.GetFileName(configured) == configured)
        {
            string candidate = Path.Combine(vaultDir, configured);
            if (File.Exists(candidate))
                return candidate;
        }

        string legacy = Path.Combine(vaultDir, "payload.qvault");
        if (File.Exists(legacy))
            return legacy;

        if (Directory.Exists(vaultDir))
        {
            string? anyQvault = Directory.EnumerateFiles(vaultDir, "*.qvault", SearchOption.TopDirectoryOnly)
                .FirstOrDefault(p => !p.EndsWith(".new", StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrEmpty(anyQvault))
                return anyQvault;
        }

        if (!string.IsNullOrWhiteSpace(configured) && Path.GetFileName(configured) == configured)
            return Path.Combine(vaultDir, configured);

        return legacy;
    }

    private static IReadOnlyList<(int Pid, string ProcessName, string ExecutablePath)> FindRunningVaultProcesses(string vaultDir, JsonObject meta)
    {
        string sessionDir = Path.Combine(vaultDir, "live_session");
        string origExe = meta["original_exe_path"]?.GetValue<string>() ?? "";
        string origProg = meta["vaulted_program_dir"]?.GetValue<string>() ?? "";
        string origRoam = meta["vaulted_appdata_roaming"]?.GetValue<string>() ?? "";
        string origLocal = meta["vaulted_appdata_local"]?.GetValue<string>() ?? "";
        string probeExe = !string.IsNullOrWhiteSpace(origExe) ? origExe : Path.Combine(vaultDir, "app.exe");
        var list = new List<(int Pid, string ProcessName, string ExecutablePath)>();
        list.AddRange(FindRunningTargetProcesses(probeExe, Directory.Exists(sessionDir) ? sessionDir : null, origRoam, origLocal));
        if (!string.IsNullOrWhiteSpace(origProg))
        {
            foreach (var hit in FindRunningTargetProcesses(probeExe, origProg, null, null))
            {
                if (!list.Any(x => x.Pid == hit.Pid))
                    list.Add(hit);
            }
        }
        return list;
    }

    private static int TryStopAssociatedWindowsServices(
        string? origExe,
        params string?[] candidateDirs)
    {
        if (!OperatingSystem.IsWindows())
            return 0;

        var roots = candidateDirs
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(d => { try { return Path.GetFullPath(d!); } catch { return ""; } })
            .Where(d => d.Length > 0)
            .ToList();
        string fullOrigExe = "";
        if (!string.IsNullOrWhiteSpace(origExe))
        {
            try { fullOrigExe = Path.GetFullPath(origExe); } catch { }
        }
        if (roots.Count == 0 && fullOrigExe.Length == 0)
            return 0;

        string winDir = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows)).TrimEnd('\\') + "\\";
        int stopped = 0;
        try
        {
            using var servicesKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesKey is null) return 0;

            foreach (string svcName in servicesKey.GetSubKeyNames())
            {
                try
                {
                    using var sk = servicesKey.OpenSubKey(svcName);
                    string? rawImg = sk?.GetValue("ImagePath")?.ToString();
                    if (string.IsNullOrWhiteSpace(rawImg)) continue;

                    string expanded = Environment.ExpandEnvironmentVariables(rawImg.Trim());
                    string exePart;
                    if (expanded.StartsWith('"'))
                    {
                        int endQ = expanded.IndexOf('"', 1);
                        if (endQ <= 1) continue;
                        exePart = expanded[1..endQ];
                    }
                    else
                    {
                        int exeIdx = expanded.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                        if (exeIdx <= 0) continue;
                        exePart = expanded[..(exeIdx + 4)];
                    }

                    string fullSvcExe = Path.GetFullPath(exePart);
                    if (fullSvcExe.StartsWith(winDir, StringComparison.OrdinalIgnoreCase))
                        continue;
                    string fn = Path.GetFileName(fullSvcExe);
                    if (fn.Equals("QubitVault.exe", StringComparison.OrdinalIgnoreCase) ||
                        fn.Equals("qz.exe", StringComparison.OrdinalIgnoreCase))
                        continue;

                    bool match = (fullOrigExe.Length > 0 && string.Equals(fullSvcExe, fullOrigExe, StringComparison.OrdinalIgnoreCase))
                        || roots.Any(r => IsSameOrSubPath(fullSvcExe, r));
                    if (!match) continue;

                    var psi = new ProcessStartInfo("sc.exe")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                    };
                    psi.ArgumentList.Add("stop");
                    psi.ArgumentList.Add(svcName);
                    using var p = Process.Start(psi);
                    p?.WaitForExit(3000);
                    if (p?.ExitCode == 0)
                        stopped++;
                }
                catch { /* skip inaccessible service entry */ }
            }
        }
        catch { /* non-fatal on restricted host */ }

        return stopped;
    }

    private static void SealStagingTreeToEncryptedPayload(string stagingDir, string payloadOutPath, JsonObject resealKemPub)
    {
        var subDirs = Directory.EnumerateDirectories(stagingDir).ToList();
        CodecsAndVolumes.CreatePqc7zArchive(
            subDirs,
            payloadOutPath,
            "ZSTD",
            level: 4,
            new ArchiveSecurityOptions
            {
                AeadProfile = "CASCADE-AES256GCM-CHACHA20",
                RecipientKemPub = resealKemPub.DeepClone().AsObject(),
            });
    }

    private static void VerifyEncryptedPayloadIntegrity(string payloadPath, JsonObject resealKemPriv)
    {
        _ = CodecsAndVolumes.ExtractPqc7zArchive(payloadPath, "", recipientKemPriv: resealKemPriv, listOnly: true);
    }

    private static void UnsealEncryptedPayloadToSessionDir(string payloadPath, string sessionOutDir, byte[] authBundle)
    {
        int dekLen = BinaryPrimitives.ReadInt32BigEndian(authBundle.AsSpan(0, 4));
        string passHex = Convert.ToHexStringLower(authBundle.AsSpan(4, dekLen));
        var resealPriv = JsonNode.Parse(Encoding.UTF8.GetString(authBundle.AsSpan(4 + dekLen)))!.AsObject();

        var slots = CodecsAndVolumes.InspectQZipHeaderSlots(payloadPath);
        bool usesKem = slots.ContainsKey("recipient_pqc_kem");
        if (usesKem)
            CodecsAndVolumes.ExtractPqc7zArchive(payloadPath, sessionOutDir, passphrase: null, recipientKemPriv: resealPriv, trustedEmptyOutputDir: true);
        else
            CodecsAndVolumes.ExtractPqc7zArchive(payloadPath, sessionOutDir, passphrase: passHex, trustedEmptyOutputDir: true);
    }

    // =========================================================================
    // OS FILESYSTEM, SHORTCUT, ACL, RUNNING-APP DETECTION & WIN32 JOB HELPERS
    // =========================================================================

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    private static string? TryGetProcessImagePathFast(Process p)
    {
        if (OperatingSystem.IsWindows())
        {
            const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, p.Id);
                if (h != IntPtr.Zero)
                {
                    var sb = new StringBuilder(1024);
                    int cap = sb.Capacity;
                    if (QueryFullProcessImageNameW(h, 0, sb, ref cap) && cap > 0)
                        return sb.ToString(0, cap);
                }
            }
            catch { }
            finally
            {
                if (h != IntPtr.Zero) CloseWin32Handle(h);
            }
        }
        try { return p.MainModule?.FileName; }
        catch { return null; }
    }

    /// <summary>
    /// Detects all running processes belonging to the target application (including Electron tray/renderer/GPU/updater
    /// child processes running out of its Program or AppData directories), never touching QubitVault or core OS processes.
    /// </summary>
    public static IReadOnlyList<(int Pid, string ProcessName, string ExecutablePath)> FindRunningTargetProcesses(
        string resolvedExecutablePath,
        string? appProgramDir = null,
        string? appDataRoamingDir = null,
        string? appDataLocalDir = null)
    {
        string fullExe = Path.GetFullPath(resolvedExecutablePath);
        string exeStem = Path.GetFileNameWithoutExtension(fullExe);
        int selfPid = Environment.ProcessId;
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        var roots = new List<string>();
        foreach (string? d in new[] { appProgramDir, appDataRoamingDir, appDataLocalDir })
        {
            if (!string.IsNullOrWhiteSpace(d) && Directory.Exists(d))
                roots.Add(Path.GetFullPath(d));
        }

        var matches = new List<(int Pid, string ProcessName, string ExecutablePath)>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id == selfPid || p.Id <= 4) continue;
                string pName = p.ProcessName ?? "";
                if (pName.Equals("QubitVault", StringComparison.OrdinalIgnoreCase) ||
                    pName.Equals("qz", StringComparison.OrdinalIgnoreCase) ||
                    pName.Equals("qz-linux-x64", StringComparison.OrdinalIgnoreCase) ||
                    pName.Equals("explorer", StringComparison.OrdinalIgnoreCase))
                    continue;

                string? img = TryGetProcessImagePathFast(p);
                if (string.IsNullOrWhiteSpace(img))
                    continue;

                string fullImg;
                try { fullImg = Path.GetFullPath(img); }
                catch { continue; }

                bool isMatch = string.Equals(fullImg, fullExe, cmp)
                    || roots.Any(r => IsSameOrSubPath(fullImg, r));

                if (isMatch && !p.HasExited)
                    matches.Add((p.Id, pName, fullImg));
            }
            catch { /* inaccessible other-user/system process */ }
            finally { p.Dispose(); }
        }
        return matches;
    }

    /// <summary>
    /// Gracefully requests target app windows to close first (allowing SQLite/SQLCipher WAL databases like Signal's
    /// db.sqlite to flush cleanly), then terminates any lingering tray/helper background processes and waits for OS
    /// file locks to settle.
    /// </summary>
    public static int CloseRunningTargetApplication(
        string resolvedExecutablePath,
        string? appProgramDir = null,
        string? appDataRoamingDir = null,
        string? appDataLocalDir = null,
        int gracefulWaitMs = 2200)
    {
        var initial = FindRunningTargetProcesses(resolvedExecutablePath, appProgramDir, appDataRoamingDir, appDataLocalDir);
        if (initial.Count == 0)
            return 0;

        // Stage 1: Polite WM_CLOSE (CloseMainWindow) so Electron / desktop apps flush DB state
        foreach (var (pid, _, _) in initial)
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                if (!p.HasExited && p.MainWindowHandle != IntPtr.Zero)
                    _ = p.CloseMainWindow();
            }
            catch { }
        }

        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < Math.Max(200, gracefulWaitMs))
        {
            if (FindRunningTargetProcesses(resolvedExecutablePath, appProgramDir, appDataRoamingDir, appDataLocalDir).Count == 0)
                return initial.Count;
            Thread.Sleep(120);
        }

        // Stage 2: Terminate remaining tray / background renderer / updater processes
        for (int pass = 0; pass < 3; pass++)
        {
            var remaining = FindRunningTargetProcesses(resolvedExecutablePath, appProgramDir, appDataRoamingDir, appDataLocalDir);
            if (remaining.Count == 0)
                break;

            foreach (var (pid, _, _) in remaining)
            {
                try
                {
                    using var p = Process.GetProcessById(pid);
                    if (!p.HasExited)
                    {
                        p.Kill(entireProcessTree: true);
                        p.WaitForExit(2500);
                    }
                }
                catch { }
            }
            Thread.Sleep(200);
        }

        var stubborn = FindRunningTargetProcesses(resolvedExecutablePath, appProgramDir, appDataRoamingDir, appDataLocalDir);
        if (stubborn.Count > 0)
        {
            string exeStem = Path.GetFileNameWithoutExtension(resolvedExecutablePath);
            throw new InvalidOperationException($"Could not close running '{exeStem}' process (PID {stubborn[0].Pid}). Close it from Task Manager or System Tray and try again.");
        }

        // Brief settle pause so Windows kernel / Defender releases file handles on .asar / .sqlite-wal files
        Thread.Sleep(250);
        return initial.Count;
    }

    private static void EnsureTargetAppNotCurrentlyRunning(
        string exePath,
        string exeStem,
        string? appProgramDir = null,
        string? appDataRoamingDir = null,
        string? appDataLocalDir = null)
    {
        var running = FindRunningTargetProcesses(exePath, appProgramDir, appDataRoamingDir, appDataLocalDir);
        if (running.Count > 0)
            throw new InvalidOperationException($"Please close '{exeStem}' before placing it into a PQC App Vault.");
    }

    private static void VerifyDirectoryTreeNotLockedOpen(string dirPath)
    {
        foreach (string f in Directory.EnumerateFiles(dirPath, "*", CodecsAndVolumes.SafeRecursiveEnumOpts))
        {
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    var fi = new FileInfo(f);
                    if (fi.IsReadOnly) fi.IsReadOnly = false;
                    using var fs = new FileStream(f, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    break;
                }
                catch (IOException ex)
                {
                    // Retry up to ~2.4s to ride out post-exit handle teardown or transient Defender AV scan
                    if (attempt >= 12)
                        throw new IOException($"Cannot seal while '{Path.GetFileName(f)}' is open in another program. Close the application first ({ex.Message}).", ex);
                    Thread.Sleep(200);
                }
            }
        }
    }

    private static void CopyDirectoryRecursive(string srcDir, string dstDir, string stageVerb = "Copying files", bool checkCancel = false)
    {
        Directory.CreateDirectory(dstDir);
        foreach (string dirPath in Directory.EnumerateDirectories(srcDir, "*", CodecsAndVolumes.SafeRecursiveEnumOpts))
        {
            if (checkCancel) OperationProgressContext.ThrowIfCancellationRequested();
            string rel = Path.GetRelativePath(srcDir, dirPath);
            Directory.CreateDirectory(Path.Combine(dstDir, rel));
        }

        var files = Directory.EnumerateFiles(srcDir, "*", CodecsAndVolumes.SafeRecursiveEnumOpts).ToList();
        long totalBytes = 0;
        foreach (string f in files)
        {
            try { totalBytes += new FileInfo(f).Length; } catch { }
        }

        byte[] buf = new byte[256 * 1024];
        long copiedBytes = 0;
        var sw = Stopwatch.StartNew();
        long lastReportMs = -200;

        for (int i = 0; i < files.Count; i++)
        {
            if (checkCancel) OperationProgressContext.ThrowIfCancellationRequested();
            string filePath = files[i];
            string rel = Path.GetRelativePath(srcDir, filePath);
            string target = Path.Combine(dstDir, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);

            using (var srcFs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, buf.Length))
            using (var dstFs = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None, buf.Length))
            {
                int read;
                while ((read = srcFs.Read(buf, 0, buf.Length)) > 0)
                {
                    if (checkCancel) OperationProgressContext.ThrowIfCancellationRequested();
                    dstFs.Write(buf, 0, read);
                    copiedBytes += read;
                    if (sw.ElapsedMilliseconds - lastReportMs >= 100)
                    {
                        lastReportMs = sw.ElapsedMilliseconds;
                        int pct = totalBytes > 0
                            ? (int)Math.Clamp((copiedBytes * 100L) / totalBytes, 1, 99)
                            : (int)Math.Clamp(((i + 1) * 100L) / Math.Max(1, files.Count), 1, 99);
                        OperationProgressContext.Report(pct,
                            $"{stageVerb}: {Path.GetFileName(filePath)} ({copiedBytes / 1048576.0:F1} / {Math.Max(0.1, totalBytes / 1048576.0):F1} MB)…");
                    }
                }
            }
            try { File.SetLastWriteTimeUtc(target, File.GetLastWriteTimeUtc(filePath)); } catch { }
        }
        OperationProgressContext.Report(100, $"{stageVerb} ({files.Count:N0} file(s)).");
    }

    private static void ShredDirectoryTree3Pass(string dirPath, string stageVerb = "3-pass shredding")
    {
        if (!Directory.Exists(dirPath)) return;
        var files = Directory.EnumerateFiles(dirPath, "*", CodecsAndVolumes.SafeRecursiveEnumOpts).ToList();
        long totalPassBytes = 0;
        foreach (string f in files)
        {
            try { totalPassBytes += Math.Max(4096L, new FileInfo(f).Length) * 3L; } catch { }
        }

        long doneBytes = 0;
        var sw = Stopwatch.StartNew();
        long lastReportMs = -200;

        for (int i = 0; i < files.Count; i++)
        {
            string f = files[i];
            try
            {
                File.SetAttributes(f, FileAttributes.Normal);
                long len = Math.Max(4096L, new FileInfo(f).Length);
                byte[] buf = new byte[(int)Math.Min(1024 * 1024, len)];
                using (var fs = new FileStream(f, FileMode.Open, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough))
                {
                    for (int pass = 0; pass < 3; pass++)
                    {
                        fs.Seek(0, SeekOrigin.Begin);
                        long rem = len;
                        if (pass == 1) Array.Clear(buf, 0, buf.Length);
                        while (rem > 0)
                        {
                            int take = (int)Math.Min(buf.Length, rem);
                            if (pass != 1) RandomNumberGenerator.Fill(buf.AsSpan(0, take));
                            fs.Write(buf, 0, take);
                            rem -= take;
                            doneBytes += take;

                            if (sw.ElapsedMilliseconds - lastReportMs >= 100)
                            {
                                lastReportMs = sw.ElapsedMilliseconds;
                                int pct = totalPassBytes > 0
                                    ? (int)Math.Clamp((doneBytes * 100L) / totalPassBytes, 1, 99)
                                    : (int)Math.Clamp(((i + 1) * 100L) / Math.Max(1, files.Count), 1, 99);
                                OperationProgressContext.Report(pct,
                                    $"{stageVerb} (Pass {pass + 1}/3 · {doneBytes / 1048576.0:F1} / {Math.Max(0.1, totalPassBytes / 1048576.0):F1} MB)…");
                            }
                        }
                        fs.Flush(flushToDisk: true);
                    }
                }
                File.Delete(f);
            }
            catch { try { File.Delete(f); } catch { } }
        }
        try { Directory.Delete(dirPath, recursive: true); } catch { }
        OperationProgressContext.Report(100, $"{stageVerb} complete.");
    }

    private static void LockDirectoryToCurrentUserOnly(string dirPath)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var sid = WindowsIdentity.GetCurrent().User;
                if (sid is null) return;
                var ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                ds.AddAccessRule(new FileSystemAccessRule(
                    sid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                new DirectoryInfo(dirPath).SetAccessControl(ds);
            }
            else
            {
                File.SetUnixFileMode(dirPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
        catch { /* best-effort ACL */ }
    }

    private static void MarkDirectoryNotContentIndexed(string dirPath)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var di = new DirectoryInfo(dirPath);
                di.Attributes |= FileAttributes.Hidden | FileAttributes.NotContentIndexed;
            }
        }
        catch { }
    }

    private static bool TryCreateDirectoryJunctionOrSymlink(string linkPath, string targetPath)
    {
        try
        {
            RemoveJunctionOrSymlinkOnly(linkPath);
            string? parent = Path.GetDirectoryName(linkPath);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);

            if (OperatingSystem.IsWindows())
            {
                // mklink /J works WITHOUT Administrator elevation on Windows!
                var psi = new ProcessStartInfo("cmd.exe")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                psi.ArgumentList.Add("/c");
                psi.ArgumentList.Add("mklink");
                psi.ArgumentList.Add("/J");
                psi.ArgumentList.Add(linkPath);
                psi.ArgumentList.Add(targetPath);
                using var p = Process.Start(psi);
                p?.WaitForExit(4000);
                return p?.ExitCode == 0 && Directory.Exists(linkPath);
            }
            else
            {
                Directory.CreateSymbolicLink(linkPath, targetPath);
                return true;
            }
        }
        catch
        {
            return false;
        }
    }

    private static void RemoveJunctionOrSymlinkOnly(string linkPath)
    {
        try
        {
            if (!Directory.Exists(linkPath) && !File.Exists(linkPath)) return;
            var di = new DirectoryInfo(linkPath);
            if ((di.Attributes & FileAttributes.ReparsePoint) != 0 || di.LinkTarget is not null)
            {
                di.Delete(recursive: false);
            }
        }
        catch { }
    }

    private static string ResolveOutputShortcutPath(AppVaultCreateOptions opts, string cleanName, string vaultDir)
    {
        if (!string.IsNullOrWhiteSpace(opts.ShortcutToReplacePath))
            return Path.GetFullPath(opts.ShortcutToReplacePath);

        if (opts.CreateDesktopShortcut)
        {
            string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            if (!string.IsNullOrWhiteSpace(desktop) && Directory.Exists(desktop))
            {
                return Path.Combine(desktop, OperatingSystem.IsWindows() ? $"{cleanName}.lnk" : $"{cleanName}.desktop");
            }
        }
        return Path.Combine(vaultDir, OperatingSystem.IsWindows() ? $"{cleanName}.lnk" : $"{cleanName}.desktop");
    }

    [DllImport("shell32.dll")]
    private static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

    private static string TryPreserveApplicationIcon(string exePath, string? shortcutPath, string vaultDir)
    {
        string? badged = AppIconBadger.CreateBadgedAppVaultIcon(exePath, shortcutPath, vaultDir);
        if (!string.IsNullOrEmpty(badged) && File.Exists(badged))
            return badged;

        try
        {
            string dstIco = Path.Combine(vaultDir, "app_icon.ico");
            string dir = Path.GetDirectoryName(exePath) ?? "";
            string? existingIco = Directory.Exists(dir)
                ? Directory.EnumerateFiles(dir, "*.ico", SearchOption.TopDirectoryOnly).FirstOrDefault()
                : null;
            if (!string.IsNullOrEmpty(existingIco) && File.Exists(existingIco))
            {
                File.Copy(existingIco, dstIco, overwrite: true);
                return dstIco;
            }
        }
        catch { }
        var (guiExe, _, iconSpec) = ShellIntegration.ResolveAppBinaries();
        return File.Exists(guiExe) ? guiExe : iconSpec;
    }

    private static void NotifyWindowsShellItemUpdated(string itemPath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(itemPath))
            return;
        IntPtr pPath = IntPtr.Zero;
        try
        {
            try { File.SetLastWriteTimeUtc(itemPath, DateTime.UtcNow); } catch { }
            pPath = Marshal.StringToHGlobalUni(Path.GetFullPath(itemPath));
            // SHCNE_UPDATEITEM (0x00002000) | SHCNF_PATHW | SHCNF_FLUSHNOWAIT (0x3005)
            SHChangeNotify(0x00002000, 0x3005, pPath, IntPtr.Zero);
        }
        catch { }
        finally
        {
            if (pPath != IntPtr.Zero)
                Marshal.FreeHGlobal(pPath);
        }
    }

    private static IEnumerable<string> EnumerateUserWindowsShortcutSearchFolders()
    {
        string userProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string[] roots =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            !string.IsNullOrEmpty(userProf) ? Path.Combine(userProf, "Desktop") : "",
            !string.IsNullOrEmpty(userProf) ? Path.Combine(userProf, "OneDrive", "Desktop") : "",
            !string.IsNullOrEmpty(appData) ? Path.Combine(appData, "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "TaskBar") : "",
            Environment.GetFolderPath(Environment.SpecialFolder.Programs),
        ];

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string r in roots)
        {
            if (string.IsNullOrWhiteSpace(r) || !Directory.Exists(r)) continue;
            string full = Path.GetFullPath(r);
            if (seen.Add(full))
                yield return full;
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static List<string> DiscoverCompanionWindowsShortcutsForExe(string origFullExe, string cleanName, string primaryShortcutPath)
    {
        var matches = new List<string>();
        string normPrimary = !string.IsNullOrWhiteSpace(primaryShortcutPath) ? Path.GetFullPath(primaryShortcutPath) : "";
        string programsRoot = Environment.GetFolderPath(Environment.SpecialFolder.Programs);

        foreach (string dir in EnumerateUserWindowsShortcutSearchFolders())
        {
            try
            {
                var opt = string.Equals(dir, programsRoot, StringComparison.OrdinalIgnoreCase)
                    ? new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 2, IgnoreInaccessible = true }
                    : new EnumerationOptions { RecurseSubdirectories = false, IgnoreInaccessible = true };

                foreach (string lnk in Directory.EnumerateFiles(dir, "*.lnk", opt))
                {
                    string fullLnk = Path.GetFullPath(lnk);
                    if (string.Equals(fullLnk, normPrimary, StringComparison.OrdinalIgnoreCase))
                        continue;

                    var (targetExe, args) = ResolveWindowsLnkShortcut(fullLnk);
                    bool pointsToSameExe = !string.IsNullOrWhiteSpace(targetExe) &&
                        string.Equals(Path.GetFullPath(targetExe), origFullExe, StringComparison.OrdinalIgnoreCase);

                    // Also heal any stale Taskbar/Desktop shortcut left pointing to a retired vault ID for the same app name
                    bool pointsToRetiredSameAppVault = false;
                    string? oldVid = MatchAppVaultArg(args);
                    if (!pointsToSameExe && !string.IsNullOrEmpty(oldVid) &&
                        string.Equals(Path.GetFileNameWithoutExtension(fullLnk), cleanName, StringComparison.OrdinalIgnoreCase))
                    {
                        string oldVaultDir = Path.Combine(GetAppVaultsRootDir(), oldVid);
                        if (!Directory.Exists(oldVaultDir))
                            pointsToRetiredSameAppVault = true;
                    }

                    if (pointsToSameExe || pointsToRetiredSameAppVault)
                        matches.Add(fullLnk);
                }
            }
            catch { }
        }
        return matches;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static List<string> DiscoverWindowsShortcutsPointingToVault(string vaultId)
    {
        var matches = new List<string>();
        string programsRoot = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        foreach (string dir in EnumerateUserWindowsShortcutSearchFolders())
        {
            try
            {
                var opt = string.Equals(dir, programsRoot, StringComparison.OrdinalIgnoreCase)
                    ? new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 2, IgnoreInaccessible = true }
                    : new EnumerationOptions { RecurseSubdirectories = false, IgnoreInaccessible = true };

                foreach (string lnk in Directory.EnumerateFiles(dir, "*.lnk", opt))
                {
                    string? vid = TryExtractVaultIdFromShortcut(lnk);
                    if (!string.IsNullOrEmpty(vid) && string.Equals(vid, vaultId, StringComparison.OrdinalIgnoreCase))
                        matches.Add(Path.GetFullPath(lnk));
                }
            }
            catch { }
        }
        return matches;
    }

    private static void WriteAppVaultShortcut(
        string shortcutOutPath,
        string vaultId,
        string cleanName,
        string iconPath,
        IReadOnlyList<string>? companionShortcuts = null)
    {
        var (guiExe, _, _) = ShellIntegration.ResolveAppBinaries();
        Directory.CreateDirectory(Path.GetDirectoryName(shortcutOutPath)!);

        if (OperatingSystem.IsWindows() && shortcutOutPath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            string resolvedIcon = File.Exists(iconPath) ? iconPath : guiExe;
            string workDir = Path.GetDirectoryName(guiExe) ?? "";
            string launchArgs = $"gui --app-vault \"{vaultId}\"";

            WriteWindowsLnkShortcut(shortcutOutPath, guiExe, launchArgs, workDir, resolvedIcon);
            NotifyWindowsShellItemUpdated(shortcutOutPath);

            if (companionShortcuts is not null)
            {
                foreach (string compLnk in companionShortcuts)
                {
                    try
                    {
                        if (!string.IsNullOrWhiteSpace(compLnk) &&
                            compLnk.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) &&
                            Directory.Exists(Path.GetDirectoryName(compLnk)))
                        {
                            WriteWindowsLnkShortcut(compLnk, guiExe, launchArgs, workDir, resolvedIcon);
                            NotifyWindowsShellItemUpdated(compLnk);
                        }
                    }
                    catch { }
                }
            }

            try { SHChangeNotify(0x08000000, 0x3000, IntPtr.Zero, IntPtr.Zero); } catch { }
        }
        else
        {
            string desktopTxt =
                "[Desktop Entry]\n" +
                "Type=Application\n" +
                $"Name={cleanName} (QUBIT VAULT)\n" +
                $"Exec=\"{guiExe}\" gui --app-vault \"{vaultId}\"\n" +
                $"Icon={iconPath}\n" +
                "Terminal=false\n";
            CodecsAndVolumes.AtomicWrite(shortcutOutPath, Encoding.UTF8.GetBytes(desktopTxt));
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(shortcutOutPath,
                        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
                catch { }
            }
        }
    }

    /// <summary>
    /// Inspects a Windows .lnk or Linux .desktop shortcut (or raw VaultId string) to check whether it is ALREADY
    /// a QZip / Qubit Vault PQC App Vault launcher ("... gui --app-vault &lt;vaultId&gt;"). Returns &lt;vaultId&gt; if matched.
    /// </summary>
    public static string? TryExtractVaultIdFromShortcut(string? shortcutPathOrId)
    {
        if (string.IsNullOrWhiteSpace(shortcutPathOrId))
            return null;

        string trimmed = shortcutPathOrId.Trim().Trim('"').Trim();
        if (!File.Exists(trimmed) && !Directory.Exists(trimmed) &&
            System.Text.RegularExpressions.Regex.IsMatch(trimmed, @"^[A-Za-z0-9_-]{4,64}$") &&
            (trimmed.StartsWith("appv_", StringComparison.OrdinalIgnoreCase) ||
             trimmed.Contains("_Vault_", StringComparison.OrdinalIgnoreCase) ||
             ListAppVaults().Any(v => string.Equals(v.VaultId, trimmed, StringComparison.OrdinalIgnoreCase))))
        {
            return trimmed;
        }

        if (!File.Exists(trimmed))
            return null;

        try
        {
            if (trimmed.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            {
                if (OperatingSystem.IsWindows())
                {
                    var (_, args) = ResolveWindowsLnkShortcut(trimmed);
                    string? hit = MatchAppVaultArg(args);
                    if (hit is not null) return hit;
                }
                byte[] raw = File.ReadAllBytes(trimmed);
                return MatchAppVaultArg(Encoding.Unicode.GetString(raw))
                    ?? MatchAppVaultArg(Encoding.Latin1.GetString(raw));
            }
            if (trimmed.EndsWith(".desktop", StringComparison.OrdinalIgnoreCase))
            {
                string txt = File.ReadAllText(trimmed, Encoding.UTF8);
                return MatchAppVaultArg(txt);
            }
        }
        catch { }

        return null;
    }

    private static string? MatchAppVaultArg(string? text)
    {
        if (string.IsNullOrEmpty(text)) return null;
        var m = System.Text.RegularExpressions.Regex.Match(
            text,
            @"--app-vault\s+""?([A-Za-z0-9_-]{1,64})""?",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        return m.Success ? m.Groups[1].Value : null;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static (string TargetExe, string Arguments) ResolveWindowsLnkShortcut(string lnkPath)
    {
        // Fast native MS-SHLLINK (.lnk) binary parser + WScript.Shell COM fallback
        try
        {
            Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is not null)
            {
                dynamic? shell = Activator.CreateInstance(shellType);
                if (shell is not null)
                {
                    dynamic sc = shell.CreateShortcut(lnkPath);
                    string target = (string)(sc.TargetPath ?? "");
                    string args = (string)(sc.Arguments ?? "");
                    if (!string.IsNullOrWhiteSpace(target))
                        return (target, args);
                }
            }
        }
        catch { /* fallback to raw binary scan */ }

        byte[] raw = File.ReadAllBytes(lnkPath);
        string uni = Encoding.Unicode.GetString(raw);
        string latin = Encoding.Latin1.GetString(raw);
        var m = System.Text.RegularExpressions.Regex.Match(uni, @"[A-Za-z]:\\[^\x00""<>|?*]+\.exe", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (!m.Success)
            m = System.Text.RegularExpressions.Regex.Match(latin, @"[A-Za-z]:\\[^\x00""<>|?*]+\.exe", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        string? vid = MatchAppVaultArg(uni) ?? MatchAppVaultArg(latin);
        string extractedArgs = vid is not null ? $"gui --app-vault \"{vid}\"" : "";
        return m.Success ? (m.Value, extractedArgs) : ("", extractedArgs);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void WriteWindowsLnkShortcut(string lnkPath, string targetExe, string arguments, string workingDir, string iconLocation, string? descriptionOverride = null)
    {
        try
        {
            Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is not null)
            {
                dynamic? shell = Activator.CreateInstance(shellType);
                if (shell is not null)
                {
                    dynamic sc = shell.CreateShortcut(lnkPath);
                    sc.TargetPath = targetExe;
                    sc.Arguments = arguments;
                    sc.WorkingDirectory = workingDir;
                    if (!string.IsNullOrWhiteSpace(iconLocation))
                        sc.IconLocation = iconLocation.Contains(',') ? iconLocation : $"{iconLocation},0";
                    sc.Description = descriptionOverride ?? "Protected by QZip · Qubit Vault Post-Quantum App Vault";
                    sc.Save();
                }
            }
        }
        catch { /* non-Windows or constrained sandbox */ }
    }

    private static string? FindMatchingProfileSubfolder(string baseDir, IReadOnlyList<string> tokens, string excludeDir)
    {
        if (string.IsNullOrWhiteSpace(baseDir) || !Directory.Exists(baseDir)) return null;
        try
        {
            foreach (string sub in Directory.EnumerateDirectories(baseDir))
            {
                if (IsSameOrSubPath(sub, excludeDir) || IsSameOrSubPath(excludeDir, sub))
                    continue;
                string leaf = Path.GetFileName(sub);
                if (tokens.Any(t => string.Equals(leaf, t, StringComparison.OrdinalIgnoreCase)
                    || leaf.StartsWith(t + "-", StringComparison.OrdinalIgnoreCase)
                    || leaf.Equals(t + " Desktop", StringComparison.OrdinalIgnoreCase)))
                {
                    return sub;
                }
            }
        }
        catch { }
        return null;
    }

    private static bool IsSameOrSubPath(string candidate, string root)
    {
        if (string.IsNullOrWhiteSpace(candidate) || string.IsNullOrWhiteSpace(root)) return false;
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string c = Path.GetFullPath(candidate).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string r = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return string.Equals(c, r, cmp) || c.StartsWith(r + Path.DirectorySeparatorChar, cmp);
    }

    private static (long Bytes, int Files) EstimateTreeSizeBounded(string dir)
    {
        long bytes = 0;
        int count = 0;
        try
        {
            foreach (string f in Directory.EnumerateFiles(dir, "*", CodecsAndVolumes.SafeRecursiveEnumOpts).Take(25000))
            {
                try { bytes += new FileInfo(f).Length; count++; } catch { }
            }
        }
        catch { }
        return (bytes, count);
    }

    // Win32 window focus & Job Object bindings for multi-process Electron/Updater tracking
    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool BringWindowToTop(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int dwProcessId);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    private static extern int GetWindowLong(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out WIN32_RECT lpRect);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [StructLayout(LayoutKind.Sequential)]
    private struct WIN32_RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    private static bool IsRealFocusableAppWindow(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero || !IsWindowVisible(hWnd))
            return false;
        const int GWL_EXSTYLE = -20;
        const int WS_EX_TOOLWINDOW = 0x00000080;
        if ((GetWindowLong(hWnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW) != 0)
            return false;
        if (IsIconic(hWnd))
            return true;
        if (!GetWindowRect(hWnd, out var rc))
            return false;
        return (rc.Right - rc.Left) >= 80 && (rc.Bottom - rc.Top) >= 50;
    }

    private static void FocusWin32WindowHandle(IntPtr hWnd, int pid)
    {
        uint curTid = 0, fgTid = 0, targetTid = 0;
        bool attachedFg = false, attachedTarget = false;
        try
        {
            const int SW_SHOW = 5;
            const int SW_RESTORE = 9;
            _ = AllowSetForegroundWindow(pid);

            curTid = GetCurrentThreadId();
            IntPtr fgHwnd = GetForegroundWindow();
            if (fgHwnd != IntPtr.Zero)
                fgTid = GetWindowThreadProcessId(fgHwnd, out _);
            targetTid = GetWindowThreadProcessId(hWnd, out _);

            if (fgTid != 0 && fgTid != curTid)
                attachedFg = AttachThreadInput(curTid, fgTid, true);
            if (targetTid != 0 && targetTid != curTid && targetTid != fgTid)
                attachedTarget = AttachThreadInput(curTid, targetTid, true);

            _ = ShowWindow(hWnd, IsIconic(hWnd) ? SW_RESTORE : SW_SHOW);
            _ = BringWindowToTop(hWnd);
            _ = SetForegroundWindow(hWnd);
        }
        catch { }
        finally
        {
            try { if (attachedTarget) AttachThreadInput(curTid, targetTid, false); } catch { }
            try { if (attachedFg) AttachThreadInput(curTid, fgTid, false); } catch { }
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(
        IntPtr hJob,
        int JobObjectInfoClass,
        out JOBOBJECT_BASIC_ACCOUNTING_INFORMATION lpJobObjectInfo,
        uint cbJobObjectInfoLength,
        out uint lpReturnLength);

    [DllImport("kernel32.dll", EntryPoint = "CloseHandle", SetLastError = true)]
    private static extern bool CloseWin32Handle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
    {
        public long TotalUserTime;
        public long TotalKernelTime;
        public long ThisPeriodTotalUserTime;
        public long ThisPeriodTotalKernelTime;
        public uint TotalPageFaultCount;
        public uint TotalProcesses;
        public uint ActiveProcesses;
        public uint TotalTerminatedProcesses;
    }

    private static IntPtr TryAssignProcessToWin32Job(IntPtr processHandle)
    {
        if (!OperatingSystem.IsWindows() || processHandle == IntPtr.Zero)
            return IntPtr.Zero;
        try
        {
            IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
            if (job != IntPtr.Zero && AssignProcessToJobObject(job, processHandle))
                return job;
            if (job != IntPtr.Zero) CloseWin32Handle(job);
        }
        catch { }
        return IntPtr.Zero;
    }

    private static bool TryGetWin32JobActiveProcessCount(IntPtr jobHandle, out uint activeProcesses)
    {
        activeProcesses = 0;
        if (!OperatingSystem.IsWindows() || jobHandle == IntPtr.Zero) return false;
        try
        {
            uint len = (uint)Marshal.SizeOf<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>();
            if (QueryInformationJobObject(jobHandle, 1, out var info, len, out _))
            {
                activeProcesses = info.ActiveProcesses;
                return true;
            }
        }
        catch { }
        return false;
    }

    private static void TerminateSessionProcesses(AppVaultActiveSession session)
    {
        if (OperatingSystem.IsWindows() && session.Win32JobHandle != IntPtr.Zero)
        {
            try { _ = TerminateJobObject(session.Win32JobHandle, 0); Thread.Sleep(250); return; } catch { }
        }
        if (session.PrimaryProcessId > 0)
        {
            try
            {
                using var p = Process.GetProcessById(session.PrimaryProcessId);
                if (!p.HasExited) { p.Kill(entireProcessTree: true); p.WaitForExit(2000); }
            }
            catch { }
        }
    }
}
