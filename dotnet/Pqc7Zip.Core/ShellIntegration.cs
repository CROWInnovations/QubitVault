using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Pqc7Zip.Core;

public sealed record ShellIntegrationStatus(
    bool ContextMenuInstalled,
    bool FileAssociationInstalled,
    bool CliOnUserPath,
    string ActivePlatform,
    string GuiExecutablePath,
    string CliExecutablePath,
    string Summary,
    string InstalledScope = "None");

/// <summary>
/// Cross-Platform Shell, Right-Click Context Menu, .qz File Association, and CLI PATH Integration
/// for QUBIT VAULT (QZip) across Windows (USER HKCU or SYSTEM HKLM cascading menu) and Linux
/// (USER ~/.local or SYSTEM /usr/local & /usr/share across Nautilus, KDE Dolphin, Cinnamon Nemo).
/// </summary>
public static class ShellIntegration
{
    private const string WinMenuKeyName = "QubitVault";
    private const string LegacyWinMenuKeyName = "PQC7Zip_GUI";
    private const string WinProgId = "QubitVault.qz";

    [DllImport("shell32.dll")]
    private static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

    public static bool IsCurrentProcessElevated()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var id = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }
        return string.Equals(Environment.UserName, "root", StringComparison.Ordinal);
    }

    public static bool IsSupportedArchiveExtension(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (CodecsAndVolumes.IsQZipContainerPath(path)) return true;
        string low = path.Trim().ToLowerInvariant();
        return low.EndsWith(".7z") || low.EndsWith(".zip") || low.EndsWith(".rar") ||
               low.EndsWith(".tar.zst") || low.EndsWith(".tzst") ||
               low.EndsWith(".tar.gz") || low.EndsWith(".tgz") ||
               low.EndsWith(".tar.bz2") || low.EndsWith(".tbz2") ||
               low.EndsWith(".tar.xz") || low.EndsWith(".txz") ||
               low.EndsWith(".tar") || low.EndsWith(".gz") ||
               low.EndsWith(".bz2") || low.EndsWith(".xz");
    }

    public static (string GuiExe, string CliExe, string IconPath) ResolveAppBinaries(string? installDirOverride = null)
    {
        string baseDir = !string.IsNullOrWhiteSpace(installDirOverride)
            ? Path.GetFullPath(installDirOverride)
            : AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        if (OperatingSystem.IsWindows())
        {
            string qvCand = Path.Combine(baseDir, "QubitVault.exe");
            string qzCand = Path.Combine(baseDir, "qz.exe");
            string selfExe = Environment.ProcessPath ?? qvCand;
            string guiExe = File.Exists(qvCand) ? qvCand : (File.Exists(qzCand) ? qzCand : selfExe);
            string cliExe = File.Exists(qzCand) ? qzCand : guiExe;
            string icoFile = Path.Combine(baseDir, "qubit_vault.ico");
            string iconSpec = File.Exists(icoFile) ? icoFile : $"{guiExe},0";
            return (guiExe, cliExe, iconSpec);
        }
        else
        {
            string qzLin = Path.Combine(baseDir, "qz");
            string qzX64 = Path.Combine(baseDir, "qz-linux-x64");
            string qvLin = Path.Combine(baseDir, "QubitVault");
            string selfBin = Environment.ProcessPath ?? qzLin;
            string cliCand = File.Exists(qzLin) ? qzLin : (File.Exists(qzX64) ? qzX64 : (File.Exists(qvLin) ? qvLin : selfBin));
            string iconPng = Path.Combine(baseDir, "qubit_vault.png");
            return (cliCand, cliCand, iconPng);
        }
    }

    public static ShellIntegrationStatus GetStatus(string? installDirOverride = null)
    {
        var (guiExe, cliExe, _) = ResolveAppBinaries(installDirOverride);
        if (OperatingSystem.IsWindows())
        {
            bool userMenu = false, sysMenu = false, assoc = false, onPath = false;
            try
            {
                using var ku = Registry.CurrentUser.OpenSubKey($@"Software\Classes\*\shell\{WinMenuKeyName}");
                using var kuDrv = Registry.CurrentUser.OpenSubKey($@"Software\Classes\Drive\shell\{WinMenuKeyName}");
                userMenu = ku is not null && kuDrv is not null;
                using var km = Registry.LocalMachine.OpenSubKey($@"Software\Classes\*\shell\{WinMenuKeyName}");
                using var kmDrv = Registry.LocalMachine.OpenSubKey($@"Software\Classes\Drive\shell\{WinMenuKeyName}");
                sysMenu = km is not null && kmDrv is not null;

                using var au = Registry.CurrentUser.OpenSubKey(@"Software\Classes\.qz");
                using var am = Registry.LocalMachine.OpenSubKey(@"Software\Classes\.qz");
                assoc = string.Equals(au?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(am?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase);

                string combinedPath = (Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.User) ?? "") + ";" +
                                      (Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.Machine) ?? "");
                string dir = Path.GetDirectoryName(cliExe) ?? "";
                onPath = !string.IsNullOrEmpty(dir) &&
                         combinedPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                     .Contains(dir, StringComparer.OrdinalIgnoreCase);
            }
            catch { /* non-fatal */ }

            bool menu = userMenu || sysMenu;
            string scope = sysMenu && userMenu ? "User+System" : (sysMenu ? "System" : (userMenu ? "User" : "None"));
            return new ShellIntegrationStatus(
                menu, assoc, onPath, "Windows", guiExe, cliExe,
                menu ? $"Windows Explorer QZip (Qubit Vault) right-click menu active ({scope} scope)." : "Windows Explorer right-click menu not installed.",
                scope);
        }

        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        bool uKde = File.Exists(Path.Combine(home, ".local", "share", "kio", "servicemenus", "qubit-vault-qzip.desktop"));
        bool uNaut = Directory.Exists(Path.Combine(home, ".local", "share", "nautilus", "scripts", "QZip (Qubit Vault)"))
                  || Directory.Exists(Path.Combine(home, ".local", "share", "nautilus", "scripts", "QUBIT VAULT (QZip)"));
        bool sKde = File.Exists("/usr/share/kio/servicemenus/qubit-vault-qzip.desktop");
        bool uDesk = File.Exists(Path.Combine(home, ".local", "share", "applications", "qubit-vault.desktop"));
        bool sDesk = File.Exists("/usr/share/applications/qubit-vault.desktop");
        bool lPath = File.Exists(Path.Combine(home, ".local", "bin", "qz")) || File.Exists("/usr/local/bin/qz");
        bool lMenu = uKde || uNaut || sKde;
        string lScope = sKde || sDesk ? "System" : (lMenu ? "User" : "None");

        return new ShellIntegrationStatus(
            lMenu, uDesk || sDesk, lPath, OperatingSystem.IsMacOS() ? "macOS" : "Linux", guiExe, cliExe,
            lMenu ? $"Linux file-manager QZip (Qubit Vault) context menus active ({lScope} scope)." : "File-manager right-click menu not installed.",
            lScope);
    }

    public static ShellIntegrationStatus InstallContextMenuAndAssociations(
        string? installDirOverride = null,
        bool addCliToUserPath = true,
        byte[]? iconPngBytes = null,
        bool systemWide = false)
    {
        if (OperatingSystem.IsWindows())
            return InstallWindowsExplorerIntegration(installDirOverride, addCliToUserPath, systemWide);
        return InstallLinuxFileManagerIntegration(installDirOverride, addCliToUserPath, iconPngBytes, systemWide);
    }

    public static ShellIntegrationStatus UninstallContextMenuAndAssociations(
        string? installDirOverride = null,
        bool removeCliFromUserPath = false,
        bool systemWide = false)
    {
        if (OperatingSystem.IsWindows())
            return UninstallWindowsExplorerIntegration(installDirOverride, removeCliFromUserPath, systemWide);
        return UninstallLinuxFileManagerIntegration(removeCliFromUserPath, systemWide);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static ShellIntegrationStatus InstallWindowsExplorerIntegration(string? installDirOverride, bool addCliToPath, bool systemWide)
    {
        var (guiExe, cliExe, iconSpec) = ResolveAppBinaries(installDirOverride);
        if (!File.Exists(guiExe) && !File.Exists(cliExe))
            throw new FileNotFoundException($"Cannot register shell menu for missing binary: {cliExe}");

        if (systemWide && !IsCurrentProcessElevated())
            throw new UnauthorizedAccessException("System-wide (HKLM) shell integration requires Administrator privileges.");

        RegistryKey hive = systemWide ? Registry.LocalMachine : Registry.CurrentUser;
        EnvironmentVariableTarget pathTarget = systemWide ? EnvironmentVariableTarget.Machine : EnvironmentVariableTarget.User;

        TryDeleteTree(hive, $@"Software\Classes\*\shell\{LegacyWinMenuKeyName}");
        TryDeleteTree(hive, $@"Software\Classes\Directory\shell\{LegacyWinMenuKeyName}");
        TryDeleteTree(hive, $@"Software\Classes\Drive\shell\{LegacyWinMenuKeyName}");

        using (var extQz = hive.CreateSubKey(@"Software\Classes\.qz"))
            extQz.SetValue("", WinProgId, RegistryValueKind.String);
        using (var extPqc = hive.CreateSubKey(@"Software\Classes\.pqc7z"))
            extPqc.SetValue("", WinProgId, RegistryValueKind.String);

        using (var prog = hive.CreateSubKey($@"Software\Classes\{WinProgId}"))
        {
            prog.SetValue("", "QZip · Qubit Vault Post-Quantum Archive (.qz)", RegistryValueKind.String);
            prog.SetValue("FriendlyTypeName", "QZip · Qubit Vault Post-Quantum Archive (.qz)", RegistryValueKind.String);
            using (var di = prog.CreateSubKey("DefaultIcon"))
                di.SetValue("", iconSpec, RegistryValueKind.String);
            using (var cmd = prog.CreateSubKey(@"shell\open\command"))
                cmd.SetValue("", $"\"{guiExe}\" gui --open-archive \"%1\"", RegistryValueKind.String);
        }

        (string Id, string Label, string ArgFlag)[] fileVerbs =
        [
            ("01_AddDialog",   "Add to archive... (QZip PQC)",                    "--add-dialog"),
            ("02_QuickQz",     "Add to .qz Archive (PQC-Enabled)",                "--quick-qz"),
            ("03_QuickZip",    "Add to .zip Archive",                             "--quick-zip"),
            ("04_OpenArchive", "Open / Browse in QZip",                           "--open-archive"),
            ("05_ExtractDlg",  "Extract files...",                                "--extract-dialog"),
            ("06_ExtractHere", "Extract Here",                                    "--extract-here"),
            ("07_ExtractSub",  "Extract to Subfolder",                            "--extract-subdir"),
            ("08_TestArchive", "Test Archive Integrity (Qz)",                     "--test-archive"),
            ("09_Checksum",    "Compute PQC Hash (BLAKE3 / SHA-384 / CRC)",       "--hash-file"),
            ("10_AppVault",    "Lock Application in QZip App Vault...",           "--app-vault-setup"),
        ];
        WriteCascadingVerbTree(hive, $@"Software\Classes\*\shell\{WinMenuKeyName}", guiExe, iconSpec, "%1", fileVerbs);

        // Dedicated Windows shortcut (.lnk) context-menu entries so right-clicking any Desktop/Start Menu app icon
        // offers 1-click "Lock Application in QZip App Vault..." AND "Unvault Application from QZip..."
        using (var lnkVerb = hive.CreateSubKey(@"Software\Classes\lnkfile\shell\QubitVaultAppVault"))
        {
            lnkVerb.SetValue("MUIVerb", "Lock Application in QZip App Vault...", RegistryValueKind.String);
            lnkVerb.SetValue("Icon", iconSpec, RegistryValueKind.String);
            using var lnkCmd = lnkVerb.CreateSubKey("command");
            lnkCmd.SetValue("", $"\"{guiExe}\" gui --app-vault-setup \"%1\"", RegistryValueKind.String);
        }
        using (var lnkUnvault = hive.CreateSubKey(@"Software\Classes\lnkfile\shell\QubitVaultAppUnvault"))
        {
            lnkUnvault.SetValue("MUIVerb", "Unvault Application from QZip...", RegistryValueKind.String);
            lnkUnvault.SetValue("Icon", iconSpec, RegistryValueKind.String);
            using var lnkUnvaultCmd = lnkUnvault.CreateSubKey("command");
            lnkUnvaultCmd.SetValue("", $"\"{guiExe}\" gui --app-vault-unvault \"%1\"", RegistryValueKind.String);
        }

        (string Id, string Label, string ArgFlag)[] dirVerbs =
        [
            ("01_AddDialog", "Add to archive... (QZip PQC)",              "--add-dialog"),
            ("02_QuickQz",   "Add to .qz Archive (PQC-Enabled)",          "--quick-qz"),
            ("03_QuickZip",  "Add to .zip Archive",                       "--quick-zip"),
            ("04_UsbVault",  "Open / Setup QZip Qubit Vault USB Drive",   "--usb-target"),
            ("05_Checksum",  "Compute PQC Hash (BLAKE3 / SHA-384 / CRC)", "--hash-file"),
        ];
        WriteCascadingVerbTree(hive, $@"Software\Classes\Directory\shell\{WinMenuKeyName}", guiExe, iconSpec, "%1 ", dirVerbs);

        // Drives in "This PC" (Local Disk C:/I:, USB flash drives, external SSDs) use Software\Classes\Drive\shell
        // (Note trailing space in "%1 " prevents Drive root "I:\" from escaping the closing quote in Win32 CommandLineToArgvW!)
        (string Id, string Label, string ArgFlag)[] driveVerbs =
        [
            ("01_AddDialog", "Add to archive... (QZip PQC)",              "--add-dialog"),
            ("02_QuickQz",   "Add to .qz Archive (PQC-Enabled)",          "--quick-qz"),
            ("03_QuickZip",  "Add to .zip Archive",                       "--quick-zip"),
            ("04_UsbVault",  "Open / Setup QZip Qubit Vault USB Drive",   "--usb-target"),
            ("05_WipeDrive", "Wipe Drive / Free Space... (Cleaner)",      "--wipe-drive"),
            ("06_Checksum",  "Compute PQC Hash (BLAKE3 / SHA-384 / CRC)", "--hash-file"),
        ];
        WriteCascadingVerbTree(hive, $@"Software\Classes\Drive\shell\{WinMenuKeyName}", guiExe, iconSpec, "%1 ", driveVerbs);

        using (var bg = hive.CreateSubKey($@"Software\Classes\Directory\Background\shell\{WinMenuKeyName}"))
        {
            bg.SetValue("MUIVerb", "Open QZip (Qubit Vault)", RegistryValueKind.String);
            bg.SetValue("Icon", iconSpec, RegistryValueKind.String);
            using var cmd = bg.CreateSubKey("command");
            cmd.SetValue("", $"\"{guiExe}\" gui --mode suite", RegistryValueKind.String);
        }

        try
        {
            using var runKey = hive.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
            runKey.SetValue("QubitVaultUsbWatcher", $"\"{guiExe}\" --watch-usb", RegistryValueKind.String);
        }
        catch { /* non-fatal */ }

        // When installing system-wide (HKLM), clear any stale per-user (HKCU) QubitVault shell keys so Windows HKCR
        // never shadows the newly installed Program Files binary with an older AppData\Local\Programs binary!
        if (systemWide)
        {
            TryDeleteTree(Registry.CurrentUser, $@"Software\Classes\*\shell\{WinMenuKeyName}");
            TryDeleteTree(Registry.CurrentUser, @"Software\Classes\lnkfile\shell\QubitVaultAppVault");
            TryDeleteTree(Registry.CurrentUser, @"Software\Classes\lnkfile\shell\QubitVaultAppUnvault");
            TryDeleteTree(Registry.CurrentUser, $@"Software\Classes\Directory\shell\{WinMenuKeyName}");
            TryDeleteTree(Registry.CurrentUser, $@"Software\Classes\Directory\Background\shell\{WinMenuKeyName}");
            TryDeleteTree(Registry.CurrentUser, $@"Software\Classes\Drive\shell\{WinMenuKeyName}");
            TryDeleteTree(Registry.CurrentUser, $@"Software\Classes\{WinProgId}");
            try
            {
                using var cuQz = Registry.CurrentUser.OpenSubKey(@"Software\Classes\.qz");
                if (string.Equals(cuQz?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase))
                    TryDeleteTree(Registry.CurrentUser, @"Software\Classes\.qz");
                using var cuPqc = Registry.CurrentUser.OpenSubKey(@"Software\Classes\.pqc7z");
                if (string.Equals(cuPqc?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase))
                    TryDeleteTree(Registry.CurrentUser, @"Software\Classes\.pqc7z");
                using var cuRun = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
                cuRun?.DeleteValue("QubitVaultUsbWatcher", throwOnMissingValue: false);

                // Also prune any stale %LOCALAPPDATA%\Programs\QubitVault entry from User PATH so CLI 'qz' never resolves an old copy
                string staleUserAppDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "QubitVault");
                string curUserPath = Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.User) ?? "";
                var uParts = curUserPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                int removedCnt = uParts.RemoveAll(p => string.Equals(p.TrimEnd('\\', '/'), staleUserAppDir.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase));
                if (removedCnt > 0)
                    Environment.SetEnvironmentVariable("PATH", string.Join(";", uParts), EnvironmentVariableTarget.User);
            }
            catch { /* non-fatal */ }
        }
        else if (IsCurrentProcessElevated())
        {
            // Conversely, when elevated and explicitly installing in User scope, clear stale HKLM shell/watcher/PATH entries
            TryDeleteTree(Registry.LocalMachine, $@"Software\Classes\*\shell\{WinMenuKeyName}");
            TryDeleteTree(Registry.LocalMachine, @"Software\Classes\lnkfile\shell\QubitVaultAppVault");
            TryDeleteTree(Registry.LocalMachine, @"Software\Classes\lnkfile\shell\QubitVaultAppUnvault");
            TryDeleteTree(Registry.LocalMachine, $@"Software\Classes\Directory\shell\{WinMenuKeyName}");
            TryDeleteTree(Registry.LocalMachine, $@"Software\Classes\Directory\Background\shell\{WinMenuKeyName}");
            TryDeleteTree(Registry.LocalMachine, $@"Software\Classes\Drive\shell\{WinMenuKeyName}");
            TryDeleteTree(Registry.LocalMachine, $@"Software\Classes\{WinProgId}");
            try
            {
                using var lmQz = Registry.LocalMachine.OpenSubKey(@"Software\Classes\.qz");
                if (string.Equals(lmQz?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase))
                    TryDeleteTree(Registry.LocalMachine, @"Software\Classes\.qz");
                using var lmPqc = Registry.LocalMachine.OpenSubKey(@"Software\Classes\.pqc7z");
                if (string.Equals(lmPqc?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase))
                    TryDeleteTree(Registry.LocalMachine, @"Software\Classes\.pqc7z");
                using var lmRun = Registry.LocalMachine.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
                lmRun?.DeleteValue("QubitVaultUsbWatcher", throwOnMissingValue: false);
            }
            catch { /* non-fatal */ }
        }

        if (addCliToPath)
        {
            string? cliDir = Path.GetDirectoryName(cliExe);
            if (!string.IsNullOrEmpty(cliDir))
            {
                string curPath = Environment.GetEnvironmentVariable("PATH", pathTarget) ?? "";
                var parts = curPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                   .Where(p => !string.Equals(p, cliDir, StringComparison.OrdinalIgnoreCase))
                                   .ToList();
                parts.Insert(0, cliDir);
                Environment.SetEnvironmentVariable("PATH", string.Join(";", parts), pathTarget);
            }
        }

        try { SHChangeNotify(0x08000000, 0x0000, IntPtr.Zero, IntPtr.Zero); } catch { /* ignore headless */ }
        return GetStatus(installDirOverride);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void WriteCascadingVerbTree(
        RegistryKey hive,
        string rootSubKey,
        string guiExe,
        string iconSpec,
        string token,
        IReadOnlyList<(string Id, string Label, string ArgFlag)> verbs)
    {
        TryDeleteTree(hive, rootSubKey);
        using var root = hive.CreateSubKey(rootSubKey);
        root.SetValue("MUIVerb", "QZip (Qubit Vault)", RegistryValueKind.String);
        root.SetValue("Icon", iconSpec, RegistryValueKind.String);
        root.SetValue("SubCommands", "", RegistryValueKind.String);

        foreach (var (id, label, argFlag) in verbs)
        {
            using var vk = root.CreateSubKey($@"shell\{id}");
            vk.SetValue("MUIVerb", label, RegistryValueKind.String);
            vk.SetValue("Icon", iconSpec, RegistryValueKind.String);
            vk.SetValue("MultiSelectModel", "Player", RegistryValueKind.String);
            using var ck = vk.CreateSubKey("command");
            ck.SetValue("", $"\"{guiExe}\" gui {argFlag} \"{token}\"", RegistryValueKind.String);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static ShellIntegrationStatus UninstallWindowsExplorerIntegration(string? installDirOverride, bool removeCliFromPath, bool systemWide)
    {
        var (_, cliExe, _) = ResolveAppBinaries(installDirOverride);
        var hives = systemWide && IsCurrentProcessElevated()
            ? new[] { Registry.LocalMachine, Registry.CurrentUser }
            : new[] { Registry.CurrentUser };

        string[] keys =
        [
            $@"Software\Classes\*\shell\{WinMenuKeyName}",
            @"Software\Classes\lnkfile\shell\QubitVaultAppVault",
            @"Software\Classes\lnkfile\shell\QubitVaultAppUnvault",
            $@"Software\Classes\Directory\shell\{WinMenuKeyName}",
            $@"Software\Classes\Directory\Background\shell\{WinMenuKeyName}",
            $@"Software\Classes\Drive\shell\{WinMenuKeyName}",
            $@"Software\Classes\*\shell\{LegacyWinMenuKeyName}",
            $@"Software\Classes\Directory\shell\{LegacyWinMenuKeyName}",
            $@"Software\Classes\Drive\shell\{LegacyWinMenuKeyName}",
            $@"Software\Classes\{WinProgId}",
            @"Software\Classes\.qz",
        ];

        foreach (var hive in hives)
        {
            foreach (string k in keys)
                TryDeleteTree(hive, k);

            try
            {
                using var runKey = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
                runKey?.DeleteValue("QubitVaultUsbWatcher", throwOnMissingValue: false);
                runKey?.DeleteValue("QubitVaultUsbAutoLogin", throwOnMissingValue: false);
            }
            catch { /* ignore */ }

            try
            {
                using var pqcKey = hive.OpenSubKey(@"Software\Classes\.pqc7z");
                if (string.Equals(pqcKey?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase))
                    TryDeleteTree(hive, @"Software\Classes\.pqc7z");
            }
            catch { /* ignore */ }
        }

        if (removeCliFromPath)
        {
            string? cliDir = Path.GetDirectoryName(cliExe);
            if (!string.IsNullOrEmpty(cliDir))
            {
                var targets = systemWide && IsCurrentProcessElevated()
                    ? new[] { EnvironmentVariableTarget.Machine, EnvironmentVariableTarget.User }
                    : new[] { EnvironmentVariableTarget.User };
                foreach (var target in targets)
                {
                    try
                    {
                        string curPath = Environment.GetEnvironmentVariable("PATH", target) ?? "";
                        var parts = curPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                           .Where(p => !string.Equals(p, cliDir, StringComparison.OrdinalIgnoreCase))
                                           .ToList();
                        Environment.SetEnvironmentVariable("PATH", string.Join(";", parts), target);
                    }
                    catch { /* ignore */ }
                }
            }
        }

        try { SHChangeNotify(0x08000000, 0x0000, IntPtr.Zero, IntPtr.Zero); } catch { /* ignore */ }
        return GetStatus(installDirOverride);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void TryDeleteTree(RegistryKey hive, string subKey)
    {
        try { hive.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false); } catch { /* ignore */ }
    }

    private static ShellIntegrationStatus InstallLinuxFileManagerIntegration(
        string? installDirOverride,
        bool addCliToPath,
        byte[]? iconPngBytes,
        bool systemWide)
    {
        var (_, cliExe, _) = ResolveAppBinaries(installDirOverride);
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string shareRoot = systemWide ? "/usr/share" : Path.Combine(home, ".local", "share");
        string binDir = systemWide ? "/usr/local/bin" : Path.Combine(home, ".local", "bin");

        if (addCliToPath)
        {
            Directory.CreateDirectory(binDir);
            string linkPath = Path.Combine(binDir, "qz");
            try
            {
                if (File.Exists(linkPath)) File.Delete(linkPath);
                File.CreateSymbolicLink(linkPath, cliExe);
            }
            catch
            {
                File.WriteAllText(linkPath, $"#!/usr/bin/env bash\nexec \"{cliExe}\" \"$@\"\n");
                Chmod755(linkPath);
            }
        }

        string iconDir = Path.Combine(shareRoot, "icons", "hicolor", "256x256", "apps");
        Directory.CreateDirectory(iconDir);
        string iconTarget = Path.Combine(iconDir, "qubit-vault.png");
        if (iconPngBytes is { Length: > 0 })
            CodecsAndVolumes.AtomicWrite(iconTarget, iconPngBytes);

        string appsDir = Path.Combine(shareRoot, "applications");
        Directory.CreateDirectory(appsDir);
        string desktopFile = Path.Combine(appsDir, "qubit-vault.desktop");
        string desktopContent =
            "[Desktop Entry]\n" +
            "Type=Application\n" +
            "Name=QZip (Qubit Vault)\n" +
            "GenericName=Post-Quantum 7-Zip Archiver & Multi-USB Vault\n" +
            "Comment=CROW Innovations Post-Quantum Cryptography Archiver (.qz)\n" +
            $"Exec=\"{cliExe}\" gui --open-archive %f\n" +
            $"Icon={iconTarget}\n" +
            "Terminal=false\n" +
            "Categories=Utility;Archiving;Compression;Security;\n" +
            "MimeType=application/x-qz;application/x-pqc7z;application/x-7z-compressed;application/zip;\n";
        CodecsAndVolumes.AtomicWrite(desktopFile, Encoding.UTF8.GetBytes(desktopContent));

        string mimeDir = Path.Combine(shareRoot, "mime", "packages");
        Directory.CreateDirectory(mimeDir);
        string mimeXml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
            "<mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n" +
            "  <mime-type type=\"application/x-qz\">\n" +
            "    <comment>QZip · Qubit Vault Post-Quantum Archive (.qz)</comment>\n" +
            "    <glob pattern=\"*.qz\"/>\n" +
            "    <glob pattern=\"*.pqc7z\"/>\n" +
            "  </mime-type>\n" +
            "</mime-info>\n";
        CodecsAndVolumes.AtomicWrite(Path.Combine(mimeDir, "qubit-vault-qz.xml"), Encoding.UTF8.GetBytes(mimeXml));

        if (!systemWide)
        {
            string oldNautSub = Path.Combine(home, ".local", "share", "nautilus", "scripts", "QUBIT VAULT (QZip)");
            try { if (Directory.Exists(oldNautSub)) Directory.Delete(oldNautSub, recursive: true); } catch { }

            string nautSub = Path.Combine(home, ".local", "share", "nautilus", "scripts", "QZip (Qubit Vault)");
            Directory.CreateDirectory(nautSub);
            (string ScriptName, string Flag)[] linuxVerbs =
            [
                ("Add to archive... (QZip PQC)",              "--add-dialog"),
                ("Add to .qz Archive (PQC-Enabled)",          "--quick-qz"),
                ("Add to .zip Archive",                       "--quick-zip"),
                ("Extract files...",                          "--extract-dialog"),
                ("Extract Here",                              "--extract-here"),
                ("Extract to Subfolder",                      "--extract-subdir"),
                ("Test Archive Integrity (Qz)",               "--test-archive"),
                ("Open or Setup QZip Qubit Vault USB Drive",  "--usb-target"),
                ("Wipe Drive or Free Space... (Cleaner)",     "--wipe-drive"),
                ("Compute PQC Hash (BLAKE3 & SHA-384)",       "--hash-file"),
                ("Lock Application in QZip App Vault...",     "--app-vault-setup"),
                ("Unvault Application from QZip...",          "--app-vault-unvault"),
            ];
            foreach (var (name, flag) in linuxVerbs)
            {
                string sp = Path.Combine(nautSub, name);
                string body =
                    "#!/usr/bin/env bash\n" +
                    "set -euo pipefail\n" +
                    "if [ \"$#\" -gt 0 ]; then\n" +
                    $"  exec \"{cliExe}\" gui {flag} \"$@\"\n" +
                    "fi\n" +
                    "mapfile -t TARGETS < <(printf '%s\\n' \"${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS:-}\" | sed '/^$/d')\n" +
                    $"exec \"{cliExe}\" gui {flag} \"${{TARGETS[@]}}\"\n";
                CodecsAndVolumes.AtomicWrite(sp, Encoding.UTF8.GetBytes(body));
                Chmod755(sp);
            }
        }

        string kdeDir = Path.Combine(shareRoot, "kio", "servicemenus");
        Directory.CreateDirectory(kdeDir);
        string kdeDesktop =
            "[Desktop Entry]\n" +
            "Type=Service\n" +
            "MimeType=all/all;inode/directory;\n" +
            "Actions=AddDlg;QuickQz;QuickZip;ExtractDlg;ExtractHere;ExtractSub;TestQz;UsbVault;WipeDrive;HashQz;AppVault;AppUnvault;\n" +
            "X-KDE-Submenu=QZip (Qubit Vault)\n\n" +
            $"[Desktop Action AddDlg]\nName=Add to archive... (QZip PQC)\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --add-dialog %F\n\n" +
            $"[Desktop Action QuickQz]\nName=Add to .qz Archive (PQC-Enabled)\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --quick-qz %F\n\n" +
            $"[Desktop Action QuickZip]\nName=Add to .zip Archive\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --quick-zip %F\n\n" +
            $"[Desktop Action ExtractDlg]\nName=Extract files...\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --extract-dialog %F\n\n" +
            $"[Desktop Action ExtractHere]\nName=Extract Here\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --extract-here %F\n\n" +
            $"[Desktop Action ExtractSub]\nName=Extract to Subfolder\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --extract-subdir %F\n\n" +
            $"[Desktop Action TestQz]\nName=Test Archive Integrity (Qz)\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --test-archive %F\n\n" +
            $"[Desktop Action UsbVault]\nName=Open / Setup QZip Qubit Vault USB Drive\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --usb-target %F\n\n" +
            $"[Desktop Action WipeDrive]\nName=Wipe Drive / Free Space... (Cleaner)\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --wipe-drive %F\n\n" +
            $"[Desktop Action HashQz]\nName=Compute PQC Hash (BLAKE3 / SHA-384 / CRC)\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --hash-file %f\n\n" +
            $"[Desktop Action AppVault]\nName=Lock Application in QZip App Vault...\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --app-vault-setup %f\n\n" +
            $"[Desktop Action AppUnvault]\nName=Unvault Application from QZip...\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --app-vault-unvault %f\n";
        CodecsAndVolumes.AtomicWrite(Path.Combine(kdeDir, "qubit-vault-qzip.desktop"), Encoding.UTF8.GetBytes(kdeDesktop));
        Chmod755(Path.Combine(kdeDir, "qubit-vault-qzip.desktop"));

        string nemoDir = Path.Combine(shareRoot, "nemo", "actions");
        Directory.CreateDirectory(nemoDir);
        (string FileName, string Title, string Comment, string Flag, string Sel)[] nemoActions =
        [
            ("qubit-vault-qzip.nemo_action",    "QZip — Add to .qz (PQC-Enabled)",               "Compress and Post-Quantum encrypt into .qz archive(s)", "--quick-qz",          "any"),
            ("qubit-vault-add-dlg.nemo_action", "QZip — Add to archive... (QZip PQC)",           "Open QZip Qubit Vault archive creation options",        "--add-dialog",        "any"),
            ("qubit-vault-extract.nemo_action", "QZip — Extract Here",                           "Verify and extract QZip or classic archive(s)",         "--extract-here",      "any"),
            ("qubit-vault-usb.nemo_action",     "QZip — Open / Setup USB Vault",                 "Open or configure 1–32 drive Quantum RAID-0 USB Vault", "--usb-target",        "any"),
            ("qubit-vault-wipe.nemo_action",    "QZip — Wipe Drive / Free Space...",             "Open Counter-Forensic Drive Wiper & Shredder",          "--wipe-drive",        "s"),
            ("qubit-vault-hash.nemo_action",    "QZip — Compute PQC Hash",                       "Compute BLAKE3-256, SHA-384, and CRC-32 digests",       "--hash-file",         "s"),
            ("qubit-vault-app.nemo_action",     "QZip — Lock App in QZip App Vault...",          "Seal installed application & AppData in PQC mini-vault","--app-vault-setup",   "s"),
            ("qubit-vault-unvault.nemo_action", "QZip — Unvault Application from QZip...",       "Restore vaulted application back to normal storage",    "--app-vault-unvault", "s"),
        ];
        foreach (var (fn, title, comment, flag, sel) in nemoActions)
        {
            string nemoAct =
                "[Nemo Action]\n" +
                "Active=true\n" +
                $"Name={title}\n" +
                $"Comment={comment}\n" +
                $"Exec=\"{cliExe}\" gui {flag} %F\n" +
                $"Icon-Name={iconTarget}\n" +
                $"Selection={sel}\n" +
                "Extensions=any;\n";
            CodecsAndVolumes.AtomicWrite(Path.Combine(nemoDir, fn), Encoding.UTF8.GetBytes(nemoAct));
        }

        try
        {
            string autostartDir = systemWide ? "/etc/xdg/autostart" : Path.Combine(home, ".config", "autostart");
            Directory.CreateDirectory(autostartDir);
            string watcherDesktop =
                "[Desktop Entry]\n" +
                "Type=Application\n" +
                "Name=QUBIT VAULT Encrypted USB Auto-Login Watcher\n" +
                $"Exec=\"{cliExe}\" --watch-usb\n" +
                $"Icon={iconTarget}\n" +
                "Terminal=false\n" +
                "X-GNOME-Autostart-enabled=true\n";
            CodecsAndVolumes.AtomicWrite(Path.Combine(autostartDir, "qubit-vault-usb-watcher.desktop"), Encoding.UTF8.GetBytes(watcherDesktop));
        }
        catch { /* optional headless environment without XDG autostart */ }

        return GetStatus(installDirOverride);
    }

    private static ShellIntegrationStatus UninstallLinuxFileManagerIntegration(bool removeCliFromPath, bool systemWide)
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var roots = systemWide ? new[] { "/usr/share", Path.Combine(home, ".local", "share") } : new[] { Path.Combine(home, ".local", "share") };
        foreach (string shareRoot in roots)
        {
            string[] files =
            [
                Path.Combine(shareRoot, "applications", "qubit-vault.desktop"),
                Path.Combine(shareRoot, "mime", "packages", "qubit-vault-qz.xml"),
                Path.Combine(shareRoot, "kio", "servicemenus", "qubit-vault-qzip.desktop"),
                Path.Combine(shareRoot, "nemo", "actions", "qubit-vault-qzip.nemo_action"),
                Path.Combine(shareRoot, "nemo", "actions", "qubit-vault-add-dlg.nemo_action"),
                Path.Combine(shareRoot, "nemo", "actions", "qubit-vault-extract.nemo_action"),
                Path.Combine(shareRoot, "nemo", "actions", "qubit-vault-usb.nemo_action"),
                Path.Combine(shareRoot, "nemo", "actions", "qubit-vault-wipe.nemo_action"),
                Path.Combine(shareRoot, "nemo", "actions", "qubit-vault-hash.nemo_action"),
                Path.Combine(shareRoot, "nemo", "actions", "qubit-vault-app.nemo_action"),
                Path.Combine(shareRoot, "nemo", "actions", "qubit-vault-unvault.nemo_action"),
            ];
            foreach (string f in files)
                try { if (File.Exists(f)) File.Delete(f); } catch { /* ignore */ }
        }

        foreach (string autoFile in new[] { Path.Combine(home, ".config", "autostart", "qubit-vault-usb-watcher.desktop"), "/etc/xdg/autostart/qubit-vault-usb-watcher.desktop" })
        {
            if (!systemWide && autoFile.StartsWith("/etc/", StringComparison.Ordinal)) continue;
            try { if (File.Exists(autoFile)) File.Delete(autoFile); } catch { }
        }

        foreach (string subName in new[] { "QZip (Qubit Vault)", "QUBIT VAULT (QZip)" })
        {
            string nautSub = Path.Combine(home, ".local", "share", "nautilus", "scripts", subName);
            try { if (Directory.Exists(nautSub)) Directory.Delete(nautSub, recursive: true); } catch { /* ignore */ }
        }

        if (removeCliFromPath)
        {
            var bins = systemWide ? new[] { "/usr/local/bin/qz", Path.Combine(home, ".local", "bin", "qz") } : new[] { Path.Combine(home, ".local", "bin", "qz") };
            foreach (string linkPath in bins)
                try { if (File.Exists(linkPath)) File.Delete(linkPath); } catch { /* ignore */ }
        }
        return GetStatus();
    }

    private static void Chmod755(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(path,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                    UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                    UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            }
            catch { /* ignore */ }
        }
    }
}
