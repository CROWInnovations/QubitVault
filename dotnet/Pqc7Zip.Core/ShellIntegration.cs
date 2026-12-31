using System.Diagnostics;
using System.Runtime.InteropServices;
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
    string Summary);

/// <summary>
/// Cross-Platform Shell, Right-Click Context Menu, .qz File Association, and CLI PATH Integration
/// for QUBIT VAULT (QZip) across Windows (Explorer HKCU cascading menu, no UAC needed) and Linux
/// (Nautilus, KDE Dolphin ServiceMenus, Cinnamon Nemo, XDG Desktop & MIME).
/// </summary>
public static class ShellIntegration
{
    private const string WinMenuKeyName = "QubitVault";
    private const string LegacyWinMenuKeyName = "PQC7Zip_GUI";
    private const string WinProgId = "QubitVault.qz";

    [DllImport("shell32.dll")]
    private static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

    public static bool IsSupportedArchiveExtension(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string low = path.ToLowerInvariant();
        return low.EndsWith(".qz") || low.EndsWith(".pqc7z") || low.EndsWith(".7z") ||
               low.EndsWith(".zip") || low.EndsWith(".tar.zst") || low.EndsWith(".tar") ||
               low.EndsWith(".rar") || low.EndsWith(".gz") ||
               System.Text.RegularExpressions.Regex.IsMatch(low, @"\.(qz|pqc7z)\.part\d{3}$");
    }

    public static (string GuiExe, string CliExe, string IconPath) ResolveAppBinaries(string? installDirOverride = null)
    {
        string baseDir = !string.IsNullOrWhiteSpace(installDirOverride)
            ? Path.GetFullPath(installDirOverride)
            : AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        if (OperatingSystem.IsWindows())
        {
            string mainExe = Path.Combine(baseDir, "QubitVault.exe");
            if (!File.Exists(mainExe))
            {
                string qzCand = Path.Combine(baseDir, "qz.exe");
                if (File.Exists(qzCand)) mainExe = qzCand;
                else if (!string.IsNullOrEmpty(Environment.ProcessPath) && File.Exists(Environment.ProcessPath))
                    mainExe = Environment.ProcessPath;
            }
            string cliExe = File.Exists(Path.Combine(baseDir, "qz.exe")) ? Path.Combine(baseDir, "qz.exe") : mainExe;
            string icoFile = Path.Combine(baseDir, "qubit_vault.ico");
            string iconSpec = File.Exists(icoFile) ? $"\"{icoFile}\",0" : $"\"{mainExe}\",0";
            return (mainExe, cliExe, iconSpec);
        }
        else
        {
            string cliCand = Path.Combine(baseDir, "qz");
            if (!File.Exists(cliCand))
            {
                string? procPath = Environment.ProcessPath;
                cliCand = !string.IsNullOrEmpty(procPath) && File.Exists(procPath) ? procPath : Path.Combine(baseDir, "qz");
            }
            string iconPng = Path.Combine(baseDir, "qubit_vault.png");
            return (cliCand, cliCand, iconPng);
        }
    }

    public static ShellIntegrationStatus GetStatus(string? installDirOverride = null)
    {
        var (guiExe, cliExe, _) = ResolveAppBinaries(installDirOverride);
        if (OperatingSystem.IsWindows())
        {
            bool menu = false, assoc = false, onPath = false;
            try
            {
                using var k = Registry.CurrentUser.OpenSubKey($@"Software\Classes\*\shell\{WinMenuKeyName}");
                menu = k is not null;
                using var a = Registry.CurrentUser.OpenSubKey(@"Software\Classes\.qz");
                assoc = string.Equals(a?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase);
                string userPath = Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.User) ?? "";
                string dir = Path.GetDirectoryName(cliExe) ?? "";
                onPath = !string.IsNullOrEmpty(dir) &&
                         userPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                 .Contains(dir, StringComparer.OrdinalIgnoreCase);
            }
            catch { /* non-fatal */ }

            return new ShellIntegrationStatus(
                menu, assoc, onPath, "Windows", guiExe, cliExe,
                menu ? "Windows Explorer QUBIT VAULT (QZip) right-click menu & .qz association active." : "Windows Explorer right-click menu not installed.");
        }

        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string kdeMenu = Path.Combine(home, ".local", "share", "kio", "servicemenus", "qubit-vault-qzip.desktop");
        string nautDir = Path.Combine(home, ".local", "share", "nautilus", "scripts", "QUBIT VAULT (QZip)");
        string desktopEntry = Path.Combine(home, ".local", "share", "applications", "qubit-vault.desktop");
        string localBinQz = Path.Combine(home, ".local", "bin", "qz");
        bool lMenu = File.Exists(kdeMenu) || Directory.Exists(nautDir);
        bool lAssoc = File.Exists(desktopEntry);
        bool lPath = File.Exists(localBinQz);
        return new ShellIntegrationStatus(
            lMenu, lAssoc, lPath, OperatingSystem.IsMacOS() ? "macOS" : "Linux", guiExe, cliExe,
            lMenu ? "Linux file-manager QUBIT VAULT (QZip) context menus & .qz desktop association active." : "File-manager right-click menu not installed.");
    }

    public static ShellIntegrationStatus InstallContextMenuAndAssociations(
        string? installDirOverride = null,
        bool addCliToUserPath = true,
        byte[]? iconPngBytes = null)
    {
        if (OperatingSystem.IsWindows())
            return InstallWindowsExplorerIntegration(installDirOverride, addCliToUserPath);
        return InstallLinuxFileManagerIntegration(installDirOverride, addCliToUserPath, iconPngBytes);
    }

    public static ShellIntegrationStatus UninstallContextMenuAndAssociations(
        string? installDirOverride = null,
        bool removeCliFromUserPath = false)
    {
        if (OperatingSystem.IsWindows())
            return UninstallWindowsExplorerIntegration(installDirOverride, removeCliFromUserPath);
        return UninstallLinuxFileManagerIntegration(removeCliFromUserPath);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static ShellIntegrationStatus InstallWindowsExplorerIntegration(string? installDirOverride, bool addCliToUserPath)
    {
        var (guiExe, cliExe, iconSpec) = ResolveAppBinaries(installDirOverride);
        if (!File.Exists(guiExe) && !File.Exists(cliExe))
            throw new FileNotFoundException($"Cannot register shell menu for missing binary: {cliExe}");

        // Remove stale v1 PQC7Zip_GUI entries if present
        TryDeleteTreeHkcu($@"Software\Classes\*\shell\{LegacyWinMenuKeyName}");
        TryDeleteTreeHkcu($@"Software\Classes\Directory\shell\{LegacyWinMenuKeyName}");

        // 1. Register .qz and .pqc7z file associations -> double-click opens in QUBIT VAULT
        using (var extQz = Registry.CurrentUser.CreateSubKey(@"Software\Classes\.qz"))
            extQz.SetValue("", WinProgId, RegistryValueKind.String);
        using (var extPqc = Registry.CurrentUser.CreateSubKey(@"Software\Classes\.pqc7z"))
            extPqc.SetValue("", WinProgId, RegistryValueKind.String);

        using (var prog = Registry.CurrentUser.CreateSubKey($@"Software\Classes\{WinProgId}"))
        {
            prog.SetValue("", "QUBIT VAULT Post-Quantum Archive (.qz)", RegistryValueKind.String);
            prog.SetValue("FriendlyTypeName", "QUBIT VAULT Post-Quantum Archive (.qz)", RegistryValueKind.String);
            using (var di = prog.CreateSubKey("DefaultIcon"))
                di.SetValue("", iconSpec, RegistryValueKind.String);
            using (var cmd = prog.CreateSubKey(@"shell\open\command"))
                cmd.SetValue("", $"\"{guiExe}\" gui --open-archive \"%1\"", RegistryValueKind.String);
        }

        // 2. Register 7-Zip-style cascading right-click menu on ALL files (*)
        (string Id, string Label, string ArgFlag)[] fileVerbs =
        [
            ("01_AddDialog",   "Add to archive... (QZip PQC)",              "--add-dialog"),
            ("02_QuickQz",     "Add to .qz Archive (PQC-Enabled)",          "--quick-qz"),
            ("03_QuickZip",    "Add to .zip Archive",                       "--quick-zip"),
            ("04_OpenArchive", "Open / Browse in QUBIT VAULT",              "--open-archive"),
            ("05_ExtractDlg",  "Extract files...",                          "--extract-dialog"),
            ("06_ExtractHere", "Extract Here",                              "--extract-here"),
            ("07_ExtractSub",  "Extract to Subfolder",                      "--extract-subdir"),
            ("08_TestArchive", "Test Archive Integrity (Qz)",               "--test-archive"),
            ("09_Checksum",    "CRC / SHA-384 / BLAKE3 Checksum",           "--hash-file"),
        ];
        WriteCascadingVerbTree($@"Software\Classes\*\shell\{WinMenuKeyName}", guiExe, iconSpec, "%1", fileVerbs);

        // 3. Register 7-Zip-style cascading right-click menu on ALL folders (Directory)
        (string Id, string Label, string ArgFlag)[] dirVerbs =
        [
            ("01_AddDialog", "Add to archive... (QZip PQC)",       "--add-dialog"),
            ("02_QuickQz",   "Add to .qz Archive (PQC-Enabled)",   "--quick-qz"),
            ("03_QuickZip",  "Add to .zip Archive",                "--quick-zip"),
            ("04_UsbVault",  "Open / Setup QUBIT VAULT USB Drive", "--usb-target"),
        ];
        WriteCascadingVerbTree($@"Software\Classes\Directory\shell\{WinMenuKeyName}", guiExe, iconSpec, "%1", dirVerbs);

        // 4. Register folder background right-click ("Open QUBIT VAULT Here")
        using (var bg = Registry.CurrentUser.CreateSubKey($@"Software\Classes\Directory\Background\shell\{WinMenuKeyName}"))
        {
            bg.SetValue("MUIVerb", "Open QUBIT VAULT (QZip)", RegistryValueKind.String);
            bg.SetValue("Icon", iconSpec, RegistryValueKind.String);
            using var cmd = bg.CreateSubKey("command");
            cmd.SetValue("", $"\"{guiExe}\" gui --mode suite", RegistryValueKind.String);
        }

        // 5. Register native C# background USB insertion auto-login watcher in HKCU\...\Run (zero .ps1/.bat scripts!)
        try
        {
            using var runKey = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
            runKey.SetValue("QubitVaultUsbWatcher", $"\"{guiExe}\" --watch-usb", RegistryValueKind.String);
        }
        catch { /* non-fatal */ }

        // 6. Optionally add CLI directory to User PATH so `qz` / `QubitVault` works in any terminal just like `7z`
        if (addCliToUserPath)
        {
            string? cliDir = Path.GetDirectoryName(cliExe);
            if (!string.IsNullOrEmpty(cliDir))
            {
                string curPath = Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.User) ?? "";
                var parts = curPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                if (!parts.Contains(cliDir, StringComparer.OrdinalIgnoreCase))
                {
                    parts.Add(cliDir);
                    Environment.SetEnvironmentVariable("PATH", string.Join(";", parts), EnvironmentVariableTarget.User);
                }
            }
        }

        try { SHChangeNotify(0x08000000, 0x0000, IntPtr.Zero, IntPtr.Zero); } catch { /* ignore headless */ }
        return GetStatus(installDirOverride);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void WriteCascadingVerbTree(
        string rootSubKey,
        string guiExe,
        string iconSpec,
        string token,
        IReadOnlyList<(string Id, string Label, string ArgFlag)> verbs)
    {
        TryDeleteTreeHkcu(rootSubKey);
        using var root = Registry.CurrentUser.CreateSubKey(rootSubKey);
        root.SetValue("MUIVerb", "QUBIT VAULT (QZip)", RegistryValueKind.String);
        root.SetValue("Icon", iconSpec, RegistryValueKind.String);
        root.SetValue("SubCommands", "", RegistryValueKind.String);

        foreach (var (id, label, argFlag) in verbs)
        {
            using var vk = root.CreateSubKey($@"shell\{id}");
            vk.SetValue("MUIVerb", label, RegistryValueKind.String);
            vk.SetValue("Icon", iconSpec, RegistryValueKind.String);
            using var ck = vk.CreateSubKey("command");
            ck.SetValue("", $"\"{guiExe}\" gui {argFlag} \"{token}\"", RegistryValueKind.String);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static ShellIntegrationStatus UninstallWindowsExplorerIntegration(string? installDirOverride, bool removeCliFromUserPath)
    {
        var (_, cliExe, _) = ResolveAppBinaries(installDirOverride);
        string[] keys =
        [
            $@"Software\Classes\*\shell\{WinMenuKeyName}",
            $@"Software\Classes\Directory\shell\{WinMenuKeyName}",
            $@"Software\Classes\Directory\Background\shell\{WinMenuKeyName}",
            $@"Software\Classes\*\shell\{LegacyWinMenuKeyName}",
            $@"Software\Classes\Directory\shell\{LegacyWinMenuKeyName}",
            $@"Software\Classes\{WinProgId}",
            @"Software\Classes\.qz",
        ];
        foreach (string k in keys)
            TryDeleteTreeHkcu(k);

        try
        {
            using var runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
            runKey?.DeleteValue("QubitVaultUsbWatcher", throwOnMissingValue: false);
        }
        catch { /* ignore */ }

        try
        {
            using var pqcKey = Registry.CurrentUser.OpenSubKey(@"Software\Classes\.pqc7z");
            if (string.Equals(pqcKey?.GetValue("") as string, WinProgId, StringComparison.OrdinalIgnoreCase))
                TryDeleteTreeHkcu(@"Software\Classes\.pqc7z");
        }
        catch { /* ignore */ }

        if (removeCliFromUserPath)
        {
            string? cliDir = Path.GetDirectoryName(cliExe);
            if (!string.IsNullOrEmpty(cliDir))
            {
                string curPath = Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.User) ?? "";
                var parts = curPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                   .Where(p => !string.Equals(p, cliDir, StringComparison.OrdinalIgnoreCase))
                                   .ToList();
                Environment.SetEnvironmentVariable("PATH", string.Join(";", parts), EnvironmentVariableTarget.User);
            }
        }

        try { SHChangeNotify(0x08000000, 0x0000, IntPtr.Zero, IntPtr.Zero); } catch { /* ignore */ }
        return GetStatus(installDirOverride);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void TryDeleteTreeHkcu(string subKey)
    {
        try { Registry.CurrentUser.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false); } catch { /* ignore */ }
    }

    private static ShellIntegrationStatus InstallLinuxFileManagerIntegration(
        string? installDirOverride,
        bool addCliToUserPath,
        byte[]? iconPngBytes)
    {
        var (_, cliExe, _) = ResolveAppBinaries(installDirOverride);
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // 1. Optional ~/.local/bin/qz symlink so `qz` runs everywhere in bash/zsh
        if (addCliToUserPath)
        {
            string localBin = Path.Combine(home, ".local", "bin");
            Directory.CreateDirectory(localBin);
            string linkPath = Path.Combine(localBin, "qz");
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

        // 2. Icon + XDG Desktop entry + .qz MIME package
        string iconDir = Path.Combine(home, ".local", "share", "icons", "hicolor", "256x256", "apps");
        Directory.CreateDirectory(iconDir);
        string iconTarget = Path.Combine(iconDir, "qubit-vault.png");
        if (iconPngBytes is { Length: > 0 })
            CodecsAndVolumes.AtomicWrite(iconTarget, iconPngBytes);

        string appsDir = Path.Combine(home, ".local", "share", "applications");
        Directory.CreateDirectory(appsDir);
        string desktopFile = Path.Combine(appsDir, "qubit-vault.desktop");
        string desktopContent =
            "[Desktop Entry]\n" +
            "Type=Application\n" +
            "Name=QUBIT VAULT (QZip)\n" +
            "GenericName=Post-Quantum 7-Zip Archiver & Multi-USB Vault\n" +
            "Comment=CROW Innovations Post-Quantum Cryptography Archiver (.qz)\n" +
            $"Exec=\"{cliExe}\" gui --open-archive %f\n" +
            $"Icon={iconTarget}\n" +
            "Terminal=false\n" +
            "Categories=Utility;Archiving;Compression;Security;\n" +
            "MimeType=application/x-qz;application/x-pqc7z;application/x-7z-compressed;application/zip;\n";
        CodecsAndVolumes.AtomicWrite(desktopFile, Encoding.UTF8.GetBytes(desktopContent));

        string mimeDir = Path.Combine(home, ".local", "share", "mime", "packages");
        Directory.CreateDirectory(mimeDir);
        string mimeXml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
            "<mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n" +
            "  <mime-type type=\"application/x-qz\">\n" +
            "    <comment>QUBIT VAULT Post-Quantum Archive (.qz)</comment>\n" +
            "    <glob pattern=\"*.qz\"/>\n" +
            "    <glob pattern=\"*.pqc7z\"/>\n" +
            "  </mime-type>\n" +
            "</mime-info>\n";
        CodecsAndVolumes.AtomicWrite(Path.Combine(mimeDir, "qubit-vault-qz.xml"), Encoding.UTF8.GetBytes(mimeXml));

        // 3. GNOME Files / Nautilus Right-Click Submenu Scripts
        string nautSub = Path.Combine(home, ".local", "share", "nautilus", "scripts", "QUBIT VAULT (QZip)");
        Directory.CreateDirectory(nautSub);
        (string ScriptName, string Flag)[] linuxVerbs =
        [
            ("Add to archive... (QZip PQC)",    "--add-dialog"),
            ("Add to .qz Archive (PQC-Enabled)","--quick-qz"),
            ("Add to .zip Archive",             "--quick-zip"),
            ("Extract Here",                    "--extract-here"),
            ("Extract to Subfolder",            "--extract-subdir"),
            ("Test Archive Integrity (Qz)",     "--test-archive"),
            ("CRC & BLAKE3 Checksum",           "--hash-file"),
        ];
        foreach (var (name, flag) in linuxVerbs)
        {
            string sp = Path.Combine(nautSub, name);
            string body =
                "#!/usr/bin/env bash\n" +
                "set -euo pipefail\n" +
                "TARGET=\"${1:-$(printf '%s' \"${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS:-}\" | head -n 1)}\"\n" +
                $"exec \"{cliExe}\" gui {flag} \"$TARGET\"\n";
            CodecsAndVolumes.AtomicWrite(sp, Encoding.UTF8.GetBytes(body));
            Chmod755(sp);
        }

        // 4. KDE Plasma / Dolphin Cascading ServiceMenu
        string kdeDir = Path.Combine(home, ".local", "share", "kio", "servicemenus");
        Directory.CreateDirectory(kdeDir);
        string kdeDesktop =
            "[Desktop Entry]\n" +
            "Type=Service\n" +
            "MimeType=all/all;\n" +
            "Actions=AddDlg;QuickQz;QuickZip;ExtractHere;ExtractSub;TestQz;HashQz;\n" +
            "X-KDE-Submenu=QUBIT VAULT (QZip)\n\n" +
            $"[Desktop Action AddDlg]\nName=Add to archive... (QZip PQC)\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --add-dialog %f\n\n" +
            $"[Desktop Action QuickQz]\nName=Add to .qz Archive (PQC-Enabled)\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --quick-qz %f\n\n" +
            $"[Desktop Action QuickZip]\nName=Add to .zip Archive\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --quick-zip %f\n\n" +
            $"[Desktop Action ExtractHere]\nName=Extract Here\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --extract-here %f\n\n" +
            $"[Desktop Action ExtractSub]\nName=Extract to Subfolder\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --extract-subdir %f\n\n" +
            $"[Desktop Action TestQz]\nName=Test Archive Integrity (Qz)\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --test-archive %f\n\n" +
            $"[Desktop Action HashQz]\nName=CRC / SHA-384 / BLAKE3 Checksum\nIcon={iconTarget}\nExec=\"{cliExe}\" gui --hash-file %f\n";
        CodecsAndVolumes.AtomicWrite(Path.Combine(kdeDir, "qubit-vault-qzip.desktop"), Encoding.UTF8.GetBytes(kdeDesktop));
        Chmod755(Path.Combine(kdeDir, "qubit-vault-qzip.desktop"));

        // 5. Cinnamon Nemo Right-Click Action
        string nemoDir = Path.Combine(home, ".local", "share", "nemo", "actions");
        Directory.CreateDirectory(nemoDir);
        string nemoAct =
            "[Nemo Action]\n" +
            "Active=true\n" +
            "Name=QUBIT VAULT — Add to .qz (PQC-Enabled)\n" +
            "Comment=Compress and Post-Quantum encrypt into a .qz archive\n" +
            $"Exec=\"{cliExe}\" gui --quick-qz %F\n" +
            $"Icon-Name={iconTarget}\n" +
            "Selection=s\n" +
            "Extensions=any;\n";
        CodecsAndVolumes.AtomicWrite(Path.Combine(nemoDir, "qubit-vault-qzip.nemo_action"), Encoding.UTF8.GetBytes(nemoAct));

        return GetStatus(installDirOverride);
    }

    private static ShellIntegrationStatus UninstallLinuxFileManagerIntegration(bool removeCliFromUserPath)
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string[] files =
        [
            Path.Combine(home, ".local", "share", "applications", "qubit-vault.desktop"),
            Path.Combine(home, ".local", "share", "mime", "packages", "qubit-vault-qz.xml"),
            Path.Combine(home, ".local", "share", "kio", "servicemenus", "qubit-vault-qzip.desktop"),
            Path.Combine(home, ".local", "share", "nemo", "actions", "qubit-vault-qzip.nemo_action"),
        ];
        foreach (string f in files)
            try { if (File.Exists(f)) File.Delete(f); } catch { /* ignore */ }

        string nautSub = Path.Combine(home, ".local", "share", "nautilus", "scripts", "QUBIT VAULT (QZip)");
        try { if (Directory.Exists(nautSub)) Directory.Delete(nautSub, recursive: true); } catch { /* ignore */ }

        if (removeCliFromUserPath)
        {
            string linkPath = Path.Combine(home, ".local", "bin", "qz");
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
