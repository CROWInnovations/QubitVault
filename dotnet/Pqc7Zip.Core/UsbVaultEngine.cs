using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;
using Org.BouncyCastle.Crypto.Digests;

namespace Pqc7Zip.Core;

public sealed record SelfDestructPolicy
{
    public bool Enabled { get; init; }
    public int CountdownAfterFirstFailSec { get; init; }
    public int MaxFailedAttempts { get; init; }
    public bool DuressPasswordEnabled { get; init; }
    public int InactivitySelfDestructDays { get; init; }
    public bool WipeOnUnauthorizedSystem { get; init; }
}

public sealed record VaultSetupConfig
{
    public string VaultLabel { get; init; } = "QUBIT-VAULT-USB";
    public string Passphrase { get; init; } = "";
    public string DuressPassphrase { get; init; } = "";
    public bool EnableTotp2Fa { get; init; }
    public bool EnableSsoOidc { get; init; }
    public string SsoIssuer { get; init; } = "https://local-oidc.pqc7z.internal";
    public string SsoAllowedSubject { get; init; } = "";
    public string SsoClientId { get; init; } = "pqc7z-usb-vault";
    public string SsoAuthEndpoint { get; init; } = "";
    public bool LockToThisHardwareId { get; init; }
    public int Argon2MemoryKiB { get; init; } = 65536;
    public int Argon2TimeCost { get; init; } = 3;
    public string Codec { get; init; } = "ZSTD";
    public bool AutoSizeToPartition { get; init; } = true;
    public int PartitionQuotaPct { get; init; } = 98;
    public int ChaffPreallocMb { get; init; }
    public string? PortableExecutableSourcePath { get; init; }
    public bool SealExistingUsbFilesIntoVault { get; init; } = true;
    public bool WipeExistingUnencryptedUsbFiles { get; init; }
    public bool ScrubFreeSpaceAfterInit { get; init; }
    public bool GenerateEmergencyRecoveryKey { get; init; }
    public bool BundlePortableAppOnUsb { get; init; } = true;
    public SelfDestructPolicy SelfDestruct { get; init; } = new();
}

public sealed record RemovableUsbDriveInfo(
    string RootPath,
    string VolumeLabel,
    string FileSystem,
    long TotalBytes,
    long FreeBytes,
    bool HasPqcVault,
    string? RaidArrayUuid,
    int RaidMemberIndex,
    int RaidMemberCount,
    string DeviceUniqueId = "");

public sealed record UsbVaultSecurityPosture(
    string VaultLabel,
    string ArrayUuid,
    string RaidMode,
    int MemberCount,
    int AttachedCount,
    bool AllMembersPresent,
    IReadOnlyList<RaidMemberNode> MemberNodes,
    bool SystemLockEnabled,
    string BoundHardwareId,
    string ThisSystemHardwareId,
    bool IsAuthorizedOnThisSystem,
    bool SelfDestructEnabled,
    int MaxFailedAttempts,
    int FailedAttemptsRecorded,
    int CountdownAfterFirstFailSec,
    int InactivitySelfDestructDays,
    bool DuressPasswordEnabled,
    bool WipeOnUnauthorizedSystem,
    bool Totp2FaRequired,
    bool SsoOidcRequired,
    string KemProfile,
    string SigProfile,
    string AeadProfile,
    int Argon2MemoryKiB,
    long AllocatedVaultBudgetBytes,
    string CreatedAtUtc,
    bool RecoveryKeyEnabled = false);

public sealed record RaidMemberNode(int MemberIndex, bool Attached, string MountPoint);

public sealed record VaultLoginMetadata(
    string ArrayUuid,
    string VaultLabel,
    string RaidMode,
    int MemberCount,
    int AttachedCount,
    bool AllMembersPresent,
    IReadOnlyList<int> MissingIndices,
    IReadOnlyList<RaidMemberNode> MemberNodes,
    bool TotpRequired,
    bool SsoRequired,
    bool HardwareLocked,
    string SsoClientId,
    string SsoAuthEndpoint,
    bool RecoveryKeyEnabled = false);

public sealed record VaultFileItem(
    string RelPath,
    long Size,
    int StripeCount,
    string Sha384,
    string Blake3,
    string MtimeUtc);

public sealed record UsbScanReport(
    IReadOnlyList<RemovableUsbDriveInfo> MountedDrives,
    IReadOnlyList<string> UnmountedUsbDiskHints);

public static class UsbVaultEngine
{
    public const string VaultDirName = ".pqc_usb_vault";
    public const int StripePlainChunkBytes = 512 * 1024;
    public const int MaxRaidDrives = 32;
    public const long MinReserveHeadroomBytes = 8L * 1024 * 1024;

    private static readonly Dictionary<string, CancellationTokenSource> ActiveCountdowns = new(StringComparer.OrdinalIgnoreCase);
    private static readonly object TimerLock = new();

    public static string ValidateSafeVaultTarget(string targetRoot)
    {
        if (string.IsNullOrWhiteSpace(targetRoot) || targetRoot.Contains('\0'))
            throw new ArgumentException("Vault target path is empty or invalid.");

        string full = Path.GetFullPath(targetRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.IsNullOrEmpty(full))
            throw new ArgumentException("SAFETY BLOCK: Refusing filesystem root '/' as vault target.");

        if (Directory.Exists(full) && new DirectoryInfo(full).LinkTarget is not null)
            throw new ArgumentException($"SAFETY BLOCK: Refusing symlink target {full}");

        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string home = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string appBase = Path.GetFullPath(AppContext.BaseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        var forbiddenExact = new List<string> { home, Environment.CurrentDirectory, "/", @"C:\", "C:", @"C:\Users", "/Users", "/home", "/Volumes" };
        if (OperatingSystem.IsWindows())
        {
            string sysDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\');
            forbiddenExact.Add(sysDrive);
            forbiddenExact.Add(sysDrive + "\\");
        }
        if (forbiddenExact.Any(f => string.Equals(full, f.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), cmp)))
            throw new ArgumentException($"SAFETY BLOCK: Refusing protected root path {full}");

        var forbiddenSubtrees = new List<string> { appBase };
        if (OperatingSystem.IsWindows())
        {
            forbiddenSubtrees.AddRange([
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            ]);
        }
        else
        {
            forbiddenSubtrees.AddRange(["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/boot", "/proc", "/sys", "/dev", "/System", "/Applications", "/Library"]);
        }

        foreach (string rawTree in forbiddenSubtrees.Where(s => !string.IsNullOrWhiteSpace(s)))
        {
            string tree = Path.GetFullPath(rawTree).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (string.Equals(full, tree, cmp) || full.StartsWith(tree + Path.DirectorySeparatorChar, cmp))
                throw new ArgumentException($"SAFETY BLOCK: Refusing protected system/application tree {tree}");
        }

        // Preserve drive root trailing slash on Windows non-system USB drives like E:\
        if (OperatingSystem.IsWindows() && full.Length == 2 && full[1] == ':')
            return full + "\\";
        return full;
    }

    public static string ValidateSafeExtractionDestination(string outputDir)
    {
        if (string.IsNullOrWhiteSpace(outputDir) || outputDir.Contains('\0'))
            throw new ArgumentException("Extraction destination folder is empty or invalid.");

        string full = Path.GetFullPath(outputDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.IsNullOrEmpty(full))
            throw new ArgumentException("SAFETY BLOCK: Refusing filesystem root '/' as extraction target.");

        if (Directory.Exists(full) && new DirectoryInfo(full).LinkTarget is not null)
            throw new ArgumentException($"SAFETY BLOCK: Refusing symlink extraction target {full}");

        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string appBase = Path.GetFullPath(AppContext.BaseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        if (OperatingSystem.IsWindows())
        {
            string sysDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\');
            if (string.Equals(full, sysDrive, cmp))
                throw new ArgumentException($"SAFETY BLOCK: Refusing OS drive root {sysDrive}\\ — select a subfolder.");

            string[] winSystemTrees =
            [
                appBase,
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            ];
            foreach (string rawTree in winSystemTrees.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                string tree = Path.GetFullPath(rawTree).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (string.Equals(full, tree, cmp) || full.StartsWith(tree + Path.DirectorySeparatorChar, cmp))
                    throw new ArgumentException($"SAFETY BLOCK: Refusing protected OS/application directory {tree}");
            }
        }
        else
        {
            foreach (string sysTree in new[] { appBase, "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/boot", "/proc", "/sys", "/dev", "/System" })
            {
                if (string.IsNullOrWhiteSpace(sysTree)) continue;
                string tree = sysTree.TrimEnd('/');
                if (string.Equals(full, tree, cmp) || full.StartsWith(tree + "/", cmp))
                    throw new ArgumentException($"SAFETY BLOCK: Refusing protected OS/application directory {tree}");
            }
        }

        if (full.EndsWith(Path.DirectorySeparatorChar + VaultDirName, cmp) || full.Contains(Path.DirectorySeparatorChar + VaultDirName + Path.DirectorySeparatorChar, cmp))
            throw new ArgumentException("SAFETY BLOCK: Cannot extract directly into encrypted .pqc_usb_vault metadata directory.");

        return full;
    }

    public static IReadOnlyList<RemovableUsbDriveInfo> ListRemovableUsbDrives() =>
        ScanUsbStorage().MountedDrives;

    /// <summary>
    /// Performs a live forced OS hardware & volume scan for attached USB storage across
    /// Windows (DriveType.Removable + Storage BusType==USB + WMI USBSTOR logical drives),
    /// Linux (/sys/block removable/usb + /media, /run/media, /mnt), and macOS (/Volumes).
    /// Strictly excludes the active OS system/boot drive.
    /// </summary>
    public static UsbScanReport ScanUsbStorage(bool includeUnmountedDiskHints = false)
    {
        var results = new List<RemovableUsbDriveInfo>();
        var unmountedHints = new List<string>();
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var candidateRoots = new HashSet<string>(cmp);
        var usbBusDriveRoots = QueryOsUsbBusDriveRoots(unmountedHints, includeUnmountedDiskHints);

        string sysRoot = OperatingSystem.IsWindows()
            ? ((Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\') + "\\")
            : "/";

        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                string rootFull = d.RootDirectory.FullName;
                if (cmp.Equals(rootFull, sysRoot))
                    continue;

                bool hasVaultHeader = false;
                try { hasVaultHeader = d.IsReady && File.Exists(Path.Combine(rootFull, VaultDirName, "vault_header.json")); }
                catch { /* ignore */ }

                bool isUsbCandidate = d.DriveType == DriveType.Removable
                    || usbBusDriveRoots.Contains(rootFull.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
                    || hasVaultHeader;

                if (!OperatingSystem.IsWindows())
                {
                    if (rootFull.StartsWith("/media/", StringComparison.Ordinal)
                        || rootFull.StartsWith("/run/media/", StringComparison.Ordinal)
                        || rootFull.StartsWith("/mnt/", StringComparison.Ordinal)
                        || (rootFull.StartsWith("/Volumes/", StringComparison.Ordinal)
                            && !rootFull.Equals("/Volumes/Macintosh HD", StringComparison.OrdinalIgnoreCase)))
                    {
                        isUsbCandidate = true;
                    }
                }

                if (!isUsbCandidate) continue;
                if (!d.IsReady)
                {
                    unmountedHints.Add($"{rootFull} (USB drive detected but media not ready / unformatted)");
                    continue;
                }
                if (!candidateRoots.Add(rootFull)) continue;

                string hdrPath = Path.Combine(rootFull, VaultDirName, "vault_header.json");
                bool hasVault = File.Exists(hdrPath);
                string? arrId = null;
                int mIdx = 0, mCnt = 1;
                if (hasVault)
                {
                    try
                    {
                        var h = JsonNode.Parse(File.ReadAllText(hdrPath))?.AsObject();
                        arrId = h?["array_uuid"]?.GetValue<string>();
                        mIdx = h?["member_index"]?.GetValue<int>() ?? 0;
                        mCnt = h?["member_count"]?.GetValue<int>() ?? 1;
                    }
                    catch { /* ignore malformed */ }
                }

                results.Add(new RemovableUsbDriveInfo(
                    rootFull,
                    string.IsNullOrWhiteSpace(d.VolumeLabel) ? "USB Drive" : d.VolumeLabel,
                    d.DriveFormat ?? "USB",
                    d.TotalSize,
                    d.AvailableFreeSpace,
                    hasVault,
                    arrId,
                    mIdx,
                    mCnt,
                    QueryVolumeUniqueId(rootFull, d.TotalSize, arrId, mIdx)));
            }
            catch { /* drive detached mid-scan */ }
        }

        // Also check Linux/macOS directory-mounted USB volumes that DriveInfo may omit
        if (!OperatingSystem.IsWindows())
        {
            string user = Environment.UserName;
            foreach (string parentMnt in new[] { "/Volumes", $"/run/media/{user}", $"/media/{user}", "/media", "/mnt" })
            {
                if (!Directory.Exists(parentMnt)) continue;
                try
                {
                    foreach (string sub in Directory.EnumerateDirectories(parentMnt))
                    {
                        if (sub.Equals("/Volumes/Macintosh HD", StringComparison.OrdinalIgnoreCase)) continue;
                        if (!candidateRoots.Add(sub)) continue;
                        var di = new DriveInfo(sub);
                        if (!di.IsReady) continue;
                        string hdrPath = Path.Combine(sub, VaultDirName, "vault_header.json");
                        bool hasVault = File.Exists(hdrPath);
                        results.Add(new RemovableUsbDriveInfo(
                            sub, Path.GetFileName(sub), di.DriveFormat ?? "USB",
                            di.TotalSize, di.AvailableFreeSpace, hasVault, null, 0, 1,
                            QueryVolumeUniqueId(sub, di.TotalSize, null, 0)));
                    }
                }
                catch { /* ignore */ }
            }
        }

        return new UsbScanReport(results, unmountedHints);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        byte[] lpInBuffer,
        uint nInBufferSize,
        byte[] lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    /// <summary>
    /// Direct native Win32 IOCTL_STORAGE_QUERY_PROPERTY bus probe (zero PowerShell / WMI dependency, &lt; 1 ms).
    /// Works for standard non-admin users via metadata-only access (dwDesiredAccess = 0) even on hardened
    /// corporate Windows machines where powershell.exe or WMI is blocked by AppLocker / WDAC.
    /// </summary>
    public static bool TryProbeWindowsVolumeBusType(string driveRoot, out int storageBusType, out bool removableMedia)
    {
        storageBusType = 0;
        removableMedia = false;
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(driveRoot))
            return false;

        string trimmed = driveRoot.Trim().TrimEnd('\\', '/');
        if (trimmed.Length != 2 || trimmed[1] != ':')
            return false;

        const uint FILE_SHARE_READ = 0x00000001;
        const uint FILE_SHARE_WRITE = 0x00000002;
        const uint OPEN_EXISTING = 3;
        const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400; // StorageDeviceProperty (0), PropertyStandardQuery (0)

        try
        {
            using SafeFileHandle hVol = CreateFileW(
                @"\\.\" + trimmed,
                0, // Metadata-only access: works without Administrator elevation!
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                IntPtr.Zero,
                OPEN_EXISTING,
                0,
                IntPtr.Zero);

            if (hVol.IsInvalid)
                return false;

            byte[] query = new byte[12]; // PropertyId = 0 (StorageDeviceProperty), QueryType = 0 (PropertyStandardQuery)
            byte[] desc = new byte[1024];
            if (!DeviceIoControl(hVol, IOCTL_STORAGE_QUERY_PROPERTY, query, (uint)query.Length, desc, (uint)desc.Length, out uint returned, IntPtr.Zero)
                || returned < 32)
            {
                return false;
            }

            removableMedia = desc[10] != 0;
            storageBusType = BinaryPrimitives.ReadInt32LittleEndian(desc.AsSpan(28, 4));
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static HashSet<string> QueryOsUsbBusDriveRoots(List<string> unmountedHints, bool includeUnmountedDiskHints = false)
    {
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var roots = new HashSet<string>(cmp);

        if (OperatingSystem.IsWindows())
        {
            string sysRoot = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\');
            bool nativeProbeSucceeded = false;
            try
            {
                foreach (var di in DriveInfo.GetDrives())
                {
                    try
                    {
                        string letterColon = di.RootDirectory.FullName.TrimEnd('\\');
                        if (string.Equals(letterColon, sysRoot, StringComparison.OrdinalIgnoreCase))
                            continue;

                        if (TryProbeWindowsVolumeBusType(letterColon, out int busType, out _))
                        {
                            nativeProbeSucceeded = true;
                            // STORAGE_BUS_TYPE: BusTypeUsb = 0x07, BusTypeSd = 0x0C, BusTypeMmc = 0x0D
                            if (busType is 0x07 or 0x0C or 0x0D)
                                roots.Add(letterColon);
                        }
                    }
                    catch { /* skip inaccessible volume */ }
                }
            }
            catch { /* fallback */ }

            // Only invoke PowerShell WMI fallback when explicitly querying unmounted disk hints from CLI ('qz usb-scan')
            // or if direct Win32 IOCTL probing failed completely — never stall GUI rendering for 2.5s!
            if (!nativeProbeSucceeded || (includeUnmountedDiskHints && roots.Count == 0))
            {
                const string psScript =
                    "$ErrorActionPreference='SilentlyContinue'; " +
                    "$letters = New-Object System.Collections.Generic.List[string]; " +
                    "$unmounted = New-Object System.Collections.Generic.List[string]; " +
                    "$usbDisks = @(Get-Disk | Where-Object { ($_.BusType -eq 'USB' -or $_.FriendlyName -match 'USB') -and -not $_.IsSystem -and -not $_.IsBoot }); " +
                    "foreach ($dk in $usbDisks) { " +
                    "  $parts = @(Get-Partition -DiskNumber $dk.Number | Where-Object { $_.DriveLetter }); " +
                    "  if ($parts.Count -gt 0) { foreach ($pt in $parts) { $letters.Add(([string]$pt.DriveLetter) + ':') } } " +
                    "  else { $unmounted.Add(('Disk #' + $dk.Number + ' (' + $dk.FriendlyName + ', ' + [math]::Round($dk.Size/1GB,1) + ' GB) has no drive letter')) } " +
                    "} " +
                    "[PSCustomObject]@{ letters = @($letters | Select-Object -Unique); unmounted = @($unmounted | Select-Object -Unique) } | ConvertTo-Json -Compress";

                try
                {
                    var psi = new ProcessStartInfo("powershell.exe")
                    {
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    };
                    psi.ArgumentList.Add("-NoProfile");
                    psi.ArgumentList.Add("-NonInteractive");
                    psi.ArgumentList.Add("-Command");
                    psi.ArgumentList.Add(psScript);
                    using var proc = Process.Start(psi);
                    if (proc is not null)
                    {
                        var outTask = Task.Run(() => proc.StandardOutput.ReadToEnd());
                        if (proc.WaitForExit(2500))
                        {
                            string stdout = outTask.GetAwaiter().GetResult();
                            if (!string.IsNullOrWhiteSpace(stdout))
                            {
                                var obj = JsonNode.Parse(stdout)?.AsObject();
                                foreach (var l in obj?["letters"]?.AsArray() ?? [])
                                {
                                    string? s = l?.GetValue<string>()?.Trim().TrimEnd('\\');
                                    if (!string.IsNullOrEmpty(s)) roots.Add(s);
                                }
                                foreach (var u in obj?["unmounted"]?.AsArray() ?? [])
                                {
                                    string? s = u?.GetValue<string>()?.Trim();
                                    if (!string.IsNullOrEmpty(s)) unmountedHints.Add(s);
                                }
                            }
                        }
                        else
                        {
                            try { proc.Kill(); } catch { }
                        }
                    }
                }
                catch { /* PowerShell blocked or absent — native Win32 & DriveInfo still work */ }
            }
        }
        else if (OperatingSystem.IsLinux())
        {
            try
            {
                if (File.Exists("/proc/mounts") && Directory.Exists("/sys/block"))
                {
                    var usbDevs = new HashSet<string>(StringComparer.Ordinal);
                    foreach (string blkDir in Directory.EnumerateDirectories("/sys/block"))
                    {
                        string devName = Path.GetFileName(blkDir);
                        string remPath = Path.Combine(blkDir, "removable");
                        bool isRem = File.Exists(remPath) && File.ReadAllText(remPath).Trim() == "1";
                        string? linkTarget = new DirectoryInfo(blkDir).LinkTarget;
                        bool isUsbLink = linkTarget?.Contains("/usb", StringComparison.OrdinalIgnoreCase) == true;
                        if (isRem || isUsbLink)
                            usbDevs.Add("/dev/" + devName);
                    }
                    foreach (string line in File.ReadAllLines("/proc/mounts"))
                    {
                        string[] cols = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        if (cols.Length >= 2 && usbDevs.Any(u => cols[0].StartsWith(u, StringComparison.Ordinal)) && cols[1] != "/")
                            roots.Add(cols[1]);
                    }
                }
            }
            catch { /* fallback */ }
        }

        return roots;
    }

    public static bool IsRemovableUsbDriveRoot(string targetRoot)
    {
        string full = Path.GetFullPath(targetRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return ListRemovableUsbDrives().Any(d =>
            string.Equals(Path.GetFullPath(d.RootPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), full, cmp));
    }

    public static (long TotalBytes, long FreeBytes, long HeadroomBytes, long BudgetBytes) ComputeMemberPartitionBudget(
        string memberRoot,
        int quotaPct = 98,
        long reclaimableExistingBytes = 0L,
        long reservePortableExeBytes = 0L)
    {
        int pct = Math.Clamp(quotaPct, 10, 99);
        Directory.CreateDirectory(memberRoot);
        var di = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(memberRoot)) ?? memberRoot);
        long total = di.TotalSize;
        long free = di.AvailableFreeSpace;
        long headroom = Math.Max(MinReserveHeadroomBytes, total / 100) + Math.Max(0L, reservePortableExeBytes);
        long effectiveFree = Math.Min(total, free + Math.Max(0L, reclaimableExistingBytes));
        long usable = Math.Max(0L, effectiveFree - headroom);
        long budget = (long)(usable * (pct / 100.0));
        return (total, free, headroom, budget);
    }

    /// <summary>
    /// Instant O(1) top-level probe (&lt; 0.2 ms, zero subdirectory recursion!) checking whether any selected USB drive
    /// has pre-existing unencrypted user files or folders outside .pqc_usb_vault.
    /// </summary>
    public static IReadOnlyList<string> CollectLooseUnencryptedEntriesForPreview(string rootDir) =>
        CollectLooseUnencryptedEntries(rootDir);

    public static bool HasAnyLooseUnencryptedEntries(IReadOnlyList<string>? targetRoots)
    {
        if (targetRoots is null || targetRoots.Count == 0) return false;
        foreach (string r in targetRoots)
        {
            if (string.IsNullOrWhiteSpace(r) || !Directory.Exists(r)) continue;
            try
            {
                if (CollectLooseUnencryptedEntries(r).Count > 0)
                    return true;
            }
            catch { }
        }
        return false;
    }

    /// <summary>
    /// Bounded, cooperative-cancellable loose-data inspector designed for background UI previewing so 18 TB external
    /// USB hard drives never freeze the UI thread or thrash spinning HDD heads for minutes.
    /// </summary>
    public static (int FileCount, long SampledBytes, bool IsTruncatedEstimate, long VolumeUsedBytes) InspectExistingLooseDriveDataBounded(
        IReadOnlyList<string> targetRoots,
        int maxFiles = 10_000,
        int maxDurationMs = 650,
        CancellationToken cancellationToken = default)
    {
        int files = 0;
        long bytes = 0;
        long volumeUsed = 0;
        bool truncated = false;
        if (targetRoots is null || targetRoots.Count == 0)
            return (0, 0, false, 0);

        foreach (string r in targetRoots)
        {
            try
            {
                var di = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(r)) ?? r);
                if (di.IsReady)
                    volumeUsed += Math.Max(0L, di.TotalSize - di.AvailableFreeSpace);
            }
            catch { }
        }

        var sw = Stopwatch.StartNew();
        var safeEnum = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };

        foreach (string r in targetRoots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(r) || !Directory.Exists(r)) continue;
            foreach (string loose in CollectLooseUnencryptedEntries(r))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (files >= maxFiles || sw.ElapsedMilliseconds >= maxDurationMs)
                {
                    truncated = true;
                    break;
                }
                try
                {
                    if (File.Exists(loose))
                    {
                        files++;
                        bytes += new FileInfo(loose).Length;
                    }
                    else if (Directory.Exists(loose))
                    {
                        foreach (string f in Directory.EnumerateFiles(loose, "*", safeEnum))
                        {
                            if (files >= maxFiles)
                            {
                                truncated = true;
                                break;
                            }
                            if ((files & 63) == 0)
                            {
                                cancellationToken.ThrowIfCancellationRequested();
                                if (sw.ElapsedMilliseconds >= maxDurationMs)
                                {
                                    truncated = true;
                                    break;
                                }
                            }
                            files++;
                            try { bytes += new FileInfo(f).Length; } catch { }
                        }
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch { }
                if (truncated) break;
            }
            if (truncated) break;
        }

        return (files, bytes, truncated, volumeUsed);
    }

    public static (int FileCount, long TotalBytes) InspectExistingLooseDriveData(IReadOnlyList<string> targetRoots)
    {
        int files = 0;
        long bytes = 0;
        if (targetRoots is null) return (0, 0);
        var safeEnum = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (string r in targetRoots)
        {
            if (string.IsNullOrWhiteSpace(r) || !Directory.Exists(r)) continue;
            foreach (string loose in CollectLooseUnencryptedEntries(r))
            {
                try
                {
                    if (File.Exists(loose))
                    {
                        files++;
                        bytes += new FileInfo(loose).Length;
                    }
                    else if (Directory.Exists(loose))
                    {
                        foreach (string f in Directory.EnumerateFiles(loose, "*", safeEnum))
                        {
                            files++;
                            try { bytes += new FileInfo(f).Length; } catch { }
                        }
                    }
                }
                catch { }
            }
        }
        return (files, bytes);
    }

    private static void CryptographicErase3Pass(string filePath)
    {
        if (!File.Exists(filePath)) return;
        long totalLen = Math.Max(4096L, new FileInfo(filePath).Length);
        const int shredChunk = 1024 * 1024;
        byte[] buf = new byte[ (int)Math.Min(shredChunk, totalLen) ];
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough);
            for (int pass = 0; pass < 3; pass++)
            {
                fs.Seek(0, SeekOrigin.Begin);
                long rem = totalLen;
                if (pass == 1)
                    Array.Clear(buf, 0, buf.Length);
                while (rem > 0)
                {
                    int take = (int)Math.Min(buf.Length, rem);
                    if (pass != 1)
                        RandomNumberGenerator.Fill(buf.AsSpan(0, take));
                    fs.Write(buf, 0, take);
                    rem -= take;
                }
                fs.Flush(flushToDisk: true);
            }
        }
        finally
        {
            CryptoEngine.Zeroize(buf);
        }
        File.Delete(filePath);
    }

    // -------------------------------------------------------------------------
    // Cross-Platform Port-Order-Independent RAID-0 Member Auto-Discovery
    // -------------------------------------------------------------------------

    private static List<string> CandidateScanRoots(string seedRoot, IReadOnlyList<string>? extraSearchRoots)
    {
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var seen = new HashSet<string>(cmp);
        var ordered = new List<string>();

        void TryAdd(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            try
            {
                string full = Path.GetFullPath(p);
                if (File.Exists(Path.Combine(full, VaultDirName, "vault_header.json")) && seen.Add(full))
                    ordered.Add(full);
            }
            catch { /* ignore inaccessible mount */ }
        }

        TryAdd(seedRoot);
        if (extraSearchRoots is not null)
            foreach (string ex in extraSearchRoots) TryAdd(ex);

        // Sibling directories under parent (folder-based arrays & cross-platform tests)
        try
        {
            string? parent = Directory.GetParent(Path.GetFullPath(seedRoot).TrimEnd(Path.DirectorySeparatorChar))?.FullName;
            if (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))
            {
                foreach (string child in Directory.EnumerateDirectories(parent).OrderBy(x => x, StringComparer.Ordinal))
                {
                    if (new DirectoryInfo(child).LinkTarget is null)
                        TryAdd(child);
                }
            }
        }
        catch { /* ignore */ }

        // Mounted OS volumes across Windows (D:\..Z:\), Linux (/media, /run/media, /mnt), and macOS (/Volumes)
        foreach (var d in ListRemovableUsbDrives())
            TryAdd(d.RootPath);

        if (!OperatingSystem.IsWindows())
        {
            string user = Environment.UserName;
            foreach (string baseMnt in new[] { "/Volumes", "/mnt", "/media", $"/media/{user}", $"/run/media/{user}" })
            {
                if (!Directory.Exists(baseMnt)) continue;
                try
                {
                    foreach (string sub in Directory.EnumerateDirectories(baseMnt))
                        TryAdd(sub);
                }
                catch { /* ignore permission errors */ }
            }
        }
        else
        {
            string sysDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").ToUpperInvariant().TrimEnd('\\');
            for (char c = 'D'; c <= 'Z'; c++)
            {
                string drv = $"{c}:";
                if (drv == sysDrive) continue;
                if (Directory.Exists(drv + "\\"))
                    TryAdd(drv + "\\");
            }
        }

        return ordered;
    }

    public static string? FindAnyAttachedMemberRootByArrayUuid(
        string? arrayUuid,
        string? fallbackSeedHint = null,
        IReadOnlyList<string>? extraSearchRoots = null)
    {
        if (string.IsNullOrWhiteSpace(arrayUuid))
            return null;

        string seedHint = !string.IsNullOrWhiteSpace(fallbackSeedHint) ? fallbackSeedHint : Environment.CurrentDirectory;
        foreach (string cand in CandidateScanRoots(seedHint, extraSearchRoots))
        {
            try
            {
                string hdrPath = Path.Combine(cand, VaultDirName, "vault_header.json");
                if (!File.Exists(hdrPath)) continue;
                var h = JsonNode.Parse(File.ReadAllText(hdrPath))?.AsObject();
                if (string.Equals(h?["array_uuid"]?.GetValue<string>(), arrayUuid, StringComparison.OrdinalIgnoreCase))
                    return cand;
            }
            catch { /* skip inaccessible mount */ }
        }
        return null;
    }

    public static (bool QuorumIntact, string? ActiveSeedRoot, int AttachedCount, int RequiredCount)
        CheckUnlockedVaultQuorum(
            string? arrayUuid,
            string fallbackSeedRoot,
            int knownRequiredCount = 1,
            IReadOnlyList<string>? extraSearchRoots = null)
    {
        string? activeSeed = null;
        if (!string.IsNullOrWhiteSpace(fallbackSeedRoot)
            && File.Exists(Path.Combine(fallbackSeedRoot, VaultDirName, "vault_header.json")))
        {
            activeSeed = Path.GetFullPath(fallbackSeedRoot);
        }
        else if (!string.IsNullOrWhiteSpace(arrayUuid))
        {
            activeSeed = FindAnyAttachedMemberRootByArrayUuid(arrayUuid, fallbackSeedRoot, extraSearchRoots);
        }

        if (string.IsNullOrEmpty(activeSeed))
            return (false, null, 0, Math.Max(1, knownRequiredCount));

        try
        {
            var meta = InspectVaultLoginMetadata(activeSeed, extraSearchRoots);
            return (meta.AllMembersPresent, activeSeed, meta.AttachedCount, meta.MemberCount);
        }
        catch
        {
            return (false, activeSeed, 0, Math.Max(1, knownRequiredCount));
        }
    }

    public static (string ArrayUuid, JsonObject SeedHeader, int MemberCount, Dictionary<int, (string Root, JsonObject Header)> ByIndex, List<int> Missing)
        DiscoverRaidArrayMembers(string seedRoot, IReadOnlyList<string>? extraSearchRoots = null)
    {
        string seedFull = Path.GetFullPath(seedRoot);
        string seedHdrPath = Path.Combine(seedFull, VaultDirName, "vault_header.json");
        if (!File.Exists(seedHdrPath))
            throw new FileNotFoundException($"No PQC USB Vault found at {seedRoot}");

        var seedHdr = JsonNode.Parse(File.ReadAllText(seedHdrPath))?.AsObject()
            ?? throw new InvalidDataException("Invalid vault_header.json");
        string arrayUuid = seedHdr["array_uuid"]?.GetValue<string>() ?? "SINGLE-LEGACY";
        int memberCount = Math.Max(1, seedHdr["member_count"]?.GetValue<int>() ?? 1);

        if (arrayUuid == "SINGLE-LEGACY" || memberCount == 1)
        {
            return (arrayUuid, seedHdr, 1, new Dictionary<int, (string, JsonObject)> { [0] = (seedFull, seedHdr) }, []);
        }

        var byIdx = new Dictionary<int, (string Root, JsonObject Header)>();
        foreach (string cand in CandidateScanRoots(seedFull, extraSearchRoots))
        {
            try
            {
                var h = JsonNode.Parse(File.ReadAllText(Path.Combine(cand, VaultDirName, "vault_header.json")))?.AsObject();
                if (h is null) continue;
                if (h["array_uuid"]?.GetValue<string>() != arrayUuid) continue;
                if ((h["member_count"]?.GetValue<int>() ?? -1) != memberCount) continue;
                int mIdx = h["member_index"]?.GetValue<int>() ?? -1;
                if (mIdx >= 0 && mIdx < memberCount && !byIdx.ContainsKey(mIdx))
                    byIdx[mIdx] = (cand, h);
            }
            catch { /* skip */ }
        }

        var missing = Enumerable.Range(0, memberCount).Where(i => !byIdx.ContainsKey(i)).ToList();
        return (arrayUuid, seedHdr, memberCount, byIdx, missing);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetVolumeInformationW(
        string lpRootPathName,
        StringBuilder? lpVolumeNameBuffer,
        int nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        StringBuilder? lpFileSystemNameBuffer,
        int nFileSystemNameSize);

    public static string QueryVolumeUniqueId(string rootPath, long totalBytes = 0, string? arrayUuid = null, int memberIndex = 0)
    {
        string hwSerial = "";
        if (OperatingSystem.IsWindows())
        {
            try
            {
                string norm = rootPath.EndsWith('\\') ? rootPath : rootPath + "\\";
                if (GetVolumeInformationW(norm, null, 0, out uint serial, out _, out _, null, 0) && serial != 0)
                    hwSerial = $"{(serial >> 16) & 0xFFFF:X4}-{serial & 0xFFFF:X4}";
            }
            catch { /* fallback below */ }
        }
        if (string.IsNullOrEmpty(hwSerial))
        {
            byte[] h = SHA256.HashData(Encoding.UTF8.GetBytes($"{Path.GetFullPath(rootPath)}|{totalBytes}"));
            hwSerial = $"{h[0]:X2}{h[1]:X2}-{h[2]:X2}{h[3]:X2}";
        }
        if (!string.IsNullOrWhiteSpace(arrayUuid))
        {
            string shortArr = arrayUuid.Replace("ARR-", "", StringComparison.OrdinalIgnoreCase);
            if (shortArr.Length > 6) shortArr = shortArr[..6];
            return $"{hwSerial} · {shortArr}#M{memberIndex + 1}";
        }
        return hwSerial;
    }

    public static UsbVaultSecurityPosture InspectVaultSecurityPosture(
        string targetRoot,
        IReadOnlyList<string>? extraSearchRoots = null,
        string? stateDir = null)
    {
        var (arrayUuid, hdr, memberCount, byIdx, missing) = DiscoverRaidArrayMembers(targetRoot, extraSearchRoots);
        var nodes = new List<RaidMemberNode>(memberCount);
        int maxFailsRecorded = 0;
        long totalBudget = 0;

        for (int i = 0; i < memberCount; i++)
        {
            bool att = byIdx.TryGetValue(i, out var info);
            nodes.Add(new RaidMemberNode(i, att, att ? info.Root : "MISSING"));
            if (att)
            {
                totalBudget += info.Header["partition_sizing"]?["allocated_vault_budget_bytes"]?.GetValue<long>() ?? 0;
                try
                {
                    string gsPath = Path.Combine(info.Root, VaultDirName, "guard_state.json");
                    if (File.Exists(gsPath))
                    {
                        var gs = JsonNode.Parse(File.ReadAllText(gsPath))?.AsObject();
                        int f = gs?["failed_attempts"]?.GetValue<int>() ?? 0;
                        if (f > maxFailsRecorded) maxFailsRecorded = f;
                    }
                }
                catch { /* ignore */ }
            }
        }

        var reqs = hdr["auth_requirements"]?.AsObject();
        var sd = hdr["self_destruct_policy"]?.AsObject();
        bool sysLock = reqs?["hardware_device_lock"]?.GetValue<bool>() ?? false;
        string boundHw = reqs?["bound_hardware_id_hint"]?.GetValue<string>() ?? "";
        string boundKeyId = hdr["hardware_kem_public"]?["key_id"]?.GetValue<string>() ?? "";
        string thisHw = CrossPlatformAuth.ComputeHardwareDeviceId().DisplayHardwareId;
        bool isAuthSys = !sysLock || string.IsNullOrEmpty(boundHw) || string.Equals(boundHw, thisHw, StringComparison.OrdinalIgnoreCase);

        if (sysLock)
        {
            string idFile = Path.Combine(stateDir ?? CrossPlatformAuth.DefaultUserStateDir, "device_hardware_identity_cs.json");
            if (!File.Exists(idFile))
            {
                isAuthSys = false;
            }
            else if (!string.IsNullOrEmpty(boundKeyId))
            {
                try
                {
                    var idDoc = JsonNode.Parse(File.ReadAllText(idFile))?.AsObject();
                    string localKid = idDoc?["certificate"]?["kem_public"]?["key_id"]?.GetValue<string>() ?? "";
                    if (!string.Equals(boundKeyId, localKid, StringComparison.Ordinal))
                        isAuthSys = false;
                }
                catch { isAuthSys = false; }
            }
        }

        return new UsbVaultSecurityPosture(
            hdr["vault_label"]?.GetValue<string>() ?? "QUBIT-VAULT-USB",
            arrayUuid,
            hdr["raid_mode"]?.GetValue<string>() ?? (memberCount > 1 ? "N_OF_N_QUANTUM_RAID0" : "SINGLE_USB_VAULT"),
            memberCount,
            byIdx.Count,
            missing.Count == 0,
            nodes,
            sysLock,
            boundHw,
            thisHw,
            isAuthSys,
            sd?["enabled"]?.GetValue<bool>() ?? false,
            sd?["max_failed_attempts"]?.GetValue<int>() ?? 0,
            maxFailsRecorded,
            sd?["countdown_after_first_fail_sec"]?.GetValue<int>() ?? 0,
            sd?["inactivity_self_destruct_days"]?.GetValue<int>() ?? 0,
            sd?["duress_password_enabled"]?.GetValue<bool>() ?? false,
            sd?["wipe_on_unauthorized_system"]?.GetValue<bool>() ?? false,
            reqs?["totp_2fa_required"]?.GetValue<bool>() ?? false,
            reqs?["sso_oidc_required"]?.GetValue<bool>() ?? false,
            hdr["pqc_kem_profile"]?.GetValue<string>() ?? "P384-MLKEM1024",
            hdr["pqc_sig_profile"]?.GetValue<string>() ?? "MLDSA87-ECDSAP384",
            hdr["aead_profile"]?.GetValue<string>() ?? "CASCADE-AES256GCM-CHACHA20",
            hdr["argon2id"]?["memory_kib"]?.GetValue<int>() ?? 65536,
            totalBudget,
            hdr["created_at_utc"]?.GetValue<string>() ?? "",
            hdr["recovery_key_enabled"]?.GetValue<bool>() ?? File.Exists(Path.Combine(byIdx.Values.FirstOrDefault().Root ?? targetRoot, VaultDirName, "recovery_slot.bin")));
    }

    public static VaultLoginMetadata InspectVaultLoginMetadata(string targetRoot, IReadOnlyList<string>? extraSearchRoots = null)
    {
        var (arrayUuid, hdr, memberCount, byIdx, missing) = DiscoverRaidArrayMembers(targetRoot, extraSearchRoots);
        var nodes = new List<RaidMemberNode>(memberCount);
        for (int i = 0; i < memberCount; i++)
        {
            bool att = byIdx.TryGetValue(i, out var info);
            nodes.Add(new RaidMemberNode(i, att, att ? info.Root : "WAITING_FOR_USB"));
        }
        var reqs = hdr["auth_requirements"]?.AsObject();
        var sso = hdr["sso_config"]?.AsObject();
        return new VaultLoginMetadata(
            arrayUuid,
            hdr["vault_label"]?.GetValue<string>() ?? "PQC-FORTRESS-USB",
            hdr["raid_mode"]?.GetValue<string>() ?? (memberCount > 1 ? "N_OF_N_QUANTUM_RAID0" : "SINGLE_USB_VAULT"),
            memberCount,
            byIdx.Count,
            missing.Count == 0,
            missing,
            nodes,
            reqs?["totp_2fa_required"]?.GetValue<bool>() ?? false,
            reqs?["sso_oidc_required"]?.GetValue<bool>() ?? false,
            reqs?["hardware_device_lock"]?.GetValue<bool>() ?? false,
            sso?["client_id"]?.GetValue<string>() ?? "pqc7z-usb-vault",
            sso?["authorization_endpoint"]?.GetValue<string>() ?? "",
            hdr["recovery_key_enabled"]?.GetValue<bool>() ?? false);
    }

    public static void ExecuteSilentSelfDestruct(string vaultRoot, IReadOnlyList<string>? extraSearchRoots = null)
    {
        var roots = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal)
        {
            Path.GetFullPath(vaultRoot),
        };
        try
        {
            var (_, _, _, byIdx, _) = DiscoverRaidArrayMembers(vaultRoot, extraSearchRoots);
            foreach (var (r, _) in byIdx.Values)
                roots.Add(Path.GetFullPath(r));
        }
        catch { /* wipe known root */ }

        foreach (string r in roots)
        {
            string vdir = Path.Combine(r, VaultDirName);
            if (!Directory.Exists(vdir)) continue;
            lock (TimerLock)
            {
                if (ActiveCountdowns.Remove(vdir, out var cts))
                {
                    cts.Cancel();
                    cts.Dispose();
                }
            }
            foreach (string name in new[] { "keyslots.bin", "recovery_slot.bin", "pfs_ratchet_sk.bin", "guard_hmac.bin", "guard_state.json" })
                CryptographicErase3Pass(Path.Combine(vdir, name));
            CodecsAndVolumes.AtomicWrite(Path.Combine(vdir, "keyslots.bin"), RandomNumberGenerator.GetBytes(2048));
        }
    }

    private static string ComputeGuardMac(byte[] guardKey, JsonObject cleanState)
    {
        byte[] payload = CryptoEngine.CombineBytes("PQC7Z-GUARD-V1|"u8.ToArray(), CryptoEngine.CanonicalJsonBytes(cleanState));
        return Convert.ToHexStringLower(HMACSHA384.HashData(guardKey, payload));
    }

    private static (byte[] GuardKey, JsonObject CleanState) LoadAndVerifyGuardState(
        string vdir,
        bool sdEnabled,
        IReadOnlyList<string>? extraSearchRoots)
    {
        string gkPath = Path.Combine(vdir, "guard_hmac.bin");
        string gsPath = Path.Combine(vdir, "guard_state.json");
        string parentRoot = Directory.GetParent(vdir)?.FullName ?? vdir;
        if (!File.Exists(gkPath) || !File.Exists(gsPath))
        {
            if (sdEnabled) ExecuteSilentSelfDestruct(parentRoot, extraSearchRoots);
            throw new UnauthorizedAccessException("Invalid credentials or vault unavailable.");
        }

        byte[] gkey = File.ReadAllBytes(gkPath);
        var st = JsonNode.Parse(File.ReadAllText(gsPath))?.AsObject()
            ?? throw new UnauthorizedAccessException("Invalid guard state.");
        string recMac = st["hmac_sha384"]?.GetValue<string>() ?? "";
        st.Remove("hmac_sha384");
        string expMac = ComputeGuardMac(gkey, st);
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(recMac), Encoding.ASCII.GetBytes(expMac)))
        {
            if (sdEnabled) ExecuteSilentSelfDestruct(parentRoot, extraSearchRoots);
            throw new UnauthorizedAccessException("Invalid credentials or vault unavailable.");
        }
        return (gkey, st);
    }

    private static void SaveGuardState(string vdir, byte[] gkey, JsonObject cleanState)
    {
        var copy = cleanState.DeepClone().AsObject();
        copy.Remove("hmac_sha384");
        copy["hmac_sha384"] = ComputeGuardMac(gkey, copy);
        CodecsAndVolumes.AtomicWrite(
            Path.Combine(vdir, "guard_state.json"),
            Encoding.UTF8.GetBytes(copy.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));
    }

    private static void SealMemberKeyslot(
        string vdir,
        int memberIndex,
        byte[] memberShare32,
        byte[] maskedDek32,
        byte[] pwWrappedKey,
        JsonObject? hwKemPub,
        string? totpSecretB32,
        byte[]? ssoShare,
        JsonObject signerPriv,
        int ratchetEpoch)
    {
        var (pfsPub, pfsPriv) = CryptoEngine.GenerateHybridKemKeypair("P384-MLKEM1024", $"m{memberIndex}-pfs-epoch-{ratchetEpoch}");
        var (pfsCapsule, kPfs) = CryptoEngine.HybridKemEncapsulate(pfsPub);

        byte[] idxBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(idxBytes, (uint)memberIndex);

        var factors = new List<(string Label, byte[] Secret)>
        {
            ("argon2id", pwWrappedKey.ToArray()),
            ("pfs_ratchet", kPfs),
            ("member_idx", idxBytes),
        };

        JsonObject? hwCapsule = null;
        if (hwKemPub is not null)
        {
            var (capHw, kHw) = CryptoEngine.HybridKemEncapsulate(hwKemPub);
            hwCapsule = capHw;
            factors.Add(("hardware_device_pqc_kem", kHw));
        }
        if (ssoShare is not null)
            factors.Add(("sso_oidc_share", ssoShare.ToArray()));

        byte[] combSalt = CryptoEngine.GenerateConditionedSeed(32, $"USB-KEYSLOT-SALT-M{memberIndex}-E{ratchetEpoch}");
        byte[] packed = CryptoEngine.PackLengthPrefixedFactors(factors);
        byte[] kek = CryptoEngine.HkdfDerive(packed, combSalt, "pqc7z-usb-raid0-member-kek-v2"u8.ToArray(), 32, useSha512: true);
        CryptoEngine.Zeroize(packed);
        foreach (var (_, sec) in factors) CryptoEngine.Zeroize(sec);

        byte[] nonce = CryptoEngine.GenerateConditionedSeed(12, $"USB-KEYSLOT-NONCE-M{memberIndex}-E{ratchetEpoch}");
        var innerDoc = new JsonObject
        {
            ["member_index"] = memberIndex,
            ["member_share_b64"] = CryptoEngine.B64E(memberShare32),
            ["masked_dek_b64"] = CryptoEngine.B64E(maskedDek32),
            ["totp_secret_b32"] = totpSecretB32 ?? "",
            ["ratchet_epoch"] = ratchetEpoch,
        };
        byte[] innerPlain = CryptoEngine.CanonicalJsonBytes(innerDoc);

        var slotMeta = new JsonObject
        {
            ["v"] = 2,
            ["member_index"] = memberIndex,
            ["ratchet_epoch"] = ratchetEpoch,
            ["comb_salt"] = CryptoEngine.B64E(combSalt),
            ["nonce"] = CryptoEngine.B64E(nonce),
            ["pfs_capsule"] = pfsCapsule,
            ["hw_capsule"] = hwCapsule,
        };
        byte[] aad = CryptoEngine.CanonicalJsonBytes(slotMeta);
        byte[] ct;
        try
        {
            ct = CryptoEngine.AeadEncrypt("CASCADE-AES256GCM-CHACHA20", kek, nonce, innerPlain, aad);
        }
        finally
        {
            CryptoEngine.Zeroize(kek);
        }

        slotMeta["ciphertext"] = CryptoEngine.B64E(ct);
        byte[] slotBytes = CryptoEngine.CanonicalJsonBytes(slotMeta);
        var sig = CryptoEngine.SignComposite(slotBytes, signerPriv);
        var envelope = new JsonObject { ["slot"] = slotMeta, ["signature"] = sig };

        CryptographicErase3Pass(Path.Combine(vdir, "pfs_ratchet_sk.bin"));
        CodecsAndVolumes.AtomicWrite(Path.Combine(vdir, "pfs_ratchet_sk.bin"), CryptoEngine.CanonicalJsonBytes(pfsPriv));
        CodecsAndVolumes.AtomicWrite(Path.Combine(vdir, "keyslots.bin"), CryptoEngine.CanonicalJsonBytes(envelope));
    }

    private static byte[] DeriveFinalRaidDek(string arrayUuid, byte[] arraySalt, byte[] maskedDek32, IReadOnlyList<byte[]> shares)
    {
        byte[] unmasked = maskedDek32.ToArray();
        foreach (byte[] s in shares)
            for (int i = 0; i < 32; i++)
                unmasked[i] ^= s[i];

        var labeled = new List<(string Label, byte[] Secret)>(shares.Count + 1);
        for (int i = 0; i < shares.Count; i++)
            labeled.Add(($"share_{i}", shares[i]));
        labeled.Add(("unmasked_core", unmasked));

        byte[] packed = CryptoEngine.PackLengthPrefixedFactors(labeled);
        try
        {
            byte[] info = Encoding.UTF8.GetBytes($"pqc7z-raid0-final-dek-v2|{arrayUuid}|{shares.Count}");
            return CryptoEngine.HkdfDerive(packed, arraySalt, info, 32, useSha512: true);
        }
        finally
        {
            CryptoEngine.Zeroize(unmasked);
            CryptoEngine.Zeroize(packed);
        }
    }

    private static readonly HashSet<string> IgnoredOsVolumeEntries = new(StringComparer.OrdinalIgnoreCase)
    {
        VaultDirName,
        "QubitVault.exe",
        "QubitVault",
        "qz-linux-x64",
        "qz",
        "qz.exe",
        "Autorun.inf",
        "System Volume Information",
        "$RECYCLE.BIN",
        "FOUND.000",
        ".Spotlight-V100",
        ".Trashes",
        ".fseventsd",
        ".TemporaryItems",
    };

    private static string? LocateCompanionOtherOsPortableBinary(string primaryBinPath)
    {
        string targetCompanion = OperatingSystem.IsWindows() ? "qz-linux-x64" : "QubitVault.exe";
        string? primaryDir = Path.GetDirectoryName(Path.GetFullPath(primaryBinPath));
        if (!string.IsNullOrEmpty(primaryDir))
        {
            string sibling = Path.Combine(primaryDir, targetCompanion);
            if (File.Exists(sibling)) return sibling;
        }

        string? cur = AppContext.BaseDirectory;
        for (int depth = 0; depth < 7 && !string.IsNullOrEmpty(cur); depth++)
        {
            string distCand = Path.Combine(cur, "dist", targetCompanion);
            if (File.Exists(distCand)) return distCand;
            cur = Directory.GetParent(cur)?.FullName;
        }
        return null;
    }

    private static long TryGetVolumeAvailableFreeBytes(string path)
    {
        try
        {
            string root = Path.GetPathRoot(Path.GetFullPath(path)) ?? "";
            if (!string.IsNullOrEmpty(root))
            {
                var di = new DriveInfo(root);
                if (di.IsReady) return di.AvailableFreeSpace;
            }
        }
        catch { /* network/virtual mount fallback */ }
        return long.MaxValue;
    }

    public static string? LocateStandalonePortableBinary(string? explicitOverride = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitOverride) && File.Exists(explicitOverride))
            return Path.GetFullPath(explicitOverride);

        string exeName = OperatingSystem.IsWindows() ? "QubitVault.exe" : "qz-linux-x64";
        string altName = OperatingSystem.IsWindows() ? "qz.exe" : "qz";

        string? procPath = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(procPath) && File.Exists(procPath))
        {
            string fn = Path.GetFileName(procPath);
            if (fn.Equals("QubitVault.exe", StringComparison.OrdinalIgnoreCase) ||
                fn.Equals("qz.exe", StringComparison.OrdinalIgnoreCase) ||
                fn.Equals("qz", StringComparison.Ordinal) ||
                fn.Equals("qz-linux-x64", StringComparison.Ordinal))
            {
                return procPath;
            }
        }

        string baseDir = AppContext.BaseDirectory;
        foreach (string cand in new[] { Path.Combine(baseDir, exeName), Path.Combine(baseDir, altName) })
        {
            if (File.Exists(cand)) return cand;
        }

        // Walk upward to locate dist\QubitVault.exe when invoked from test runner or dev build
        string? cur = baseDir;
        for (int depth = 0; depth < 7 && !string.IsNullOrEmpty(cur); depth++)
        {
            string distCand = Path.Combine(cur, "dist", exeName);
            if (File.Exists(distCand)) return distCand;
            cur = Directory.GetParent(cur)?.FullName;
        }

        if (OperatingSystem.IsWindows())
        {
            string instCand = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs", "QubitVault", "QubitVault.exe");
            if (File.Exists(instCand)) return instCand;
        }
        return null;
    }

    private static void WriteWindowsAutorunInf(string memberRoot, string? vaultLabel)
    {
        string autorunPath = Path.Combine(memberRoot, "Autorun.inf");
        try
        {
            if (File.Exists(autorunPath))
                File.SetAttributes(autorunPath, FileAttributes.Normal);
        }
        catch { }

        string safeLabel = new string((vaultLabel ?? "QUBIT VAULT").Where(c => c >= 32 && c != '"' && c != '\r' && c != '\n').Take(32).ToArray());
        string autorun =
            "[Autorun]\r\n" +
            "open=QubitVault.exe\r\n" +
            "action=Unlock QUBIT VAULT (Post-Quantum Encrypted USB)\r\n" +
            "icon=QubitVault.exe,0\r\n" +
            $"label={safeLabel} (Locked)\r\n" +
            "shell\\unlock=Unlock QUBIT VAULT\r\n" +
            "shell\\unlock\\command=QubitVault.exe\r\n" +
            "shell=unlock\r\n";
        CodecsAndVolumes.AtomicWrite(autorunPath, Encoding.ASCII.GetBytes(autorun));
        try { if (OperatingSystem.IsWindows()) File.SetAttributes(autorunPath, FileAttributes.Hidden); } catch { }
    }

    private static void AtomicEmbedBinaryFile(string srcPath, string dstPath, bool markUnixExecutable)
    {
        if (string.Equals(Path.GetFullPath(srcPath), Path.GetFullPath(dstPath),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            return;

        string dir = Path.GetDirectoryName(dstPath)!;
        string tmpPath = Path.Combine(dir, $".qv_embed_{Guid.NewGuid():N}.tmp");
        try
        {
            File.Copy(srcPath, tmpPath, overwrite: true);
            File.Move(tmpPath, dstPath, overwrite: true);
            if (markUnixExecutable && !OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(dstPath,
                        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                        UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                        UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
                }
                catch { /* FAT32/exFAT without POSIX mode bits */ }
            }
        }
        catch
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            throw;
        }
    }

    private static string? EmbedStandaloneVaultExecutableOnUsb(string memberRoot, string vaultLabel, string? explicitBinaryPath)
    {
        string? srcBin = LocateStandalonePortableBinary(explicitBinaryPath);
        if (srcBin is null || !File.Exists(srcBin))
            return null;

        long primaryLen = new FileInfo(srcBin).Length;
        if (TryGetVolumeAvailableFreeBytes(memberRoot) < primaryLen + 8L * 1024 * 1024)
            return null;

        string primaryResult;
        if (OperatingSystem.IsWindows())
        {
            string dstExe = Path.Combine(memberRoot, "QubitVault.exe");
            AtomicEmbedBinaryFile(srcBin, dstExe, markUnixExecutable: false);
            WriteWindowsAutorunInf(memberRoot, vaultLabel);
            primaryResult = dstExe;
        }
        else
        {
            string dstBin = Path.Combine(memberRoot, "QubitVault");
            AtomicEmbedBinaryFile(srcBin, dstBin, markUnixExecutable: true);
            primaryResult = dstBin;
        }

        // Cross-OS USB Portability: when companion OS standalone binary is available alongside primary (and USB has >= 64 MB extra headroom),
        // embed both Windows (QubitVault.exe + Autorun.inf) and Linux (QubitVault) binaries so the USB unlocks natively on either OS!
        if (string.IsNullOrWhiteSpace(explicitBinaryPath) ||
            File.Exists(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(explicitBinaryPath)) ?? "",
                OperatingSystem.IsWindows() ? "qz-linux-x64" : "QubitVault.exe")))
        {
            try
            {
                string? companion = LocateCompanionOtherOsPortableBinary(srcBin);
                if (!string.IsNullOrEmpty(companion) && File.Exists(companion))
                {
                    long compLen = new FileInfo(companion).Length;
                    if (TryGetVolumeAvailableFreeBytes(memberRoot) >= compLen + 64L * 1024 * 1024)
                    {
                        if (OperatingSystem.IsWindows())
                        {
                            AtomicEmbedBinaryFile(companion, Path.Combine(memberRoot, "QubitVault"), markUnixExecutable: true);
                        }
                        else
                        {
                            AtomicEmbedBinaryFile(companion, Path.Combine(memberRoot, "QubitVault.exe"), markUnixExecutable: false);
                            WriteWindowsAutorunInf(memberRoot, vaultLabel);
                        }
                    }
                }
            }
            catch { /* optional cross-OS companion copy is best-effort */ }
        }

        return primaryResult;
    }

    private static List<string> CollectLooseUnencryptedEntries(string memberRoot)
    {
        var list = new List<string>();
        if (!Directory.Exists(memberRoot)) return list;
        foreach (string entry in Directory.EnumerateFileSystemEntries(memberRoot))
        {
            string name = Path.GetFileName(entry);
            if (IgnoredOsVolumeEntries.Contains(name)) continue;
            if (name.StartsWith(".pqc7z_", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(".qv_embed_", StringComparison.OrdinalIgnoreCase))
                continue;
            list.Add(entry);
        }
        return list;
    }

    private static void ShredLooseEntryTree3Pass(string entryPath)
    {
        if (File.Exists(entryPath))
        {
            try { File.SetAttributes(entryPath, FileAttributes.Normal); } catch { }
            CryptographicErase3Pass(entryPath);
        }
        else if (Directory.Exists(entryPath))
        {
            var safeEnum = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (string subFile in Directory.EnumerateFiles(entryPath, "*", safeEnum).ToList())
            {
                try { File.SetAttributes(subFile, FileAttributes.Normal); } catch { }
                CryptographicErase3Pass(subFile);
            }
            try { Directory.Delete(entryPath, recursive: true); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // Initialize Single-USB or Multi-USB N-of-N Quantum RAID-0 Array
    // -------------------------------------------------------------------------

    public static JsonObject InitializeUsbPqcVault(
        IReadOnlyList<string> targetRoots,
        VaultSetupConfig cfg,
        string? stateDir = null)
    {
        if (targetRoots is null || targetRoots.Count < 1 || targetRoots.Count > MaxRaidDrives)
            throw new ArgumentException($"USB Vault array requires between 1 and {MaxRaidDrives} target drives.");

        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var memberRoots = targetRoots.Select(ValidateSafeVaultTarget).ToList();
        if (memberRoots.Distinct(cmp).Count() != memberRoots.Count)
            throw new ArgumentException("Duplicate target USB drive/folder detected — every RAID-0 member must be a distinct path.");

        // Snapshot any pre-existing loose unencrypted files on the target USB drive(s) BEFORE creating .pqc_usb_vault
        var preExistingByMember = memberRoots.Select(CollectLooseUnencryptedEntries).ToList();
        if (cfg.WipeExistingUnencryptedUsbFiles || cfg.SealExistingUsbFilesIntoVault)
            EnsureNoLooseFilesLocked(preExistingByMember);

        string cleanLabel = (cfg.VaultLabel ?? "").Trim();
        if (cleanLabel.Length is < 1 or > 80 || cleanLabel.Any(c => c < 32))
            throw new ArgumentException("Vault label must be 1..80 printable characters.");
        if (string.IsNullOrEmpty(cfg.Passphrase) || cfg.Passphrase.Length < 8 || Encoding.UTF8.GetByteCount(cfg.Passphrase) > CryptoEngine.MaxPassphraseBytes)
            throw new ArgumentException("Vault passphrase must be between 8 characters and 4096 bytes.");

        if (cfg.WipeExistingUnencryptedUsbFiles)
        {
            foreach (string mr in memberRoots)
            {
                if (!IsRemovableUsbDriveRoot(mr))
                    throw new ArgumentException($"SAFETY BLOCK: Clean-wiping existing files is restricted strictly to removable USB drives (rejected {mr}).");
            }
        }

        var sd = cfg.SelfDestruct ?? new SelfDestructPolicy();
        if (sd.CountdownAfterFirstFailSec is < 0 or > 604800)
            throw new ArgumentException("Self-destruct countdown must be 0..604800 seconds.");
        if (sd.MaxFailedAttempts is < 0 or > 100)
            throw new ArgumentException("Self-destruct max_failed_attempts must be 0..100.");
        if (sd.InactivitySelfDestructDays is < 0 or > 3650)
            throw new ArgumentException("Self-destruct inactivity days must be 0..3650.");
        if (sd.DuressPasswordEnabled)
        {
            if (string.IsNullOrEmpty(cfg.DuressPassphrase) || cfg.DuressPassphrase.Length < 8 || cfg.DuressPassphrase == cfg.Passphrase)
                throw new ArgumentException("Duress password must be >= 8 chars and distinct from the primary passphrase.");
        }

        int memberCount = memberRoots.Count;
        OperationProgressContext.Report(8, $"Deriving Argon2id & NIST FIPS 203/204 keys for {memberCount}-drive USB Vault…");
        string arrayUuid = "ARR-" + Convert.ToHexString(CryptoEngine.GenerateConditionedSeed(12, "USB-RAID0-ARRAY-UUID-96B"));
        byte[] arraySalt = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-ARRAY-SALT-256B");
        byte[] pwSalt = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-ARGON2ID-SALT-256B");
        byte[] kPw = CryptoEngine.DeriveArgon2idKey(cfg.Passphrase, pwSalt, cfg.Argon2MemoryKiB, cfg.Argon2TimeCost);

        string duressVerifier = "", duressSaltB64 = "";
        if (sd.Enabled && sd.DuressPasswordEnabled && !string.IsNullOrEmpty(cfg.DuressPassphrase))
        {
            byte[] dSalt = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-DURESS-SALT-256B");
            byte[] dKey = CryptoEngine.DeriveArgon2idKey(cfg.DuressPassphrase, dSalt, cfg.Argon2MemoryKiB, cfg.Argon2TimeCost);
            duressVerifier = Convert.ToHexStringLower(SHA384.HashData(CryptoEngine.CombineBytes("DURESS|"u8.ToArray(), dKey)));
            duressSaltB64 = CryptoEngine.B64E(dSalt);
            CryptoEngine.Zeroize(dKey);
        }

        JsonObject? hwKemPub = null;
        string? boundHwId = null;
        if (cfg.LockToThisHardwareId)
        {
            var hwRec = CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity(stateDir);
            hwKemPub = hwRec["certificate"]!["kem_public"]!.AsObject().DeepClone().AsObject();
            boundHwId = hwRec["hardware_id"]!.GetValue<string>();
        }

        string? totpSecretB32 = null;
        string? totpUri = null;
        if (cfg.EnableTotp2Fa)
        {
            (totpSecretB32, totpUri) = CrossPlatformAuth.GenerateTotp2FaSetup(cleanLabel, "QUBIT-VAULT-RAID0");
        }

        byte[] ssoSalt = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-SSO-SALT-256B");
        byte[] idpBindingSecret = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-SSO-IDP-SECRET-256B");
        byte[]? ssoShare = null;
        if (cfg.EnableSsoOidc)
        {
            if (string.IsNullOrWhiteSpace(cfg.SsoAllowedSubject))
                throw new ArgumentException("Authorized SSO subject/email is required when SSO is enabled.");
            ssoShare = CrossPlatformAuth.DeriveSsoIdentityKeyShare(cfg.SsoIssuer, cfg.SsoAllowedSubject, ssoSalt, idpBindingSecret);
        }

        var (vaultSigPub, vaultSigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA87-ECDSAP384", arrayUuid);
        byte[] coreSecret = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-CORE-SECRET-256B");
        var memberShares = Enumerable.Range(0, memberCount)
            .Select(m => CryptoEngine.GenerateConditionedSeed(32, $"USB-RAID0-MEMBER-SHARE-{m}-256B"))
            .ToList();
        byte[] maskedCore = coreSecret.ToArray();
        foreach (byte[] s in memberShares)
            for (int i = 0; i < 32; i++) maskedCore[i] ^= s[i];

        byte[] vaultDek = DeriveFinalRaidDek(arrayUuid, arraySalt, maskedCore, memberShares);
        CryptoEngine.Zeroize(coreSecret);

        byte[] sharedGuardKey = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-GUARD-HMAC-KEY-256B");
        var memberBudgets = new JsonObject();
        long totalPooledBudget = 0;
        byte[]? recoverySecret32 = null;
        string? formattedRecoveryKey = null;
        if (cfg.GenerateEmergencyRecoveryKey)
        {
            recoverySecret32 = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-EMERGENCY-RECOVERY-256B");
            formattedRecoveryKey = FormatEmergencyRecoveryKey(recoverySecret32);
        }

        string? portableSrcBin = cfg.BundlePortableAppOnUsb ? LocateStandalonePortableBinary(cfg.PortableExecutableSourcePath) : null;
        long rawPortableReserve = (!string.IsNullOrEmpty(portableSrcBin) && File.Exists(portableSrcBin))
            ? (new FileInfo(portableSrcBin).Length + 8L * 1024 * 1024)
            : 0L;

        try
        {
            byte[] sigNonce = RandomNumberGenerator.GetBytes(12);
            byte[] sigCt = CryptoEngine.AeadEncrypt(
                "AES-256-GCM", vaultDek, sigNonce, CryptoEngine.CanonicalJsonBytes(vaultSigPriv), "PQC7Z-VAULT-SIGNER"u8.ToArray());

            for (int idx = 0; idx < memberCount; idx++)
            {
                string mRoot = memberRoots[idx];
                OperationProgressContext.Report(
                    22 + (idx * 55) / Math.Max(1, memberCount),
                    $"Provisioning USB #{idx + 1}/{memberCount} ({mRoot})…");
                string vdir = Path.Combine(mRoot, VaultDirName);
                Directory.CreateDirectory(Path.Combine(vdir, "blocks"));
                if (OperatingSystem.IsWindows())
                {
                    try { new DirectoryInfo(vdir).Attributes |= FileAttributes.Hidden | FileAttributes.System; } catch { }
                }

                long reclaimB = (cfg.SealExistingUsbFilesIntoVault || cfg.WipeExistingUnencryptedUsbFiles)
                    ? ComputeLooseEntriesTotalBytes(preExistingByMember[idx])
                    : 0L;
                long curFree = TryGetVolumeAvailableFreeBytes(mRoot);
                long effFree = curFree == long.MaxValue ? rawPortableReserve * 8 : (curFree + reclaimB);
                long reserveExeB = Math.Min(rawPortableReserve, Math.Max(0L, effFree / 4));

                var (totB, freeB, headB, budgetB) = ComputeMemberPartitionBudget(
                    mRoot,
                    cfg.AutoSizeToPartition ? cfg.PartitionQuotaPct : 95,
                    reclaimableExistingBytes: reclaimB,
                    reservePortableExeBytes: reserveExeB);
                memberBudgets[idx.ToString()] = budgetB;
                totalPooledBudget += budgetB;

                SealMemberKeyslot(
                    vdir, idx, memberShares[idx], maskedCore, kPw,
                    hwKemPub?.DeepClone().AsObject(), totpSecretB32, ssoShare, vaultSigPriv, ratchetEpoch: 1);

                if (recoverySecret32 is not null)
                {
                    SealMemberRecoverySlot(vdir, idx, memberShares[idx], maskedCore, recoverySecret32, vaultSigPriv);
                }

                var header = new JsonObject
                {
                    ["v"] = 2,
                    ["array_uuid"] = arrayUuid,
                    ["array_salt"] = CryptoEngine.B64E(arraySalt),
                    ["member_index"] = idx,
                    ["member_count"] = memberCount,
                    ["raid_mode"] = memberCount > 1 ? "N_OF_N_QUANTUM_RAID0" : "SINGLE_USB_VAULT",
                    ["vault_label"] = cleanLabel,
                    ["created_at_utc"] = DateTime.UtcNow.ToString("O"),
                    ["pqc_kem_profile"] = "P384-MLKEM1024",
                    ["pqc_sig_profile"] = "MLDSA87-ECDSAP384",
                    ["aead_profile"] = "CASCADE-AES256GCM-CHACHA20",
                    ["pfs_ratchet_enabled"] = true,
                    ["recovery_key_enabled"] = recoverySecret32 is not null,
                    ["codec"] = cfg.Codec.ToUpperInvariant(),
                    ["partition_sizing"] = new JsonObject
                    {
                        ["partition_total_bytes"] = totB,
                        ["partition_free_bytes"] = freeB,
                        ["reserved_headroom_bytes"] = headB,
                        ["allocated_vault_budget_bytes"] = budgetB,
                    },
                    ["argon2id"] = new JsonObject
                    {
                        ["salt"] = CryptoEngine.B64E(pwSalt),
                        ["memory_kib"] = cfg.Argon2MemoryKiB,
                        ["time_cost"] = cfg.Argon2TimeCost,
                    },
                    ["auth_requirements"] = new JsonObject
                    {
                        ["password_required"] = true,
                        ["totp_2fa_required"] = cfg.EnableTotp2Fa,
                        ["sso_oidc_required"] = cfg.EnableSsoOidc,
                        ["hardware_device_lock"] = cfg.LockToThisHardwareId,
                        ["bound_hardware_id_hint"] = boundHwId,
                        ["raid_required_drives"] = memberCount,
                    },
                    ["sso_config"] = new JsonObject
                    {
                        ["issuer"] = cfg.EnableSsoOidc ? cfg.SsoIssuer : "",
                        ["client_id"] = cfg.EnableSsoOidc ? cfg.SsoClientId : "",
                        ["authorization_endpoint"] = cfg.EnableSsoOidc ? cfg.SsoAuthEndpoint : "",
                        ["sso_salt"] = cfg.EnableSsoOidc ? CryptoEngine.B64E(ssoSalt) : "",
                        ["idp_binding_secret"] = cfg.EnableSsoOidc ? CryptoEngine.B64E(idpBindingSecret) : "",
                    },
                    ["hardware_kem_public"] = hwKemPub?.DeepClone(),
                    ["vault_signer_public"] = vaultSigPub.DeepClone(),
                    ["sealed_vault_signer"] = new JsonObject
                    {
                        ["nonce"] = CryptoEngine.B64E(sigNonce),
                        ["ct"] = CryptoEngine.B64E(sigCt),
                    },
                    ["self_destruct_policy"] = new JsonObject
                    {
                        ["enabled"] = sd.Enabled,
                        ["countdown_after_first_fail_sec"] = sd.CountdownAfterFirstFailSec,
                        ["max_failed_attempts"] = sd.MaxFailedAttempts,
                        ["duress_password_enabled"] = sd.DuressPasswordEnabled && !string.IsNullOrEmpty(duressVerifier),
                        ["duress_salt"] = duressSaltB64,
                        ["duress_verifier_sha384"] = duressVerifier,
                        ["inactivity_self_destruct_days"] = sd.InactivitySelfDestructDays,
                        ["wipe_on_unauthorized_system"] = sd.WipeOnUnauthorizedSystem,
                    },
                };
                CodecsAndVolumes.AtomicWrite(
                    Path.Combine(vdir, "vault_header.json"),
                    Encoding.UTF8.GetBytes(header.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));

                CodecsAndVolumes.AtomicWrite(Path.Combine(vdir, "guard_hmac.bin"), sharedGuardKey);
                SaveGuardState(vdir, sharedGuardKey, new JsonObject
                {
                    ["failed_attempts"] = 0,
                    ["first_failed_epoch"] = null,
                    ["last_auth_epoch"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    ["last_totp_counter"] = null,
                });

                int chaffMb = Math.Clamp(cfg.ChaffPreallocMb, 0, 512);
                for (int c = 0; c < chaffMb; c++)
                {
                    string cid = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
                    CodecsAndVolumes.AtomicWrite(Path.Combine(vdir, "blocks", $"{cid}.blk"), RandomNumberGenerator.GetBytes(1024 * 1024));
                }
            }

            var initialIndex = new JsonObject
            {
                ["v"] = 2,
                ["index_seq"] = 1L,
                ["array_uuid"] = arrayUuid,
                ["member_count"] = memberCount,
                ["codec"] = cfg.Codec.ToUpperInvariant(),
                ["member_budgets"] = memberBudgets,
                ["files"] = new JsonArray(),
            };
            WriteEncryptedIndexAcrossMembers(memberRoots, vaultDek, initialIndex, incrementSeq: false);

            // Seal or shred any pre-existing loose unencrypted files so ZERO cleartext data remains on the USB drive(s)
            int migratedFilesCount = 0;
            if (cfg.WipeExistingUnencryptedUsbFiles)
            {
                for (int m = 0; m < memberCount; m++)
                {
                    OperationProgressContext.Report(80 + (m * 10) / Math.Max(1, memberCount), $"3-pass shredding pre-existing files on USB #{m + 1}…");
                    foreach (string loose in preExistingByMember[m])
                        ShredLooseEntryTree3Pass(loose);
                }
            }
            else if (cfg.SealExistingUsbFilesIntoVault)
            {
                migratedFilesCount = MigrateExistingLooseFilesOneByOne(memberRoots, preExistingByMember, vaultDek);
            }

            // Build the standalone QubitVault executable directly onto EVERY member USB drive so no host install is required
            var embeddedBinaries = new JsonArray();
            if (cfg.BundlePortableAppOnUsb)
            {
                for (int idx = 0; idx < memberCount; idx++)
                {
                    string? emb = EmbedStandaloneVaultExecutableOnUsb(memberRoots[idx], cleanLabel, cfg.PortableExecutableSourcePath);
                    if (emb is not null) embeddedBinaries.Add(emb);
                }
            }

            if (cfg.ScrubFreeSpaceAfterInit)
            {
                for (int idx = 0; idx < memberCount; idx++)
                {
                    if (IsRemovableUsbDriveRoot(memberRoots[idx]))
                    {
                        OperationProgressContext.Report(92 + (idx * 6) / Math.Max(1, memberCount), $"Scrubbing unallocated free space on {memberRoots[idx]}…");
                        CounterForensicCleaner.WipeDriveOrFreeSpace(
                            memberRoots[idx],
                            DriveWipeMode.FreeSpaceOnly,
                            WipeStandard.ZeroFill_1Pass,
                            scrubMftAndDirSlack: false,
                            verifyFinalPass: false);
                    }
                }
            }

            return new JsonObject
            {
                ["array_uuid"] = arrayUuid,
                ["raid_mode"] = memberCount > 1 ? "N_OF_N_QUANTUM_RAID0" : "SINGLE_USB_VAULT",
                ["member_count"] = memberCount,
                ["vault_root"] = memberRoots[0],
                ["member_roots"] = new JsonArray(memberRoots.Select(r => (JsonNode)r).ToArray()),
                ["total_pooled_budget_bytes"] = totalPooledBudget,
                ["vault_label"] = cleanLabel,
                ["bound_hardware_id"] = boundHwId,
                ["totp_secret_base32"] = totpSecretB32,
                ["totp_uri"] = totpUri,
                ["recovery_key_enabled"] = formattedRecoveryKey is not null,
                ["emergency_recovery_key"] = formattedRecoveryKey,
                ["migrated_loose_files"] = migratedFilesCount,
                ["embedded_usb_executables"] = embeddedBinaries,
            };
        }
        finally
        {
            if (recoverySecret32 is not null) CryptoEngine.Zeroize(recoverySecret32);
            CryptoEngine.Zeroize(kPw);
            CryptoEngine.Zeroize(vaultDek);
            foreach (byte[] ms in memberShares) CryptoEngine.Zeroize(ms);
        }
    }

    private static long ComputeLooseEntriesTotalBytes(IReadOnlyList<string> looseEntries)
    {
        long sum = 0;
        var safeEnum = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (string loose in looseEntries)
        {
            try
            {
                if (File.Exists(loose))
                    sum += new FileInfo(loose).Length;
                else if (Directory.Exists(loose))
                    foreach (string f in Directory.EnumerateFiles(loose, "*", safeEnum))
                        try { sum += new FileInfo(f).Length; } catch { }
            }
            catch { }
        }
        return sum;
    }

    private static void EnsureNoLooseFilesLocked(IReadOnlyList<List<string>> preExistingByMember)
    {
        var safeEnum = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var memberList in preExistingByMember)
        {
            foreach (string entry in memberList)
            {
                if (File.Exists(entry))
                {
                    ProbeSingleFileNotLocked(entry);
                }
                else if (Directory.Exists(entry))
                {
                    foreach (string f in Directory.EnumerateFiles(entry, "*", safeEnum))
                        ProbeSingleFileNotLocked(f);
                }
            }
        }
    }

    private static void ProbeSingleFileNotLocked(string filePath)
    {
        var fi = new FileInfo(filePath);
        if (!fi.Exists || fi.LinkTarget is not null) return;
        try
        {
            using var probe = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.None);
        }
        catch (IOException ex)
        {
            throw new IOException($"Existing USB file '{filePath}' is currently open in another program. Close it and retry.", ex);
        }
    }

    private static int MigrateExistingLooseFilesOneByOne(
        IReadOnlyList<string> memberRoots,
        IReadOnlyList<List<string>> preExistingByMember,
        byte[] vaultDek)
    {
        var safeEnum = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var migrationPlan = new List<(int MemberIdx, string SourceFile, string DesiredRelPath)>();
        var reservedRels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var looseDirectoriesToClean = new List<string>();

        for (int m = 0; m < preExistingByMember.Count; m++)
        {
            string mRoot = memberRoots[m];
            foreach (string loose in preExistingByMember[m])
            {
                if (File.Exists(loose))
                {
                    var fi = new FileInfo(loose);
                    if (fi.LinkTarget is not null) continue;
                    string rel = AllocateUniqueMigratedRelPath(fi.Name, m, mRoot, reservedRels);
                    migrationPlan.Add((m, fi.FullName, rel));
                }
                else if (Directory.Exists(loose))
                {
                    var di = new DirectoryInfo(loose);
                    if (di.LinkTarget is not null) continue;
                    looseDirectoriesToClean.Add(di.FullName);
                    string baseParent = di.Parent?.FullName ?? mRoot;
                    foreach (string sub in Directory.EnumerateFiles(di.FullName, "*", safeEnum).OrderBy(x => x, StringComparer.Ordinal))
                    {
                        var cfi = new FileInfo(sub);
                        if (cfi.LinkTarget is not null) continue;
                        string rawRel = Path.GetRelativePath(baseParent, cfi.FullName).Replace('\\', '/');
                        string rel = AllocateUniqueMigratedRelPath(rawRel, m, mRoot, reservedRels);
                        migrationPlan.Add((m, cfi.FullName, rel));
                    }
                }
            }
        }

        int migrated = 0;
        for (int i = 0; i < migrationPlan.Count; i++)
        {
            OperationProgressContext.ThrowIfCancellationRequested();
            var (mIdx, srcFile, desiredRel) = migrationPlan[i];
            OperationProgressContext.Report(
                78 + ((i * 14) / Math.Max(1, migrationPlan.Count)),
                $"Encrypting & shredding existing USB file ({i + 1}/{migrationPlan.Count}): {desiredRel}…");

            long origLen = new FileInfo(srcFile).Length;
            VaultStoreMappedFiles(memberRoots[0], vaultDek, [(desiredRel, new FileInfo(srcFile))], extraSearchRoots: memberRoots);

            // Confirm verified presence in index.vault BEFORE shredding the original cleartext file!
            var committed = VaultListFiles(memberRoots[0], vaultDek, extraSearchRoots: memberRoots);
            if (!committed.Any(f => string.Equals(f.RelPath, desiredRel, StringComparison.Ordinal) && f.Size == origLen))
                throw new InvalidDataException($"Migration verification failed for '{desiredRel}' — original file preserved untouched.");

            try { File.SetAttributes(srcFile, FileAttributes.Normal); } catch { }
            CryptographicErase3Pass(srcFile);
            migrated++;
        }

        foreach (string dir in looseDirectoriesToClean)
        {
            try
            {
                if (Directory.Exists(dir) && !Directory.EnumerateFiles(dir, "*", safeEnum).Any())
                    Directory.Delete(dir, recursive: true);
            }
            catch { }
        }

        return migrated;
    }

    private static string AllocateUniqueMigratedRelPath(string candidateRel, int memberIdx, string memberRoot, HashSet<string> reservedRels)
    {
        string clean = candidateRel.Replace('\\', '/').TrimStart('/');
        if (reservedRels.Add(clean))
            return clean;

        string drvTag = Path.GetFileName(memberRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)).TrimEnd(':');
        if (string.IsNullOrWhiteSpace(drvTag)) drvTag = $"USB{memberIdx + 1}";
        string prefixed = $"Drive{memberIdx + 1}_{drvTag}/{clean}";
        if (reservedRels.Add(prefixed))
            return prefixed;

        int n = 2;
        while (true)
        {
            string numbered = $"Drive{memberIdx + 1}_{drvTag}_{n++}/{clean}";
            if (reservedRels.Add(numbered))
                return numbered;
        }
    }

    private static string FormatEmergencyRecoveryKey(ReadOnlySpan<byte> secret32)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var raw = new StringBuilder(56);
        int bitBuf = 0, bitsLeft = 0;
        foreach (byte b in secret32)
        {
            bitBuf = (bitBuf << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                bitsLeft -= 5;
                raw.Append(alphabet[(bitBuf >> bitsLeft) & 0x1F]);
            }
        }
        if (bitsLeft > 0)
            raw.Append(alphabet[(bitBuf << (5 - bitsLeft)) & 0x1F]);

        // 32 bytes = 256 bits -> first 52 Base32 characters carry all 256 bits (51*5 + 1 = 256)
        string b32 = raw.ToString()[..52];
        var grouped = new StringBuilder("QVREC");
        for (int i = 0; i < b32.Length; i += 4)
        {
            grouped.Append('-');
            grouped.Append(b32.AsSpan(i, Math.Min(4, b32.Length - i)));
        }
        return grouped.ToString();
    }

    private static byte[] ParseEmergencyRecoveryKey(string formattedKey)
    {
        if (string.IsNullOrWhiteSpace(formattedKey))
            throw new UnauthorizedAccessException("Recovery key is empty.");

        string norm = formattedKey.Trim().ToUpperInvariant();
        if (norm.StartsWith("QVREC-", StringComparison.Ordinal))
            norm = norm["QVREC-".Length..];
        else if (norm.StartsWith("QVREC", StringComparison.Ordinal))
            norm = norm["QVREC".Length..];

        var clean = new StringBuilder(norm.Length);
        foreach (char c in norm)
        {
            if (c is '-' or ' ' or '\t' or '\r' or '\n') continue;
            clean.Append(c);
        }

        if (clean.Length != 52)
            throw new UnauthorizedAccessException("Recovery key format invalid (expected 52 Base32 characters after QVREC-).");

        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        byte[] outBytes = new byte[32];
        int outIdx = 0, bitBuf = 0, bitsLeft = 0;
        for (int i = 0; i < clean.Length; i++)
        {
            int val = alphabet.IndexOf(clean[i]);
            if (val < 0)
                throw new UnauthorizedAccessException("Recovery key contains invalid Base32 character.");
            bitBuf = (bitBuf << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8 && outIdx < 32)
            {
                bitsLeft -= 8;
                outBytes[outIdx++] = (byte)((bitBuf >> bitsLeft) & 0xFF);
            }
        }
        if (outIdx != 32)
            throw new UnauthorizedAccessException("Invalid recovery key length.");
        return outBytes;
    }

    private static void SealMemberRecoverySlot(
        string vdir,
        int memberIndex,
        byte[] memberShare32,
        byte[] maskedDek32,
        byte[] recoverySecret32,
        JsonObject signerPriv)
    {
        var (recPub, recPriv) = CryptoEngine.GenerateHybridKemKeypair("P384-MLKEM1024", $"m{memberIndex}-emergency-recovery");
        var (recCapsule, kKem) = CryptoEngine.HybridKemEncapsulate(recPub);

        byte[] wrapSalt = CryptoEngine.GenerateConditionedSeed(32, $"USB-REC-KEMWRAP-SALT-M{memberIndex}");
        byte[] wrapNonce = CryptoEngine.GenerateConditionedSeed(12, $"USB-REC-KEMWRAP-NONCE-M{memberIndex}");
        byte[] wrapKey = CryptoEngine.HkdfDerive(recoverySecret32, wrapSalt, "pqc7z-usb-recovery-kem-sk-wrap-v2"u8.ToArray(), 32, useSha512: true);
        byte[] wrappedKemSk;
        try
        {
            wrappedKemSk = CryptoEngine.AeadEncrypt(
                "CASCADE-AES256GCM-CHACHA20",
                wrapKey,
                wrapNonce,
                CryptoEngine.CanonicalJsonBytes(recPriv),
                Encoding.ASCII.GetBytes($"PQC7Z-REC-KEM-SK|M{memberIndex}"));
        }
        finally
        {
            CryptoEngine.Zeroize(wrapKey);
        }

        byte[] idxBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(idxBytes, (uint)memberIndex);
        byte[] combSalt = CryptoEngine.GenerateConditionedSeed(32, $"USB-REC-SLOT-SALT-M{memberIndex}");
        byte[] packed = CryptoEngine.PackLengthPrefixedFactors(
        [
            ("recovery_key_256", recoverySecret32.ToArray()),
            ("recovery_pqc_kem", kKem),
            ("member_idx", idxBytes),
        ]);
        CryptoEngine.Zeroize(kKem);
        byte[] kek = CryptoEngine.HkdfDerive(packed, combSalt, "pqc7z-usb-raid0-recovery-kek-v2"u8.ToArray(), 32, useSha512: true);
        CryptoEngine.Zeroize(packed);

        byte[] slotNonce = CryptoEngine.GenerateConditionedSeed(12, $"USB-REC-SLOT-NONCE-M{memberIndex}");
        var innerDoc = new JsonObject
        {
            ["member_index"] = memberIndex,
            ["member_share_b64"] = CryptoEngine.B64E(memberShare32),
            ["masked_dek_b64"] = CryptoEngine.B64E(maskedDek32),
        };
        var slotMeta = new JsonObject
        {
            ["v"] = 2,
            ["member_index"] = memberIndex,
            ["wrap_salt"] = CryptoEngine.B64E(wrapSalt),
            ["wrap_nonce"] = CryptoEngine.B64E(wrapNonce),
            ["wrapped_kem_sk"] = CryptoEngine.B64E(wrappedKemSk),
            ["rec_capsule"] = recCapsule,
            ["comb_salt"] = CryptoEngine.B64E(combSalt),
            ["nonce"] = CryptoEngine.B64E(slotNonce),
        };
        byte[] aad = CryptoEngine.CanonicalJsonBytes(slotMeta);
        byte[] ct;
        try
        {
            ct = CryptoEngine.AeadEncrypt("CASCADE-AES256GCM-CHACHA20", kek, slotNonce, CryptoEngine.CanonicalJsonBytes(innerDoc), aad);
        }
        finally
        {
            CryptoEngine.Zeroize(kek);
        }

        slotMeta["ciphertext"] = CryptoEngine.B64E(ct);
        var sig = CryptoEngine.SignComposite(CryptoEngine.CanonicalJsonBytes(slotMeta), signerPriv);
        var env = new JsonObject { ["recovery_slot"] = slotMeta, ["signature"] = sig };
        CodecsAndVolumes.AtomicWrite(Path.Combine(vdir, "recovery_slot.bin"), CryptoEngine.CanonicalJsonBytes(env));
    }

    public static (byte[] Dek, JsonObject Info) AuthenticateUsbVaultWithRecoveryKey(
        string targetRoot,
        string recoveryKey,
        long? nowOverrideSeconds = null,
        IReadOnlyList<string>? extraSearchRoots = null)
    {
        string seedRoot = Path.GetFullPath(targetRoot);
        var (arrayUuid, hdr, memberCount, byIdx, missing) = DiscoverRaidArrayMembers(seedRoot, extraSearchRoots);
        var sdCfg = hdr["self_destruct_policy"]?.AsObject() ?? new JsonObject();
        bool sdEnabled = sdCfg["enabled"]?.GetValue<bool>() ?? false;
        long nowTs = nowOverrideSeconds ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var attachedRoots = byIdx.OrderBy(k => k.Key).Select(k => k.Value.Root).ToList();

        var guardRecords = new List<(string Vdir, byte[] Gkey, JsonObject Gs)>();
        foreach (string mr in attachedRoots)
        {
            string vdir = Path.Combine(mr, VaultDirName);
            var (gk, gs) = LoadAndVerifyGuardState(vdir, sdEnabled, extraSearchRoots);
            guardRecords.Add((vdir, gk, gs));

            if (sdEnabled)
            {
                int cdSec = sdCfg["countdown_after_first_fail_sec"]?.GetValue<int>() ?? 0;
                double? ff = gs["first_failed_epoch"]?.GetValue<double>();
                if (cdSec > 0 && ff.HasValue && (nowTs - ff.Value) >= cdSec)
                {
                    ExecuteSilentSelfDestruct(seedRoot, extraSearchRoots);
                    throw new UnauthorizedAccessException("Authentication failed.");
                }
                int inactDays = sdCfg["inactivity_self_destruct_days"]?.GetValue<int>() ?? 0;
                double? la = gs["last_auth_epoch"]?.GetValue<double>();
                if (inactDays > 0 && la.HasValue && (nowTs - la.Value) >= (inactDays * 86400L))
                {
                    ExecuteSilentSelfDestruct(seedRoot, extraSearchRoots);
                    throw new UnauthorizedAccessException("Authentication failed.");
                }
            }
        }

        if (missing.Count > 0)
            throw new UnauthorizedAccessException($"Quantum RAID-0 Array incomplete: {byIdx.Count} of {memberCount} required USB drives attached.");

        var orderedRoots = Enumerable.Range(0, memberCount).Select(i => byIdx[i].Root).ToList();
        byte[] recSecret = [];
        try
        {
            recSecret = ParseEmergencyRecoveryKey(recoveryKey);
            var recoveredShares = new List<byte[]>(memberCount);
            byte[]? maskedDekRef = null;

            for (int idx = 0; idx < memberCount; idx++)
            {
                string vdir = Path.Combine(orderedRoots[idx], VaultDirName);
                string recPath = Path.Combine(vdir, "recovery_slot.bin");
                if (!File.Exists(recPath))
                    throw new UnauthorizedAccessException("Emergency Recovery Key was not enabled on this USB Vault.");

                var env = JsonNode.Parse(File.ReadAllText(recPath))!.AsObject();
                var slotMeta = env["recovery_slot"]!.AsObject();
                var sigObj = env["signature"]!.AsObject();
                if (!CryptoEngine.VerifyComposite(CryptoEngine.CanonicalJsonBytes(slotMeta), sigObj, hdr["vault_signer_public"]!.AsObject()))
                    throw new InvalidDataException($"Member {idx} recovery slot ML-DSA-87 signature invalid.");

                byte[] wrapSalt = CryptoEngine.B64D(slotMeta["wrap_salt"]?.GetValue<string>(), 64);
                byte[] wrapNonce = CryptoEngine.B64D(slotMeta["wrap_nonce"]?.GetValue<string>(), 32);
                byte[] wrappedKemSk = CryptoEngine.B64D(slotMeta["wrapped_kem_sk"]?.GetValue<string>(), 32768);
                byte[] wrapKey = CryptoEngine.HkdfDerive(recSecret, wrapSalt, "pqc7z-usb-recovery-kem-sk-wrap-v2"u8.ToArray(), 32, useSha512: true);
                byte[] kemSkBytes;
                try
                {
                    kemSkBytes = CryptoEngine.AeadDecrypt(
                        "CASCADE-AES256GCM-CHACHA20",
                        wrapKey,
                        wrapNonce,
                        wrappedKemSk,
                        Encoding.ASCII.GetBytes($"PQC7Z-REC-KEM-SK|M{idx}"));
                }
                finally
                {
                    CryptoEngine.Zeroize(wrapKey);
                }

                var recPriv = JsonNode.Parse(Encoding.UTF8.GetString(kemSkBytes))!.AsObject();
                CryptoEngine.Zeroize(kemSkBytes);
                byte[] kKem = CryptoEngine.HybridKemDecapsulate(slotMeta["rec_capsule"]!.AsObject(), recPriv);

                byte[] idxBytes = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(idxBytes, (uint)idx);
                byte[] combSalt = CryptoEngine.B64D(slotMeta["comb_salt"]?.GetValue<string>(), 64);
                byte[] packed = CryptoEngine.PackLengthPrefixedFactors(
                [
                    ("recovery_key_256", recSecret.ToArray()),
                    ("recovery_pqc_kem", kKem),
                    ("member_idx", idxBytes),
                ]);
                CryptoEngine.Zeroize(kKem);
                byte[] kek = CryptoEngine.HkdfDerive(packed, combSalt, "pqc7z-usb-raid0-recovery-kek-v2"u8.ToArray(), 32, useSha512: true);
                CryptoEngine.Zeroize(packed);

                var aadObj = slotMeta.DeepClone().AsObject();
                string ctB64 = aadObj["ciphertext"]!.GetValue<string>();
                aadObj.Remove("ciphertext");
                byte[] innerPlain;
                try
                {
                    innerPlain = CryptoEngine.AeadDecrypt(
                        "CASCADE-AES256GCM-CHACHA20",
                        kek,
                        CryptoEngine.B64D(slotMeta["nonce"]?.GetValue<string>(), 32),
                        CryptoEngine.B64D(ctB64, 16384),
                        CryptoEngine.CanonicalJsonBytes(aadObj));
                }
                finally
                {
                    CryptoEngine.Zeroize(kek);
                }

                var innerDoc = JsonNode.Parse(Encoding.UTF8.GetString(innerPlain))!.AsObject();
                CryptoEngine.Zeroize(innerPlain);
                if ((innerDoc["member_index"]?.GetValue<int>() ?? -1) != idx)
                    throw new InvalidDataException("Recovery slot member index mismatch.");
                byte[] mShare = CryptoEngine.B64D(innerDoc["member_share_b64"]?.GetValue<string>(), 64);
                byte[] mMasked = CryptoEngine.B64D(innerDoc["masked_dek_b64"]?.GetValue<string>(), 64);
                recoveredShares.Add(mShare);
                if (maskedDekRef is null)
                    maskedDekRef = mMasked;
                else if (!maskedDekRef.AsSpan().SequenceEqual(mMasked))
                    throw new InvalidDataException("Recovery slot member share mismatch.");
            }

            byte[] dek = DeriveFinalRaidDek(
                arrayUuid,
                CryptoEngine.B64D(hdr["array_salt"]?.GetValue<string>(), 64),
                maskedDekRef!,
                recoveredShares);
            foreach (byte[] s in recoveredShares) CryptoEngine.Zeroize(s);

            // Verify DEK actually decrypts sealed_vault_signer before resetting guard counters
            var sealedSig = hdr["sealed_vault_signer"]!.AsObject();
            byte[] sigPlain = CryptoEngine.AeadDecrypt(
                "AES-256-GCM",
                dek,
                CryptoEngine.B64D(sealedSig["nonce"]?.GetValue<string>(), 32),
                CryptoEngine.B64D(sealedSig["ct"]?.GetValue<string>(), 32768),
                "PQC7Z-VAULT-SIGNER"u8.ToArray());
            CryptoEngine.Zeroize(sigPlain);

            CancelBackgroundCountdowns(orderedRoots);
            foreach (var (vdir, gk, gs) in guardRecords)
            {
                gs["failed_attempts"] = 0;
                gs["first_failed_epoch"] = null;
                gs["last_auth_epoch"] = nowTs;
                SaveGuardState(vdir, gk, gs);
            }

            try { _ = ReadAndHealEncryptedIndexAcrossMembers(orderedRoots, arrayUuid, dek); }
            catch { }

            return (dek, new JsonObject
            {
                ["array_uuid"] = arrayUuid,
                ["vault_label"] = hdr["vault_label"]?.GetValue<string>(),
                ["member_count"] = memberCount,
                ["unlocked_via_recovery_key"] = true,
            });
        }
        catch (Exception ex)
        {
            RecordFailedAttemptAcrossMembers(seedRoot, attachedRoots, sdCfg, nowTs, extraSearchRoots);
            throw new UnauthorizedAccessException("Emergency Recovery Key authentication failed.", ex);
        }
        finally
        {
            if (recSecret.Length > 0) CryptoEngine.Zeroize(recSecret);
        }
    }

    public static JsonObject RotateUsbVaultCredentials(
        string targetRoot,
        string currentPassphrase,
        string newPassphrase,
        string currentTotpCode = "",
        bool? enableTotp2FaOverride = null,
        bool rotateTotpSecret = false,
        string ssoVerifiedSubject = "",
        string? stateDir = null,
        IReadOnlyList<string>? extraSearchRoots = null)
    {
        if (string.IsNullOrEmpty(newPassphrase) || newPassphrase.Length < 8 || Encoding.UTF8.GetByteCount(newPassphrase) > CryptoEngine.MaxPassphraseBytes)
            throw new ArgumentException("New vault passphrase must be between 8 characters and 4096 bytes.");

        string seedRoot = Path.GetFullPath(targetRoot);
        var (arrayUuid, hdr, memberCount, byIdx, missing) = DiscoverRaidArrayMembers(seedRoot, extraSearchRoots);
        if (missing.Count > 0)
            throw new UnauthorizedAccessException($"All {memberCount} RAID-0 USB drives must be attached to rotate credentials ({byIdx.Count} present).");

        // Step 1: Authenticate current credentials first (verifies passphrase, 2FA, hardware lock, and guard HMACs!)
        var (liveDek, _) = AuthenticateUsbVault(
            seedRoot,
            currentPassphrase,
            currentTotpCode,
            ssoVerifiedSubject,
            stateDir: stateDir,
            extraSearchRoots: extraSearchRoots);

        var orderedRoots = Enumerable.Range(0, memberCount).Select(i => byIdx[i].Root).ToList();
        // Reload refreshed header & keyslots written by AuthenticateUsbVault's PFS ratchet
        var freshHdr = JsonNode.Parse(File.ReadAllText(Path.Combine(orderedRoots[0], VaultDirName, "vault_header.json")))!.AsObject();
        var argonCfg = freshHdr["argon2id"]!.AsObject();
        int memKiB = argonCfg["memory_kib"]!.GetValue<int>();
        int timeCost = argonCfg["time_cost"]!.GetValue<int>();
        var reqs = freshHdr["auth_requirements"]!.AsObject();

        if ((freshHdr["self_destruct_policy"]?["duress_password_enabled"]?.GetValue<bool>() ?? false) &&
            string.Equals(newPassphrase, currentPassphrase, StringComparison.Ordinal) == false)
        {
            byte[] dSalt = CryptoEngine.B64D(freshHdr["self_destruct_policy"]?["duress_salt"]?.GetValue<string>(), 64);
            byte[] dCand = CryptoEngine.DeriveArgon2idKey(newPassphrase, dSalt, memKiB, timeCost);
            string dHash = Convert.ToHexStringLower(SHA384.HashData(CryptoEngine.CombineBytes("DURESS|"u8.ToArray(), dCand)));
            CryptoEngine.Zeroize(dCand);
            string expDuress = freshHdr["self_destruct_policy"]?["duress_verifier_sha384"]?.GetValue<string>() ?? "";
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(dHash), Encoding.ASCII.GetBytes(expDuress)))
                throw new ArgumentException("New primary passphrase cannot match the vault's duress password.");
        }

        byte[] curKPw = [];
        byte[] newKPw = [];
        var recoveredShares = new List<byte[]>(memberCount);
        var stagedFiles = new List<(string TmpPath, string FinalPath)>();

        try
        {
            curKPw = CryptoEngine.DeriveArgon2idKey(
                currentPassphrase,
                CryptoEngine.B64D(argonCfg["salt"]?.GetValue<string>(), 64),
                memKiB,
                timeCost);

            JsonObject? hwPriv = null;
            if (reqs["hardware_device_lock"]?.GetValue<bool>() == true)
            {
                (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(stateDir ?? CrossPlatformAuth.DefaultUserStateDir);
            }

            byte[]? ssoShare = null;
            if (reqs["sso_oidc_required"]?.GetValue<bool>() == true)
            {
                var ssoCfg = freshHdr["sso_config"]!.AsObject();
                ssoShare = CrossPlatformAuth.DeriveSsoIdentityKeyShare(
                    ssoCfg["issuer"]!.GetValue<string>(),
                    ssoVerifiedSubject,
                    CryptoEngine.B64D(ssoCfg["sso_salt"]?.GetValue<string>(), 64),
                    CryptoEngine.B64D(ssoCfg["idp_binding_secret"]?.GetValue<string>(), 64));
            }

            byte[]? maskedDekRef = null;
            string existingTotpSecret = "";
            int currentEpoch = 1;

            for (int idx = 0; idx < memberCount; idx++)
            {
                string vdir = Path.Combine(orderedRoots[idx], VaultDirName);
                var ksEnv = JsonNode.Parse(File.ReadAllText(Path.Combine(vdir, "keyslots.bin")))!.AsObject();
                var slotMeta = ksEnv["slot"]!.AsObject();
                var pfsPriv = JsonNode.Parse(File.ReadAllText(Path.Combine(vdir, "pfs_ratchet_sk.bin")))!.AsObject();
                byte[] kPfs = CryptoEngine.HybridKemDecapsulate(slotMeta["pfs_capsule"]!.AsObject(), pfsPriv);
                byte[] idxBytes = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(idxBytes, (uint)idx);

                var factors = new List<(string Label, byte[] Secret)>
                {
                    ("argon2id", curKPw.ToArray()),
                    ("pfs_ratchet", kPfs),
                    ("member_idx", idxBytes),
                };
                if (hwPriv is not null)
                    factors.Add(("hardware_device_pqc_kem", CryptoEngine.HybridKemDecapsulate(slotMeta["hw_capsule"]!.AsObject(), hwPriv)));
                if (ssoShare is not null)
                    factors.Add(("sso_oidc_share", ssoShare.ToArray()));

                byte[] combSalt = CryptoEngine.B64D(slotMeta["comb_salt"]?.GetValue<string>(), 64);
                byte[] packed = CryptoEngine.PackLengthPrefixedFactors(factors);
                byte[] kek = CryptoEngine.HkdfDerive(packed, combSalt, "pqc7z-usb-raid0-member-kek-v2"u8.ToArray(), 32, useSha512: true);
                CryptoEngine.Zeroize(packed);
                foreach (var (_, sec) in factors) CryptoEngine.Zeroize(sec);

                var aadObj = slotMeta.DeepClone().AsObject();
                string ctB64 = aadObj["ciphertext"]!.GetValue<string>();
                aadObj.Remove("ciphertext");
                byte[] innerPlain;
                try
                {
                    innerPlain = CryptoEngine.AeadDecrypt(
                        "CASCADE-AES256GCM-CHACHA20",
                        kek,
                        CryptoEngine.B64D(slotMeta["nonce"]?.GetValue<string>(), 32),
                        CryptoEngine.B64D(ctB64, 16384),
                        CryptoEngine.CanonicalJsonBytes(aadObj));
                }
                finally
                {
                    CryptoEngine.Zeroize(kek);
                }

                var innerDoc = JsonNode.Parse(Encoding.UTF8.GetString(innerPlain))!.AsObject();
                CryptoEngine.Zeroize(innerPlain);
                recoveredShares.Add(CryptoEngine.B64D(innerDoc["member_share_b64"]?.GetValue<string>(), 64));
                if (maskedDekRef is null)
                {
                    maskedDekRef = CryptoEngine.B64D(innerDoc["masked_dek_b64"]?.GetValue<string>(), 64);
                    existingTotpSecret = innerDoc["totp_secret_b32"]?.GetValue<string>() ?? "";
                    currentEpoch = innerDoc["ratchet_epoch"]?.GetValue<int>() ?? 1;
                }
            }

            var sealedSig = freshHdr["sealed_vault_signer"]!.AsObject();
            byte[] sigPlain = CryptoEngine.AeadDecrypt(
                "AES-256-GCM",
                liveDek,
                CryptoEngine.B64D(sealedSig["nonce"]?.GetValue<string>(), 32),
                CryptoEngine.B64D(sealedSig["ct"]?.GetValue<string>(), 32768),
                "PQC7Z-VAULT-SIGNER"u8.ToArray());
            var sigPriv = JsonNode.Parse(Encoding.UTF8.GetString(sigPlain))!.AsObject();
            CryptoEngine.Zeroize(sigPlain);

            bool curTotpReq = reqs["totp_2fa_required"]?.GetValue<bool>() == true;
            bool nextTotpReq = enableTotp2FaOverride ?? curTotpReq;
            string nextTotpSecret = existingTotpSecret;
            string? mintedTotpUri = null;
            string? mintedTotpSecret = null;

            if (!nextTotpReq)
            {
                nextTotpSecret = "";
            }
            else if (rotateTotpSecret || string.IsNullOrWhiteSpace(existingTotpSecret))
            {
                string cleanLbl = freshHdr["vault_label"]?.GetValue<string>() ?? "QUBIT-VAULT-USB";
                (mintedTotpSecret, mintedTotpUri) = CrossPlatformAuth.GenerateTotp2FaSetup(cleanLbl, "QUBIT-VAULT-RAID0");
                nextTotpSecret = mintedTotpSecret;
            }

            byte[] newPwSalt = CryptoEngine.GenerateConditionedSeed(32, "USB-RAID0-ROTATE-ARGON2ID-SALT-256B");
            newKPw = CryptoEngine.DeriveArgon2idKey(newPassphrase, newPwSalt, memKiB, timeCost);
            int nextEpoch = currentEpoch + 1;

            // Stage .rekey_tmp files across all N drives and test-decrypt in RAM before atomic commit!
            var verifyShares = new List<byte[]>(memberCount);
            for (int idx = 0; idx < memberCount; idx++)
            {
                string vdir = Path.Combine(orderedRoots[idx], VaultDirName);
                var mHdr = JsonNode.Parse(File.ReadAllText(Path.Combine(vdir, "vault_header.json")))!.AsObject();
                mHdr["argon2id"]!["salt"] = CryptoEngine.B64E(newPwSalt);
                mHdr["auth_requirements"]!["totp_2fa_required"] = nextTotpReq;

                var (pfsPub, pfsPriv) = CryptoEngine.GenerateHybridKemKeypair("P384-MLKEM1024", $"m{idx}-pfs-epoch-{nextEpoch}");
                var (pfsCapsule, kPfs) = CryptoEngine.HybridKemEncapsulate(pfsPub);
                byte[] idxBytes = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(idxBytes, (uint)idx);

                var factors = new List<(string Label, byte[] Secret)>
                {
                    ("argon2id", newKPw.ToArray()),
                    ("pfs_ratchet", kPfs),
                    ("member_idx", idxBytes.ToArray()),
                };
                JsonObject? hwCapsule = null;
                var hwKemPub = mHdr["hardware_kem_public"]?.AsObject();
                if (hwKemPub is not null)
                {
                    var (capHw, kHw) = CryptoEngine.HybridKemEncapsulate(hwKemPub);
                    hwCapsule = capHw;
                    factors.Add(("hardware_device_pqc_kem", kHw));
                }
                if (ssoShare is not null)
                    factors.Add(("sso_oidc_share", ssoShare.ToArray()));

                byte[] combSalt = CryptoEngine.GenerateConditionedSeed(32, $"USB-KEYSLOT-ROT-SALT-M{idx}-E{nextEpoch}");
                byte[] packed = CryptoEngine.PackLengthPrefixedFactors(factors);
                byte[] kek = CryptoEngine.HkdfDerive(packed, combSalt, "pqc7z-usb-raid0-member-kek-v2"u8.ToArray(), 32, useSha512: true);
                CryptoEngine.Zeroize(packed);
                foreach (var (_, sec) in factors) CryptoEngine.Zeroize(sec);

                byte[] nonce = CryptoEngine.GenerateConditionedSeed(12, $"USB-KEYSLOT-ROT-NONCE-M{idx}-E{nextEpoch}");
                var innerDoc = new JsonObject
                {
                    ["member_index"] = idx,
                    ["member_share_b64"] = CryptoEngine.B64E(recoveredShares[idx]),
                    ["masked_dek_b64"] = CryptoEngine.B64E(maskedDekRef!),
                    ["totp_secret_b32"] = nextTotpSecret,
                    ["ratchet_epoch"] = nextEpoch,
                };
                var slotMeta = new JsonObject
                {
                    ["v"] = 2,
                    ["member_index"] = idx,
                    ["ratchet_epoch"] = nextEpoch,
                    ["comb_salt"] = CryptoEngine.B64E(combSalt),
                    ["nonce"] = CryptoEngine.B64E(nonce),
                    ["pfs_capsule"] = pfsCapsule,
                    ["hw_capsule"] = hwCapsule,
                };
                byte[] aad = CryptoEngine.CanonicalJsonBytes(slotMeta);
                byte[] ct;
                try
                {
                    ct = CryptoEngine.AeadEncrypt("CASCADE-AES256GCM-CHACHA20", kek, nonce, CryptoEngine.CanonicalJsonBytes(innerDoc), aad);
                }
                finally
                {
                    CryptoEngine.Zeroize(kek);
                }
                slotMeta["ciphertext"] = CryptoEngine.B64E(ct);
                var sig = CryptoEngine.SignComposite(CryptoEngine.CanonicalJsonBytes(slotMeta), sigPriv);
                var env = new JsonObject { ["slot"] = slotMeta, ["signature"] = sig };

                string pfsTmp = Path.Combine(vdir, "pfs_ratchet_sk.bin.rekey_tmp");
                string ksTmp = Path.Combine(vdir, "keyslots.bin.rekey_tmp");
                string hdrTmp = Path.Combine(vdir, "vault_header.json.rekey_tmp");

                CodecsAndVolumes.AtomicWrite(pfsTmp, CryptoEngine.CanonicalJsonBytes(pfsPriv));
                stagedFiles.Add((pfsTmp, Path.Combine(vdir, "pfs_ratchet_sk.bin")));
                CodecsAndVolumes.AtomicWrite(ksTmp, CryptoEngine.CanonicalJsonBytes(env));
                stagedFiles.Add((ksTmp, Path.Combine(vdir, "keyslots.bin")));
                CodecsAndVolumes.AtomicWrite(hdrTmp, Encoding.UTF8.GetBytes(mHdr.ToJsonString(new JsonSerializerOptions { WriteIndented = true })));
                stagedFiles.Add((hdrTmp, Path.Combine(vdir, "vault_header.json")));

                // In-memory round-trip test decryption of the staged .rekey_tmp keyslot!
                byte[] testKPfs = CryptoEngine.HybridKemDecapsulate(slotMeta["pfs_capsule"]!.AsObject(), pfsPriv);
                var testFactors = new List<(string Label, byte[] Secret)>
                {
                    ("argon2id", newKPw.ToArray()),
                    ("pfs_ratchet", testKPfs),
                    ("member_idx", idxBytes.ToArray()),
                };
                if (hwPriv is not null)
                    testFactors.Add(("hardware_device_pqc_kem", CryptoEngine.HybridKemDecapsulate(slotMeta["hw_capsule"]!.AsObject(), hwPriv)));
                if (ssoShare is not null)
                    testFactors.Add(("sso_oidc_share", ssoShare.ToArray()));
                byte[] testPacked = CryptoEngine.PackLengthPrefixedFactors(testFactors);
                byte[] testKek = CryptoEngine.HkdfDerive(testPacked, combSalt, "pqc7z-usb-raid0-member-kek-v2"u8.ToArray(), 32, useSha512: true);
                CryptoEngine.Zeroize(testPacked);
                foreach (var (_, sec) in testFactors) CryptoEngine.Zeroize(sec);
                byte[] testPlain = CryptoEngine.AeadDecrypt("CASCADE-AES256GCM-CHACHA20", testKek, nonce, ct, aad);
                CryptoEngine.Zeroize(testKek);
                var testInner = JsonNode.Parse(Encoding.UTF8.GetString(testPlain))!.AsObject();
                CryptoEngine.Zeroize(testPlain);
                verifyShares.Add(CryptoEngine.B64D(testInner["member_share_b64"]?.GetValue<string>(), 64));
            }

            byte[] verifyDek = DeriveFinalRaidDek(
                arrayUuid,
                CryptoEngine.B64D(freshHdr["array_salt"]?.GetValue<string>(), 64),
                maskedDekRef!,
                verifyShares);
            foreach (byte[] vs in verifyShares) CryptoEngine.Zeroize(vs);
            bool dekMatch = CryptographicOperations.FixedTimeEquals(verifyDek, liveDek);
            CryptoEngine.Zeroize(verifyDek);
            if (!dekMatch)
                throw new InvalidDataException("Staged keyslot rotation verification failed — existing credentials preserved untouched.");

            // Atomic commit across all N drives + 3-pass shred old PFS private keys!
            for (int idx = 0; idx < memberCount; idx++)
            {
                string vdir = Path.Combine(orderedRoots[idx], VaultDirName);
                CryptographicErase3Pass(Path.Combine(vdir, "pfs_ratchet_sk.bin"));
            }
            foreach (var (tmpP, finalP) in stagedFiles)
            {
                File.Move(tmpP, finalP, overwrite: true);
            }
            stagedFiles.Clear();

            if (!nextTotpReq)
            {
                // Clear last_totp_counter when 2FA is explicitly disabled
                foreach (string mr in orderedRoots)
                {
                    string vdir = Path.Combine(mr, VaultDirName);
                    var (gk, gs) = LoadAndVerifyGuardState(vdir, false, extraSearchRoots);
                    gs["last_totp_counter"] = null;
                    SaveGuardState(vdir, gk, gs);
                }
            }

            return new JsonObject
            {
                ["array_uuid"] = arrayUuid,
                ["member_count"] = memberCount,
                ["pfs_ratchet_epoch"] = nextEpoch,
                ["totp_2fa_required"] = nextTotpReq,
                ["totp_secret_base32"] = mintedTotpSecret,
                ["totp_uri"] = mintedTotpUri,
            };
        }
        finally
        {
            foreach (var (tmpP, _) in stagedFiles)
            {
                try { if (File.Exists(tmpP)) File.Delete(tmpP); } catch { }
            }
            CryptoEngine.Zeroize(liveDek);
            if (curKPw.Length > 0) CryptoEngine.Zeroize(curKPw);
            if (newKPw.Length > 0) CryptoEngine.Zeroize(newKPw);
            foreach (byte[] rs in recoveredShares) CryptoEngine.Zeroize(rs);
        }
    }

    // -------------------------------------------------------------------------
    // Authenticate Single-USB or Multi-USB N-of-N Quantum RAID-0 Array
    // -------------------------------------------------------------------------

    public static (byte[] Dek, JsonObject Info) AuthenticateUsbVault(
        string targetRoot,
        string passphrase,
        string totpCode = "",
        string ssoVerifiedSubject = "",
        long? nowOverrideSeconds = null,
        string? stateDir = null,
        IReadOnlyList<string>? extraSearchRoots = null)
    {
        string seedRoot = Path.GetFullPath(targetRoot);
        var (arrayUuid, hdr, memberCount, byIdx, missing) = DiscoverRaidArrayMembers(seedRoot, extraSearchRoots);
        var sdCfg = hdr["self_destruct_policy"]?.AsObject() ?? new JsonObject();
        bool sdEnabled = sdCfg["enabled"]?.GetValue<bool>() ?? false;
        long nowTs = nowOverrideSeconds ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var attachedRoots = byIdx.OrderBy(k => k.Key).Select(k => k.Value.Root).ToList();

        var guardRecords = new List<(string Vdir, byte[] Gkey, JsonObject Gs)>();
        foreach (string mr in attachedRoots)
        {
            string vdir = Path.Combine(mr, VaultDirName);
            var (gk, gs) = LoadAndVerifyGuardState(vdir, sdEnabled, extraSearchRoots);
            guardRecords.Add((vdir, gk, gs));

            if (sdEnabled)
            {
                int cdSec = sdCfg["countdown_after_first_fail_sec"]?.GetValue<int>() ?? 0;
                double? ff = gs["first_failed_epoch"]?.GetValue<double>();
                if (cdSec > 0 && ff.HasValue && (nowTs - ff.Value) >= cdSec)
                {
                    ExecuteSilentSelfDestruct(seedRoot, extraSearchRoots);
                    throw new UnauthorizedAccessException("Authentication failed.");
                }
                int inactDays = sdCfg["inactivity_self_destruct_days"]?.GetValue<int>() ?? 0;
                double? la = gs["last_auth_epoch"]?.GetValue<double>();
                if (inactDays > 0 && la.HasValue && (nowTs - la.Value) >= (inactDays * 86400L))
                {
                    ExecuteSilentSelfDestruct(seedRoot, extraSearchRoots);
                    throw new UnauthorizedAccessException("Authentication failed.");
                }
            }
        }

        if (string.IsNullOrEmpty(passphrase) || Encoding.UTF8.GetByteCount(passphrase) > CryptoEngine.MaxPassphraseBytes
            || (totpCode?.Length ?? 0) > 32 || (ssoVerifiedSubject?.Length ?? 0) > 256)
        {
            RecordFailedAttemptAcrossMembers(seedRoot, attachedRoots, sdCfg, nowTs, extraSearchRoots);
            throw new UnauthorizedAccessException("Authentication failed.");
        }

        // Silent panic / duress check BEFORE N-of-N completeness check so panic wipe works even with 1 drive plugged in
        if (sdEnabled && (sdCfg["duress_password_enabled"]?.GetValue<bool>() ?? false))
        {
            byte[] dSalt = CryptoEngine.B64D(sdCfg["duress_salt"]?.GetValue<string>(), 64);
            var aCfg = hdr["argon2id"]!.AsObject();
            byte[] dCand = CryptoEngine.DeriveArgon2idKey(
                passphrase, dSalt, aCfg["memory_kib"]!.GetValue<int>(), aCfg["time_cost"]!.GetValue<int>());
            string dHash = Convert.ToHexStringLower(SHA384.HashData(CryptoEngine.CombineBytes("DURESS|"u8.ToArray(), dCand)));
            CryptoEngine.Zeroize(dCand);
            string expDuress = sdCfg["duress_verifier_sha384"]?.GetValue<string>() ?? "";
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(dHash), Encoding.ASCII.GetBytes(expDuress)))
            {
                ExecuteSilentSelfDestruct(seedRoot, extraSearchRoots);
                throw new UnauthorizedAccessException("Authentication failed.");
            }
        }

        if (missing.Count > 0)
            throw new UnauthorizedAccessException($"Quantum RAID-0 Array incomplete: {byIdx.Count} of {memberCount} required USB drives attached.");

        var orderedRoots = Enumerable.Range(0, memberCount).Select(i => byIdx[i].Root).ToList();
        var argonCfg = hdr["argon2id"]!.AsObject();
        byte[] kPw = [];

        try
        {
            OperationProgressContext.Report(15, "Deriving Argon2id master key & verifying hardware/2FA factors…");
            kPw = CryptoEngine.DeriveArgon2idKey(
                passphrase,
                CryptoEngine.B64D(argonCfg["salt"]?.GetValue<string>(), 64),
                argonCfg["memory_kib"]!.GetValue<int>(),
                argonCfg["time_cost"]!.GetValue<int>());

            var reqs = hdr["auth_requirements"]!.AsObject();
            JsonObject? hwPriv = null;
            if (reqs["hardware_device_lock"]?.GetValue<bool>() == true)
            {
                string effStateDir = stateDir ?? CrossPlatformAuth.DefaultUserStateDir;
                string idFile = Path.Combine(effStateDir, "device_hardware_identity_cs.json");
                string boundHint = reqs["bound_hardware_id_hint"]?.GetValue<string>() ?? "";
                string boundKeyId = hdr["hardware_kem_public"]?["key_id"]?.GetValue<string>() ?? "";
                string curSysHw = CrossPlatformAuth.ComputeHardwareDeviceId().DisplayHardwareId;
                bool wipeOnUnauth = sdEnabled && (sdCfg["wipe_on_unauthorized_system"]?.GetValue<bool>() ?? false);

                bool sysMismatch = !File.Exists(idFile)
                    || (!string.IsNullOrEmpty(boundHint) && !string.Equals(boundHint, curSysHw, StringComparison.OrdinalIgnoreCase));

                if (!sysMismatch)
                {
                    try
                    {
                        (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(effStateDir);
                        string localKid = hwPriv["key_id"]?.GetValue<string>() ?? "";
                        if (!string.IsNullOrEmpty(boundKeyId) && !string.Equals(boundKeyId, localKid, StringComparison.Ordinal))
                            sysMismatch = true;
                    }
                    catch
                    {
                        sysMismatch = true;
                    }
                }

                if (sysMismatch)
                {
                    if (wipeOnUnauth)
                    {
                        ExecuteSilentSelfDestruct(seedRoot, extraSearchRoots);
                        throw new UnauthorizedAccessException("System-lock violation triggered self-destruct.");
                    }
                    throw new UnauthorizedAccessException("Vault is system-locked to another hardware identity.");
                }
            }

            byte[]? ssoShare = null;
            if (reqs["sso_oidc_required"]?.GetValue<bool>() == true)
            {
                if (string.IsNullOrWhiteSpace(ssoVerifiedSubject))
                    throw new UnauthorizedAccessException("SSO authentication required.");
                var ssoCfg = hdr["sso_config"]!.AsObject();
                ssoShare = CrossPlatformAuth.DeriveSsoIdentityKeyShare(
                    ssoCfg["issuer"]!.GetValue<string>(),
                    ssoVerifiedSubject,
                    CryptoEngine.B64D(ssoCfg["sso_salt"]?.GetValue<string>(), 64),
                    CryptoEngine.B64D(ssoCfg["idp_binding_secret"]?.GetValue<string>(), 64));
            }

            var recoveredShares = new List<byte[]>(memberCount);
            byte[]? maskedDekRef = null;
            string totpSecret = "";
            int currentEpoch = 1;

            for (int idx = 0; idx < memberCount; idx++)
            {
                string vdir = Path.Combine(orderedRoots[idx], VaultDirName);
                string ksPath = Path.Combine(vdir, "keyslots.bin");
                string pfsSkPath = Path.Combine(vdir, "pfs_ratchet_sk.bin");
                if (!File.Exists(ksPath) || !File.Exists(pfsSkPath))
                    throw new InvalidDataException("Missing member keyslots.");

                var ksEnv = JsonNode.Parse(File.ReadAllText(ksPath))!.AsObject();
                var slotMeta = ksEnv["slot"]!.AsObject();
                var sigObj = ksEnv["signature"]!.AsObject();
                if (!CryptoEngine.VerifyComposite(CryptoEngine.CanonicalJsonBytes(slotMeta), sigObj, hdr["vault_signer_public"]!.AsObject()))
                    throw new InvalidDataException($"Member {idx} ML-DSA-87 signature invalid.");

                var pfsPriv = JsonNode.Parse(File.ReadAllText(pfsSkPath))!.AsObject();
                byte[] kPfs = CryptoEngine.HybridKemDecapsulate(slotMeta["pfs_capsule"]!.AsObject(), pfsPriv);
                byte[] idxBytes = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(idxBytes, (uint)idx);

                var factors = new List<(string Label, byte[] Secret)>
                {
                    ("argon2id", kPw.ToArray()),
                    ("pfs_ratchet", kPfs),
                    ("member_idx", idxBytes),
                };
                if (hwPriv is not null)
                    factors.Add(("hardware_device_pqc_kem", CryptoEngine.HybridKemDecapsulate(slotMeta["hw_capsule"]!.AsObject(), hwPriv)));
                if (ssoShare is not null)
                    factors.Add(("sso_oidc_share", ssoShare.ToArray()));

                byte[] combSalt = CryptoEngine.B64D(slotMeta["comb_salt"]?.GetValue<string>(), 64);
                byte[] packed = CryptoEngine.PackLengthPrefixedFactors(factors);
                byte[] kek = CryptoEngine.HkdfDerive(packed, combSalt, "pqc7z-usb-raid0-member-kek-v2"u8.ToArray(), 32, useSha512: true);
                CryptoEngine.Zeroize(packed);
                foreach (var (_, sec) in factors) CryptoEngine.Zeroize(sec);

                var aadObj = slotMeta.DeepClone().AsObject();
                string ctB64 = aadObj["ciphertext"]!.GetValue<string>();
                aadObj.Remove("ciphertext");
                byte[] innerPlain;
                try
                {
                    innerPlain = CryptoEngine.AeadDecrypt(
                        "CASCADE-AES256GCM-CHACHA20",
                        kek,
                        CryptoEngine.B64D(slotMeta["nonce"]?.GetValue<string>(), 32),
                        CryptoEngine.B64D(ctB64, 16384),
                        CryptoEngine.CanonicalJsonBytes(aadObj));
                }
                finally
                {
                    CryptoEngine.Zeroize(kek);
                }

                var innerDoc = JsonNode.Parse(Encoding.UTF8.GetString(innerPlain))!.AsObject();
                if ((innerDoc["member_index"]?.GetValue<int>() ?? -1) != idx)
                    throw new InvalidDataException("Member index binding mismatch.");
                byte[] mShare = CryptoEngine.B64D(innerDoc["member_share_b64"]?.GetValue<string>(), 64);
                byte[] mMasked = CryptoEngine.B64D(innerDoc["masked_dek_b64"]?.GetValue<string>(), 64);
                recoveredShares.Add(mShare);
                if (maskedDekRef is null)
                {
                    maskedDekRef = mMasked;
                    totpSecret = innerDoc["totp_secret_b32"]?.GetValue<string>() ?? "";
                    currentEpoch = innerDoc["ratchet_epoch"]?.GetValue<int>() ?? 1;
                }
                else if (!maskedDekRef.AsSpan().SequenceEqual(mMasked))
                {
                    throw new InvalidDataException("RAID-0 member epoch desynchronization detected.");
                }
            }

            long? lastTotpCtr = guardRecords
                .Select(g => g.Gs["last_totp_counter"]?.GetValue<long?>())
                .Where(v => v.HasValue)
                .Max();
            long? usedCtr = lastTotpCtr;
            if (reqs["totp_2fa_required"]?.GetValue<bool>() == true)
            {
                var (okTotp, newCtr) = CrossPlatformAuth.VerifyTotpCode(totpSecret, totpCode ?? "", lastTotpCtr, nowTs);
                if (!okTotp)
                    throw new UnauthorizedAccessException("Invalid or replayed 2FA TOTP code.");
                usedCtr = newCtr;
            }

            byte[] dek = DeriveFinalRaidDek(
                arrayUuid,
                CryptoEngine.B64D(hdr["array_salt"]?.GetValue<string>(), 64),
                maskedDekRef!,
                recoveredShares);

            var sealedSig = hdr["sealed_vault_signer"]!.AsObject();
            byte[] sigPlain = CryptoEngine.AeadDecrypt(
                "AES-256-GCM",
                dek,
                CryptoEngine.B64D(sealedSig["nonce"]?.GetValue<string>(), 32),
                CryptoEngine.B64D(sealedSig["ct"]?.GetValue<string>(), 32768),
                "PQC7Z-VAULT-SIGNER"u8.ToArray());
            var sigPriv = JsonNode.Parse(Encoding.UTF8.GetString(sigPlain))!.AsObject();

            CancelBackgroundCountdowns(orderedRoots);
            foreach (var (vdir, gk, gs) in guardRecords)
            {
                gs["failed_attempts"] = 0;
                gs["first_failed_epoch"] = null;
                gs["last_auth_epoch"] = nowTs;
                gs["last_totp_counter"] = usedCtr;
                SaveGuardState(vdir, gk, gs);
            }

            int nextEpoch = currentEpoch + 1;
            for (int idx = 0; idx < memberCount; idx++)
            {
                SealMemberKeyslot(
                    Path.Combine(orderedRoots[idx], VaultDirName),
                    idx,
                    recoveredShares[idx],
                    maskedDekRef!,
                    kPw,
                    hdr["hardware_kem_public"]?.AsObject(),
                    totpSecret,
                    ssoShare,
                    sigPriv,
                    nextEpoch);
            }

            // Heal any stale sibling index.vault or interrupted mid-yank orphan .blk transaction automatically on unlock
            try { _ = ReadAndHealEncryptedIndexAcrossMembers(orderedRoots, arrayUuid, dek); }
            catch { /* non-fatal if index not yet created */ }

            var info = new JsonObject
            {
                ["array_uuid"] = arrayUuid,
                ["vault_label"] = hdr["vault_label"]?.GetValue<string>(),
                ["member_count"] = memberCount,
                ["pfs_ratchet_epoch"] = nextEpoch,
            };
            return (dek, info);
        }
        catch (Exception ex)
        {
            RecordFailedAttemptAcrossMembers(seedRoot, attachedRoots, sdCfg, nowTs, extraSearchRoots);
            throw new UnauthorizedAccessException("Authentication failed.", ex);
        }
        finally
        {
            CryptoEngine.Zeroize(kPw);
        }
    }

    private static void RecordFailedAttemptAcrossMembers(
        string seedRoot,
        IReadOnlyList<string> memberRoots,
        JsonObject sdCfg,
        long nowTs,
        IReadOnlyList<string>? extraSearchRoots)
    {
        bool enabled = sdCfg["enabled"]?.GetValue<bool>() ?? false;
        int maxFailsSeen = 0;
        double? earliestFail = null;

        foreach (string mr in memberRoots)
        {
            string vdir = Path.Combine(mr, VaultDirName);
            try
            {
                var (gk, gs) = LoadAndVerifyGuardState(vdir, enabled, extraSearchRoots);
                int fails = (gs["failed_attempts"]?.GetValue<int>() ?? 0) + 1;
                gs["failed_attempts"] = fails;
                if (gs["first_failed_epoch"] is null)
                    gs["first_failed_epoch"] = nowTs;
                SaveGuardState(vdir, gk, gs);
                maxFailsSeen = Math.Max(maxFailsSeen, fails);
                double ff = gs["first_failed_epoch"]!.GetValue<double>();
                earliestFail = earliestFail.HasValue ? Math.Min(earliestFail.Value, ff) : ff;
            }
            catch { return; }
        }

        if (!enabled) return;
        int maxAtt = sdCfg["max_failed_attempts"]?.GetValue<int>() ?? 0;
        if (maxAtt > 0 && maxFailsSeen >= maxAtt)
        {
            ExecuteSilentSelfDestruct(seedRoot, extraSearchRoots);
            return;
        }

        int cdSec = sdCfg["countdown_after_first_fail_sec"]?.GetValue<int>() ?? 0;
        if (cdSec > 0 && earliestFail.HasValue)
        {
            double rem = cdSec - (nowTs - earliestFail.Value);
            if (rem <= 0)
                ExecuteSilentSelfDestruct(seedRoot, extraSearchRoots);
            else
                ArmBackgroundCountdown(seedRoot, rem, extraSearchRoots);
        }
    }

    private static void ArmBackgroundCountdown(string vaultRoot, double remainingSec, IReadOnlyList<string>? extraSearchRoots)
    {
        string vdir = Path.Combine(Path.GetFullPath(vaultRoot), VaultDirName);
        var cts = new CancellationTokenSource();
        lock (TimerLock)
        {
            if (ActiveCountdowns.Remove(vdir, out var old))
            {
                old.Cancel();
                old.Dispose();
            }
            ActiveCountdowns[vdir] = cts;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(0.05, remainingSec)), cts.Token);
                string gsPath = Path.Combine(vdir, "guard_state.json");
                if (File.Exists(gsPath))
                {
                    var st = JsonNode.Parse(File.ReadAllText(gsPath))?.AsObject();
                    if (st?["first_failed_epoch"] is not null)
                        ExecuteSilentSelfDestruct(vaultRoot, extraSearchRoots);
                }
            }
            catch { /* cancelled */ }
        });
    }

    private static void CancelBackgroundCountdowns(IReadOnlyList<string> memberRoots)
    {
        lock (TimerLock)
        {
            foreach (string r in memberRoots)
            {
                string k = Path.Combine(Path.GetFullPath(r), VaultDirName);
                if (ActiveCountdowns.Remove(k, out var cts))
                {
                    cts.Cancel();
                    cts.Dispose();
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Streaming 512 KiB Round-Robin RAID-0 Striped Block Store & Extraction
    // -------------------------------------------------------------------------

    private static void WriteEncryptedIndexAcrossMembers(
        IReadOnlyList<string> memberRoots,
        byte[] dek,
        JsonObject indexDoc,
        bool incrementSeq = true)
    {
        if (incrementSeq)
        {
            long prevSeq = indexDoc["index_seq"]?.GetValue<long>() ?? 0L;
            indexDoc["index_seq"] = prevSeq + 1L;
        }
        else if (indexDoc["index_seq"] is null)
        {
            indexDoc["index_seq"] = 1L;
        }

        indexDoc["updated_at_utc"] = DateTime.UtcNow.ToString("O");
        byte[] pt = CryptoEngine.CanonicalJsonBytes(indexDoc);
        foreach (string mr in memberRoots)
        {
            byte[] nonce = CryptoEngine.GenerateConditionedSeed(12, "USB-RAID0-INDEX-NONCE-96B");
            byte[] ct = CryptoEngine.AeadEncrypt("CASCADE-AES256GCM-CHACHA20", dek, nonce, pt, "PQC7Z-RAID0-INDEX-V2"u8.ToArray());
            CodecsAndVolumes.AtomicWrite(Path.Combine(mr, VaultDirName, "index.vault"), CryptoEngine.CombineBytes(nonce, ct));
        }
    }

    private static JsonObject ReadEncryptedIndexSingle(string vdir, byte[] dek)
    {
        byte[] raw = File.ReadAllBytes(Path.Combine(vdir, "index.vault"));
        if (raw.Length < 28)
            throw new InvalidDataException("Truncated index.vault.");
        byte[] pt = CryptoEngine.AeadDecrypt("CASCADE-AES256GCM-CHACHA20", dek, raw[..12], raw[12..], "PQC7Z-RAID0-INDEX-V2"u8.ToArray());
        return JsonNode.Parse(Encoding.UTF8.GetString(pt))!.AsObject();
    }

    private static bool AllReferencedStripesExist(IReadOnlyList<string> orderedRoots, JsonObject candidateIndex)
    {
        foreach (var fNode in candidateIndex["files"]?.AsArray() ?? [])
        {
            foreach (var stNode in fNode?["stripes"]?.AsArray() ?? [])
            {
                int m = stNode?["m"]?.GetValue<int>() ?? -1;
                string? b = stNode?["b"]?.GetValue<string>();
                if (m < 0 || m >= orderedRoots.Count || string.IsNullOrEmpty(b))
                    return false;
                if (!File.Exists(Path.Combine(orderedRoots[m], VaultDirName, "blocks", $"{b}.blk")))
                    return false;
            }
        }
        return true;
    }

    private static void WritePendingTxJournal(IReadOnlyList<string> roots, byte[] dek, IReadOnlyList<(int MemberIdx, string BlkId)> pendingBlocks)
    {
        var arr = new JsonArray();
        foreach (var (m, b) in pendingBlocks)
            arr.Add(new JsonObject { ["m"] = m, ["b"] = b });
        byte[] pt = CryptoEngine.CanonicalJsonBytes(new JsonObject { ["pending_blocks"] = arr });
        foreach (string r in roots)
        {
            try
            {
                string vdir = Path.Combine(r, VaultDirName);
                if (!Directory.Exists(vdir)) continue;
                byte[] nonce = CryptoEngine.GenerateConditionedSeed(12, "USB-RAID0-TX-JOURNAL-NONCE-96B");
                byte[] ct = CryptoEngine.AeadEncrypt("CASCADE-AES256GCM-CHACHA20", dek, nonce, pt, "PQC7Z-RAID0-TX-JOURNAL-V1"u8.ToArray());
                CodecsAndVolumes.AtomicWrite(Path.Combine(vdir, "tx_pending.vault"), CryptoEngine.CombineBytes(nonce, ct));
            }
            catch { /* drive may have been yanked mid-write; remaining attached drives record the journal */ }
        }
    }

    private static void ClearPendingTxJournals(IReadOnlyList<string> roots)
    {
        foreach (string r in roots)
        {
            try
            {
                string jp = Path.Combine(r, VaultDirName, "tx_pending.vault");
                if (File.Exists(jp)) File.Delete(jp);
            }
            catch { }
        }
    }

    private static JsonObject ReadAndHealEncryptedIndexAcrossMembers(
        IReadOnlyList<string> orderedRoots,
        string expectedArrayUuid,
        byte[] dek)
    {
        var candidates = new List<(int MemberIdx, long Seq, string UpdatedUtc, JsonObject Doc)>();
        for (int i = 0; i < orderedRoots.Count; i++)
        {
            try
            {
                var doc = ReadEncryptedIndexSingle(Path.Combine(orderedRoots[i], VaultDirName), dek);
                string docArr = doc["array_uuid"]?.GetValue<string>() ?? "";
                if (!string.IsNullOrEmpty(expectedArrayUuid) && !string.Equals(docArr, expectedArrayUuid, StringComparison.OrdinalIgnoreCase))
                    continue;
                long seq = doc["index_seq"]?.GetValue<long>() ?? 0L;
                string upd = doc["updated_at_utc"]?.GetValue<string>() ?? "";
                candidates.Add((i, seq, upd, doc));
            }
            catch { /* drive had interrupted/stale index write — recover from valid sibling */ }
        }

        if (candidates.Count == 0)
            throw new InvalidDataException("Unable to decrypt a valid RAID-0 index across attached member drives.");

        // Pick highest index_seq (tie-broken by updated_at_utc) whose referenced stripe .blk files all exist!
        var ordered = candidates
            .OrderByDescending(c => c.Seq)
            .ThenByDescending(c => c.UpdatedUtc, StringComparer.Ordinal)
            .ToList();

        var winner = ordered.FirstOrDefault(c => AllReferencedStripesExist(orderedRoots, c.Doc));
        if (winner.Doc is null)
            winner = ordered[0];

        bool anyStale = candidates.Count < orderedRoots.Count
            || candidates.Any(c => c.Seq != winner.Seq || c.UpdatedUtc != winner.UpdatedUtc);
        if (anyStale)
        {
            WriteEncryptedIndexAcrossMembers(orderedRoots, dek, winner.Doc.DeepClone().AsObject(), incrementSeq: false);
        }

        // Clean up any uncommitted orphan .blk files recorded in tx_pending.vault (never touching decoy chaff blocks!)
        var committedBlocks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var fNode in winner.Doc["files"]?.AsArray() ?? [])
        {
            foreach (var stNode in fNode?["stripes"]?.AsArray() ?? [])
            {
                int m = stNode?["m"]?.GetValue<int>() ?? -1;
                string? b = stNode?["b"]?.GetValue<string>();
                if (m >= 0 && !string.IsNullOrEmpty(b))
                    committedBlocks.Add($"{m}:{b}");
            }
        }

        bool sawJournal = false;
        foreach (string r in orderedRoots)
        {
            string jp = Path.Combine(r, VaultDirName, "tx_pending.vault");
            if (!File.Exists(jp)) continue;
            sawJournal = true;
            try
            {
                byte[] raw = File.ReadAllBytes(jp);
                if (raw.Length >= 28)
                {
                    byte[] pt = CryptoEngine.AeadDecrypt("CASCADE-AES256GCM-CHACHA20", dek, raw[..12], raw[12..], "PQC7Z-RAID0-TX-JOURNAL-V1"u8.ToArray());
                    var jObj = JsonNode.Parse(Encoding.UTF8.GetString(pt))?.AsObject();
                    foreach (var pNode in jObj?["pending_blocks"]?.AsArray() ?? [])
                    {
                        int m = pNode?["m"]?.GetValue<int>() ?? -1;
                        string? b = pNode?["b"]?.GetValue<string>();
                        if (m >= 0 && m < orderedRoots.Count && !string.IsNullOrEmpty(b)
                            && b.Length == 32 && b.All(Uri.IsHexDigit)
                            && !committedBlocks.Contains($"{m}:{b}"))
                        {
                            string orphanPath = Path.Combine(orderedRoots[m], VaultDirName, "blocks", $"{b}.blk");
                            try { if (File.Exists(orphanPath)) File.Delete(orphanPath); } catch { }
                        }
                    }
                }
            }
            catch { }
        }
        if (sawJournal)
            ClearPendingTxJournals(orderedRoots);

        return winner.Doc;
    }

    private static (string ArrayUuid, List<string> Roots) ResolveOrderedMemberRoots(string vaultRoot, IReadOnlyList<string>? extraSearchRoots)
    {
        var (arrayUuid, _, memberCount, byIdx, missing) = DiscoverRaidArrayMembers(vaultRoot, extraSearchRoots);
        if (missing.Count > 0)
            throw new UnauthorizedAccessException($"RAID-0 Array requires all {memberCount} USB drives attached ({byIdx.Count} present).");
        return (arrayUuid, Enumerable.Range(0, memberCount).Select(i => byIdx[i].Root).ToList());
    }

    public static IReadOnlyList<VaultFileItem> VaultListFiles(string vaultRoot, byte[] dek, IReadOnlyList<string>? extraSearchRoots = null)
    {
        var (arrayUuid, roots) = ResolveOrderedMemberRoots(vaultRoot, extraSearchRoots);
        var idxDoc = ReadAndHealEncryptedIndexAcrossMembers(roots, arrayUuid, dek);
        var list = new List<VaultFileItem>();
        foreach (var node in idxDoc["files"]?.AsArray() ?? [])
        {
            var f = node!.AsObject();
            list.Add(new VaultFileItem(
                f["relpath"]!.GetValue<string>(),
                f["size"]!.GetValue<long>(),
                f["stripes"]?.AsArray().Count ?? 1,
                f["sha384"]!.GetValue<string>(),
                f["blake3"]!.GetValue<string>(),
                f["mtime_utc"]!.GetValue<string>()));
        }
        return list;
    }

    public static int VaultStoreFiles(string vaultRoot, byte[] dek, IReadOnlyList<string> inputPaths, IReadOnlyList<string>? extraSearchRoots = null)
    {
        var (arrayUuid, roots) = ResolveOrderedMemberRoots(vaultRoot, extraSearchRoots);
        int nDrives = roots.Count;
        var idxDoc = ReadAndHealEncryptedIndexAcrossMembers(roots, arrayUuid, dek);
        string codec = idxDoc["codec"]?.GetValue<string>() ?? "ZSTD";

        var existingByRel = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var node in idxDoc["files"]?.AsArray() ?? [])
        {
            var fo = node!.AsObject();
            existingByRel[fo["relpath"]!.GetValue<string>()] = fo;
        }

        // Gather input files refusing symlinks and duplicate batch basenames
        var toIngest = new List<(string RelPath, FileInfo Info)>();
        var seenBatch = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string rawIn in inputPaths)
        {
            string full = Path.GetFullPath(rawIn);
            if (File.Exists(full))
            {
                var fi = new FileInfo(full);
                if (fi.LinkTarget is not null) throw new ArgumentException($"Refusing symlink input: {full}");
                if (!seenBatch.Add(fi.Name)) throw new ArgumentException($"Duplicate relative path '{fi.Name}' in input batch.");
                toIngest.Add((fi.Name, fi));
            }
            else if (Directory.Exists(full))
            {
                var di = new DirectoryInfo(full);
                if (di.LinkTarget is not null) throw new ArgumentException($"Refusing symlink directory: {full}");
                string baseParent = di.Parent?.FullName ?? di.FullName;
                var safeEnum = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
                foreach (string cp in Directory.EnumerateFiles(full, "*", safeEnum).OrderBy(x => x, StringComparer.Ordinal))
                {
                    var cfi = new FileInfo(cp);
                    if (cfi.LinkTarget is not null) continue;
                    string rel = Path.GetRelativePath(baseParent, cfi.FullName).Replace('\\', '/');
                    if (!seenBatch.Add(rel)) throw new ArgumentException($"Duplicate relative path '{rel}' in input batch.");
                    toIngest.Add((rel, cfi));
                }
            }
            else throw new FileNotFoundException($"Input path not found: {rawIn}");
        }
        if (toIngest.Count == 0)
            throw new ArgumentException("No regular files found in inputPaths.");

        return VaultStoreMappedFilesCore(roots, arrayUuid, idxDoc, codec, existingByRel, toIngest, dek);
    }

    internal static int VaultStoreMappedFiles(
        string vaultRoot,
        byte[] dek,
        IReadOnlyList<(string RelPath, FileInfo Info)> toIngest,
        IReadOnlyList<string>? extraSearchRoots = null)
    {
        if (toIngest is null || toIngest.Count == 0)
            throw new ArgumentException("No files specified for VaultStoreMappedFiles.");
        var (arrayUuid, roots) = ResolveOrderedMemberRoots(vaultRoot, extraSearchRoots);
        var idxDoc = ReadAndHealEncryptedIndexAcrossMembers(roots, arrayUuid, dek);
        string codec = idxDoc["codec"]?.GetValue<string>() ?? "ZSTD";
        var existingByRel = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var node in idxDoc["files"]?.AsArray() ?? [])
        {
            var fo = node!.AsObject();
            existingByRel[fo["relpath"]!.GetValue<string>()] = fo;
        }
        return VaultStoreMappedFilesCore(roots, arrayUuid, idxDoc, codec, existingByRel, toIngest, dek);
    }

    private static int VaultStoreMappedFilesCore(
        List<string> roots,
        string arrayUuid,
        JsonObject idxDoc,
        string codec,
        Dictionary<string, JsonObject> existingByRel,
        IReadOnlyList<(string RelPath, FileInfo Info)> toIngest,
        byte[] dek)
    {
        int nDrives = roots.Count;
        var memberBudgets = idxDoc["member_budgets"]?.AsObject();
        long[] freePerDrive = new long[nDrives];
        for (int i = 0; i < nDrives; i++)
        {
            var di = new DriveInfo(Path.GetPathRoot(roots[i]) ?? roots[i]);
            long osFree = Math.Max(0L, di.AvailableFreeSpace - MinReserveHeadroomBytes);
            long cfgB = memberBudgets?[i.ToString()]?.GetValue<long>() ?? 0L;
            if (cfgB > 0)
            {
                string blkDir = Path.Combine(roots[i], VaultDirName, "blocks");
                long used = Directory.Exists(blkDir) ? Directory.EnumerateFiles(blkDir, "*.blk").Sum(p => new FileInfo(p).Length) : 0L;
                freePerDrive[i] = Math.Min(osFree, Math.Max(0L, cfgB - used));
            }
            else freePerDrive[i] = osFree;
        }

        int rrCursor = RandomNumberGenerator.GetInt32(nDrives);
        var supersededEntries = new List<JsonObject>();
        var newlyWrittenBlocks = new List<(int MemberIdx, string BlkId)>();
        const int RaidWaveStripes = 32; // 32 x 512 KiB = 16 MiB parallel multi-core + multi-drive RAID-0 wave!

        try
        {
            int ingestIdx = 0;
            foreach (var (relpath, srcFi) in toIngest)
            {
                OperationProgressContext.ThrowIfCancellationRequested();
                ingestIdx++;
                OperationProgressContext.Report(
                    10 + ((ingestIdx - 1) * 82) / Math.Max(1, toIngest.Count),
                    $"Parallel-encrypting & RAID-0 striping ({ingestIdx}/{toIngest.Count}): {relpath} across {nDrives} drive(s)…");

                if (existingByRel.TryGetValue(relpath, out var oldEntry))
                    supersededEntries.Add(oldEntry);

                string fileId = Convert.ToHexStringLower(CryptoEngine.GenerateConditionedSeed(12, "USB-STRIPE-FILEID-96B"));
                using var h384 = IncrementalHash.CreateHash(HashAlgorithmName.SHA384);
                var hb3 = new Blake3Digest(256);
                long totalPlain = 0;
                var stripesMeta = new JsonArray();
                int stripeIdxBase = 0;

                byte[][] wavePlain = new byte[RaidWaveStripes][];
                int[] wavePlainLens = new int[RaidWaveStripes];
                byte[][] waveComp = new byte[RaidWaveStripes][];
                string[] waveBlkIds = new string[RaidWaveStripes];
                int[] waveMembers = new int[RaidWaveStripes];
                byte[][] waveRawBlk = new byte[RaidWaveStripes][];

                using (var fs = new FileStream(srcFi.FullName, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan))
                {
                    bool eofReached = false;
                    while (!eofReached)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        int waveCount = 0;

                        while (waveCount < RaidWaveStripes)
                        {
                            byte[] buf = new byte[StripePlainChunkBytes];
                            int got = 0;
                            while (got < buf.Length)
                            {
                                int r = fs.Read(buf, got, buf.Length - got);
                                if (r <= 0) break;
                                got += r;
                            }

                            if (got == 0)
                            {
                                eofReached = true;
                                if (stripeIdxBase == 0 && waveCount == 0)
                                {
                                    // Empty 0-byte file still records 1 authenticated 0-byte stripe
                                    wavePlain[0] = [];
                                    wavePlainLens[0] = 0;
                                    waveCount = 1;
                                }
                                break;
                            }

                            wavePlain[waveCount] = got == buf.Length ? buf : buf.AsSpan(0, got).ToArray();
                            wavePlainLens[waveCount] = got;
                            totalPlain += got;

                            byte[] curSlice = wavePlain[waveCount];
                            Parallel.Invoke(
                                () => h384.AppendData(curSlice),
                                () => hb3.BlockUpdate(curSlice, 0, curSlice.Length));

                            waveCount++;
                            if (got < StripePlainChunkBytes)
                            {
                                eofReached = true;
                                break;
                            }
                        }

                        if (waveCount == 0)
                            break;

                        // Step 1: Compress all stripes in the wave in parallel across CPU cores!
                        string waveCodec = codec.ToUpperInvariant();
                        Parallel.For(0, waveCount, w =>
                        {
                            if (waveCodec == "ZSTD")
                            {
                                using var zc = new ZstdSharp.Compressor(4);
                                waveComp[w] = zc.Wrap(wavePlain[w].AsSpan(0, wavePlainLens[w])).ToArray();
                            }
                            else
                            {
                                waveComp[w] = CodecsAndVolumes.CompressBytes(waveCodec, wavePlain[w], level: 4);
                            }
                            waveBlkIds[w] = Convert.ToHexStringLower(CryptoEngine.GenerateConditionedSeed(16, "USB-STRIPE-BLKID-128B"));
                        });

                        // Step 2: Assign round-robin member drives & record pending tx journal before writing blocks
                        for (int w = 0; w < waveCount; w++)
                        {
                            int chosenMember = -1;
                            for (int off = 0; off < nDrives; off++)
                            {
                                int cand = (rrCursor + off) % nDrives;
                                if (freePerDrive[cand] >= waveComp[w].Length + 4096)
                                {
                                    chosenMember = cand;
                                    rrCursor = (cand + 1) % nDrives;
                                    break;
                                }
                            }
                            if (chosenMember < 0)
                                throw new IOException("Insufficient partition budget or free space across USB RAID-0 array.");

                            waveMembers[w] = chosenMember;
                            newlyWrittenBlocks.Add((chosenMember, waveBlkIds[w]));
                            freePerDrive[chosenMember] -= (waveComp[w].Length + 44);
                        }
                        WritePendingTxJournal(roots, dek, newlyWrittenBlocks);

                        // Step 3: Encrypt all stripes in parallel across CPU cores & write simultaneously across all N USB/NVMe drives!
                        int baseS = stripeIdxBase;
                        try
                        {
                            Parallel.For(0, waveCount, w =>
                            {
                                int sIdx = baseS + w;
                                int mIdx = waveMembers[w];
                                string bId = waveBlkIds[w];
                                byte[] nonce = CryptoEngine.GenerateConditionedSeed(12, "USB-STRIPE-NONCE-96B");
                                byte[] aad = Encoding.ASCII.GetBytes($"PQC7Z-STRIPE-V2|{arrayUuid}|{fileId}|{sIdx}|{mIdx}|{bId}");
                                byte[] ctBlk = CryptoEngine.AeadEncryptSpan("CASCADE-AES256GCM-CHACHA20", dek, nonce, waveComp[w], aad);
                                byte[] rawBlk = new byte[12 + ctBlk.Length];
                                Buffer.BlockCopy(nonce, 0, rawBlk, 0, 12);
                                Buffer.BlockCopy(ctBlk, 0, rawBlk, 12, ctBlk.Length);
                                waveRawBlk[w] = rawBlk;

                                WriteStripeBlockFastAtomic(Path.Combine(roots[mIdx], VaultDirName, "blocks", $"{bId}.blk"), rawBlk);
                            });
                        }
                        catch (AggregateException aex)
                        {
                            throw aex.Flatten().InnerExceptions[0];
                        }

                        for (int w = 0; w < waveCount; w++)
                        {
                            stripesMeta.Add(new JsonObject
                            {
                                ["s"] = stripeIdxBase + w,
                                ["m"] = waveMembers[w],
                                ["b"] = waveBlkIds[w],
                                ["plen"] = wavePlainLens[w],
                            });
                            wavePlain[w] = null!;
                            waveComp[w] = null!;
                            waveRawBlk[w] = null!;
                        }
                        stripeIdxBase += waveCount;
                    }
                }

                byte[] b3Out = new byte[32];
                hb3.DoFinal(b3Out, 0);
                existingByRel[relpath] = new JsonObject
                {
                    ["relpath"] = relpath,
                    ["file_id"] = fileId,
                    ["size"] = totalPlain,
                    ["mtime_utc"] = srcFi.LastWriteTimeUtc.ToString("O"),
                    ["sha384"] = Convert.ToHexStringLower(h384.GetHashAndReset()),
                    ["blake3"] = Convert.ToHexStringLower(b3Out),
                    ["stripes"] = stripesMeta,
                };
            }

            WritePendingTxJournal(roots, dek, newlyWrittenBlocks);
            var merged = new JsonArray(existingByRel.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Value.DeepClone()).ToArray());
            idxDoc["files"] = merged;
            WriteEncryptedIndexAcrossMembers(roots, dek, idxDoc);
            ClearPendingTxJournals(roots);

            // Now that all N drives have committed the new index.vault, safely garbage-collect superseded stripes!
            foreach (var oldEntry in supersededEntries)
                DeleteOldFileStripes(roots, oldEntry);

            return merged.Count;
        }
        catch
        {
            // Drive unplugged or I/O error mid-upload: persist pending block list on surviving drives and delete reachable orphans,
            // leaving index.vault and any overwritten file's previous stripes 100% intact!
            if (newlyWrittenBlocks.Count > 0)
            {
                WritePendingTxJournal(roots, dek, newlyWrittenBlocks);
                foreach (var (mIdx, blkId) in newlyWrittenBlocks)
                {
                    try
                    {
                        string orphan = Path.Combine(roots[mIdx], VaultDirName, "blocks", $"{blkId}.blk");
                        if (File.Exists(orphan)) File.Delete(orphan);
                    }
                    catch { /* unplugged drive will self-clean via tx_pending.vault on next unlock */ }
                }
            }
            throw;
        }
    }

    public static IReadOnlyList<string> VaultExtractFiles(
        string vaultRoot,
        byte[] dek,
        string outputDir,
        string selectedRelpath = "",
        IReadOnlyList<string>? extraSearchRoots = null)
    {
        var (arrayUuid, roots) = ResolveOrderedMemberRoots(vaultRoot, extraSearchRoots);
        var idxDoc = ReadAndHealEncryptedIndexAcrossMembers(roots, arrayUuid, dek);
        string codec = idxDoc["codec"]?.GetValue<string>() ?? "ZSTD";

        string destRoot = Path.GetFullPath(outputDir);
        Directory.CreateDirectory(destRoot);
        var extracted = new List<string>();

        foreach (var node in idxDoc["files"]?.AsArray() ?? [])
        {
            var e = node!.AsObject();
            string rel = e["relpath"]!.GetValue<string>();
            if (!string.IsNullOrEmpty(selectedRelpath) && rel != selectedRelpath) continue;

            string outP = CodecsAndVolumes.SanitizeAndResolveExtractPath(destRoot, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(outP)!);
            string fileId = e["file_id"]!.GetValue<string>();
            string tmpPath = Path.Combine(Path.GetDirectoryName(outP)!, $".raid0_{Guid.NewGuid():N}.part");

            using var h384 = IncrementalHash.CreateHash(HashAlgorithmName.SHA384);
            var hb3 = new Blake3Digest(256);
            long writtenLen = 0;

            try
            {
                using (var outFs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024, FileOptions.SequentialScan))
                {
                    var stripeNodes = (e["stripes"]?.AsArray() ?? []).Select(n => n!.AsObject()).ToList();
                    for (int sCheck = 0; sCheck < stripeNodes.Count; sCheck++)
                    {
                        if (stripeNodes[sCheck]["s"]!.GetValue<int>() != sCheck)
                            throw new InvalidDataException("RAID-0 stripe sequence tamper detected.");
                        int mChk = stripeNodes[sCheck]["m"]!.GetValue<int>();
                        if (mChk < 0 || mChk >= roots.Count)
                            throw new InvalidDataException("Invalid RAID-0 member index.");
                    }

                    const int ExtractWave = 32;
                    byte[][] plainWave = new byte[ExtractWave][];

                    for (int baseIdx = 0; baseIdx < stripeNodes.Count; baseIdx += ExtractWave)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        int waveCount = Math.Min(ExtractWave, stripeNodes.Count - baseIdx);

                        try
                        {
                            // Read + AEAD-decrypt + ZSTD-decompress up to 32 stripes in parallel across all N USB/NVMe drives & CPU cores!
                            Parallel.For(0, waveCount, w =>
                            {
                                int sOrd = baseIdx + w;
                                var st = stripeNodes[sOrd];
                                int mIdx = st["m"]!.GetValue<int>();
                                string blkId = st["b"]!.GetValue<string>();
                                string blkPath = Path.Combine(roots[mIdx], VaultDirName, "blocks", $"{blkId}.blk");
                                if (!File.Exists(blkPath))
                                    throw new FileNotFoundException($"Missing RAID-0 stripe block on Member {mIdx}.");
                                byte[] rawBlk = File.ReadAllBytes(blkPath);
                                if (rawBlk.Length < 28)
                                    throw new InvalidDataException("Truncated RAID-0 stripe block.");
                                byte[] aad = Encoding.ASCII.GetBytes($"PQC7Z-STRIPE-V2|{arrayUuid}|{fileId}|{sOrd}|{mIdx}|{blkId}");
                                byte[] comp = CryptoEngine.AeadDecryptSpan("CASCADE-AES256GCM-CHACHA20", dek, rawBlk.AsSpan(0, 12).ToArray(), rawBlk.AsSpan(12), aad);
                                byte[] plainChunk = CodecsAndVolumes.DecompressBytes(codec, comp, StripePlainChunkBytes + 4096);
                                if (plainChunk.Length != st["plen"]!.GetValue<int>())
                                    throw new InvalidDataException("RAID-0 stripe plaintext length mismatch.");
                                plainWave[w] = plainChunk;
                            });
                        }
                        catch (AggregateException aex)
                        {
                            throw aex.Flatten().InnerExceptions[0];
                        }

                        for (int w = 0; w < waveCount; w++)
                        {
                            byte[] plainChunk = plainWave[w];
                            plainWave[w] = null!;
                            if (plainChunk.Length > 0)
                            {
                                Parallel.Invoke(
                                    () => outFs.Write(plainChunk),
                                    () => h384.AppendData(plainChunk),
                                    () => hb3.BlockUpdate(plainChunk, 0, plainChunk.Length));
                                writtenLen += plainChunk.Length;
                            }
                        }
                    }
                    outFs.Flush(flushToDisk: true);
                }

                byte[] b3Out = new byte[32];
                hb3.DoFinal(b3Out, 0);
                if (writtenLen != e["size"]!.GetValue<long>()
                    || Convert.ToHexStringLower(h384.GetHashAndReset()) != e["sha384"]!.GetValue<string>()
                    || Convert.ToHexStringLower(b3Out) != e["blake3"]!.GetValue<string>())
                {
                    throw new InvalidDataException($"Whole-file SHA-384/BLAKE3 verification failed for {rel}");
                }
                File.Move(tmpPath, outP, overwrite: true);
                extracted.Add(outP);
            }
            catch
            {
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { /* ignore */ }
                throw;
            }
        }
        return extracted;
    }

    private static void WriteStripeBlockFastAtomic(string targetPath, ReadOnlySpan<byte> data)
    {
        string full = Path.GetFullPath(targetPath);
        string dir = Path.GetDirectoryName(full) ?? throw new ArgumentException("Invalid stripe path.");
        Directory.CreateDirectory(dir);
        string tmp = Path.Combine(dir, $".pqc7z_{Guid.NewGuid():N}.tmp");
        try
        {
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 262144, FileOptions.SequentialScan))
            {
                fs.Write(data);
                fs.Flush();
            }
            File.Move(tmp, full, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    private static void DeleteOldFileStripes(IReadOnlyList<string> roots, JsonObject fileEntry)
    {
        foreach (var stNode in fileEntry["stripes"]?.AsArray() ?? [])
        {
            var st = stNode!.AsObject();
            int mIdx = st["m"]!.GetValue<int>();
            string blkId = st["b"]!.GetValue<string>();
            if (mIdx >= 0 && mIdx < roots.Count && blkId.Length == 32 && blkId.All(Uri.IsHexDigit))
            {
                string p = Path.Combine(roots[mIdx], VaultDirName, "blocks", $"{blkId}.blk");
                if (File.Exists(p)) File.Delete(p);
            }
        }
    }
}
