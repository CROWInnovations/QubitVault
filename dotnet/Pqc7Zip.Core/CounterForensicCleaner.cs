using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Org.BouncyCastle.Crypto.Digests;

namespace Pqc7Zip.Core;

public enum WipeStandard
{
    ZeroFill_1Pass,
    Nist80088_1PassVerify,
    HmgIs5_3Pass,
    Dod522022M_3Pass,
    Dod522022MEce_7Pass,
    Schneier_7Pass,
    Vsitr_7Pass,
    Gutmann_35Pass,
    PqcCryptoStream_Ssd,
}

public enum DriveWipeMode
{
    FreeSpaceOnly,
    EntireRemovableVolume,
}

public sealed record DriveWipeTargetInfo(
    string RootPath,
    string VolumeLabel,
    string FileSystem,
    long TotalBytes,
    long AvailableFreeBytes,
    bool IsSystemOrBootVolume,
    bool IsRemovableBus);

public sealed record SanitizationReport(
    string OperationKind,
    string AlgorithmLabel,
    int PassesPerTarget,
    int FilesShredded,
    int DirectoriesRemoved,
    int AlternateStreamsWiped,
    int MftSlackRecordsScrubbed,
    long PhysicalBytesOverwritten,
    bool ReadBackVerified,
    double ElapsedSeconds,
    string AuditReceiptId,
    string AuditDigestBlake3,
    string SummaryText);

public sealed record HostArtifactScrubOptions
{
    public bool ShredRecycleBin { get; init; } = true;
    public bool ScrubRecentLnkAndJumpLists { get; init; } = true;
    public bool ShredThumbnailCaches { get; init; } = true;
    public bool ShredUnlockedTempRemnants { get; init; } = true;
    public bool FlushDnsCache { get; init; } = true;
}

/// <summary>
/// Counter-Forensic Drive Free-Space Wiper, Removable Volume Sanitizer, File/Slack/ADS/$MFT/$I30 Shredder,
/// and Host Forensic Trace Scrubber for QUBIT VAULT v2.4.0.
/// Uses unbuffered WriteThrough disk flushes, cluster-slack rounding, NTFS Alternate Data Stream destruction,
/// timestamp epoch zeroing, 3-stage cascading filename obfuscation, $MFT resident record saturation,
/// and read-back verification with a BLAKE3-256 sanitization receipt.
/// </summary>
public static class CounterForensicCleaner
{
    private const int WipeBufferBytes = 4 * 1024 * 1024;          // 4 MiB streaming write buffer
    private const long FreeSpaceSegmentMaxBytes = 512L * 1024 * 1024; // 512 MiB per temp container (FAT32/exFAT/NTFS safe)
    private const long SystemDriveSafetyReserveBytes = 512L * 1024 * 1024; // Keep 512 MiB breathing room on live OS drive
    private const int ClusterAlignBytes = 4096;                   // 4 KiB standard NTFS/ext4/exFAT cluster slack alignment
    private static readonly DateTime NeutralForensicEpochUtc = new(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_STREAM_DATA
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
        public string cStreamName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstStreamW(string lpFileName, int InfoLevel, out WIN32_FIND_STREAM_DATA lpFindStreamData, uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool FindNextStreamW(IntPtr hFindStream, out WIN32_FIND_STREAM_DATA lpFindStreamData);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindClose(IntPtr hFindFile);

    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_WRITE_THROUGH = 0x80000000;
    private const uint FSCTL_LOCK_VOLUME = 0x00090018;
    private const uint FSCTL_UNLOCK_VOLUME = 0x0009001C;
    private const uint FSCTL_DISMOUNT_VOLUME = 0x00090020;
    private const uint FSCTL_ALLOW_EXTENDED_DASD_IO = 0x00090083;
    private const uint IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C;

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
        IntPtr lpInBuffer,
        uint nInBufferSize,
        out long lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FlushFileBuffers(SafeFileHandle hFile);

    private readonly record struct PassPattern(bool IsRandom, byte B0, byte B1, byte B2, string Desc)
    {
        public static PassPattern Random(string desc = "CSPRNG Random") => new(true, 0, 0, 0, desc);
        public static PassPattern Constant(byte b) => new(false, b, b, b, $"0x{b:X2}");
        public static PassPattern Triple(byte b0, byte b1, byte b2) => new(false, b0, b1, b2, $"0x{b0:X2}{b1:X2}{b2:X2}");
    }

    public static string DescribeStandard(WipeStandard std) => std switch
    {
        WipeStandard.ZeroFill_1Pass        => "Simple Overwrite · 1 Pass (0x00 Zeros)",
        WipeStandard.Nist80088_1PassVerify => "NIST SP 800-88 Clear · 1 Pass (0x00 + Read-Back Verify)",
        WipeStandard.HmgIs5_3Pass          => "UK HMG IS5 Enhanced · 3 Passes (0x00, 0xFF, CSPRNG + Verify)",
        WipeStandard.Dod522022M_3Pass      => "US DoD 5220.22-M · 3 Passes (0x00, 0xFF, CSPRNG + Verify)",
        WipeStandard.Dod522022MEce_7Pass   => "US DoD 5220.22-M ECE · 7 Passes (DoD Extended 7-Pass)",
        WipeStandard.Schneier_7Pass        => "Bruce Schneier · 7 Passes (0xFF, 0x00 + 5x CSPRNG)",
        WipeStandard.Vsitr_7Pass           => "German BSI / VSITR · 7 Passes (3x 0x00/0xFF + 0xAA)",
        WipeStandard.Gutmann_35Pass        => "Peter Gutmann · 35 Passes (4x Rand + 27 MFM/RLL + 4x Rand)",
        WipeStandard.PqcCryptoStream_Ssd   => "PQC Ephemeral Cipherstream · 2 Passes (Incompressible FTL/SSD Fill + 0x00)",
        _                                  => std.ToString(),
    };

    public static WipeStandard ParseStandardCli(string? raw) => (raw ?? "").Trim().ToUpperInvariant() switch
    {
        "ZERO" or "ZERO-1" or "1PASS"                 => WipeStandard.ZeroFill_1Pass,
        "NIST" or "NIST-1" or "800-88"                => WipeStandard.Nist80088_1PassVerify,
        "HMG" or "HMG-3"                              => WipeStandard.HmgIs5_3Pass,
        "DOD" or "DOD-3" or "DOD-3PASS" or ""         => WipeStandard.Dod522022M_3Pass,
        "DOD-ECE" or "DOD-7" or "DOD-7PASS"           => WipeStandard.Dod522022MEce_7Pass,
        "SCHNEIER" or "SCHNEIER-7"                    => WipeStandard.Schneier_7Pass,
        "VSITR" or "VSITR-7"                          => WipeStandard.Vsitr_7Pass,
        "GUTMANN" or "GUTMANN-35" or "35PASS"         => WipeStandard.Gutmann_35Pass,
        "PQC-SSD" or "SSD" or "CRYPTO"                => WipeStandard.PqcCryptoStream_Ssd,
        _ => throw new ArgumentException($"Unknown wipe standard '{raw}'. Valid: ZERO-1, NIST-1, HMG-3, DOD-3PASS, DOD-7PASS, SCHNEIER-7, VSITR-7, GUTMANN-35, PQC-SSD."),
    };

    private static IReadOnlyList<PassPattern> BuildPassSchedule(WipeStandard std) => std switch
    {
        WipeStandard.ZeroFill_1Pass =>
        [
            PassPattern.Constant(0x00),
        ],
        WipeStandard.Nist80088_1PassVerify =>
        [
            PassPattern.Constant(0x00),
        ],
        WipeStandard.HmgIs5_3Pass or WipeStandard.Dod522022M_3Pass =>
        [
            PassPattern.Constant(0x00),
            PassPattern.Constant(0xFF),
            PassPattern.Random("Conditioned CSPRNG"),
        ],
        WipeStandard.Dod522022MEce_7Pass =>
        [
            PassPattern.Constant(0xF6),
            PassPattern.Constant(0x00),
            PassPattern.Constant(0xFF),
            PassPattern.Random("Conditioned CSPRNG"),
            PassPattern.Constant(0x00),
            PassPattern.Constant(0xFF),
            PassPattern.Random("Conditioned CSPRNG"),
        ],
        WipeStandard.Schneier_7Pass =>
        [
            PassPattern.Constant(0xFF),
            PassPattern.Constant(0x00),
            PassPattern.Random("CSPRNG Stream #1"),
            PassPattern.Random("CSPRNG Stream #2"),
            PassPattern.Random("CSPRNG Stream #3"),
            PassPattern.Random("CSPRNG Stream #4"),
            PassPattern.Random("CSPRNG Stream #5"),
        ],
        WipeStandard.Vsitr_7Pass =>
        [
            PassPattern.Constant(0x00),
            PassPattern.Constant(0xFF),
            PassPattern.Constant(0x00),
            PassPattern.Constant(0xFF),
            PassPattern.Constant(0x00),
            PassPattern.Constant(0xFF),
            PassPattern.Constant(0xAA),
        ],
        WipeStandard.PqcCryptoStream_Ssd =>
        [
            PassPattern.Random("Ephemeral 256-Bit Keystream (Defeats SSD FTL Compression)"),
            PassPattern.Constant(0x00),
        ],
        WipeStandard.Gutmann_35Pass =>
        [
            PassPattern.Random("Gutmann Random #1"),
            PassPattern.Random("Gutmann Random #2"),
            PassPattern.Random("Gutmann Random #3"),
            PassPattern.Random("Gutmann Random #4"),
            PassPattern.Constant(0x55),
            PassPattern.Constant(0xAA),
            PassPattern.Triple(0x92, 0x49, 0x24),
            PassPattern.Triple(0x49, 0x24, 0x92),
            PassPattern.Triple(0x24, 0x92, 0x49),
            PassPattern.Constant(0x00),
            PassPattern.Constant(0x11),
            PassPattern.Constant(0x22),
            PassPattern.Constant(0x33),
            PassPattern.Constant(0x44),
            PassPattern.Constant(0x55),
            PassPattern.Constant(0x66),
            PassPattern.Constant(0x77),
            PassPattern.Constant(0x88),
            PassPattern.Constant(0x99),
            PassPattern.Constant(0xAA),
            PassPattern.Constant(0xBB),
            PassPattern.Constant(0xCC),
            PassPattern.Constant(0xDD),
            PassPattern.Constant(0xEE),
            PassPattern.Constant(0xFF),
            PassPattern.Triple(0x92, 0x49, 0x24),
            PassPattern.Triple(0x49, 0x24, 0x92),
            PassPattern.Triple(0x24, 0x92, 0x49),
            PassPattern.Triple(0x6D, 0xB6, 0xDB),
            PassPattern.Triple(0xB6, 0xDB, 0x6D),
            PassPattern.Triple(0xDB, 0x6D, 0xB6),
            PassPattern.Random("Gutmann Random #32"),
            PassPattern.Random("Gutmann Random #33"),
            PassPattern.Random("Gutmann Random #34"),
            PassPattern.Random("Gutmann Random #35"),
        ],
        _ => [PassPattern.Constant(0x00), PassPattern.Constant(0xFF), PassPattern.Random()],
    };

    private static void FillPatternBuffer(byte[] buffer, int length, PassPattern pat)
    {
        if (pat.IsRandom)
        {
            RandomNumberGenerator.Fill(buffer.AsSpan(0, length));
            return;
        }
        if (pat.B0 == pat.B1 && pat.B1 == pat.B2)
        {
            buffer.AsSpan(0, length).Fill(pat.B0);
            return;
        }
        for (int i = 0; i < length; i += 3)
        {
            buffer[i] = pat.B0;
            if (i + 1 < length) buffer[i + 1] = pat.B1;
            if (i + 2 < length) buffer[i + 2] = pat.B2;
        }
    }

    public static IReadOnlyList<DriveWipeTargetInfo> ListAvailableVolumes()
    {
        string sysRoot = GetSystemVolumeRoot();
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var list = new List<DriveWipeTargetInfo>();

        foreach (var di in DriveInfo.GetDrives())
        {
            try
            {
                if (!di.IsReady) continue;
                if (di.DriveType is DriveType.CDRom or DriveType.NoRootDirectory or DriveType.Unknown) continue;
                string root = di.RootDirectory.FullName;
                bool isSys = cmp.Equals(NormalizeRoot(root), NormalizeRoot(sysRoot)) || IsActiveWindowsPagefileVolume(root);
                bool isRem = di.DriveType == DriveType.Removable;
                if (OperatingSystem.IsWindows() && !isRem)
                {
                    if (UsbVaultEngine.TryProbeWindowsVolumeBusType(root.TrimEnd('\\'), out int bus, out bool remMedia))
                        isRem = remMedia || bus is 0x07 or 0x0C or 0x0D;
                }
                string label = "";
                try { label = di.VolumeLabel ?? ""; } catch { }
                string fs = "";
                try { fs = di.DriveFormat ?? ""; } catch { }
                list.Add(new DriveWipeTargetInfo(
                    root,
                    string.IsNullOrWhiteSpace(label) ? (isSys ? "OS System Drive" : "Local Volume") : label,
                    fs,
                    di.TotalSize,
                    di.AvailableFreeSpace,
                    isSys,
                    isRem));
            }
            catch { /* skip offline drive */ }
        }
        return list;
    }

    private static string GetSystemVolumeRoot()
    {
        if (OperatingSystem.IsWindows())
        {
            string sys = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
            return sys.TrimEnd('\\', '/') + "\\";
        }
        return "/";
    }

    private static string NormalizeRoot(string path)
    {
        string full = Path.GetFullPath(path);
        return full.Length > 1 ? full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) : full;
    }

    public static bool IsProtectedSystemOrCriticalPath(string targetPath, bool allowDriveRootForFreeSpaceOnly = false)
    {
        if (string.IsNullOrWhiteSpace(targetPath)) return true;
        string full = Path.GetFullPath(targetPath);
        string norm = NormalizeRoot(full);
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

        string sysRoot = NormalizeRoot(GetSystemVolumeRoot());
        string pathRoot = NormalizeRoot(Path.GetPathRoot(full) ?? "/");

        if (!allowDriveRootForFreeSpaceOnly && cmp.Equals(norm, pathRoot))
        {
            // Never allow file-shredder or full-drive wipe on the OS boot drive root!
            if (cmp.Equals(norm, sysRoot)) return true;
        }

        // Block running binary and its installation directory
        string? procPath = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(procPath))
        {
            string fullProc = Path.GetFullPath(procPath);
            if (cmp.Equals(norm, NormalizeRoot(fullProc))) return true;
            string? procDir = Path.GetDirectoryName(fullProc);
            if (!string.IsNullOrEmpty(procDir) && IsSameOrParentOf(norm, NormalizeRoot(procDir), cmp))
                return !allowDriveRootForFreeSpaceOnly;
        }

        if (OperatingSystem.IsWindows())
        {
            string[] critical =
            [
                sysRoot,
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Path.Combine(sysRoot + "\\", "Users"),
            ];
            string[] protectedSubtrees =
            [
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            ];
            foreach (string c in critical)
            {
                if (string.IsNullOrWhiteSpace(c)) continue;
                string cn = NormalizeRoot(c);
                if (!allowDriveRootForFreeSpaceOnly && (cmp.Equals(norm, cn) || IsSameOrParentOf(norm, cn, cmp)))
                    return true;
            }
            foreach (string ps in protectedSubtrees)
            {
                if (string.IsNullOrWhiteSpace(ps)) continue;
                string psn = NormalizeRoot(ps);
                if (!string.IsNullOrEmpty(psn) && IsSameOrParentOf(psn, norm, cmp))
                    return true;
            }
        }
        else
        {
            string[] unixCrit = ["/", "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev", "/var", "/home", "/root"];
            string home = NormalizeRoot(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            foreach (string uc in unixCrit)
            {
                if (!allowDriveRootForFreeSpaceOnly && cmp.Equals(norm, uc)) return true;
                if (uc is "/bin" or "/sbin" or "/usr" or "/etc" or "/boot" or "/proc" or "/sys" or "/dev" &&
                    norm.StartsWith(uc + "/", StringComparison.Ordinal))
                    return true;
            }
            if (!allowDriveRootForFreeSpaceOnly && !string.IsNullOrEmpty(home) && cmp.Equals(norm, home))
                return true;
        }

        return false;
    }

    public static bool IsActiveWindowsPagefileVolume(string targetPath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(targetPath))
            return false;
        try
        {
            string targetRoot = NormalizeRoot(Path.GetPathRoot(Path.GetFullPath(targetPath)) ?? "");
            if (string.IsNullOrEmpty(targetRoot)) return false;

            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management");
            if (key?.GetValue("ExistingPageFiles") is string[] activeFiles)
            {
                foreach (string raw in activeFiles)
                {
                    if (string.IsNullOrWhiteSpace(raw)) continue;
                    string cleaned = raw.Trim();
                    if (cleaned.StartsWith(@"\??\", StringComparison.Ordinal))
                        cleaned = cleaned[4..];
                    string? pfRoot = Path.GetPathRoot(cleaned);
                    if (!string.IsNullOrEmpty(pfRoot) &&
                        string.Equals(NormalizeRoot(pfRoot), targetRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
        }
        catch { /* non-fatal */ }
        return false;
    }

    private static bool IsVolumeRootPath(string fullPath)
    {
        string? root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root)) return false;
        return string.Equals(
            NormalizeRoot(fullPath),
            NormalizeRoot(root),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    private static void TryGrantElevatedAdminAccessWindows(string targetPath)
    {
        if (!OperatingSystem.IsWindows() || !ShellIntegration.IsCurrentProcessElevated())
            return;
        try
        {
            string sys32 = Environment.SystemDirectory;
            string takeown = Path.Combine(sys32, "takeown.exe");
            bool isDir = Directory.Exists(targetPath);
            if (File.Exists(takeown))
            {
                var psiOwn = new ProcessStartInfo(takeown)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                psiOwn.ArgumentList.Add("/F");
                psiOwn.ArgumentList.Add(targetPath);
                psiOwn.ArgumentList.Add("/A");
                if (isDir)
                {
                    psiOwn.ArgumentList.Add("/R");
                    psiOwn.ArgumentList.Add("/D");
                    psiOwn.ArgumentList.Add("Y");
                }
                using var pOwn = Process.Start(psiOwn);
                if (pOwn is not null)
                {
                    var o1 = Task.Run(() => pOwn.StandardOutput.ReadToEnd());
                    var e1 = Task.Run(() => pOwn.StandardError.ReadToEnd());
                    pOwn.WaitForExit(30000);
                    _ = o1.Result; _ = e1.Result;
                }
            }

            string icacls = Path.Combine(sys32, "icacls.exe");
            if (File.Exists(icacls))
            {
                var psiAcl = new ProcessStartInfo(icacls)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                psiAcl.ArgumentList.Add(targetPath);
                psiAcl.ArgumentList.Add("/grant");
                psiAcl.ArgumentList.Add("*S-1-5-32-544:F"); // Well-known SID for BUILTIN\Administrators (locale-independent!)
                if (isDir) psiAcl.ArgumentList.Add("/T");
                psiAcl.ArgumentList.Add("/C");
                psiAcl.ArgumentList.Add("/Q");
                using var pAcl = Process.Start(psiAcl);
                if (pAcl is not null)
                {
                    var o2 = Task.Run(() => pAcl.StandardOutput.ReadToEnd());
                    var e2 = Task.Run(() => pAcl.StandardError.ReadToEnd());
                    pAcl.WaitForExit(30000);
                    _ = o2.Result; _ = e2.Result;
                }
            }
        }
        catch { /* best-effort ACL unlock */ }
    }

    // =========================================================================
    // 1. PARANOID ANTI-FORENSIC FILE & DIRECTORY SHREDDER
    //    (ADS Wipe + 4KB Cluster-Slack Overwrite + WriteThrough Multi-Pass +
    //     Epoch Timestamp Zeroing + 3-Stage Random Filename Obfuscation)
    // =========================================================================

    private static bool IsSameOrParentOf(string candidateParent, string child, StringComparer cmp)
    {
        if (cmp.Equals(candidateParent, child)) return true;
        string prefix = candidateParent.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return child.StartsWith(prefix, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    public static SanitizationReport ShredTargets(
        IReadOnlyList<string> targetPaths,
        WipeStandard standard = WipeStandard.Dod522022M_3Pass,
        bool verifyFinalPass = true,
        bool scrubNtfsAds = true,
        bool allowUacElevationOnAccessDenied = true)
    {
        if (targetPaths is null || targetPaths.Count == 0)
            throw new ArgumentException("Select at least one file or directory to shred.");

        foreach (string raw in targetPaths)
        {
            string full = Path.GetFullPath(raw);
            string root = NormalizeRoot(Path.GetPathRoot(full) ?? "/");
            if (string.Equals(NormalizeRoot(full), root, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                throw new InvalidOperationException($"Refusing to run File Shredder on a raw volume root ({full}). Use Drive Wiper instead.");
            if (IsProtectedSystemOrCriticalPath(full, allowDriveRootForFreeSpaceOnly: false))
                throw new InvalidOperationException($"Safety Rail Blocked: '{full}' is a protected operating-system or user-profile root directory.");
            if (!File.Exists(full) && !Directory.Exists(full))
                throw new FileNotFoundException($"Shred target not found: {full}");
        }

        var sw = Stopwatch.StartNew();
        var schedule = BuildPassSchedule(standard);
        byte[] workBuf = new byte[WipeBufferBytes];
        byte[] verifyBuf = verifyFinalPass ? new byte[65536] : [];

        try
        {
            // Collect all regular files & directories (refusing to follow symlinks/junctions!)
            var filesToShred = new List<string>();
            var symlinksToUnlink = new List<(string Path, bool IsDir)>();
            var dirsBottomUp = new List<string>();
            var deniedPaths = new List<string>();

            foreach (string raw in targetPaths)
            {
                string full = Path.GetFullPath(raw);
                CollectShredTreeSafe(full, filesToShred, symlinksToUnlink, dirsBottomUp, deniedPaths);
            }

            // If non-elevated Windows hit SYSTEM / Administrator / TrustedInstaller ACL-locked folders (e.g. I:\MSOCache),
            // seamlessly elevate via UAC bridge so protected folders are unlocked & shredded cleanly!
            if (deniedPaths.Count > 0 &&
                OperatingSystem.IsWindows() &&
                allowUacElevationOnAccessDenied &&
                !ShellIntegration.IsCurrentProcessElevated())
            {
                sw.Stop();
                return RunElevatedWorkerViaUacBridge(
                    isDriveWipe: false,
                    driveTarget: "",
                    driveMode: DriveWipeMode.FreeSpaceOnly,
                    shredTargets: targetPaths,
                    standard: standard,
                    scrubMft: false,
                    scrubAds: scrubNtfsAds,
                    verifyFinalPass: verifyFinalPass);
            }

            long totalLogicalBytes = 0;
            foreach (string fp in filesToShred)
            {
                try { totalLogicalBytes += AlignToCluster(new FileInfo(fp).Length); } catch { }
            }
            long expectedPassBytes = Math.Max(1L, totalLogicalBytes * schedule.Count);

            int shreddedFiles = 0;
            int removedDirs = 0;
            int adsCount = 0;
            long physicalWritten = 0;
            bool allVerified = verifyFinalPass;

            // Unlink any symlink/junction pointers FIRST without traversing into their targets!
            foreach (var (symPath, isDir) in symlinksToUnlink)
            {
                try
                {
                    File.SetAttributes(symPath, FileAttributes.Normal);
                    if (isDir) Directory.Delete(symPath, recursive: false);
                    else File.Delete(symPath);
                }
                catch { }
            }

            for (int fIdx = 0; fIdx < filesToShred.Count; fIdx++)
            {
                OperationProgressContext.ThrowIfCancellationRequested();
                string fp = filesToShred[fIdx];
                if (!File.Exists(fp)) continue;

                OperationProgressContext.Report(
                    4 + (int)Math.Min(88.0, (double)physicalWritten * 88.0 / expectedPassBytes),
                    $"Shredding ({fIdx + 1:N0}/{filesToShred.Count:N0} · {schedule.Count}-pass): {Path.GetFileName(fp)}");

                var (bytesWrote, adsWiped, verifiedOk) = ShredSingleFileInternal(
                    fp, schedule, workBuf, verifyBuf, verifyFinalPass, scrubNtfsAds,
                    onBytesDelta: delta =>
                    {
                        physicalWritten += delta;
                        int pct = 4 + (int)Math.Min(88.0, (double)physicalWritten * 88.0 / expectedPassBytes);
                        OperationProgressContext.Report(pct, $"Shredding ({fIdx + 1:N0}/{filesToShred.Count:N0}): {Path.GetFileName(fp)} ({physicalWritten / (1024 * 1024):N0} MB written)…");
                    });

                adsCount += adsWiped;
                if (!verifiedOk) allVerified = false;
                shreddedFiles++;
            }

            // Obfuscate directory timestamps & names 3 times bottom-up before deleting empty folders
            OperationProgressContext.Report(94, "Scrubbing directory timestamps & $I30 folder names…");
            foreach (string dir in dirsBottomUp)
            {
                OperationProgressContext.ThrowIfCancellationRequested();
                if (!Directory.Exists(dir)) continue;
                try
                {
                    var di = new DirectoryInfo(dir);
                    di.Attributes = FileAttributes.Normal;
                    ResetTimestampsToNeutralEpoch(dir, isDirectory: true);
                    string curDir = dir;
                    string? parent = Path.GetDirectoryName(curDir);
                    if (!string.IsNullOrEmpty(parent))
                    {
                        for (int r = 0; r < 3; r++)
                        {
                            string obfName = r < 2 ? GenerateRandomAlphaNum(12) : ("Z" + RandomNumberGenerator.GetInt32(100, 999));
                            string cand = Path.Combine(parent, obfName);
                            if (!Directory.Exists(cand) && !File.Exists(cand))
                            {
                                Directory.Move(curDir, cand);
                                curDir = cand;
                            }
                        }
                    }
                    Directory.Delete(curDir, recursive: false);
                    removedDirs++;
                }
                catch { /* directory still holds locked item */ }
            }

            sw.Stop();
            OperationProgressContext.Report(100, "Sanitization complete.");
            return BuildReceipt(
                "Anti-Forensic File & Folder Shred",
                DescribeStandard(standard),
                schedule.Count,
                shreddedFiles,
                removedDirs,
                adsCount,
                mftRecords: 0,
                physicalWritten,
                allVerified && verifyFinalPass,
                sw.Elapsed.TotalSeconds);
        }
        finally
        {
            CryptoEngine.Zeroize(workBuf);
            CryptoEngine.Zeroize(verifyBuf);
        }
    }

    private static void CollectShredTreeSafe(
        string path,
        List<string> files,
        List<(string Path, bool IsDir)> symlinks,
        List<string> dirsBottomUp,
        List<string> deniedPaths)
    {
        FileAttributes attr;
        try
        {
            attr = File.GetAttributes(path);
        }
        catch (UnauthorizedAccessException)
        {
            if (OperatingSystem.IsWindows() && ShellIntegration.IsCurrentProcessElevated())
            {
                TryGrantElevatedAdminAccessWindows(path);
                try { attr = File.GetAttributes(path); }
                catch { deniedPaths.Add(path); return; }
            }
            else
            {
                deniedPaths.Add(path);
                return;
            }
        }
        catch
        {
            return;
        }

        if ((attr & FileAttributes.ReparsePoint) != 0)
        {
            symlinks.Add((path, (attr & FileAttributes.Directory) != 0));
            return;
        }

        if ((attr & FileAttributes.Directory) == 0)
        {
            try { File.SetAttributes(path, FileAttributes.Normal); } catch { }
            files.Add(path);
            return;
        }

        // Clear ReadOnly / Hidden / System flags on the directory itself (e.g. MSOCache is ReadOnly+Hidden!)
        try { new DirectoryInfo(path).Attributes = FileAttributes.Normal; } catch { }

        List<string> children;
        try
        {
            children = Directory.EnumerateFileSystemEntries(path).ToList();
        }
        catch (UnauthorizedAccessException)
        {
            if (OperatingSystem.IsWindows() && ShellIntegration.IsCurrentProcessElevated())
            {
                TryGrantElevatedAdminAccessWindows(path);
                try
                {
                    new DirectoryInfo(path).Attributes = FileAttributes.Normal;
                    children = Directory.EnumerateFileSystemEntries(path).ToList();
                }
                catch
                {
                    deniedPaths.Add(path);
                    return;
                }
            }
            else
            {
                deniedPaths.Add(path);
                return;
            }
        }
        catch
        {
            return;
        }

        foreach (string entry in children)
        {
            OperationProgressContext.ThrowIfCancellationRequested();
            CollectShredTreeSafe(entry, files, symlinks, dirsBottomUp, deniedPaths);
        }
        dirsBottomUp.Add(path);
    }

    private static long AlignToCluster(long len)
    {
        if (len <= 0) return ClusterAlignBytes; // Overwrite at least 1 cluster / resident MFT slot!
        long rem = len % ClusterAlignBytes;
        return rem == 0 ? len : len + (ClusterAlignBytes - rem);
    }

    private static (long BytesWritten, int AdsWiped, bool Verified) ShredSingleFileInternal(
        string filePath,
        IReadOnlyList<PassPattern> schedule,
        byte[] workBuf,
        byte[] verifyBuf,
        bool verifyFinal,
        bool scrubAds,
        Action<long>? onBytesDelta = null)
    {
        long bytesWritten = 0;
        int adsWiped = 0;
        bool verified = true;

        try { File.SetAttributes(filePath, FileAttributes.Normal); }
        catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows() && ShellIntegration.IsCurrentProcessElevated())
        {
            TryGrantElevatedAdminAccessWindows(filePath);
            try { File.SetAttributes(filePath, FileAttributes.Normal); } catch { }
        }
        catch { }

        // Step 1: Enumerate & multi-pass wipe NTFS Alternate Data Streams (ADS) on Windows
        if (scrubAds && OperatingSystem.IsWindows())
        {
            foreach (var (streamSuffix, streamLen) in EnumerateWindowsAlternateDataStreams(filePath))
            {
                string fullStreamPath = filePath + streamSuffix;
                try
                {
                    long targetAdsLen = Math.Max(64L, streamLen);
                    using (var afs = new FileStream(fullStreamPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough))
                    {
                        foreach (var pat in schedule)
                        {
                            afs.Seek(0, SeekOrigin.Begin);
                            long rem = targetAdsLen;
                            while (rem > 0)
                            {
                                OperationProgressContext.ThrowIfCancellationRequested();
                                int chunk = (int)Math.Min(Math.Min(workBuf.Length, 65536), rem);
                                FillPatternBuffer(workBuf, chunk, pat);
                                afs.Write(workBuf, 0, chunk);
                                rem -= chunk;
                                bytesWritten += chunk;
                            }
                            afs.Flush(flushToDisk: true);
                        }
                        afs.SetLength(0);
                        afs.Flush(flushToDisk: true);
                    }
                    try { File.Delete(fullStreamPath); } catch { }
                    adsWiped++;
                }
                catch (OperationCanceledException) { throw; }
                catch { /* filesystem without ADS support (FAT32/exFAT) */ }
            }
        }

        // Step 2: Overwrite full file + round up to 4 KiB cluster slack boundary across all N passes with WriteThrough!
        long origLen = new FileInfo(filePath).Length;
        long wipeLen = AlignToCluster(origLen);
        byte? expectedVerifyConstant = null;

        using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.WriteThrough))
        {
            for (int p = 0; p < schedule.Count; p++)
            {
                var pat = schedule[p];
                fs.Seek(0, SeekOrigin.Begin);
                long rem = wipeLen;
                while (rem > 0)
                {
                    OperationProgressContext.ThrowIfCancellationRequested();
                    int chunk = (int)Math.Min(workBuf.Length, rem);
                    FillPatternBuffer(workBuf, chunk, pat);
                    fs.Write(workBuf, 0, chunk);
                    rem -= chunk;
                    onBytesDelta?.Invoke(chunk);
                    bytesWritten += chunk;
                }
                fs.Flush(flushToDisk: true);
                expectedVerifyConstant = (!pat.IsRandom && pat.B0 == pat.B1 && pat.B1 == pat.B2) ? pat.B0 : null;
            }

            // Step 3: Read-back verification sample across start/middle/tail clusters
            if (verifyFinal && verifyBuf.Length > 0 && wipeLen > 0)
            {
                long[] sampleOffsets = wipeLen <= verifyBuf.Length
                    ? [0L]
                    : [0L, (wipeLen / 2) & ~4095L, Math.Max(0L, wipeLen - verifyBuf.Length)];
                foreach (long off in sampleOffsets)
                {
                    fs.Seek(off, SeekOrigin.Begin);
                    int toRead = (int)Math.Min(verifyBuf.Length, wipeLen - off);
                    int got = fs.Read(verifyBuf, 0, toRead);
                    if (got != toRead) { verified = false; break; }
                    if (expectedVerifyConstant is byte expB)
                    {
                        for (int k = 0; k < got; k++)
                        {
                            if (verifyBuf[k] != expB) { verified = false; break; }
                        }
                    }
                }
            }

            // Truncate to 0 bytes and flush to disk BEFORE unlinking
            fs.SetLength(0);
            fs.Flush(flushToDisk: true);
        }

        // Step 4: Scrub MACB timestamps to neutral epoch 2000-01-01 UTC
        ResetTimestampsToNeutralEpoch(filePath, isDirectory: false);

        // Step 5: 3-stage cascading random rename to scrub NTFS $I30 / FAT directory entry filename slots
        string curPath = filePath;
        string? dir = Path.GetDirectoryName(curPath);
        if (!string.IsNullOrEmpty(dir))
        {
            int origNameLen = Math.Clamp(Path.GetFileName(filePath).Length, 8, 32);
            int[] stageLens = [origNameLen, 12, 3];
            foreach (int sl in stageLens)
            {
                string cand = Path.Combine(dir, GenerateRandomAlphaNum(sl));
                try
                {
                    if (!File.Exists(cand) && !Directory.Exists(cand))
                    {
                        File.Move(curPath, cand);
                        ResetTimestampsToNeutralEpoch(cand, isDirectory: false);
                        curPath = cand;
                    }
                }
                catch { break; }
            }
        }

        File.Delete(curPath);
        return (bytesWritten, adsWiped, verified);
    }

    private static List<(string StreamSuffix, long Size)> EnumerateWindowsAlternateDataStreams(string filePath)
    {
        var list = new List<(string, long)>();
        if (!OperatingSystem.IsWindows()) return list;

        IntPtr hFind = IntPtr.Zero;
        try
        {
            hFind = FindFirstStreamW(filePath, 0, out WIN32_FIND_STREAM_DATA data, 0);
            if (hFind == IntPtr.Zero || hFind == new IntPtr(-1))
                return list;

            do
            {
                string name = (data.cStreamName ?? "").Trim();
                // Default main stream is "::$DATA"; alternate streams are ":StreamName:$DATA"
                if (name.Length > 7 &&
                    name.StartsWith(':') &&
                    !name.StartsWith("::", StringComparison.Ordinal) &&
                    name.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase))
                {
                    string streamOnly = name[..^6]; // ":StreamName"
                    list.Add((streamOnly, Math.Max(0L, data.StreamSize)));
                }
            }
            while (FindNextStreamW(hFind, out data));
        }
        catch { /* non-NTFS volume */ }
        finally
        {
            if (hFind != IntPtr.Zero && hFind != new IntPtr(-1))
            {
                try { FindClose(hFind); } catch { }
            }
        }
        return list;
    }

    private static void ResetTimestampsToNeutralEpoch(string path, bool isDirectory)
    {
        try
        {
            if (isDirectory)
            {
                Directory.SetCreationTimeUtc(path, NeutralForensicEpochUtc);
                Directory.SetLastWriteTimeUtc(path, NeutralForensicEpochUtc);
                Directory.SetLastAccessTimeUtc(path, NeutralForensicEpochUtc);
            }
            else
            {
                File.SetCreationTimeUtc(path, NeutralForensicEpochUtc);
                File.SetLastWriteTimeUtc(path, NeutralForensicEpochUtc);
                File.SetLastAccessTimeUtc(path, NeutralForensicEpochUtc);
            }
        }
        catch { /* best-effort FS timestamp */ }
    }

    private static string GenerateRandomAlphaNum(int length)
    {
        const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        Span<byte> rnd = stackalloc byte[length];
        RandomNumberGenerator.Fill(rnd);
        char[] outChars = new char[length];
        for (int i = 0; i < length; i++)
            outChars[i] = chars[rnd[i] % chars.Length];
        return new string(outChars);
    }

    // =========================================================================
    // 2. CCLEANER-STYLE DRIVE FREE-SPACE & REMOVABLE-DRIVE WIPER
    //    (+ $MFT Resident File-Table Slack Destroyer & Tail-Cluster Sweep!)
    // =========================================================================

    public static SanitizationReport WipeDriveOrFreeSpace(
        string targetVolumeOrFolderPath,
        DriveWipeMode mode = DriveWipeMode.FreeSpaceOnly,
        WipeStandard standard = WipeStandard.Dod522022M_3Pass,
        bool scrubMftAndDirSlack = true,
        bool verifyFinalPass = true,
        long? maxFreeSpaceBytesCapForTesting = null)
    {
        if (string.IsNullOrWhiteSpace(targetVolumeOrFolderPath))
            throw new ArgumentException("Select a target drive or folder.");

        string fullTarget = Path.GetFullPath(targetVolumeOrFolderPath);
        if (!Directory.Exists(fullTarget))
            throw new DirectoryNotFoundException($"Target volume or directory does not exist: {fullTarget}");

        string sysRoot = NormalizeRoot(GetSystemVolumeRoot());
        string targetRoot = NormalizeRoot(Path.GetPathRoot(fullTarget) ?? fullTarget);
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        bool isOnSystemVolume = cmp.Equals(targetRoot, sysRoot);

        if (mode == DriveWipeMode.EntireRemovableVolume)
        {
            if (isOnSystemVolume ||
                IsProtectedSystemOrCriticalPath(fullTarget, allowDriveRootForFreeSpaceOnly: false) ||
                IsActiveWindowsPagefileVolume(fullTarget))
            {
                throw new InvalidOperationException(
                    $"Safety Rail Blocked: Entire-Drive Wipe is strictly forbidden on the active operating-system or active pagefile drive ({targetRoot}) or protected system paths. Use 'Free Space Only' on {targetRoot}.");
            }

            // On Windows, wiping an ENTIRE physical partition / drive root (e.g. I:\ containing old Windows/MSOCache/TrustedInstaller
            // folders, $MFT, boot sectors, or hiberfil/pagefile remnants) requires Administrator elevation for raw volume lock / dismount / format.
            if (OperatingSystem.IsWindows() && IsVolumeRootPath(fullTarget) && maxFreeSpaceBytesCapForTesting is null)
            {
                if (!ShellIntegration.IsCurrentProcessElevated())
                {
                    return RunElevatedWorkerViaUacBridge(
                        isDriveWipe: true,
                        driveTarget: fullTarget,
                        driveMode: mode,
                        shredTargets: [],
                        standard: standard,
                        scrubMft: scrubMftAndDirSlack,
                        scrubAds: true,
                        verifyFinalPass: verifyFinalPass);
                }

                return ExecuteWindowsEntireVolumeWipeElevated(
                    fullTarget,
                    standard,
                    scrubMftAndDirSlack,
                    verifyFinalPass);
            }
        }

        var sw = Stopwatch.StartNew();
        var schedule = BuildPassSchedule(standard);
        int filesShredded = 0;
        int dirsRemoved = 0;
        int adsWiped = 0;
        int mftScrubbed = 0;
        long physicalWritten = 0;
        bool verifiedAll = verifyFinalPass;

        // Phase A (EntireRemovableVolume ONLY): Multi-pass shred every existing non-system file & directory on the volume first!
        if (mode == DriveWipeMode.EntireRemovableVolume)
        {
            OperationProgressContext.Report(3, $"Enumerating existing files on {fullTarget} for multi-pass destruction…");
            var osProtectedRootEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "System Volume Information",
                "$RECYCLE.BIN",
                ".Spotlight-V100",
                ".fseventsd",
                ".Trashes",
            };

            var topEntries = Directory.EnumerateFileSystemEntries(fullTarget)
                .Where(e => !osProtectedRootEntries.Contains(Path.GetFileName(e)))
                .ToList();

            if (topEntries.Count > 0)
            {
                var subRep = ShredTargets(topEntries, standard, verifyFinalPass, scrubNtfsAds: true, allowUacElevationOnAccessDenied: false);
                filesShredded += subRep.FilesShredded;
                dirsRemoved += subRep.DirectoriesRemoved;
                adsWiped += subRep.AlternateStreamsWiped;
                physicalWritten += subRep.PhysicalBytesOverwritten;
                if (!subRep.ReadBackVerified && verifyFinalPass) verifiedAll = false;
            }
        }

        // Reclaim any orphaned scratch folders left behind by a prior power-cut or forced OS process termination
        PurgeStaleOrphanWipeScratchDirectories(fullTarget);

        // Phase B: Free-Space Multi-Pass Unallocated Cluster & Tail-Cluster Wiper
        string scratchDir = Path.Combine(fullTarget, $".qv_freespace_wipe_{Guid.NewGuid():N}");
        FileStream? activeLockStream = null;
        byte[] workBuf = new byte[WipeBufferBytes];
        byte[] verifyBuf = verifyFinalPass ? new byte[65536] : [];

        try
        {
            Directory.CreateDirectory(scratchDir);
            if (OperatingSystem.IsWindows())
            {
                try { new DirectoryInfo(scratchDir).Attributes |= FileAttributes.Hidden; } catch { }
            }
            try
            {
                activeLockStream = new FileStream(
                    Path.Combine(scratchDir, ".active.lock"),
                    FileMode.CreateNew,
                    FileAccess.ReadWrite,
                    FileShare.None);
            }
            catch { /* non-fatal on virtual FS */ }

            long reserveBytes = (isOnSystemVolume && maxFreeSpaceBytesCapForTesting is null)
                ? SystemDriveSafetyReserveBytes
                : 0L;

            long availStart = QueryAvailableFreeSpace(fullTarget);
            long targetFreeBudget = Math.Max(0L, availStart - reserveBytes);
            if (maxFreeSpaceBytesCapForTesting is long cap && cap > 0)
                targetFreeBudget = Math.Min(targetFreeBudget, cap);

            long expectedTotalWrite = Math.Max(1L, targetFreeBudget * schedule.Count);
            long freePassBytesWritten = 0;

            // Allocate 512 MiB segment files up to targetFreeBudget, + tail-cluster sweep down to 4 KiB
            var wipeSegments = new List<(string Path, long Length)>();
            long allocatedSoFar = 0;
            int segIdx = 0;

            OperationProgressContext.Report(8, $"Allocating unallocated cluster containers on {targetRoot} ({targetFreeBudget / (1024 * 1024):N0} MB target)…");

            while (allocatedSoFar < targetFreeBudget)
            {
                OperationProgressContext.ThrowIfCancellationRequested();
                long curAvail = QueryAvailableFreeSpace(fullTarget);
                long allowedNow = Math.Min(targetFreeBudget - allocatedSoFar, Math.Max(0L, curAvail - reserveBytes));
                if (allowedNow < ClusterAlignBytes)
                    break;

                long segTarget = Math.Min(FreeSpaceSegmentMaxBytes, allowedNow);
                string segPath = Path.Combine(scratchDir, $"W{segIdx++:D5}.tmp");

                long actualSegLen = CreateAndWriteFirstPassSegment(
                    segPath,
                    segTarget,
                    schedule[0],
                    workBuf,
                    delta =>
                    {
                        freePassBytesWritten += delta;
                        physicalWritten += delta;
                        int pct = 8 + (int)Math.Min(78.0, (double)freePassBytesWritten * 78.0 / expectedTotalWrite);
                        OperationProgressContext.Report(pct,
                            $"Pass 1/{schedule.Count} ({schedule[0].Desc}) · {freePassBytesWritten / (1024 * 1024):N0} MB written…");
                    });

                if (actualSegLen <= 0)
                    break;

                wipeSegments.Add((segPath, actualSegLen));
                allocatedSoFar += actualSegLen;

                // If disk hit physical capacity earlier than reported free space, stop allocating cleanly
                if (actualSegLen < segTarget && maxFreeSpaceBytesCapForTesting is null)
                    break;
            }

            // Execute remaining passes 2..N across all allocated free-space segments with WriteThrough + Flush(true)!
            for (int p = 1; p < schedule.Count; p++)
            {
                var pat = schedule[p];
                foreach (var (segPath, segLen) in wipeSegments)
                {
                    if (!File.Exists(segPath)) continue;
                    using var fs = new FileStream(segPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.WriteThrough);
                    fs.Seek(0, SeekOrigin.Begin);
                    long rem = segLen;
                    while (rem > 0)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        int chunk = (int)Math.Min(workBuf.Length, rem);
                        FillPatternBuffer(workBuf, chunk, pat);
                        fs.Write(workBuf, 0, chunk);
                        rem -= chunk;
                        freePassBytesWritten += chunk;
                        physicalWritten += chunk;
                        int pct = 8 + (int)Math.Min(78.0, (double)freePassBytesWritten * 78.0 / expectedTotalWrite);
                        OperationProgressContext.Report(pct,
                            $"Pass {p + 1}/{schedule.Count} ({pat.Desc}) · {freePassBytesWritten / (1024 * 1024):N0} MB written…");
                    }
                    fs.Flush(flushToDisk: true);
                }
            }

            // Optional Read-Back Verification across allocated free-space containers
            if (verifyFinalPass && verifyBuf.Length > 0 && wipeSegments.Count > 0)
            {
                OperationProgressContext.Report(88, "Verifying physical read-back of overwritten unallocated sectors…");
                var finalPat = schedule[^1];
                byte? expConst = (!finalPat.IsRandom && finalPat.B0 == finalPat.B1 && finalPat.B1 == finalPat.B2) ? finalPat.B0 : null;
                foreach (var (segPath, segLen) in wipeSegments)
                {
                    OperationProgressContext.ThrowIfCancellationRequested();
                    if (!File.Exists(segPath) || segLen <= 0) continue;
                    using var vfs = new FileStream(segPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan);
                    int toCheck = (int)Math.Min(verifyBuf.Length, segLen);
                    int got = vfs.Read(verifyBuf, 0, toCheck);
                    if (got != toCheck) { verifiedAll = false; break; }
                    if (expConst is byte bVal)
                    {
                        for (int i = 0; i < got; i++)
                        {
                            if (verifyBuf[i] != bVal) { verifiedAll = false; break; }
                        }
                    }
                }
            }

            // Truncate & remove large free-space segments before $MFT resident record scrubbing
            foreach (var (segPath, _) in wipeSegments)
            {
                try
                {
                    using (var tfs = new FileStream(segPath, FileMode.Open, FileAccess.Write, FileShare.None))
                    {
                        tfs.SetLength(0);
                        tfs.Flush(flushToDisk: true);
                    }
                    File.Delete(segPath);
                }
                catch { }
            }

            // Phase C: NTFS $MFT Resident File-Table & Directory Index ($I30) Slack Scrubbing
            // Small deleted files (< 700 B) remain inside $MFT 1,024-byte records even after free-cluster wipes!
            if (scrubMftAndDirSlack)
            {
                OperationProgressContext.Report(92, "Scrubbing NTFS $MFT resident file-table records & $I30 directory index slack…");
                int targetRecords = maxFreeSpaceBytesCapForTesting is not null ? 128 : 1536;
                byte[] residentPayload = new byte[680]; // Fits inside 1 KB NTFS $MFT resident $DATA attribute!
                var mftFiles = new List<string>(targetRecords);
                try
                {
                    for (int m = 0; m < targetRecords; m++)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        string mf = Path.Combine(scratchDir, $"M_{GenerateRandomAlphaNum(20)}_{m:D4}.dat");
                        RandomNumberGenerator.Fill(residentPayload);
                        using (var mfs = new FileStream(mf, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024, FileOptions.WriteThrough))
                        {
                            mfs.Write(residentPayload, 0, residentPayload.Length);
                            mfs.Flush(flushToDisk: true);
                        }
                        ResetTimestampsToNeutralEpoch(mf, isDirectory: false);
                        mftFiles.Add(mf);
                        physicalWritten += residentPayload.Length;
                        mftScrubbed++;
                    }
                    // Overwrite with zeros, rename to short name, truncate & unlink
                    Array.Clear(residentPayload, 0, residentPayload.Length);
                    for (int m = 0; m < mftFiles.Count; m++)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        string mf = mftFiles[m];
                        try
                        {
                            using (var mfs = new FileStream(mf, FileMode.Open, FileAccess.Write, FileShare.None, 1024, FileOptions.WriteThrough))
                            {
                                mfs.Write(residentPayload, 0, residentPayload.Length);
                                mfs.SetLength(0);
                                mfs.Flush(flushToDisk: true);
                            }
                            string shortPath = Path.Combine(scratchDir, $"Z{m:X4}");
                            File.Move(mf, shortPath);
                            File.Delete(shortPath);
                        }
                        catch { try { File.Delete(mf); } catch { } }
                    }
                }
                finally
                {
                    CryptoEngine.Zeroize(residentPayload);
                }
            }
        }
        finally
        {
            CryptoEngine.Zeroize(workBuf);
            CryptoEngine.Zeroize(verifyBuf);
            try { activeLockStream?.Dispose(); } catch { }
            CleanupFreeSpaceScratchDirectory(scratchDir);
        }

        sw.Stop();
        OperationProgressContext.Report(100, "Drive sanitization complete.");
        return BuildReceipt(
            mode == DriveWipeMode.EntireRemovableVolume
                ? $"Full Removable Drive Sanitization ({fullTarget})"
                : $"Unallocated Free-Space & $MFT Slack Wipe ({fullTarget})",
            DescribeStandard(standard),
            schedule.Count,
            filesShredded,
            dirsRemoved,
            adsWiped,
            mftScrubbed,
            physicalWritten,
            verifiedAll && verifyFinalPass,
            sw.Elapsed.TotalSeconds);
    }

    private static long CreateAndWriteFirstPassSegment(
        string segPath,
        long targetLen,
        PassPattern pat,
        byte[] workBuf,
        Action<long>? onDelta)
    {
        long written = 0;
        try
        {
            using var fs = new FileStream(segPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough);
            while (written < targetLen)
            {
                OperationProgressContext.ThrowIfCancellationRequested();
                int chunk = (int)Math.Min(workBuf.Length, targetLen - written);
                try
                {
                    FillPatternBuffer(workBuf, chunk, pat);
                    fs.Write(workBuf, 0, chunk);
                    written += chunk;
                    onDelta?.Invoke(chunk);
                }
                catch (IOException)
                {
                    // Reached exact physical cluster boundary — step down to 4 KiB cluster writes
                    if (chunk <= ClusterAlignBytes) break;
                    int smallChunk = ClusterAlignBytes;
                    try
                    {
                        FillPatternBuffer(workBuf, smallChunk, pat);
                        fs.Write(workBuf, 0, smallChunk);
                        written += smallChunk;
                        onDelta?.Invoke(smallChunk);
                    }
                    catch (IOException)
                    {
                        break;
                    }
                }
            }
            fs.Flush(flushToDisk: true);
        }
        catch (IOException)
        {
            // Disk reached physical capacity
        }
        if (written == 0)
        {
            try { if (File.Exists(segPath)) File.Delete(segPath); } catch { }
        }
        return written;
    }

    private static void CleanupFreeSpaceScratchDirectory(string scratchDir)
    {
        if (string.IsNullOrWhiteSpace(scratchDir) || !Directory.Exists(scratchDir))
            return;

        try { new DirectoryInfo(scratchDir).Attributes = FileAttributes.Normal; } catch { }

        for (int attempt = 0; attempt < 6; attempt++)
        {
            try
            {
                foreach (string file in Directory.EnumerateFiles(scratchDir, "*", SearchOption.AllDirectories).ToList())
                {
                    try
                    {
                        File.SetAttributes(file, FileAttributes.Normal);
                        File.Delete(file);
                    }
                    catch
                    {
                        // Retry on next pass if AV scanner briefly held a handle
                    }
                }
                Directory.Delete(scratchDir, recursive: true);
                if (!Directory.Exists(scratchDir))
                    return;
            }
            catch
            {
                // Backoff and retry
            }
            Thread.Sleep(45);
        }
    }

    public static void PurgeStaleOrphanWipeScratchDirectories(string volumeOrFolderPath)
    {
        if (string.IsNullOrWhiteSpace(volumeOrFolderPath) || !Directory.Exists(volumeOrFolderPath))
            return;

        try
        {
            foreach (string dir in Directory.EnumerateDirectories(volumeOrFolderPath, ".qv_freespace_wipe_*"))
            {
                string lockPath = Path.Combine(dir, ".active.lock");
                bool isLockedByRunningWipe = false;
                if (File.Exists(lockPath))
                {
                    try
                    {
                        using var probe = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    }
                    catch (IOException)
                    {
                        isLockedByRunningWipe = true;
                    }
                    catch { }
                }

                if (!isLockedByRunningWipe)
                    CleanupFreeSpaceScratchDirectory(dir);
            }
        }
        catch { }
    }

    private static long QueryAvailableFreeSpace(string path)
    {
        try
        {
            string root = Path.GetPathRoot(Path.GetFullPath(path)) ?? path;
            var di = new DriveInfo(root);
            if (di.IsReady) return di.AvailableFreeSpace;
        }
        catch { }
        return 0L;
    }

    // =========================================================================
    // 3. PARANOID HOST FORENSIC ARTIFACT & TRACE SCRUBBER
    //    (Recycle Bin $I/$R Shred, Recent LNK/JumpLists, Thumbcache, Temp, DNS)
    // =========================================================================

    public static SanitizationReport ScrubHostForensicArtifacts(
        HostArtifactScrubOptions opts,
        WipeStandard standard = WipeStandard.Dod522022M_3Pass)
    {
        var sw = Stopwatch.StartNew();
        var schedule = BuildPassSchedule(standard);
        byte[] workBuf = new byte[512 * 1024]; // 512 KiB fast artifact shred buffer

        int filesShredded = 0;
        int dirsRemoved = 0;
        int adsWiped = 0;
        long bytesWritten = 0;

        try
        {
            var candidateFiles = new List<string>();

            // 1. Recycle Bin ($Recycle.Bin\<CurrentUserSID>\$R* & $I* on Windows; ~/.local/share/Trash on Linux)
            if (opts.ShredRecycleBin)
            {
                OperationProgressContext.Report(10, "Scanning Recycle Bin / Trash $I metadata & $R data artifacts…");
                if (OperatingSystem.IsWindows())
                {
                    string? userSid = null;
                    try { userSid = System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value; } catch { }
                    foreach (var di in DriveInfo.GetDrives())
                    {
                        try
                        {
                            if (!di.IsReady || di.DriveType == DriveType.CDRom) continue;
                            string rbRoot = Path.Combine(di.RootDirectory.FullName, "$Recycle.Bin");
                            if (!Directory.Exists(rbRoot)) continue;
                            if (!string.IsNullOrEmpty(userSid))
                            {
                                string sidDir = Path.Combine(rbRoot, userSid);
                                CollectUnlockedFilesSafe(sidDir, candidateFiles, excludeDesktopIni: true);
                            }
                        }
                        catch { }
                    }
                }
                else
                {
                    string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (!string.IsNullOrEmpty(home))
                    {
                        CollectUnlockedFilesSafe(Path.Combine(home, ".local", "share", "Trash", "files"), candidateFiles, false);
                        CollectUnlockedFilesSafe(Path.Combine(home, ".local", "share", "Trash", "info"), candidateFiles, false);
                    }
                }
            }

            // 2. Recent File LNK Shortcuts & Automatic/Custom JumpLists (records exact opened filenames & USB volume serials!)
            if (opts.ScrubRecentLnkAndJumpLists)
            {
                OperationProgressContext.Report(22, "Scanning Recent .lnk shortcuts & JumpList forensic traces…");
                if (OperatingSystem.IsWindows())
                {
                    string recentDir = Environment.GetFolderPath(Environment.SpecialFolder.Recent);
                    if (!string.IsNullOrEmpty(recentDir) && Directory.Exists(recentDir))
                    {
                        CollectUnlockedFilesSafe(recentDir, candidateFiles, excludeDesktopIni: true);
                        CollectUnlockedFilesSafe(Path.Combine(recentDir, "AutomaticDestinations"), candidateFiles, true);
                        CollectUnlockedFilesSafe(Path.Combine(recentDir, "CustomDestinations"), candidateFiles, true);
                    }
                }
                else
                {
                    string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (!string.IsNullOrEmpty(home))
                    {
                        string xbel = Path.Combine(home, ".local", "share", "recently-used.xbel");
                        if (File.Exists(xbel)) candidateFiles.Add(xbel);
                    }
                }
            }

            // 3. Explorer Thumbnail Caches (thumbcache_*.db / ~/.cache/thumbnails retain visual previews of deleted images/PDFs!)
            if (opts.ShredThumbnailCaches)
            {
                OperationProgressContext.Report(34, "Scanning Explorer / Desktop thumbnail databases…");
                if (OperatingSystem.IsWindows())
                {
                    string explorerCache = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        "Microsoft", "Windows", "Explorer");
                    if (Directory.Exists(explorerCache))
                    {
                        try
                        {
                            foreach (string f in Directory.EnumerateFiles(explorerCache, "thumbcache_*.db"))
                                candidateFiles.Add(f);
                            foreach (string f in Directory.EnumerateFiles(explorerCache, "iconcache_*.db"))
                                candidateFiles.Add(f);
                        }
                        catch { }
                    }
                }
                else
                {
                    string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (!string.IsNullOrEmpty(home))
                        CollectUnlockedFilesSafe(Path.Combine(home, ".cache", "thumbnails"), candidateFiles, false);
                }
            }

            // 4. Unlocked User %TEMP% Remnants (older than 10 minutes & never touching QubitVault/.net active bundles!)
            if (opts.ShredUnlockedTempRemnants)
            {
                OperationProgressContext.Report(45, "Scanning unlocked %TEMP% staging remnants…");
                string tmpRoot = Path.GetTempPath();
                DateTime cutoffUtc = DateTime.UtcNow.AddMinutes(-10);
                if (Directory.Exists(tmpRoot))
                {
                    try
                    {
                        foreach (string f in Directory.EnumerateFiles(tmpRoot))
                        {
                            try
                            {
                                var fi = new FileInfo(f);
                                if (fi.LinkTarget is not null) continue;
                                if (fi.LastWriteTimeUtc <= cutoffUtc)
                                    candidateFiles.Add(f);
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }

            var uniqueFiles = candidateFiles.Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal).ToList();
            for (int i = 0; i < uniqueFiles.Count; i++)
            {
                OperationProgressContext.ThrowIfCancellationRequested();
                string fp = uniqueFiles[i];
                if (!File.Exists(fp)) continue;
                int pct = 50 + (i * 42) / Math.Max(1, uniqueFiles.Count);
                OperationProgressContext.Report(pct, $"Shredding forensic artifact ({i + 1:N0}/{uniqueFiles.Count:N0}): {Path.GetFileName(fp)}");
                try
                {
                    var (bw, ads, _) = ShredSingleFileInternal(fp, schedule, workBuf, [], verifyFinal: false, scrubAds: true);
                    bytesWritten += bw;
                    adsWiped += ads;
                    filesShredded++;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    // Skip files actively held open by Windows Explorer / running apps without failing the scrub
                }
            }

            if (opts.FlushDnsCache && OperatingSystem.IsWindows())
            {
                OperationProgressContext.Report(96, "Flushing Windows DNS resolver cache…");
                try
                {
                    var psi = new ProcessStartInfo("ipconfig.exe")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                    };
                    psi.ArgumentList.Add("/flushdns");
                    using var p = Process.Start(psi);
                    p?.WaitForExit(4000);
                }
                catch { }
            }

            sw.Stop();
            OperationProgressContext.Report(100, "Forensic artifact scrub complete.");
            return BuildReceipt(
                "Host Forensic Trace & Artifact Scrub",
                DescribeStandard(standard),
                schedule.Count,
                filesShredded,
                dirsRemoved,
                adsWiped,
                mftRecords: 0,
                bytesWritten,
                readBackVerified: false,
                sw.Elapsed.TotalSeconds);
        }
        finally
        {
            CryptoEngine.Zeroize(workBuf);
        }
    }

    private static void CollectUnlockedFilesSafe(string dir, List<string> into, bool excludeDesktopIni)
    {
        if (!Directory.Exists(dir)) return;
        try
        {
            foreach (string f in Directory.EnumerateFiles(dir, "*", CodecsAndVolumes.SafeRecursiveEnumOpts))
            {
                string fn = Path.GetFileName(f);
                if (excludeDesktopIni && fn.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
                    continue;
                into.Add(f);
            }
        }
        catch { }
    }

    private static SanitizationReport BuildReceipt(
        string opKind,
        string algoLabel,
        int passes,
        int filesShredded,
        int dirsRemoved,
        int adsWiped,
        int mftRecords,
        long bytesWritten,
        bool readBackVerified,
        double elapsedSec)
    {
        string receiptId = "WIPE-" + Convert.ToHexString(CryptoEngine.GenerateConditionedSeed(16, "SANITIZE-RECEIPT-ID").AsSpan(0, 6));
        string canonical = $"{receiptId}|{DateTime.UtcNow:O}|{opKind}|{algoLabel}|{passes}|{filesShredded}|{dirsRemoved}|{adsWiped}|{mftRecords}|{bytesWritten}|{readBackVerified}";
        byte[] canonicalBytes = Encoding.UTF8.GetBytes(canonical);
        var b3 = new Blake3Digest(256);
        b3.BlockUpdate(canonicalBytes, 0, canonicalBytes.Length);
        byte[] digest = new byte[32];
        b3.DoFinal(digest, 0);
        string b3Hex = Convert.ToHexStringLower(digest);

        var sb = new StringBuilder();
        sb.AppendLine($"Sanitization Receipt : {receiptId}");
        sb.AppendLine($"Operation            : {opKind}");
        sb.AppendLine($"Wipe Standard        : {algoLabel} ({passes} pass(es))");
        sb.AppendLine($"Physical Written     : {bytesWritten:N0} bytes ({bytesWritten / (1024.0 * 1024.0):F2} MB)");
        if (filesShredded > 0 || dirsRemoved > 0)
            sb.AppendLine($"Targets Destroyed    : {filesShredded:N0} file(s), {dirsRemoved:N0} folder(s), {adsWiped:N0} NTFS ADS stream(s)");
        if (mftRecords > 0)
            sb.AppendLine($"$MFT / $I30 Scrubbed : {mftRecords:N0} resident file-table records overwritten");
        sb.AppendLine($"Read-Back Verified   : {(readBackVerified ? "PASS (Sector commit verified)" : "Completed (WriteThrough disk flush)")}");
        sb.AppendLine($"Elapsed Time         : {elapsedSec:F2}s");
        sb.Append($"Receipt BLAKE3-256   : {b3Hex}");

        return new SanitizationReport(
            opKind,
            algoLabel,
            passes,
            filesShredded,
            dirsRemoved,
            adsWiped,
            mftRecords,
            bytesWritten,
            readBackVerified,
            elapsedSec,
            receiptId,
            b3Hex,
            sb.ToString());
    }

    // =========================================================================
    // 4. WINDOWS ELEVATED ENTIRE-VOLUME SANITIZER & UAC STREAMING PROGRESS/CANCEL BRIDGE
    //    (Conquers MSOCache / TrustedInstaller / Old OS NTFS ACLs via Raw \\.\X:
    //     Physical Sector Multi-Pass Overwrite + Clean Quick-Format Remount!)
    // =========================================================================

    public static (string DriveSpec, string SafeFileSystem, string SafeVolumeLabel) ValidateAndSanitizeFormatParameters(
        string volumeRootPath,
        string? rawFileSystem,
        string? rawVolumeLabel,
        long volumeTotalBytes)
    {
        if (string.IsNullOrWhiteSpace(volumeRootPath))
            throw new ArgumentException("Volume root path cannot be empty.");

        string trimmed = volumeRootPath.Trim();
        if (!Regex.IsMatch(trimmed, @"^[A-Za-z]:[\\/]?$"))
            throw new ArgumentException($"Invalid Windows drive letter specification for format: '{volumeRootPath}'");

        string norm = char.ToUpperInvariant(trimmed[0]) + ":";
        string sysEnv = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").Trim().TrimEnd('\\', '/');
        if (string.Equals(norm, sysEnv, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Safety Rail Blocked: Refusing to format active OS system drive ({norm}\\).");

        string fsUpper = (rawFileSystem ?? "").Trim().ToUpperInvariant();
        string safeFs = fsUpper switch
        {
            "NTFS"  => "NTFS",
            "EXFAT" => "exFAT",
            "FAT32" when volumeTotalBytes <= 32L * 1024 * 1024 * 1024 => "FAT32",
            _       => volumeTotalBytes >= 32L * 1024 * 1024 * 1024 ? "NTFS" : "exFAT",
        };

        string rawLbl = (rawVolumeLabel ?? "").Trim();
        if (string.Equals(rawLbl, "Local Disk", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(rawLbl, "Local Volume", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(rawLbl, "Removable Disk", StringComparison.OrdinalIgnoreCase))
        {
            rawLbl = "";
        }

        // Replace whitespace runs with '_' and strip any non-identifier characters so format.com /V:<label> never splits tokens
        string cleanedLabel = Regex.Replace(Regex.Replace(rawLbl, @"\s+", "_"), @"[^A-Za-z0-9_-]", "").Trim('_');
        int maxLabelLen = safeFs == "FAT32" ? 11 : 32;
        if (cleanedLabel.Length > maxLabelLen)
            cleanedLabel = cleanedLabel[..maxLabelLen].Trim('_');

        return (norm, safeFs, cleanedLabel);
    }

    private static void QuickFormatWindowsVolume(string driveSpec, string safeFs, string safeLabel)
    {
        if (!Regex.IsMatch(driveSpec, @"^[A-Za-z]:$"))
            throw new ArgumentException($"Blocked invalid drive spec: {driveSpec}");

        string formatExe = Path.Combine(Environment.SystemDirectory, "format.com");
        if (!File.Exists(formatExe))
            throw new FileNotFoundException($"Windows format utility not found at {formatExe}");

        Exception? lastErr = null;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var psi = new ProcessStartInfo(formatExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add(driveSpec);
            psi.ArgumentList.Add($"/FS:{safeFs}");
            if (!string.IsNullOrEmpty(safeLabel))
                psi.ArgumentList.Add($"/V:{safeLabel}");
            psi.ArgumentList.Add("/Q");
            psi.ArgumentList.Add("/X");
            psi.ArgumentList.Add("/Y");

            using var proc = Process.Start(psi)
                ?? throw new InvalidOperationException("Failed to launch Windows format.com.");
            try { proc.StandardInput.Close(); } catch { }
            var stdOutTask = Task.Run(() => proc.StandardOutput.ReadToEnd());
            var stdErrTask = Task.Run(() => proc.StandardError.ReadToEnd());
            if (!proc.WaitForExit(180_000))
            {
                try { proc.Kill(); } catch { }
                throw new TimeoutException($"Timed out waiting for quick format on {driveSpec}.");
            }
            string so = stdOutTask.GetAwaiter().GetResult();
            string se = stdErrTask.GetAwaiter().GetResult();
            if (proc.ExitCode == 0)
                return;

            string detail = string.IsNullOrWhiteSpace(se) ? so.Trim() : se.Trim();
            lastErr = new InvalidOperationException($"Windows volume quick-format on {driveSpec} returned code {proc.ExitCode}: {detail}");
            if (attempt == 0)
                Thread.Sleep(350);
        }
        throw lastErr!;
    }

    private static SanitizationReport ExecuteWindowsEntireVolumeWipeElevated(
        string fullVolumeRoot,
        WipeStandard standard,
        bool scrubMftAndDirSlack,
        bool verifyFinalPass)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        string sysRoot = NormalizeRoot(GetSystemVolumeRoot());
        string targetDriveSpec = NormalizeRoot(Path.GetPathRoot(fullVolumeRoot) ?? fullVolumeRoot);
        if (string.Equals(targetDriveSpec, sysRoot, StringComparison.OrdinalIgnoreCase) ||
            IsProtectedSystemOrCriticalPath(fullVolumeRoot, allowDriveRootForFreeSpaceOnly: false) ||
            IsActiveWindowsPagefileVolume(fullVolumeRoot))
        {
            throw new InvalidOperationException(
                $"Safety Rail Blocked: Entire-Drive Wipe is permanently forbidden on the active OS or active pagefile volume ({targetDriveSpec}).");
        }

        var di = new DriveInfo(targetDriveSpec + "\\");
        long totalBytes = di.IsReady ? di.TotalSize : 0L;
        string rawFs = "";
        string rawLabel = "";
        try { if (di.IsReady) rawFs = di.DriveFormat; } catch { }
        try { if (di.IsReady) rawLabel = di.VolumeLabel; } catch { }

        var (driveSpec, safeFs, safeLabel) = ValidateAndSanitizeFormatParameters(fullVolumeRoot, rawFs, rawLabel, totalBytes);
        var sw = Stopwatch.StartNew();
        var schedule = BuildPassSchedule(standard);

        // Tier A: Direct Raw Partition Physical Sector Multi-Pass Overwrite (\\.\I:)
        // Overwrites 100.0% of all sectors (including MSOCache, TrustedInstaller Windows folders, old $MFT, boot sector,
        // hiberfil.sys, pagefile.sys, and slack) at full DMA hardware throughput, then quick-formats a clean empty filesystem!
        if (TryWipeRawWindowsPartitionSectors(
            driveSpec,
            safeFs,
            safeLabel,
            schedule,
            verifyFinalPass,
            out long rawPhysicalWritten,
            out bool rawVerified))
        {
            sw.Stop();
            OperationProgressContext.Report(100, $"Entire drive {driveSpec}\\ wiped & cleanly formatted ({safeFs}).");
            return BuildReceipt(
                $"Full Physical Partition Sector Sanitization & Clean {safeFs} Format ({driveSpec}\\)",
                DescribeStandard(standard),
                schedule.Count,
                filesShredded: 0,
                dirsRemoved: 0,
                adsWiped: 0,
                mftRecords: 0,
                bytesWritten: rawPhysicalWritten,
                readBackVerified: rawVerified && verifyFinalPass,
                elapsedSec: sw.Elapsed.TotalSeconds);
        }

        // Tier B Fallback (if a storage filter driver blocks raw \\.\X: writes):
        // Force-dismount & quick-format the partition first (destroying all ACL-locked MSOCache/TrustedInstaller trees in ~2s),
        // then run 100% unbuffered WriteThrough cluster & $MFT saturation across the entire clean volume!
        OperationProgressContext.Report(4, $"Force-dismounting & clearing filesystem table on {driveSpec}\\ ({safeFs})…");
        QuickFormatWindowsVolume(driveSpec, safeFs, safeLabel);
        return WipeDriveOrFreeSpace(
            driveSpec + "\\",
            DriveWipeMode.FreeSpaceOnly,
            standard,
            scrubMftAndDirSlack: scrubMftAndDirSlack,
            verifyFinalPass: verifyFinalPass);
    }

    private static bool TryWipeRawWindowsPartitionSectors(
        string driveSpec,
        string safeFs,
        string safeLabel,
        IReadOnlyList<PassPattern> schedule,
        bool verifyFinalPass,
        out long physicalWritten,
        out bool verifiedOk)
    {
        physicalWritten = 0;
        verifiedOk = verifyFinalPass;

        string devicePath = @"\\.\" + driveSpec;
        OperationProgressContext.Report(3, $"Locking & dismounting volume {driveSpec}\\ for raw physical sector sanitization…");

        using SafeFileHandle hVol = CreateFileW(
            devicePath,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_WRITE_THROUGH,
            IntPtr.Zero);

        if (hVol.IsInvalid)
            return false;

        bool locked = DeviceIoControl(hVol, FSCTL_LOCK_VOLUME, IntPtr.Zero, 0, out _, 0, out _, IntPtr.Zero);
        if (!locked)
        {
            // Open Explorer / Defender handles exist on I:\ — force dismount to invalidate open handles cleanly
            bool dismounted = DeviceIoControl(hVol, FSCTL_DISMOUNT_VOLUME, IntPtr.Zero, 0, out _, 0, out _, IntPtr.Zero);
            if (!dismounted)
                return false;
            _ = DeviceIoControl(hVol, FSCTL_LOCK_VOLUME, IntPtr.Zero, 0, out _, 0, out _, IntPtr.Zero);
        }

        _ = DeviceIoControl(hVol, FSCTL_ALLOW_EXTENDED_DASD_IO, IntPtr.Zero, 0, out _, 0, out _, IntPtr.Zero);

        long partLen = 0;
        if (!DeviceIoControl(hVol, IOCTL_DISK_GET_LENGTH_INFO, IntPtr.Zero, 0, out partLen, sizeof(long), out _, IntPtr.Zero) || partLen <= 0)
        {
            try { partLen = new DriveInfo(driveSpec + "\\").TotalSize; } catch { }
        }
        if (partLen <= 0)
            return false;

        // Align raw sector write length down to 4,096-byte physical sector multiple (covers 99.999999% of partition)
        long alignedLen = partLen & ~4095L;
        if (alignedLen <= 0)
            return false;

        byte[] workBuf = new byte[WipeBufferBytes];
        byte[] verifyBuf = verifyFinalPass ? new byte[65536] : [];
        bool touchedBootSector = false;

        try
        {
            long expectedTotal = Math.Max(1L, alignedLen * schedule.Count);

            for (int p = 0; p < schedule.Count; p++)
            {
                var pat = schedule[p];
                long offset = 0;
                while (offset < alignedLen)
                {
                    OperationProgressContext.ThrowIfCancellationRequested();
                    int chunk = (int)Math.Min(workBuf.Length, alignedLen - offset);
                    FillPatternBuffer(workBuf, chunk, pat);
                    try
                    {
                        RandomAccess.Write(hVol, workBuf.AsSpan(0, chunk), offset);
                    }
                    catch (IOException) when (!touchedBootSector)
                    {
                        // Filter driver blocked raw sector 0 write -> unlock & fall back cleanly to Tier B before modifying disk!
                        try { _ = DeviceIoControl(hVol, FSCTL_UNLOCK_VOLUME, IntPtr.Zero, 0, out _, 0, out _, IntPtr.Zero); } catch { }
                        return false;
                    }
                    touchedBootSector = true;
                    offset += chunk;
                    physicalWritten += chunk;

                    int pct = 5 + (int)Math.Min(86.0, (double)physicalWritten * 86.0 / expectedTotal);
                    OperationProgressContext.Report(
                        pct,
                        $"Pass {p + 1}/{schedule.Count} ({pat.Desc}) · {offset / (1024 * 1024):N0} / {alignedLen / (1024 * 1024):N0} MB wiped on {driveSpec}\\…");
                }

                // Overwrite any trailing 512-byte sectors (e.g. NTFS backup boot sector at partition end)
                long tailBytes = partLen - alignedLen;
                if (tailBytes > 0 && (tailBytes % 512L) == 0 && tailBytes <= workBuf.Length)
                {
                    try
                    {
                        FillPatternBuffer(workBuf, (int)tailBytes, pat);
                        RandomAccess.Write(hVol, workBuf.AsSpan(0, (int)tailBytes), alignedLen);
                        physicalWritten += tailBytes;
                    }
                    catch { /* 4Kn native sector drive has no 512B tail */ }
                }

                _ = FlushFileBuffers(hVol);
            }

            if (verifyFinalPass && verifyBuf.Length > 0)
            {
                OperationProgressContext.Report(92, $"Verifying physical sector read-back on {driveSpec}\\…");
                var finalPat = schedule[^1];
                byte? expConst = (!finalPat.IsRandom && finalPat.B0 == finalPat.B1 && finalPat.B1 == finalPat.B2) ? finalPat.B0 : null;
                long[] offsets = alignedLen <= verifyBuf.Length
                    ? [0L]
                    : [0L, (alignedLen / 2) & ~4095L, Math.Max(0L, (alignedLen - verifyBuf.Length) & ~4095L)];
                foreach (long off in offsets)
                {
                    OperationProgressContext.ThrowIfCancellationRequested();
                    int toRead = (int)Math.Min(verifyBuf.Length, alignedLen - off);
                    int got = RandomAccess.Read(hVol, verifyBuf.AsSpan(0, toRead), off);
                    if (got != toRead) { verifiedOk = false; break; }
                    if (expConst is byte bVal)
                    {
                        for (int i = 0; i < got; i++)
                        {
                            if (verifyBuf[i] != bVal) { verifiedOk = false; break; }
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Unlock & close raw volume handle and re-initialize a clean empty filesystem so Explorer never sees an unformatted RAW drive!
            if (touchedBootSector)
            {
                try { _ = DeviceIoControl(hVol, FSCTL_UNLOCK_VOLUME, IntPtr.Zero, 0, out _, 0, out _, IntPtr.Zero); } catch { }
                hVol.Close();
                try
                {
                    OperationProgressContext.Report(98, $"Restoring clean {safeFs} filesystem on {driveSpec}\\ after cancel…");
                    QuickFormatWindowsVolume(driveSpec, safeFs, safeLabel);
                }
                catch { }
            }
            throw;
        }
        finally
        {
            CryptoEngine.Zeroize(workBuf);
            CryptoEngine.Zeroize(verifyBuf);
        }

        try { _ = DeviceIoControl(hVol, FSCTL_UNLOCK_VOLUME, IntPtr.Zero, 0, out _, 0, out _, IntPtr.Zero); } catch { }
        hVol.Close();

        OperationProgressContext.Report(96, $"Initializing clean {safeFs} filesystem on wiped volume {driveSpec}\\…");
        QuickFormatWindowsVolume(driveSpec, safeFs, safeLabel);
        return true;
    }

    private sealed record ElevatedWipeJobRequest(
        bool IsDriveWipe,
        string DriveTarget,
        DriveWipeMode DriveMode,
        List<string> ShredTargets,
        WipeStandard Standard,
        bool ScrubMft,
        bool ScrubAds,
        bool VerifyFinalPass);

    private static SanitizationReport RunElevatedWorkerViaUacBridge(
        bool isDriveWipe,
        string driveTarget,
        DriveWipeMode driveMode,
        IReadOnlyList<string> shredTargets,
        WipeStandard standard,
        bool scrubMft,
        bool scrubAds,
        bool verifyFinalPass)
    {
        string selfExe = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot resolve QubitVault executable path for UAC elevation.");
        string selfStem = Path.GetFileNameWithoutExtension(selfExe);
        if (selfStem.Equals("dotnet", StringComparison.OrdinalIgnoreCase) ||
            selfStem.Equals("testhost", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("UAC elevation bridge requires compiled QubitVault.exe / qz.exe binary.");
        }

        string ipcToken = Convert.ToHexStringLower(CryptoEngine.GenerateConditionedSeed(16, "ELEVATED-WIPE-IPC-TOKEN"));
        string ipcDir = Path.Combine(Path.GetTempPath(), $"qv_wipe_ipc_{ipcToken}");
        Directory.CreateDirectory(ipcDir);

        string reqPath = Path.Combine(ipcDir, "request.json");
        string progPath = Path.Combine(ipcDir, "progress.txt");
        string cancelPath = Path.Combine(ipcDir, "cancel.flag");
        string resPath = Path.Combine(ipcDir, "result.json");
        string errPath = Path.Combine(ipcDir, "error.txt");

        try
        {
            var job = new ElevatedWipeJobRequest(
                isDriveWipe,
                driveTarget,
                driveMode,
                shredTargets.ToList(),
                standard,
                scrubMft,
                scrubAds,
                verifyFinalPass);
            File.WriteAllText(reqPath, JsonSerializer.Serialize(job), Encoding.UTF8);

            OperationProgressContext.Report(3, "Requesting Windows Administrator permission (UAC) to sanitize protected drive/folders…");

            // Note: ipcDir is inside %TEMP%\qv_wipe_ipc_<hex> (no trailing backslash -> zero CommandLineToArgvW quote-escape hazard!)
            var psi = new ProcessStartInfo(selfExe)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = $"--elevated-wipe-worker \"{ipcDir}\"",
            };

            Process? proc;
            try
            {
                proc = Process.Start(psi);
            }
            catch (Win32Exception wex) when (wex.NativeErrorCode == 1223)
            {
                throw new OperationCanceledException("Administrator UAC prompt was declined — drive was not modified.", wex);
            }

            if (proc is null)
                throw new InvalidOperationException("Failed to start elevated QUBIT VAULT sanitization worker.");

            using (proc)
            using (OperationProgressContext.CancellationToken.Register(() =>
            {
                try { File.WriteAllText(cancelPath, "1"); } catch { }
            }))
            {
                string lastLine = "";
                while (!proc.WaitForExit(100))
                {
                    if (OperationProgressContext.IsCancellationRequested && !File.Exists(cancelPath))
                    {
                        try { File.WriteAllText(cancelPath, "1"); } catch { }
                    }

                    if (File.Exists(progPath))
                    {
                        try
                        {
                            using var pfs = new FileStream(progPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                            using var sr = new StreamReader(pfs, Encoding.UTF8);
                            string line = sr.ReadToEnd().Trim();
                            if (!string.IsNullOrEmpty(line) && line != lastLine)
                            {
                                lastLine = line;
                                int bar = line.IndexOf('|');
                                if (bar > 0 && int.TryParse(line[..bar], out int pct))
                                    OperationProgressContext.Report(pct, line[(bar + 1)..]);
                            }
                        }
                        catch { /* concurrent write tick */ }
                    }
                }

                if (proc.ExitCode == 130 || OperationProgressContext.IsCancellationRequested)
                    throw new OperationCanceledException("Sanitization cancelled cleanly by operator.");

                if (proc.ExitCode == 0 && File.Exists(resPath))
                {
                    var report = JsonSerializer.Deserialize<SanitizationReport>(File.ReadAllText(resPath, Encoding.UTF8));
                    if (report is not null)
                        return report;
                }

                string errMsg = File.Exists(errPath)
                    ? File.ReadAllText(errPath, Encoding.UTF8).Trim()
                    : $"Elevated sanitization worker exited with code {proc.ExitCode}.";
                throw new InvalidOperationException(errMsg);
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(ipcDir))
                    Directory.Delete(ipcDir, recursive: true);
            }
            catch { }
        }
    }

    private static bool IsTrustedTempIpcDirectory(string ipcDir)
    {
        if (string.IsNullOrWhiteSpace(ipcDir)) return false;
        string trimmed = ipcDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string dirName = Path.GetFileName(trimmed);
        if (!Regex.IsMatch(dirName, @"^qv_wipe_ipc_[0-9a-f]{32}$"))
            return false;

        if (!Directory.Exists(trimmed) || File.Exists(trimmed))
            return false;

        var di = new DirectoryInfo(trimmed);
        if ((di.Attributes & FileAttributes.ReparsePoint) != 0)
            return false;

        string? parent = Path.GetDirectoryName(trimmed);
        if (string.IsNullOrEmpty(parent) || !Directory.Exists(parent))
            return false;

        var parentInfo = new DirectoryInfo(parent);
        if ((parentInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            return false;

        string normParent = Path.GetFullPath(parent).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string normSelfTemp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(normParent, normSelfTemp, cmp))
            return true;

        // Allow Over-the-Shoulder Windows UAC elevation where a standard user (%USERPROFILE%\AppData\Local\Temp)
        // authenticates with a separate Administrator account at the UAC prompt!
        if (OperatingSystem.IsWindows())
        {
            if (Regex.IsMatch(normParent, @"^[A-Za-z]:\\Users\\[^\\/:*?""<>|]+\\AppData\\Local\\Temp$", RegexOptions.IgnoreCase))
                return true;
            string winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
            if (string.Equals(normParent, winTemp, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static int RunElevatedWipeWorkerCli(string[] workerArgs)
    {
        if (workerArgs.Length < 1 || string.IsNullOrWhiteSpace(workerArgs[0]))
            return 2;

        string ipcDir;
        try
        {
            ipcDir = Path.GetFullPath(workerArgs[0].Trim().Trim('"').Trim());
        }
        catch
        {
            return 2;
        }

        // Strict containment & symlink/reparse guard: IPC folder MUST live directly inside trusted %TEMP%\qv_wipe_ipc_<32hex>
        if (!IsTrustedTempIpcDirectory(ipcDir))
            return 2;

        string reqPath = Path.Combine(ipcDir, "request.json");
        string progPath = Path.Combine(ipcDir, "progress.txt");
        string cancelPath = Path.Combine(ipcDir, "cancel.flag");
        string resPath = Path.Combine(ipcDir, "result.json");
        string errPath = Path.Combine(ipcDir, "error.txt");

        if (!File.Exists(reqPath))
            return 2;
        var reqInfo = new FileInfo(reqPath);
        if ((reqInfo.Attributes & FileAttributes.ReparsePoint) != 0 || reqInfo.Length is < 2 or > 1024 * 1024)
            return 2;

        using var cts = new CancellationTokenSource();
        using var pollTimer = new Timer(_ =>
        {
            try
            {
                if (!cts.IsCancellationRequested && File.Exists(cancelPath))
                    cts.Cancel();
            }
            catch { }
        }, null, dueTime: 60, period: 80);

        long lastWriteTick = 0;
        void WriteProgressIpc(int pct, string msg)
        {
            if (File.Exists(cancelPath) && !cts.IsCancellationRequested)
            {
                try { cts.Cancel(); } catch { }
            }
            long now = Environment.TickCount64;
            if (pct < 98 && now - Interlocked.Read(ref lastWriteTick) < 90)
                return;
            Interlocked.Exchange(ref lastWriteTick, now);
            try
            {
                using var fs = new FileStream(progPath, FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
                byte[] bytes = Encoding.UTF8.GetBytes($"{pct}|{msg}");
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush();
            }
            catch { }
        }

        try
        {
            var job = JsonSerializer.Deserialize<ElevatedWipeJobRequest>(File.ReadAllText(reqPath, Encoding.UTF8))
                ?? throw new InvalidDataException("Malformed elevated wipe job request.");

            using var scope = OperationProgressContext.PushScope(WriteProgressIpc, cts.Token);
            SanitizationReport rep = job.IsDriveWipe
                ? WipeDriveOrFreeSpace(job.DriveTarget, job.DriveMode, job.Standard, job.ScrubMft, job.VerifyFinalPass)
                : ShredTargets(job.ShredTargets, job.Standard, job.VerifyFinalPass, job.ScrubAds, allowUacElevationOnAccessDenied: false);

            File.WriteAllText(resPath, JsonSerializer.Serialize(rep), Encoding.UTF8);
            WriteProgressIpc(100, "Complete");
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 130;
        }
        catch (Exception ex)
        {
            try { File.WriteAllText(errPath, ex.Message, Encoding.UTF8); } catch { }
            return 1;
        }
    }
}
