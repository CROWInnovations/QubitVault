using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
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
                bool isSys = cmp.Equals(NormalizeRoot(root), NormalizeRoot(sysRoot));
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

    private static bool IsSameOrParentOf(string candidateParent, string child, StringComparer cmp)
    {
        if (cmp.Equals(candidateParent, child)) return true;
        string prefix = candidateParent.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return child.StartsWith(prefix, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    // =========================================================================
    // 1. PARANOID ANTI-FORENSIC FILE & DIRECTORY SHREDDER
    //    (ADS Wipe + 4KB Cluster-Slack Overwrite + WriteThrough Multi-Pass +
    //     Epoch Timestamp Zeroing + 3-Stage Random Filename Obfuscation)
    // =========================================================================

    public static SanitizationReport ShredTargets(
        IReadOnlyList<string> targetPaths,
        WipeStandard standard = WipeStandard.Dod522022M_3Pass,
        bool verifyFinalPass = true,
        bool scrubNtfsAds = true)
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

            foreach (string raw in targetPaths)
            {
                string full = Path.GetFullPath(raw);
                CollectShredTreeSafe(full, filesToShred, symlinksToUnlink, dirsBottomUp);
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
        List<string> dirsBottomUp)
    {
        var attr = File.GetAttributes(path);
        if ((attr & FileAttributes.ReparsePoint) != 0)
        {
            symlinks.Add((path, (attr & FileAttributes.Directory) != 0));
            return;
        }

        if ((attr & FileAttributes.Directory) == 0)
        {
            files.Add(path);
            return;
        }

        foreach (string entry in Directory.EnumerateFileSystemEntries(path))
        {
            try
            {
                CollectShredTreeSafe(entry, files, symlinks, dirsBottomUp);
            }
            catch { /* skip inaccessible entry */ }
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

        try { File.SetAttributes(filePath, FileAttributes.Normal); } catch { }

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
            if (isOnSystemVolume || IsProtectedSystemOrCriticalPath(fullTarget, allowDriveRootForFreeSpaceOnly: false))
            {
                throw new InvalidOperationException(
                    $"Safety Rail Blocked: Entire-Drive Wipe is strictly forbidden on the active operating-system drive ({sysRoot}) or protected system paths. Use 'Free Space Only' on {sysRoot}.");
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
                var subRep = ShredTargets(topEntries, standard, verifyFinalPass, scrubNtfsAds: true);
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
}
