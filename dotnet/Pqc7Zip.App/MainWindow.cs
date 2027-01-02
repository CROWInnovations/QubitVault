using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Pqc7Zip.Core;
using AvPath = Avalonia.Controls.Shapes.Path;

namespace Pqc7Zip.App;

/// <summary>
/// Qubit Vault 2.5.9 Native Cross-Platform Desktop Interface (Windows & Linux).
/// - Full-width spacious pages with flush hairline sections (NO cramped 400 px right sidebar, NO bulky boxes).
/// - ZERO default directory pre-loaded on startup; targets are chosen explicitly via "Select Directory..."
///   or "Select File(s)..." buttons (or drag-and-drop / Explorer right-click) and displayed in a structured
///   bottom table showing Drive, Directory Location, File Name(s), File Count, Total Size, and Modified time.
/// - Dedicated 3D Animated "USB vault" page rendering the exact connected / RAID-0 USB count (1 -> 1 3D USB;
///   3 -> 3 spaced 3D USBs in Quantum RAID-0 with non-overlapping Drive / Name / UniqueID labels) plus live
///   security posture telemetry (System Lock, Self-Destruct thresholds, 2FA/SSO, and open vault file stripes).
/// </summary>
public sealed class MainWindow : Window
{
    public const string CrowUrl = "https://crowinnovations.com";

    private const string SvgAdd      = "M 12,3 L 12,21 M 3,12 L 21,12";
    private const string SvgExtract  = "M 12,3 L 12,15 M 7,10 L 12,15 L 17,10 M 3,15 L 3,20 L 21,20 L 21,15";
    private const string SvgTest     = "M 12,2 L 3,6 L 3,12 C 4,18 7,20.5 12,22 C 17,20.5 20,18 21,12 L 21,6 Z M 8,12 L 11,15 L 16,9";
    private const string SvgFolder   = "M 3,19 L 3,5 L 10,5 L 12,8 L 21,8 L 21,19 Z";
    private const string SvgChecksum = "M 10,3 L 6,21 M 18,3 L 14,21 M 3,9 L 21,9 M 2,15 L 20,15";
    private const string SvgUsb      = "M 8,8 L 8,2 L 16,2 L 16,8 M 6,8 L 18,8 L 18,17 C 18,20.5 15.5,22 12,22 C 8.5,22 6,20.5 6,17 Z M 10,5 L 10,5.6 M 14,5 L 14,5.6 M 12,13 L 12,16";
    private const string SvgCleaner  = "M 4,6 L 20,6 M 9,6 L 9,3.5 L 15,3.5 L 15,6 M 6.5,6 L 7.5,20.5 L 16.5,20.5 L 17.5,6 M 10,10.5 L 10,16.5 M 14,10.5 L 14,16.5";
    private const string SvgKeys     = "M 15.5,4.5 A 5.5,5.5 0 1 0 19.5,13.5 A 5.5,5.5 0 1 0 15.5,4.5 M 11.5,12.5 L 3,21 L 3,22 L 7,22 L 7,19 L 10,19 L 10,16 L 13,13";
    private const string SvgTools    = "M 14.7,6.3 A 5.5,5.5 0 0 0 9.5,14.5 L 3,21 L 5,22.5 L 11.5,16 A 5.5,5.5 0 0 0 19.7,10.8 L 16,14.5 L 13,11.5 L 16.7,7.8 Z";
    private const string SvgLock     = "M 5,10 L 19,10 L 19,21 L 5,21 Z M 8,10 L 8,7 A 4,4 0 0 1 16,7 L 16,10 M 12,14 L 12,17";
    private const string SvgDoc      = "M 5,2 L 14,2 L 19,7 L 19,22 L 5,22 Z M 14,2 L 14,8 L 19,8 M 9,13 L 15,13 M 9,17 L 13,17";
    private const string SvgMoon     = "M 20.5,14.5 A 8.5,8.5 0 0 1 9.5,3.5 A 8.5,8.5 0 1 0 20.5,14.5 Z";
    private const string SvgSun      = "M 12,7 A 5,5 0 1 0 12,17 A 5,5 0 1 0 12,7 M 12,2 L 12,4 M 12,20 L 12,22 M 4.9,4.9 L 6.3,6.3 M 17.7,17.7 L 19.1,19.1 M 2,12 L 4,12 M 20,12 L 22,12 M 4.9,19.1 L 6.3,17.7 M 17.7,6.3 L 19.1,4.9";

    private static readonly (string Id, string Label, string Svg, string StrokeHex, string? FillHex, double StrokeW, bool DividerBefore)[] ToolbarItems =
    [
        ("Add",       "Add",       SvgAdd,      "#138557", null,      3.4, false),
        ("Extract",   "Extract",   SvgExtract,  "#2069CE", null,      1.9, false),
        ("Test",      "Test",      SvgTest,     "#128878", null,      1.9, false),
        ("Browse",    "Browse",    SvgFolder,   "#B77812", "#FFDA78", 1.9, true),
        ("Checksum",  "Checksum",  SvgChecksum, "#456080", null,      1.9, false),
        ("USB vault", "USB vault", SvgUsb,      "#703BDD", null,      1.9, true),
        ("App vault", "App vault", SvgLock,     "#0D9488", null,      1.9, false),
        ("Cleaner",   "Cleaner",   SvgCleaner,  "#C2410C", null,      1.9, false),
        ("Keys",      "Keys",      SvgKeys,     "#A76416", null,      1.9, false),
        ("Tools",     "Tools",     SvgTools,    "#536582", null,      1.9, false),
    ];

    private static readonly ComboOption[] FormatOptions =
    [
        new("qz",      "QZip (.qz · Post-Quantum Default)"),
        new("pqc7z",   "Compatible PQC (.pqc7z)"),
        new("7z",      "7-Zip (.7z)"),
        new("zip",     "ZIP (.zip)"),
        new("tar.zst", "TAR + Zstd (.tar.zst)"),
        new("tar",     "TAR (.tar)"),
    ];

    private static readonly ComboOption[] LevelOptions =
    [
        new("0", "0 · Store"),
        new("1", "1 · Fastest"),
        new("3", "3 · Fast"),
        new("5", "5 · Normal (Default)"),
        new("7", "7 · Maximum"),
        new("9", "9 · Ultra"),
    ];

    private static readonly ComboOption[] MethodOptions =
    [
        new("ZSTD",    "ZSTD (Fast Modern Default)"),
        new("LZMA2",   "LZMA2 (7-Zip High Ratio)"),
        new("LZMA",    "LZMA"),
        new("PPMD",    "PPMd"),
        new("BZIP2",   "BZip2"),
        new("DEFLATE", "Deflate"),
        new("BROTLI",  "Brotli"),
        new("LZ4",     "LZ4"),
        new("STORE",   "Store"),
    ];

    private static readonly ComboOption[] DictOptions =
    [
        new("16",  "16 MB"),
        new("4",   "4 MB"),
        new("32",  "32 MB"),
        new("64",  "64 MB"),
        new("128", "128 MB"),
        new("256", "256 MB"),
    ];

    private static readonly ComboOption[] WordOptions =
    [
        new("64",  "64"),
        new("32",  "32"),
        new("128", "128"),
        new("256", "256"),
        new("273", "273"),
    ];

    private static readonly ComboOption[] SolidOptions =
    [
        new("2g",   "2 GB (Solid)"),
        new("off",  "Non-solid"),
        new("64m",  "64 MB"),
        new("256m", "256 MB"),
        new("1g",   "1 GB"),
        new("on",   "Solid (Full)"),
    ];

    private static readonly ComboOption[] SplitOptions =
    [
        new("0",    "Single volume"),
        new("10",   "10 MB"),
        new("100",  "100 MB"),
        new("700",  "700 MB (CD)"),
        new("4092", "4 GB (FAT32 USB)"),
        new("4480", "4.4 GB (DVD)"),
    ];

    private static readonly ComboOption[] UpdateOptions =
    [
        new("AddAndReplace",   "Add and replace files"),
        new("UpdateNewer",     "Update newer files"),
        new("FreshenExisting", "Freshen existing files"),
        new("Synchronize",     "Synchronize archive"),
    ];

    private static readonly ComboOption[] AccessMethodOptions =
    [
        new("Passphrase",    "Passphrase (Argon2id · Optional)"),
        new("NoPassword",    "None · No Password (Compress Only)"),
        new("RecipientKey",  "Recipient PQC key (ML-KEM-1024)"),
        new("HardwareLock",  "System Lock (This PC's Hardware-ID)"),
        new("Passphrase+HW", "Passphrase + System Lock (Dual Factor)"),
    ];

    private static readonly ComboOption[] CipherOptions =
    [
        new("CASCADE-AES256GCM-CHACHA20", "Cascade AES-256 + ChaCha20 (PQC)"),
        new("AES-256-GCM",                "AES-256-GCM (256-Bit)"),
        new("CHACHA20-POLY1305",          "ChaCha20-Poly1305 (256-Bit)"),
    ];

    private static readonly ComboOption[] KdfOptions =
    [
        new("65536",  "Argon2id · 64 MiB"),
        new("131072", "Argon2id · 128 MiB"),
        new("262144", "Argon2id · 256 MiB"),
    ];

    private static readonly ComboOption[] ExtractPathOptions =
    [
        new("FullPathnames",    "Full pathnames"),
        new("CurrentPathnames", "Relative pathnames"),
        new("FlatNoPathnames",  "Flat (no folder paths)"),
    ];

    private static readonly ComboOption[] ExtractCollisionOptions =
    [
        new("Ask",               "Ask before overwriting"),
        new("SkipExisting",      "Skip existing files"),
        new("AutoRename",        "Auto-rename extracting files"),
        new("OverwriteExisting", "Overwrite existing files"),
    ];

    private static readonly ComboOption[] HashAlgoOptions =
    [
        new("ALL",    "All · BLAKE3 + SHA-384 + CRC-32"),
        new("BLAKE3", "BLAKE3-256 (PQC)"),
        new("SHA384", "SHA-384 (NIST PQC)"),
        new("SHA512", "SHA-512"),
        new("SHA256", "SHA-256"),
        new("CRC32",  "CRC-32 (7-Zip)"),
    ];

    private static readonly ComboOption[] KeyPurposeOptions =
    [
        new("KEM", "Encryption (FIPS 203 ML-KEM)"),
        new("SIG", "Digital Signature (FIPS 204/205)"),
    ];

    private static readonly ComboOption[] KemProfileOptions =
    [
        new("P384-MLKEM1024",  "P384 + ML-KEM-1024 (FIPS 203)"),
        new("X25519-MLKEM768", "X25519 + ML-KEM-768 (FIPS 203)"),
    ];

    private static readonly ComboOption[] SigProfileOptions =
    [
        new("MLDSA87-ECDSAP384", "ML-DSA-87 + ECDSA-P384 (FIPS 204)"),
        new("MLDSA65-ECDSAP384", "ML-DSA-65 + ECDSA-P384 (FIPS 204)"),
        new("SLHDSA-SHA2-128S",  "SLH-DSA-SHA2-128s (FIPS 205)"),
    ];

    private static readonly ComboOption[] InstallScopeOptions =
    [
        new("user",   "USER · Current User Only (%LOCALAPPDATA% · No Admin)"),
        new("system", "SYSTEM · All Users (Program Files / HKLM · Admin)"),
    ];

    private static readonly ComboOption[] CleanerWipeModeOptions =
    [
        new("FreeSpaceOnly",         "Free Space Only (Keep Live Files)"),
        new("EntireRemovableVolume", "Entire Drive (Destroy ALL Files)"),
    ];

    private static readonly ComboOption[] CleanerStandardOptions =
    [
        new("Dod522022M_3Pass",      "DoD 5220.22-M · 3-Pass (Default)"),
        new("ZeroFill_1Pass",        "Zero Fill · 1-Pass (0x00)"),
        new("Nist80088_1PassVerify", "NIST 800-88 · 1-Pass + Verify"),
        new("PqcCryptoStream_Ssd",   "PQC Cipherstream · 2-Pass (SSD)"),
        new("HmgIs5_3Pass",          "UK HMG IS5 · 3-Pass + Verify"),
        new("Dod522022MEce_7Pass",   "DoD 5220.22-M ECE · 7-Pass"),
        new("Schneier_7Pass",        "Bruce Schneier · 7-Pass"),
        new("Vsitr_7Pass",           "German VSITR · 7-Pass"),
        new("Gutmann_35Pass",        "Peter Gutmann · 35-Pass"),
    ];

    private static readonly ComboOption[] UsbExistingDataOptions =
    [
        new("seal", "Keep & Encrypt Existing Files"),
        new("wipe", "Wipe Existing Files Off Drive"),
    ];

    private static readonly ComboOption[] AppVaultAuthModeOptions =
    [
        new("PasswordOnly",        "Password Only (Argon2id 64 MiB)"),
        new("WindowsHelloTpm",     "Windows Hello / PIN (TPM Seal)"),
        new("TotpOnlyTpm",         "Phone 2FA Code Only (QR + TPM)"),
        new("PasswordAndTotp",     "Password + Phone 2FA (QR Code)"),
        new("WindowsHelloAndTotp", "Windows Hello + Phone 2FA (QR)"),
    ];

    private static readonly ComboOption[] IdleAutoLockOptions =
    [
        new("0",   "Off · App Close & Win+L Only"),
        new("5",   "5 minutes idle"),
        new("15",  "15 minutes idle"),
        new("30",  "30 minutes idle"),
        new("60",  "60 minutes idle"),
    ];

    private sealed record SelectedTargetRow(
        string FullPath,
        string DriveLabel,
        string DirectoryLocation,
        string DisplayNames,
        string CountAndTypeText,
        int FileCount,
        long TotalBytes,
        bool IsDirectory,
        DateTime ModifiedLocal);

    private FortressUiSettings _settings;
    private FortressThemePreset _preset;
    private readonly string _settingsFilePath;
    private readonly string _keyringDir;

    // ZERO default directory pre-loaded on startup! Populated ONLY when user selects files/folders.
    private readonly List<SelectedTargetRow> _selectedTargets = [];

    // Active archive browse session
    private string? _browsingArchivePath;
    private string? _browsingArchivePassphraseInMem;
    private List<ArchiveListingItem> _browsedArchiveEntries = [];
    private readonly HashSet<string> _selectedArchiveEntryPaths = new(StringComparer.OrdinalIgnoreCase);
    private string _draftBrowseFilter = "";

    private string _activeMode = "Add";
    private string _footerStatus = "Ready · QZip (.qz) Post-Quantum Default";
    private bool _launchedFromShellQuickAction;
    private bool _windowClosed;
    public bool IsLaunchedFromShellQuickAction => _launchedFromShellQuickAction;

    // Preserved non-secret Add drafts
    private string _draftArchiveOutput = "";
    private string _draftFormat = "qz";
    private string _draftLevel = "5";
    private string _draftMethod = "ZSTD";
    private string _draftDict = "16";
    private string _draftWord = "64";
    private string _draftSolid = "2g";
    private string _draftThreads = "0";
    private string _draftSplit = "0";
    private string _draftUpdate = "AddAndReplace";
    private bool _draftParity;
    private bool _draftSfx;
    private bool _draftDeleteSource;
    private string _draftAccess = "Passphrase";
    private string _draftRecipientKeyId = "";
    private bool _draftEncryptNames = true;
    private string _draftCipher = "CASCADE-AES256GCM-CHACHA20";
    private string _draftKdf = "65536";
    private string _draftSignatureKeyId = "";
    private bool _draftTestAfterCreate = true;
    private bool _draftSeparateArchivePerTarget;

    // Extract / Test / Checksum / Keys / Tools / Settings drafts
    private string _draftTargetArchive = "";
    private string _draftExtractDest = "";
    private string _draftExtractPaths = "FullPathnames";
    private string _draftExtractCollision = "Ask";
    private string _draftHashAlgo = "ALL";
    private string _lastTestOutput = "";
    private string _lastChecksumOutput = "";
    private string _lastToolOutput = "";
    private string _draftKeyPurpose = "KEM";
    private string _draftKeyLabel = "ops-key";
    private string _draftKeyProfile = "P384-MLKEM1024";
    private string _draftInstallScope = "user";

    // Counter-Forensic Cleaner drafts
    private List<DriveWipeTargetInfo>? _auditCleanerVolumesOverride;
    private string _draftCleanerDriveRoot = "";
    private string _draftCleanerWipeMode = "FreeSpaceOnly";
    private string _draftCleanerStandard = "Dod522022M_3Pass";
    private bool _draftCleanerScrubMft = true;
    private bool _draftCleanerVerify = true;
    private bool _draftCleanerScrubAds = true;
    private bool _draftScrubRecycleBin = true;
    private bool _draftScrubRecent = true;
    private bool _draftScrubClipboard = true;
    private bool _draftScrubTemp = true;
    private bool _draftScrubThumbs;
    private bool _draftScrubDns = true;
    private string _lastCleanerOutput = "";

    // USB vault state & live open/unlocked session telemetry
    private List<RemovableUsbDriveInfo> _detectedUsbDrives = [];
    private readonly List<(string Root, string Label, string UniqueId, long TotalBytes)> _mountedUsbFolders = [];
    private readonly HashSet<string> _selectedUsbRoots = new(StringComparer.OrdinalIgnoreCase);

    // Live open USB vault session (zeroized on Lock / USB unplug / window close)
    private string? _openUsbVaultSeedRoot;
    private string? _openUsbVaultArrayUuid;
    private int _openUsbVaultMemberCount = 1;
    private int _activeMainVaultIoCount;
    private byte[]? _openUsbVaultDek;
    private int _openUsbVaultEpoch;
    private List<VaultFileItem> _openUsbVaultFiles = [];
    private readonly Avalonia.Threading.DispatcherTimer _usbQuorumWatchTimer;
    private CancellationTokenSource? _usbLooseProbeCts;
    private UsbTopology3DControl? _activeUsb3DStage;

    // New USB vault provisioning drafts
    private string _draftUsbLabel = "QUBIT-VAULT-USB";
    private bool _draftUsbIncludeApp = true;
    private bool _draftUsbSystemLock;
    private bool _draftUsbTotp;
    private bool _draftUsbSso;
    private string _draftUsbSsoSubject = "";
    private string _draftUsbQuota = "98";
    private string _draftUsbChaff = "0";
    private bool _draftUsbShredExisting = true;
    private bool _draftUsbWipeExisting;
    private bool _draftUsbScrubFreeSpace;
    private bool _draftUsbRecoveryKey;
    private bool _draftUsbSelfDestruct;
    private string _draftUsbSdMaxTries = "5";
    private string _draftUsbSdTimer = "120";
    private string _draftUsbSdIdleDays = "0";
    private bool _draftUsbSdWipeOnUnauthSystem = true;

    // PQC App Vault ("App Shield") drafts & audit override
    private AppVaultCandidateInspection? _appVaultCandidate;
    private string _draftAppVaultName = "";
    private bool _draftAppVaultSealProgram = true;
    private bool _draftAppVaultSealRoaming = true;
    private string _draftAppVaultRoamingPath = "";
    private bool _draftAppVaultSealLocal = true;
    private string _draftAppVaultLocalPath = "";
    private bool _draftAppVaultCreateShortcut = true;
    private string _draftAppVaultAuthMode = "PasswordOnly";
    private bool _draftAppVaultAutoSealOnLock = true;
    private string _draftAppVaultIdleMins = "0";
    private string? _auditAppVaultStateDirOverride;
    private readonly Action<string> _hostSessionLockHandler;

    private TextBlock? _footerRightTxt;

    public MainWindow(FortressUiSettings? initialSettings = null, string? settingsPathOverride = null)
    {
        _settingsFilePath = settingsPathOverride ?? ThemeManager.DefaultSettingsPath;
        _settings = initialSettings ?? ThemeManager.Load(_settingsFilePath);
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        _keyringDir = Path.Combine(CrossPlatformAuth.DefaultUserStateDir, "keyring_cs");
        Directory.CreateDirectory(_keyringDir);

        var st = ShellIntegration.GetStatus();
        if (string.Equals(st.InstalledScope, "System", StringComparison.OrdinalIgnoreCase))
            _draftInstallScope = "system";

        Icon = BrandAssets.GetWindowIcon();
        Title = $"QZip {Program.VersionString} — Qubit Vault Post-Quantum 7-Zip & 3D Multi-USB RAID-0";
        Width = 1440;
        Height = 995;
        MinWidth = 980;
        MinHeight = 680;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        DragDrop.SetAllowDrop(this, true);
        AddHandler(DragDrop.DropEvent, OnWindowDragDrop);

        HostSessionLockMonitor.EnsureStarted();
        _hostSessionLockHandler = reason =>
        {
            if (!_settings.AutoLockOnScreenLockOrSleep) return;
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                if (_windowClosed || Volatile.Read(ref _activeMainVaultIoCount) > 0 || StepDialogs.ActiveProgressWindow is not null)
                    return;
                bool hadSecret = _openUsbVaultDek is not null || !string.IsNullOrEmpty(_browsingArchivePassphraseInMem);
                if (hadSecret)
                {
                    _browsingArchivePassphraseInMem = null;
                    LockOpenUsbVaultSession(rebuild: true);
                    SetFooterStatus($"Auto-locked active vault session ({reason}).");
                }
            });
        };
        HostSessionLockMonitor.SessionLockedOrSuspending += _hostSessionLockHandler;

        _usbQuorumWatchTimer = new Avalonia.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _usbQuorumWatchTimer.Tick += (_, _) => MonitorOpenUsbVaultQuorum();
        _usbQuorumWatchTimer.Start();

        Closing += (_, _) =>
        {
            _windowClosed = true;
            _usbQuorumWatchTimer.Stop();
            CancelPendingUsbLooseProbe();
            _activeUsb3DStage?.StopAnimation();
        };

        Closed += (_, _) =>
        {
            _windowClosed = true;
            _usbQuorumWatchTimer.Stop();
            CancelPendingUsbLooseProbe();
            _activeUsb3DStage?.StopAnimation();
            HostSessionLockMonitor.SessionLockedOrSuspending -= _hostSessionLockHandler;
            _browsingArchivePassphraseInMem = null;
            LockOpenUsbVaultSession(rebuild: false);
        };

        RefreshDetectedUsbDrives();
        RebuildUi();
    }

    public void ConfigureStartupAction(string actionFlag, string targetPath) =>
        ConfigureStartupActions(actionFlag, [targetPath]);

    public void ConfigureStartupActions(string actionFlag, IReadOnlyList<string> targetPaths)
    {
        if (targetPaths is null || targetPaths.Count == 0)
            return;

        _launchedFromShellQuickAction = actionFlag is "--add-dialog" or "--extract-dialog" or "--wipe-drive";

        string firstFull = Path.GetFullPath(Program.ValidateCliPath(targetPaths[0], actionFlag));
        if (actionFlag == "--app-vault-setup" && File.Exists(firstFull))
        {
            _activeMode = "App vault";
            TryInspectAppVaultCandidate(firstFull);
            RebuildUi();
            return;
        }

        if (actionFlag == "--wipe-drive")
        {
            string driveRoot = Path.GetPathRoot(firstFull) ?? firstFull;
            _auditCleanerVolumesOverride = null;
            _draftCleanerDriveRoot = driveRoot;
            _activeMode = "Cleaner";
            SetFooterStatus($"Selected drive {driveRoot} in Counter-Forensic Cleaner — choose Wipe Mode and Overwrite Standard.");
            RebuildUi();
            return;
        }

        if (actionFlag == "--usb-target" && Directory.Exists(firstFull))
        {
            _selectedUsbRoots.Clear();
            foreach (string raw in targetPaths)
            {
                string fullUsb = Path.GetFullPath(Program.ValidateCliPath(raw, actionFlag));
                if (Directory.Exists(fullUsb))
                {
                    RegisterMountedUsbFolder(fullUsb);
                    _selectedUsbRoots.Add(fullUsb);
                }
            }
            _activeMode = "USB vault";
            RebuildUi();
            return;
        }

        foreach (string raw in targetPaths)
        {
            string full = Path.GetFullPath(Program.ValidateCliPath(raw, actionFlag));
            if (Directory.Exists(full) || File.Exists(full))
            {
                AddTargetPath(full);
                if (string.IsNullOrEmpty(_draftTargetArchive) && File.Exists(full) && ShellIntegration.IsSupportedArchiveExtension(full))
                {
                    _draftTargetArchive = full;
                    _draftExtractDest = Path.Combine(Path.GetDirectoryName(full) ?? ".", Path.GetFileNameWithoutExtension(full));
                }
            }
        }

        if (_selectedTargets.Count > 0)
        {
            switch (actionFlag)
            {
                case "--extract-dialog":
                    _activeMode = "Extract";
                    break;
                case "--open-archive":
                    _activeMode = "Browse";
                    if (File.Exists(firstFull))
                    {
                        if (!CodecsAndVolumes.IsQZipContainerPath(firstFull))
                        {
                            TryLoadArchiveEntries(firstFull, null);
                        }
                        else
                        {
                            try
                            {
                                var slots = CodecsAndVolumes.InspectQZipHeaderSlots(firstFull);
                                if (!slots.ContainsKey("argon2id"))
                                    TryLoadArchiveEntries(firstFull, null);
                            }
                            catch { /* encrypted archive requiring user unlock */ }
                        }
                    }
                    break;
                default:
                    _activeMode = "Add";
                    if (_selectedTargets.Count > 1)
                        _draftSeparateArchivePerTarget = true;
                    break;
            }
        }
        RebuildUi();
    }

    // =========================================================================
    // HEADLESS AUDIT & TEST HELPERS (ZERO HARDCODED SAMPLE DATA)
    // =========================================================================
    public void ClearTargetsForAudit()
    {
        _launchedFromShellQuickAction = false;
        _selectedTargets.Clear();
        _draftArchiveOutput = "";
        RebuildUi();
    }

    public void AddTargetsForAudit(IReadOnlyList<string> realPaths, string? archiveOutputOverride = null)
    {
        _selectedTargets.Clear();
        foreach (string p in realPaths)
            AddTargetPath(p);
        if (!string.IsNullOrWhiteSpace(archiveOutputOverride))
            _draftArchiveOutput = archiveOutputOverride;
        RebuildUi();
    }

    public void ConfigureUsbStageForAudit(
        IReadOnlyList<(string Path, string DeviceName, string UniqueId, long CapacityBytes)> simulatedUsbs,
        string? unlockPassphrase = null)
    {
        LockOpenUsbVaultSession(rebuild: false);
        _detectedUsbDrives.Clear();
        _mountedUsbFolders.Clear();
        _selectedUsbRoots.Clear();

        foreach (var u in simulatedUsbs)
        {
            string full = Path.GetFullPath(u.Path);
            _mountedUsbFolders.Add((full, u.DeviceName, u.UniqueId, u.CapacityBytes));
            _selectedUsbRoots.Add(full);
        }

        _activeMode = "USB vault";
        if (!string.IsNullOrEmpty(unlockPassphrase) && simulatedUsbs.Count > 0)
        {
            string seed = Path.GetFullPath(simulatedUsbs[0].Path);
            var extraRoots = simulatedUsbs.Select(x => Path.GetFullPath(x.Path)).ToList();
            if (File.Exists(Path.Combine(seed, UsbVaultEngine.VaultDirName, "vault_header.json")))
            {
                var (dek, info) = UsbVaultEngine.AuthenticateUsbVault(seed, unlockPassphrase, extraSearchRoots: extraRoots);
                _openUsbVaultSeedRoot = seed;
                _openUsbVaultArrayUuid = info["array_uuid"]?.GetValue<string>();
                _openUsbVaultMemberCount = info["member_count"]?.GetValue<int>() ?? 1;
                _openUsbVaultDek = dek;
                _openUsbVaultEpoch = info["pfs_ratchet_epoch"]?.GetValue<int>() ?? 1;
                _openUsbVaultFiles = UsbVaultEngine.VaultListFiles(seed, dek, extraRoots).ToList();
            }
        }
        RebuildUi();
    }

    public void SelectPageForAudit(string pageName, string? usbTargetsPreview = null, bool expandSelfDestruct = false, string? archiveSubtab = null)
    {
        _ = archiveSubtab;
        if (expandSelfDestruct) _draftUsbSelfDestruct = true;
        if (usbTargetsPreview is not null)
        {
            foreach (string p in SplitPaths(usbTargetsPreview))
            {
                if (Directory.Exists(p))
                {
                    RegisterMountedUsbFolder(p);
                    _selectedUsbRoots.Add(Path.GetFullPath(p));
                }
            }
        }
        _activeMode = pageName.Trim().ToLowerInvariant() switch
        {
            "extract"                 => "Extract",
            "test"                    => "Test",
            "browse"                  => "Browse",
            "checksum"                => "Checksum",
            "usbvault" or "usb vault" => "USB vault",
            "appvault" or "app vault" => "App vault",
            "cleaner"                 => "Cleaner",
            "keyring" or "keys"       => "Keys",
            "tools"                   => "Tools",
            "settings"                => "Settings",
            _                         => "Add",
        };
        RebuildUi();
    }

    public void ApplyThemeForAudit(bool lightMode)
    {
        _settings.ThemeId = lightMode ? "qubit_vault_light" : "qubit_vault_dark";
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        RebuildUi();
    }

    public void ConfigureCleanerForAudit(
        IReadOnlyList<DriveWipeTargetInfo> syntheticVolumes,
        IReadOnlyList<string>? targetPaths = null,
        string? sampleReceipt = null)
    {
        _auditCleanerVolumesOverride = syntheticVolumes.ToList();
        if (_auditCleanerVolumesOverride.Count > 0)
            _draftCleanerDriveRoot = _auditCleanerVolumesOverride[0].RootPath;
        _selectedTargets.Clear();
        if (targetPaths is not null)
        {
            foreach (string p in targetPaths)
                AddTargetPath(p);
        }
        _lastCleanerOutput = sampleReceipt ?? "";
        _activeMode = "Cleaner";
        RebuildUi();
    }

    public void ConfigureAppVaultForAudit(
        string? stateDirOverride,
        string? candidateExeOrShortcutPath = null,
        string? neutralRoamingOverride = null,
        string? neutralLocalOverride = null)
    {
        _auditAppVaultStateDirOverride = stateDirOverride;
        if (!string.IsNullOrWhiteSpace(candidateExeOrShortcutPath) && File.Exists(candidateExeOrShortcutPath))
            TryInspectAppVaultCandidate(candidateExeOrShortcutPath);
        if (neutralRoamingOverride is not null)
        {
            _draftAppVaultRoamingPath = neutralRoamingOverride;
            _draftAppVaultSealRoaming = neutralRoamingOverride.Length > 0;
        }
        if (neutralLocalOverride is not null)
        {
            _draftAppVaultLocalPath = neutralLocalOverride;
            _draftAppVaultSealLocal = neutralLocalOverride.Length > 0;
        }
        _activeMode = "App vault";
        RebuildUi();
    }

    private void TryInspectAppVaultCandidate(string shortcutOrBinaryPath)
    {
        try
        {
            string? existingVid = AppVaultEngine.TryExtractVaultIdFromShortcut(shortcutOrBinaryPath);
            if (!string.IsNullOrWhiteSpace(existingVid))
            {
                _appVaultCandidate = null;
                SetFooterStatus($"Shortcut belongs to protected App Vault '{existingVid}' — opening Unvault & Restore prompt.");
                if (IsVisible)
                {
                    var unvaultWin = new AppVaultLauncherWindow(existingVid, _settings, closeWhenSealed: true, startInUnvaultMode: true);
                    unvaultWin.VaultStateChanged += () => Avalonia.Threading.Dispatcher.UIThread.Post(RebuildUi);
                    unvaultWin.Show();
                }
                return;
            }

            var cand = AppVaultEngine.InspectCandidateApplication(shortcutOrBinaryPath);
            _appVaultCandidate = cand;
            _draftAppVaultName = cand.AppName;
            _draftAppVaultSealProgram = true;
            _draftAppVaultRoamingPath = cand.DetectedAppDataRoamingDir ?? "";
            _draftAppVaultSealRoaming = !string.IsNullOrEmpty(_draftAppVaultRoamingPath);
            _draftAppVaultLocalPath = cand.DetectedAppDataLocalDir ?? "";
            _draftAppVaultSealLocal = !string.IsNullOrEmpty(_draftAppVaultLocalPath);
            SetFooterStatus($"Inspected '{cand.AppName}' ({cand.EstimatedFileCount:N0} files · {FormatHumanBytes(cand.EstimatedTotalBytes)}).");
        }
        catch (Exception ex)
        {
            SetFooterStatus($"App Vault inspection notice: {ex.Message}");
        }
    }

    // =========================================================================
    // TARGET SELECTION MANAGEMENT (NO DEFAULT DIRECTORY ON STARTUP!)
    // =========================================================================
    private static string NormalizeUserTargetPath(string rawPath)
    {
        string cleaned = (rawPath ?? "").Trim().Trim('"').Trim();
        string expanded = Environment.ExpandEnvironmentVariables(cleaned);
        string full = Path.GetFullPath(expanded);
        string root = Path.GetPathRoot(full) ?? "";
        if (full.Length > root.Length)
            full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return full;
    }

    private async Task AddTargetPathsAsync(IEnumerable<string> rawPaths, bool replaceExisting = false)
    {
        var list = rawPaths.Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
        if (list.Count == 0) return;
        SetFooterStatus("Scanning selected target(s)…");
        if (replaceExisting) _selectedTargets.Clear();

        var (_, _, cancelled) = await StepDialogs.RunAutoClosingProgressIfSlowAsync(
            this,
            _preset,
            _settings,
            $"Scanning {list.Count} Selected Target(s)…",
            () => Task.Run(() =>
            {
                for (int i = 0; i < list.Count; i++)
                {
                    OperationProgressContext.ThrowIfCancellationRequested();
                    string p = list[i];
                    OperationProgressContext.Report(5 + (i * 90) / Math.Max(1, list.Count), $"Scanning [{i + 1}/{list.Count}]: {Path.GetFileName(p.TrimEnd('\\', '/'))}");
                    AddTargetPath(p);
                }
                return true;
            }),
            SetFooterStatus);

        SetFooterStatus(cancelled ? "Target scan cancelled." : $"Selected {_selectedTargets.Count} target(s).");
        RebuildUi();
    }

    private void AddTargetPath(string rawPath)
    {
        string full = NormalizeUserTargetPath(rawPath);
        if (_selectedTargets.Any(t => string.Equals(t.FullPath, full, StringComparison.OrdinalIgnoreCase)))
            return;

        string drive = Path.GetPathRoot(full) ?? "/";
        if (Directory.Exists(full))
        {
            var di = new DirectoryInfo(full);
            string parentLoc = di.Parent?.FullName ?? drive;
            CodecsAndVolumes.PurgeOrphanStagingFilesInDirectory(full);
            CodecsAndVolumes.PurgeOrphanStagingFilesInDirectory(di.Parent?.FullName);
            string cleanDirName = full.Length <= drive.Length
                ? ("Drive_" + drive.TrimEnd(':', '\\', '/'))
                : di.Name;
            int fileCount = 0;
            long totalBytes = 0;
            var sampleFiles = new List<string>(3);
            try
            {
                foreach (var fi in di.EnumerateFiles("*", CodecsAndVolumes.SafeRecursiveEnumOpts))
                {
                    if ((fileCount & 511) == 0)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        if (fileCount > 0)
                        {
                            int estPct = Math.Min(96, 10 + (fileCount / 500));
                            OperationProgressContext.Report(estPct, $"Scanning '{cleanDirName}' ({fileCount:N0} files · {FormatHumanBytes(totalBytes)})…");
                        }
                    }
                    if (CodecsAndVolumes.IsInternalStagingFileName(fi.Name))
                        continue;
                    fileCount++;
                    totalBytes += fi.Length;
                    if (sampleFiles.Count < 3) sampleFiles.Add(fi.Name);
                }
            }
            catch { /* inaccessible subfolder */ }

            string preview = sampleFiles.Count == 0
                ? $"{cleanDirName}\\ (empty directory)"
                : $"{cleanDirName}\\ ({string.Join(", ", sampleFiles)}{(fileCount > sampleFiles.Count ? ", …" : "")})";

            _selectedTargets.Add(new SelectedTargetRow(
                full,
                drive,
                parentLoc,
                preview,
                $"Directory · {fileCount:N0} file(s)",
                fileCount,
                totalBytes,
                IsDirectory: true,
                di.LastWriteTime));

            if (string.IsNullOrWhiteSpace(_draftArchiveOutput))
            {
                if (full.Length <= drive.Length)
                {
                    string desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    string safeDir = !string.IsNullOrWhiteSpace(desk) && Directory.Exists(desk) ? desk : Path.GetTempPath();
                    string drvTag = drive.TrimEnd(':', '\\', '/');
                    _draftArchiveOutput = Path.Combine(safeDir, $"{(string.IsNullOrEmpty(drvTag) ? "Root" : drvTag + "_")}.{_draftFormat}");
                }
                else
                {
                    _draftArchiveOutput = Path.Combine(parentLoc, $"{cleanDirName}.{_draftFormat}");
                }
            }
        }
        else if (File.Exists(full))
        {
            var fi = new FileInfo(full);
            string dirLoc = fi.DirectoryName ?? drive;
            string kind = ClassifyFileType(fi.Name);

            _selectedTargets.Add(new SelectedTargetRow(
                full,
                drive,
                dirLoc,
                fi.Name,
                $"1 file · {kind}",
                1,
                fi.Length,
                IsDirectory: false,
                fi.LastWriteTime));

            if (string.IsNullOrWhiteSpace(_draftArchiveOutput))
                _draftArchiveOutput = Path.Combine(dirLoc, $"{Path.GetFileNameWithoutExtension(fi.Name)}.{_draftFormat}");

            if (ShellIntegration.IsSupportedArchiveExtension(full) && string.IsNullOrWhiteSpace(_draftTargetArchive))
            {
                _draftTargetArchive = full;
                _draftExtractDest = Path.Combine(dirLoc, CodecsAndVolumes.GetCleanArchiveStemName(fi.Name));
            }
        }
    }

    private void RegisterMountedUsbFolder(string path)
    {
        string full = Path.GetFullPath(path);
        if (_mountedUsbFolders.Any(m => string.Equals(m.Root, full, StringComparison.OrdinalIgnoreCase)))
            return;
        string name = Path.GetFileName(full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (string.IsNullOrEmpty(name)) name = full;

        string? arrId = null;
        int mIdx = 0;
        long totalB = 64L * 1024 * 1024 * 1024;
        try
        {
            var di = new DriveInfo(Path.GetPathRoot(full) ?? full);
            if (di.IsReady) totalB = di.TotalSize;
        }
        catch { }

        string hdrP = Path.Combine(full, UsbVaultEngine.VaultDirName, "vault_header.json");
        if (File.Exists(hdrP))
        {
            try
            {
                var h = JsonNode.Parse(File.ReadAllText(hdrP))?.AsObject();
                arrId = h?["array_uuid"]?.GetValue<string>();
                mIdx = h?["member_index"]?.GetValue<int>() ?? 0;
                name = h?["vault_label"]?.GetValue<string>() ?? name;
            }
            catch { }
        }
        string uid = UsbVaultEngine.QueryVolumeUniqueId(full, totalB, arrId, mIdx);
        _mountedUsbFolders.Add((full, name, uid, totalB));
    }

    private void CancelPendingUsbLooseProbe()
    {
        var prev = Interlocked.Exchange(ref _usbLooseProbeCts, null);
        if (prev is not null)
        {
            try { prev.Cancel(); } catch { }
            try { prev.Dispose(); } catch { }
        }
    }

    private void RefreshDetectedUsbDrives()
    {
        try
        {
            _detectedUsbDrives = UsbVaultEngine.ScanUsbStorage(includeUnmountedDiskHints: false).MountedDrives.ToList();
            foreach (var d in _detectedUsbDrives)
            {
                if (d.HasPqcVault && _selectedUsbRoots.Count == 0)
                    _selectedUsbRoots.Add(d.RootPath);
            }
            // Only auto-preselect a single uninitialized USB stick when <= 512 GB (typical flash thumb drive) —
            // never auto-check a user's multi-terabyte external USB backup hard drive without an explicit click!
            if (_selectedUsbRoots.Count == 0 &&
                _detectedUsbDrives.Count == 1 &&
                _detectedUsbDrives[0].TotalBytes <= 512L * 1024 * 1024 * 1024)
            {
                _selectedUsbRoots.Add(_detectedUsbDrives[0].RootPath);
            }
        }
        catch
        {
            _detectedUsbDrives = [];
        }
    }

    private void MonitorOpenUsbVaultQuorum()
    {
        if (Volatile.Read(ref _activeMainVaultIoCount) > 0 || StepDialogs.ActiveProgressWindow is not null || CounterForensicCleaner.IsElevatedWipeActiveOnHost())
            return;

        if (_settings.IdleAutoLockMinutes > 0 &&
            (_openUsbVaultDek is not null || !string.IsNullOrEmpty(_browsingArchivePassphraseInMem)) &&
            HostSessionLockMonitor.GetUserIdleSeconds() >= _settings.IdleAutoLockMinutes * 60.0)
        {
            _browsingArchivePassphraseInMem = null;
            LockOpenUsbVaultSession(rebuild: true);
            SetFooterStatus($"Auto-locked session after {_settings.IdleAutoLockMinutes} min of inactivity.");
            return;
        }

        if (_openUsbVaultDek is null || string.IsNullOrEmpty(_openUsbVaultSeedRoot))
            return;

        var extraRoots = _detectedUsbDrives.Select(d => d.RootPath)
            .Concat(_mountedUsbFolders.Select(m => m.Root))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var q = UsbVaultEngine.CheckUnlockedVaultQuorum(
            _openUsbVaultArrayUuid, _openUsbVaultSeedRoot, _openUsbVaultMemberCount, extraRoots);

        if (!q.QuorumIntact)
        {
            string? survivingArr = _openUsbVaultArrayUuid;
            LockOpenUsbVaultSession(rebuild: false);
            _openUsbVaultArrayUuid = survivingArr;
            RefreshDetectedUsbDrives();
            SetFooterStatus($"Auto-locked USB Vault: drive unplugged ({q.AttachedCount}/{q.RequiredCount} attached). Re-insert into ANY USB port to unlock.");
            RebuildUi();
        }
        else if (!string.IsNullOrEmpty(q.ActiveSeedRoot))
        {
            _openUsbVaultSeedRoot = q.ActiveSeedRoot;
        }
    }

    private void LockOpenUsbVaultSession(bool rebuild = true)
    {
        if (_openUsbVaultDek is not null)
        {
            CryptoEngine.Zeroize(_openUsbVaultDek);
            _openUsbVaultDek = null;
        }
        _openUsbVaultSeedRoot = null;
        _openUsbVaultArrayUuid = null;
        _openUsbVaultMemberCount = 1;
        _openUsbVaultEpoch = 0;
        _openUsbVaultFiles = [];
        if (rebuild) RebuildUi();
    }

    private void ToggleLightDarkMode()
    {
        _settings.ThemeId = _preset.IsLight ? "qubit_vault_dark" : "qubit_vault_light";
        _settings = ThemeManager.Save(_settings, _settingsFilePath);
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        RebuildUi();
    }

    private void SetFooterStatus(string message)
    {
        _footerStatus = message;
        if (_footerRightTxt is not null)
            _footerRightTxt.Text = message;
    }

    // =========================================================================
    // MAIN FULL-WIDTH SHELL REBUILD
    // =========================================================================
    private void RebuildUi()
    {
        if (_windowClosed)
            return;

        CancelPendingUsbLooseProbe();
        if (_activeUsb3DStage is not null)
        {
            _activeUsb3DStage.StopAnimation();
            _activeUsb3DStage = null;
        }
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness);
        FontSize = _settings.FontBodyPx;
        ThemeManager.ApplyInteractiveHoverStyles(this, _preset, _settings);

        bool showBottomTargetTable = _activeMode is "Add" or "Extract" or "Test" or "Checksum" or "Cleaner";

        var shell = new Grid
        {
            RowDefinitions = showBottomTargetTable
                ? new RowDefinitions("Auto,Auto,*,225,Auto")
                : new RowDefinitions("Auto,Auto,*,Auto"),
        };

        // Row 0: Panoramic Top Brand Header + Light/Dark Icon + Settings + About
        shell.Children.Add(BuildTopBrandHeader());

        // Row 1: 74 px Labeled Colored-Icon Page Toolbar
        var toolbar = BuildActionToolbar();
        Grid.SetRow(toolbar, 1);
        shell.Children.Add(toolbar);

        // Row 2: Full-Width Active Page & Options Surface
        var pageHost = BuildFullWidthActivePage();
        Grid.SetRow(pageHost, 2);
        shell.Children.Add(pageHost);

        if (showBottomTargetTable)
        {
            var bottomTable = BuildBottomSelectedTargetsTable();
            Grid.SetRow(bottomTable, 3);
            shell.Children.Add(bottomTable);

            var footer = BuildBottomAttributionFooter();
            Grid.SetRow(footer, 4);
            shell.Children.Add(footer);
        }
        else
        {
            var footer = BuildBottomAttributionFooter();
            Grid.SetRow(footer, 3);
            shell.Children.Add(footer);
        }

        Content = shell;
    }

    // -------------------------------------------------------------------------
    // ROW 0: TOP BRAND HEADER BANNER + LIGHT/DARK ICON + SETTINGS + ABOUT
    // -------------------------------------------------------------------------
    private Control BuildTopBrandHeader()
    {
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };

        var bannerHost = new Border
        {
            ClipToBounds = true,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Center,
        };

        if (BrandAssets.GetHeaderBannerBitmap(!_preset.IsLight) is { } headerBmp)
        {
            bannerHost.Child = new Image
            {
                Source = headerBmp,
                MaxHeight = 122,
                Stretch = Stretch.Uniform,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
            };
        }
        grid.Children.Add(bannerHost);

        var themeIconBtn = new Button
        {
            Width = 36,
            Height = 36,
            Padding = new Thickness(0),
            CornerRadius = new CornerRadius(7),
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            Content = MakeSvgIcon(_preset.IsLight ? SvgMoon : SvgSun, 19, _preset.TxtPrimary, null, 1.85),
        };
        themeIconBtn.Classes.Add("pqc-nav");
        ToolTip.SetTip(themeIconBtn, _preset.IsLight ? "Switch to Dark mode" : "Switch to Light mode");
        themeIconBtn.Click += (_, _) => ToggleLightDarkMode();

        var settingsBtn = MakeHeaderUtilityButton("Settings", isActive: _activeMode == "Settings");
        settingsBtn.Click += (_, _) => { _activeMode = "Settings"; RebuildUi(); };

        var aboutBtn = MakeHeaderUtilityButton("About", isActive: false);
        aboutBtn.Click += (_, _) =>
        {
            var dlg = new AboutWindow(_settings);
            dlg.ShowDialog(this);
        };

        var rightBar = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            Margin = new Thickness(12, 0, 22, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Children = { themeIconBtn, settingsBtn, aboutBtn },
        };

        Grid.SetColumn(rightBar, 1);
        grid.Children.Add(rightBar);

        return new Border
        {
            Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 0, 0, 1),
            MinHeight = 92,
            MaxHeight = 126,
            Child = grid,
        };
    }

    private Button MakeHeaderUtilityButton(string label, bool isActive)
    {
        string fgHex = isActive ? (_preset.IsLight ? "#5326BA" : "#E9D5FF") : _preset.TxtPrimary;
        var b = new Button
        {
            Content = Txt(label, 14, FontWeight.Medium, fgHex),
            Height = 36,
            Padding = new Thickness(12, 0),
            CornerRadius = new CornerRadius(7),
            Background = isActive ? ThemeManager.Brush(_preset.MenuBg) : Brushes.Transparent,
            BorderThickness = new Thickness(0),
            VerticalContentAlignment = VerticalAlignment.Center,
        };
        b.Classes.Add("pqc-nav");
        return b;
    }

    // -------------------------------------------------------------------------
    // ROW 1: 74 PX LABELED COLORED-ICON PAGE TOOLBAR
    // -------------------------------------------------------------------------
    private Control BuildActionToolbar()
    {
        var strip = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 4,
            VerticalAlignment = VerticalAlignment.Center,
        };

        foreach (var item in ToolbarItems)
        {
            if (item.DividerBefore)
            {
                strip.Children.Add(new Border
                {
                    Width = 1,
                    Height = 36,
                    Margin = new Thickness(12, 0),
                    Background = ThemeManager.Brush(_preset.BorderSubtle),
                    VerticalAlignment = VerticalAlignment.Center,
                });
            }

            bool active = string.Equals(_activeMode, item.Id, StringComparison.OrdinalIgnoreCase);
            string stroke = _preset.IsLight ? item.StrokeHex : LiftIconHexForDark(item.StrokeHex);
            string labelHex = active ? (_preset.IsLight ? "#5326BA" : "#E9D5FF") : _preset.TxtPrimary;

            var btn = new Button
            {
                MinWidth = 86,
                Height = 62,
                Padding = new Thickness(11, 6, 11, 4),
                CornerRadius = new CornerRadius(7, 7, 0, 0),
                Background = active ? ThemeManager.Brush(_preset.MenuBg) : Brushes.Transparent,
                BorderBrush = active ? ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness) : Brushes.Transparent,
                BorderThickness = new Thickness(0, 0, 0, 3),
                HorizontalContentAlignment = HorizontalAlignment.Center,
                VerticalContentAlignment = VerticalAlignment.Center,
                Content = new StackPanel
                {
                    Spacing = 5,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    Children =
                    {
                        MakeSvgIcon(item.Svg, 26, stroke, item.FillHex, item.StrokeW),
                        new TextBlock
                        {
                            Text = item.Label,
                            FontSize = 13,
                            FontWeight = FontWeight.SemiBold,
                            Foreground = ThemeManager.Brush(labelHex),
                            HorizontalAlignment = HorizontalAlignment.Center,
                        },
                    },
                },
            };
            btn.Classes.Add("pqc-nav");
            string modeTarget = item.Id;
            btn.Click += async (_, _) => await HandleToolbarButtonClickAsync(modeTarget);
            strip.Children.Add(btn);
        }

        return new Border
        {
            Height = 74,
            Padding = new Thickness(18, 0),
            Background = ThemeManager.Brush(_preset.ChromeBg, _settings.MasterBrightness),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 0, 0, 1),
            Child = strip,
        };
    }

    public async Task HandleToolbarButtonClickAsync(string modeTarget)
    {
        bool wasAlreadyActive = string.Equals(_activeMode, modeTarget, StringComparison.OrdinalIgnoreCase);
        if (modeTarget == "USB vault")
        {
            RefreshDetectedUsbDrives();
            if (wasAlreadyActive)
                SetFooterStatus($"USB bus scan complete: {_detectedUsbDrives.Count} removable USB drive(s) connected.");
        }

        _activeMode = modeTarget;
        RebuildUi();

        if (!wasAlreadyActive)
            return;

        // Clicking the active toolbar command button acts like 7-Zip's primary command button (opens target/archive popup!)
        if (modeTarget is "Add" or "Checksum" or "Cleaner")
        {
            string dlgTitle = modeTarget switch
            {
                "Add"     => "Add Directory or File(s) to Archive",
                "Cleaner" => "Select File(s) or Folder(s) to Permanently Shred",
                _         => "Add Directory or File(s) for Checksum",
            };
            var picked = await StepDialogs.PromptAddTargetsDialogAsync(this, _preset, _settings, dlgTitle, allowDirectories: true, allowFiles: true);
            if (picked.Count > 0)
                await AddTargetPathsAsync(picked);
        }
        else if (modeTarget is "Extract" or "Test")
        {
            string dlgTitle = modeTarget == "Extract" ? "Select Archive to Extract" : "Select Archive to Test";
            var picked = await StepDialogs.PromptAddTargetsDialogAsync(this, _preset, _settings, dlgTitle, allowDirectories: false, allowFiles: true);
            if (picked.Count > 0)
                await AddTargetPathsAsync(picked, replaceExisting: true);
        }
        else if (modeTarget == "Browse")
        {
            var picked = await StepDialogs.PromptAddTargetsDialogAsync(this, _preset, _settings, "Open Archive to Browse", allowDirectories: false, allowFiles: true);
            if (picked.Count > 0)
                await LoadArchiveIntoBrowserAsync(picked[0]);
        }
        else if (modeTarget == "App vault")
        {
            var picked = await StepDialogs.PromptAddTargetsDialogAsync(this, _preset, _settings, "Select Application Shortcut (.lnk) or Executable (.exe)", allowDirectories: false, allowFiles: true);
            if (picked.Count > 0)
            {
                TryInspectAppVaultCandidate(picked[0]);
                RebuildUi();
            }
        }
    }

    private async Task LoadArchiveIntoBrowserAsync(string archivePath)
    {
        string? pw = await PromptPassphraseIfNeededAsync(archivePath, $"Unlock {Path.GetFileName(archivePath)}");
        if (pw == "__CANCELLED__") return;
        var recKey = FindMatchingRecipientPrivateKey();

        var (ok, loaded, _) = await StepDialogs.RunWithProgressModalAsync(
            this,
            _preset,
            _settings,
            $"Loading {Path.GetFileName(archivePath)}…",
            "Archive Loaded",
            "Cannot Browse Archive",
            entries => $"Archive: {archivePath}\nEntries loaded: {entries.Count:N0}",
            () => Task.Run(() =>
            {
                OperationProgressContext.Report(25, $"Authenticating & reading manifest from {Path.GetFileName(archivePath)}…");
                var list = CodecsAndVolumes.ListArchiveEntriesUniversal(archivePath, pw, recKey).ToList();
                OperationProgressContext.Report(95, $"Loaded {list.Count:N0} entries.");
                return list;
            }),
            SetFooterStatus,
            hideOwnerWhileRunning: false);

        if (ok && loaded is not null)
        {
            _browsedArchiveEntries = loaded;
            _browsingArchivePath = archivePath;
            _browsingArchivePassphraseInMem = pw;
            _selectedArchiveEntryPaths.Clear();
            SetFooterStatus($"Loaded {_browsedArchiveEntries.Count} entries from {Path.GetFileName(archivePath)}.");
            RebuildUi();
        }
    }

    private static string LiftIconHexForDark(string lightHex) => lightHex switch
    {
        "#138557" => "#34D399",
        "#2069CE" => "#60A5FA",
        "#128878" => "#2DD4BF",
        "#B77812" => "#FBBF24",
        "#456080" => "#94A3B8",
        "#703BDD" => "#A78BFA",
        "#0D9488" => "#2DD4BF",
        "#C2410C" => "#FB923C",
        "#A76416" => "#F59E0B",
        "#536582" => "#94A3B8",
        _ => lightHex,
    };

    // -------------------------------------------------------------------------
    // ROW 2: FULL-WIDTH PAGE SURFACE (SPACIOUS 2-COLUMN FLUSH SECTIONS)
    // -------------------------------------------------------------------------
    private Control BuildFullWidthActivePage()
    {
        Control pageBody = _activeMode switch
        {
            "Extract"   => BuildFullExtractPage(),
            "Test"      => BuildFullTestPage(),
            "Browse"    => BuildFullBrowsePage(),
            "Checksum"  => BuildFullChecksumPage(),
            "USB vault" => BuildFull3DUsbVaultPage(),
            "App vault" => BuildFullAppVaultPage(),
            "Cleaner"   => BuildFullCleanerPage(),
            "Keys"      => BuildFullKeysPage(),
            "Tools"     => BuildFullToolsPage(),
            "Settings"  => BuildFullSettingsPage(),
            _           => BuildFullAddPage(),
        };

        return new ScrollViewer
        {
            HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
            Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness),
            Content = new Border
            {
                Padding = new Thickness(26, 18, 26, 16),
                Child = pageBody,
            },
        };
    }

    private Control BuildTargetPickerHeaderStrip(string title, string subtitle, bool allowDirectoryPick = true, bool allowMultiFilePick = true, string? customFileBtnLabel = null)
    {
        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            VerticalAlignment = VerticalAlignment.Center,
        };

        if (allowDirectoryPick)
        {
            var dirBtn = MakeOutlineButton("+ Select Directory…", compact: false);
            dirBtn.Width = 175;
            dirBtn.Click += async (_, _) =>
            {
                try
                {
                    var picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
                    {
                        AllowMultiple = true,
                        Title = "Select Directory to Archive",
                    });
                    var paths = picked.Select(StepDialogs.ResolveStorageLocalPath).Where(p => !string.IsNullOrWhiteSpace(p)).Cast<string>().ToList();
                    if (paths.Count > 0)
                        await AddTargetPathsAsync(paths);
                }
                catch (Exception ex)
                {
                    await StepDialogs.ConfirmAsync(this, _preset, _settings, "Folder picker error", ex.Message, "Close");
                }
            };
            actions.Children.Add(dirBtn);
        }

        if (allowMultiFilePick)
        {
            var fileBtn = MakeOutlineButton(customFileBtnLabel ?? "+ Select File(s)…", compact: false);
            fileBtn.Width = 165;
            fileBtn.Click += async (_, _) =>
            {
                try
                {
                    var picked = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
                    {
                        AllowMultiple = customFileBtnLabel is null,
                        Title = customFileBtnLabel ?? "Select File(s)",
                    });
                    var paths = picked.Select(StepDialogs.ResolveStorageLocalPath).Where(p => !string.IsNullOrWhiteSpace(p)).Cast<string>().ToList();
                    if (paths.Count > 0)
                        await AddTargetPathsAsync(paths, replaceExisting: customFileBtnLabel is not null);
                }
                catch (Exception ex)
                {
                    await StepDialogs.ConfirmAsync(this, _preset, _settings, "File picker error", ex.Message, "Close");
                }
            };
            actions.Children.Add(fileBtn);
        }

        var manualBtn = MakeOutlineButton("Enter Path…", compact: false);
        manualBtn.Width = 125;
        manualBtn.Click += async (_, _) =>
        {
            var picked = await StepDialogs.PromptAddTargetsDialogAsync(
                this, _preset, _settings,
                allowDirectoryPick ? "Add Directory or File(s)" : (customFileBtnLabel ?? "Select Archive"),
                allowDirectories: allowDirectoryPick,
                allowFiles: allowMultiFilePick);
            if (picked.Count > 0)
                await AddTargetPathsAsync(picked, replaceExisting: !allowDirectoryPick && customFileBtnLabel is not null);
        };
        actions.Children.Add(manualBtn);

        if (_selectedTargets.Count > 0)
        {
            var clearBtn = MakeOutlineButton("Clear Selected", compact: false);
            clearBtn.Width = 130;
            clearBtn.Click += (_, _) =>
            {
                _selectedTargets.Clear();
                RebuildUi();
            };
            actions.Children.Add(clearBtn);
        }

        var headGrid = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("*,Auto"),
            ColumnSpacing = 16,
            Margin = new Thickness(0, 0, 0, 12),
        };
        headGrid.Children.Add(new StackPanel
        {
            Spacing = 2,
            Children =
            {
                Txt(title, 20, FontWeight.Bold, _preset.TxtPrimary),
                Txt(subtitle, 13, FontWeight.Normal, _preset.TxtSecondary, wrap: true),
            },
        });
        Grid.SetColumn(actions, 1);
        headGrid.Children.Add(actions);
        return headGrid;
    }

    // ===================== PAGE 1: ADD (CREATE ARCHIVE) ======================
    private Control BuildFullAddPage()
    {
        var root = new StackPanel { Spacing = 5 };
        root.Children.Add(BuildTargetPickerHeaderStrip(
            "Create Post-Quantum Archive",
            "Choose a directory or file(s) using the buttons on the right — selected targets appear in the table at the bottom."));

        var cols = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            ColumnSpacing = 32,
        };

        // Left Column: Output Archive & Classic 7-Zip Compression Parameters
        var left = new StackPanel { Spacing = 4 };
        left.Children.Add(FlushSectionHeader("ARCHIVE OUTPUT & 7-ZIP COMPRESSION OPTIONS"));

        bool separateBatchActive = _draftSeparateArchivePerTarget && _selectedTargets.Count > 1;
        string outBoxDisplay = separateBatchActive
            ? $"Batch output: <TargetName>.{_draftFormat} next to each of the {_selectedTargets.Count} selected items"
            : _draftArchiveOutput;

        var outBox = MakeTextInput(outBoxDisplay, "Select a target above or click Save As… to set output .qz path");
        outBox.IsReadOnly = separateBatchActive;
        outBox.TextChanged += (_, _) =>
        {
            if (!separateBatchActive)
                _draftArchiveOutput = outBox.Text ?? "";
        };
        var saveAsBtn = MakeOutlineButton("Save As…", compact: true);
        saveAsBtn.Height = 36;
        saveAsBtn.IsEnabled = !separateBatchActive;
        saveAsBtn.Click += async (_, _) =>
        {
            try
            {
                var f = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
                {
                    DefaultExtension = _draftFormat,
                    SuggestedFileName = string.IsNullOrWhiteSpace(_draftArchiveOutput) ? $"Archive.{_draftFormat}" : Path.GetFileName(_draftArchiveOutput),
                    Title = "Choose Output Archive Path",
                });
                if (StepDialogs.ResolveStorageLocalPath(f) is { Length: > 0 } localOut)
                {
                    _draftArchiveOutput = localOut;
                    outBox.Text = _draftArchiveOutput;
                }
            }
            catch (Exception ex)
            {
                await StepDialogs.ConfirmAsync(this, _preset, _settings, "Save dialog error", ex.Message, "Close");
            }
        };
        var outGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        outGrid.Children.Add(outBox);
        Grid.SetColumn(saveAsBtn, 1);
        outGrid.Children.Add(saveAsBtn);
        left.Children.Add(LabeledField("Output archive path", outGrid));

        var sepEachChk = MakeCheckRow(
            "Create separate archive per selected folder/file (1 password for all)",
            _draftSeparateArchivePerTarget,
            v =>
            {
                _draftSeparateArchivePerTarget = v;
                RebuildUi();
            });
        left.Children.Add(sepEachChk);

        var fmtCombo = MakeOptionCombo(FormatOptions, _draftFormat);
        var lvlCombo = MakeOptionCombo(LevelOptions, _draftLevel);
        lvlCombo.SelectionChanged += (_, _) => { if (lvlCombo.SelectedItem is ComboOption c) _draftLevel = c.Value; };

        bool suppressConfirm = false;
        fmtCombo.SelectionChanged += async (_, _) =>
        {
            if (suppressConfirm || fmtCombo.SelectedItem is not ComboOption nextFmt) return;
            bool wasPqc = _draftFormat is "qz" or "pqc7z";
            bool nextIsPqc = nextFmt.Value is "qz" or "pqc7z";
            if (wasPqc && !nextIsPqc)
            {
                bool ok = await StepDialogs.ConfirmAsync(
                    this, _preset, _settings,
                    "Drop Post-Quantum encryption?",
                    $"Switching to .{nextFmt.Value} disables QZip FIPS 203 ML-KEM-1024 and Cascade AEAD protections. Continue?",
                    $"Use .{nextFmt.Value}");
                if (!ok)
                {
                    suppressConfirm = true;
                    SelectComboValue(fmtCombo, FormatOptions, _draftFormat);
                    suppressConfirm = false;
                    return;
                }
            }
            _draftFormat = nextFmt.Value;
            if (!string.IsNullOrWhiteSpace(_draftArchiveOutput))
                _draftArchiveOutput = SwapArchiveExtension(_draftArchiveOutput, _draftFormat);
            RebuildUi();
        };
        left.Children.Add(TwoColumnFields("Archive format", fmtCombo, "Compression level", lvlCombo));

        var methodCombo = MakeOptionCombo(MethodOptions, _draftMethod);
        methodCombo.SelectionChanged += (_, _) => { if (methodCombo.SelectedItem is ComboOption c) _draftMethod = c.Value; };
        var dictCombo = MakeOptionCombo(DictOptions, _draftDict);
        dictCombo.SelectionChanged += (_, _) => { if (dictCombo.SelectedItem is ComboOption c) _draftDict = c.Value; };
        var wordCombo = MakeOptionCombo(WordOptions, _draftWord);
        wordCombo.SelectionChanged += (_, _) => { if (wordCombo.SelectedItem is ComboOption c) _draftWord = c.Value; };
        left.Children.Add(ThreeColumnFields("Method", methodCombo, "Dictionary", dictCombo, "Word size", wordCombo));

        var solidCombo = MakeOptionCombo(SolidOptions, _draftSolid);
        solidCombo.SelectionChanged += (_, _) => { if (solidCombo.SelectedItem is ComboOption c) _draftSolid = c.Value; };
        int maxT = Math.Max(1, Environment.ProcessorCount);
        var threadOpts = new List<ComboOption> { new("0", $"Auto ({maxT} threads)") };
        for (int t = 1; t <= maxT; t *= 2) threadOpts.Add(new ComboOption(t.ToString(), $"{t}"));
        var threadCombo = MakeOptionCombo(threadOpts, _draftThreads);
        threadCombo.SelectionChanged += (_, _) => { if (threadCombo.SelectedItem is ComboOption c) _draftThreads = c.Value; };
        var splitCombo = MakeOptionCombo(SplitOptions, _draftSplit);
        splitCombo.SelectionChanged += (_, _) => { if (splitCombo.SelectedItem is ComboOption c) _draftSplit = c.Value; };
        left.Children.Add(ThreeColumnFields("Solid block", solidCombo, "CPU threads", threadCombo, "Split volumes", splitCombo));

        var updCombo = MakeOptionCombo(UpdateOptions, _draftUpdate);
        updCombo.SelectionChanged += (_, _) => { if (updCombo.SelectedItem is ComboOption c) _draftUpdate = c.Value; };
        left.Children.Add(LabeledField("Update mode", updCombo));

        var chkRow = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 1, 0, 0) };
        var c1 = MakeCheckRow("Recovery parity (.par)", _draftParity, v => _draftParity = v); c1.Margin = new Thickness(0, 2, 22, 2);
        var c2 = MakeCheckRow("Test archive after creation", _draftTestAfterCreate, v => _draftTestAfterCreate = v); c2.Margin = new Thickness(0, 2, 22, 2);
        var c3 = MakeCheckRow("Delete source after compression", _draftDeleteSource, v => _draftDeleteSource = v); c3.Margin = new Thickness(0, 2, 18, 2);
        chkRow.Children.Add(c1);
        chkRow.Children.Add(c2);
        chkRow.Children.Add(c3);
        if (_draftFormat == "7z")
        {
            var cSfx = MakeCheckRow("Create SFX (.exe)", _draftSfx, v => _draftSfx = v);
            cSfx.Margin = new Thickness(0, 4, 0, 4);
            chkRow.Children.Add(cSfx);
        }
        left.Children.Add(chkRow);

        cols.Children.Add(left);

        // Right Column: Post-Quantum Encryption & Primary Action
        var right = new StackPanel { Spacing = 6 };
        right.Children.Add(FlushSectionHeader("POST-QUANTUM ENCRYPTION & DIGITAL SIGNATURE"));

        bool isPqcFmt = _draftFormat is "qz" or "pqc7z";
        if (isPqcFmt)
        {
            var accessCombo = MakeOptionCombo(AccessMethodOptions, _draftAccess);
            accessCombo.SelectionChanged += (_, _) =>
            {
                if (accessCombo.SelectedItem is ComboOption c && c.Value != _draftAccess)
                {
                    _draftAccess = c.Value;
                    RebuildUi();
                }
            };

            var cipherCombo = MakeOptionCombo(CipherOptions, _draftCipher);
            cipherCombo.IsEnabled = _draftAccess != "NoPassword";
            cipherCombo.SelectionChanged += (_, _) => { if (cipherCombo.SelectedItem is ComboOption c) _draftCipher = c.Value; };
            right.Children.Add(TwoColumnFields("Access method", accessCombo, "Authenticated cipher", cipherCombo));

            var kdfCombo = MakeOptionCombo(KdfOptions, _draftKdf);
            kdfCombo.IsEnabled = _draftAccess is "Passphrase" or "Passphrase+HW";
            kdfCombo.SelectionChanged += (_, _) => { if (kdfCombo.SelectedItem is ComboOption c) _draftKdf = c.Value; };

            var sigList = new List<ComboOption> { new("", "Unsigned") };
            sigList.AddRange(LoadSavedKeys().Where(k => k.Kind == "SIG" && k.HasPriv)
                .Select(k => new ComboOption(k.KeyId, $"{k.KeyId} · {k.Profile}")));
            var sigCombo = MakeOptionCombo(sigList, _draftSignatureKeyId);
            sigCombo.SelectionChanged += (_, _) => { if (sigCombo.SelectedItem is ComboOption c) _draftSignatureKeyId = c.Value; };
            right.Children.Add(TwoColumnFields("Password KDF", kdfCombo, "Digital signature (FIPS 204/205)", sigCombo));

            if (_draftAccess == "NoPassword")
            {
                right.Children.Add(NotePill("Compress-only .qz mode: creates a space-saving .qz archive immediately with NO password required to browse or extract (SHA-384 + BLAKE3 integrity still verified)."));
            }
            else if (_draftAccess == "RecipientKey")
            {
                var savedKem = LoadSavedKeys().Where(k => k.Kind == "KEM").ToList();
                if (savedKem.Count == 0)
                {
                    right.Children.Add(NotePill("No recipient keys in keyring yet. Open the Keys tab to generate a P384 + ML-KEM-1024 keypair."));
                }
                else
                {
                    var recOpts = savedKem.Select(k => new ComboOption(k.KeyId, $"{k.KeyId} · {k.Profile}")).ToList();
                    if (string.IsNullOrEmpty(_draftRecipientKeyId) || !recOpts.Any(o => o.Value == _draftRecipientKeyId))
                        _draftRecipientKeyId = recOpts[0].Value;
                    var recCombo = MakeOptionCombo(recOpts, _draftRecipientKeyId);
                    recCombo.SelectionChanged += (_, _) => { if (recCombo.SelectedItem is ComboOption c) _draftRecipientKeyId = c.Value; };
                    right.Children.Add(LabeledField("Recipient PQC public key", recCombo));
                }
            }
            else if (_draftAccess == "HardwareLock")
            {
                right.Children.Add(NotePill("System Lock active: binds archive decryption exclusively to this computer's FIPS 203 ML-KEM-1024 hardware identity."));
            }
            else if (_draftAccess == "Passphrase+HW")
            {
                right.Children.Add(NotePill("Dual-factor System Lock: requires both your passphrase (next step) AND this computer's ML-KEM-1024 hardware key."));
            }
            else
            {
                right.Children.Add(NotePill("Passphrase is collected when you click Create Archive (or leave it blank / choose 'None · No Password' to compress without a password)."));
            }

            var encNamesChk = MakeCheckRow("Encrypt archive file names and directory structure", _draftAccess != "NoPassword" && _draftEncryptNames, v => _draftEncryptNames = v);
            encNamesChk.IsEnabled = _draftAccess != "NoPassword";
            right.Children.Add(encNamesChk);
        }
        else
        {
            right.Children.Add(NotePill($"Format .{_draftFormat} uses legacy non-PQC archiving. Switch Archive format to QZip (.qz) for NIST FIPS 203 ML-KEM-1024 Post-Quantum encryption."));
        }

        string createBtnLabel = (_draftSeparateArchivePerTarget && _selectedTargets.Count > 1)
            ? $"Create {_selectedTargets.Count} Separate .{_draftFormat} Archives"
            : "Create Archive";
        var createBtn = MakePrimaryButton(createBtnLabel);
        createBtn.Margin = new Thickness(0, 12, 0, 0);
        createBtn.Click += async (_, _) => await ExecuteCreateArchiveAsync();
        right.Children.Add(createBtn);

        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    private async Task ExecuteCreateArchiveAsync()
    {
        if (_selectedTargets.Count == 0)
        {
            await StepDialogs.ShowAlertAsync(this, _preset, _settings, "No directory or files selected",
                "Click '+ Add' on the toolbar or '+ Select Directory…' / '+ Select File(s)…' / 'Enter Path…' at the top right to choose what you want to archive.", "OK");
            return;
        }

        bool isSeparateBatch = _draftSeparateArchivePerTarget && _selectedTargets.Count > 1;
        string outPath = _draftArchiveOutput.Trim();
        if (!isSeparateBatch && string.IsNullOrEmpty(outPath))
        {
            var first = _selectedTargets[0];
            string firstRoot = Path.GetPathRoot(first.FullPath) ?? "";
            if (first.FullPath.Length <= firstRoot.Length)
            {
                string desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                string safeDir = !string.IsNullOrWhiteSpace(desk) && Directory.Exists(desk) ? desk : Path.GetTempPath();
                string drvTag = firstRoot.TrimEnd(':', '\\', '/');
                outPath = Path.Combine(safeDir, $"{(string.IsNullOrEmpty(drvTag) ? "Drive" : drvTag + "_")}.{_draftFormat}");
            }
            else
            {
                string stem = Path.GetFileNameWithoutExtension(first.FullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                outPath = Path.Combine(first.DirectoryLocation, $"{stem}.{_draftFormat}");
            }
            _draftArchiveOutput = outPath;
        }

        bool isPqc = _draftFormat is "qz" or "pqc7z";
        string? passphrase = null;
        JsonObject? recPub = null;
        JsonObject? hwPub = null;
        JsonObject? sigPriv = null;

        try
        {
            if (isPqc)
            {
                if (_draftAccess is "Passphrase" or "Passphrase+HW")
                {
                    bool allowBlank = _draftAccess == "Passphrase";
                    string targetNoun = isSeparateBatch
                        ? $"all {_selectedTargets.Count} separate .{_draftFormat} archives (each gets a unique random salt & DEK)"
                        : Path.GetFileName(outPath);
                    string? entered = await StepDialogs.PromptPassphraseAsync(
                        this, _preset, _settings,
                        isSeparateBatch
                            ? (allowBlank ? $"Set shared passphrase for {_selectedTargets.Count} archives (optional)" : $"Set shared passphrase for {_selectedTargets.Count} archives")
                            : (allowBlank ? "Set archive passphrase (optional)" : "Set archive passphrase"),
                        allowBlank
                            ? $"Enter ONE passphrase to seal {targetNoun} with Argon2id + {_draftCipher}, or leave blank to compress without a password."
                            : $"Enter ONE passphrase to seal {targetNoun} with Argon2id + {_draftCipher} + Hardware-ID dual-factor encryption.",
                        requireConfirm: true,
                        primaryLabel: isSeparateBatch ? $"Create {_selectedTargets.Count} Archives" : "Create Archive",
                        allowEmptyPassphrase: allowBlank);
                    if (entered is null) return;
                    passphrase = string.IsNullOrEmpty(entered) ? null : entered;
                }
                else if (_draftAccess == "NoPassword")
                {
                    passphrase = null;
                }
                else if (_draftAccess == "RecipientKey")
                {
                    if (string.IsNullOrEmpty(_draftRecipientKeyId))
                        throw new InvalidOperationException("Generate or select a Recipient PQC key first.");
                    recPub = LoadKeyJson(_draftRecipientKeyId, ".pub.json");
                }

                if (_draftAccess is "HardwareLock" or "Passphrase+HW")
                    hwPub = CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity()["certificate"]!["kem_public"]!.AsObject();

                if (!string.IsNullOrEmpty(_draftSignatureKeyId))
                    sigPriv = LoadKeyJson(_draftSignatureKeyId, ".priv.json");
            }
        }
        catch (Exception ex)
        {
            SetFooterStatus($"Archive error: {ex.Message}");
            await StepDialogs.ShowAlertAsync(this, _preset, _settings, "Archive creation failed", ex.Message, "Close", isError: true);
            return;
        }

        var targetPaths = _selectedTargets.Select(t => t.FullPath).ToList();
        string method = _draftMethod;
        int level = int.Parse(_draftLevel);
        var secOpts = new ArchiveSecurityOptions
        {
            AeadProfile = _draftCipher,
            Passphrase = passphrase,
            Argon2MemoryKiB = int.Parse(_draftKdf),
            RecipientKemPub = recPub,
            SignerPriv = sigPriv,
            HardwareKemPub = hwPub,
        };
        var classicOpts = new Classic7ZipOptions
        {
            ArchiveFormat = _draftFormat,
            UpdateMode = Enum.Parse<ArchiveUpdateMode>(_draftUpdate),
            DictionarySizeMb = int.Parse(_draftDict),
            WordSize = int.Parse(_draftWord),
            SolidBlockMode = _draftSolid,
            CpuThreads = int.Parse(_draftThreads),
            EncryptFileNames = _draftEncryptNames,
            VerifyAfterCreation = _draftTestAfterCreate,
            CreateSfx = _draftFormat == "7z" && _draftSfx,
            DeleteSourceAfterArchiving = _draftDeleteSource,
        };
        long splitBytes = long.Parse(_draftSplit) * 1024L * 1024L;
        bool makeParity = _draftParity;

        bool isUnencryptedQz = isPqc && string.IsNullOrEmpty(passphrase) && recPub is null && hwPub is null;
        string securityModeDesc = !isPqc
            ? $"Legacy .{_draftFormat}"
            : (isUnencryptedQz ? "Compressed Only (No Password)" : $"PQC Encrypted ({_draftCipher})");

        if (isSeparateBatch)
        {
            string extWithDot = "." + _draftFormat;
            var (batchOk, batchRes, _) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Creating {targetPaths.Count} Separate .{_draftFormat} Archives…",
                isUnencryptedQz ? $"{targetPaths.Count} Archives Compressed & Verified" : $"{targetPaths.Count} Archives Sealed & Verified",
                "Batch Archive Creation Failed",
                b => $"Archives Created : {b.CreatedPaths.Count} separate .{_draftFormat} archive(s)\n" +
                     $"Protection       : {securityModeDesc} (1 shared login · unique salt/DEK per archive)\n" +
                     $"Total Files      : {b.TotalFiles:N0} file(s)\n" +
                     $"Total Input Size : {FormatHumanBytes(b.TotalInputBytes)}\n" +
                     $"Total Output Size: {FormatHumanBytes(b.TotalOutputBytes)}\n" +
                     $"Outputs          :\n  • " + string.Join("\n  • ", b.CreatedPaths.Take(12)) +
                     (b.CreatedPaths.Count > 12 ? $"\n  • (+{b.CreatedPaths.Count - 12} more)" : ""),
                () => Task.Run(() =>
                {
                    var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
                    var usedOutputs = new HashSet<string>(cmp);
                    var createdPaths = new List<string>(targetPaths.Count);
                    int sumFiles = 0;
                    long sumIn = 0;
                    long sumOut = 0;

                    for (int i = 0; i < targetPaths.Count; i++)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        string itemTarget = targetPaths[i];
                        string itemOut = QuickShellWindow.ResolveUniqueBatchOutputPath(itemTarget, extWithDot, usedOutputs);
                        using (OperationProgressContext.PushScaledSubRange(i, targetPaths.Count, Path.GetFileName(itemOut)))
                        {
                            var r = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                                [itemTarget], itemOut, method, level, secOpts, classicOpts, splitBytes, makeParity);
                            createdPaths.Add(r.Parts[0]);
                            sumFiles += r.FileCount;
                            sumIn += r.UncompressedBytes;
                            sumOut += r.TotalEncryptedBytes;
                        }
                    }
                    return (CreatedPaths: createdPaths, TotalFiles: sumFiles, TotalInputBytes: sumIn, TotalOutputBytes: sumOut);
                }),
                SetFooterStatus,
                closeOwnerOnCompletion: _launchedFromShellQuickAction);

            if (batchOk)
            {
                SetFooterStatus($"Created {batchRes.CreatedPaths.Count} separate .{_draftFormat} archives · {batchRes.TotalFiles:N0} file(s) · {FormatHumanBytes(batchRes.TotalOutputBytes)}");
                RebuildUi();
            }
            return;
        }

        var (ok, res, _) = await StepDialogs.RunWithProgressModalAsync(
            this,
            _preset,
            _settings,
            $"Creating {Path.GetFileName(outPath)}…",
            isUnencryptedQz ? "Archive Compressed & Verified" : "Archive Sealed & Verified",
            "Archive Creation Failed",
            r => $"Output Archive : {r.Parts[0]}" +
                 (r.Parts.Count > 1 ? $" ({r.Parts.Count} split volumes)" : "") + "\n" +
                 $"Protection     : {securityModeDesc}\n" +
                 $"Files Packed   : {r.FileCount:N0} file(s)\n" +
                 $"Input Size     : {FormatHumanBytes(r.UncompressedBytes)}\n" +
                 $"Archive Size   : {FormatHumanBytes(r.TotalEncryptedBytes)} ({r.Codec})\n" +
                 $"BLAKE3-256     : {r.ContainerDigests.Blake3}\n" +
                 $"SHA-384        : {r.ContainerDigests.Sha384[..36]}…" +
                 (r.ParityFile is not null ? $"\nParity (.par)  : {r.ParityFile}" : ""),
            () => Task.Run(() => CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                targetPaths, outPath, method, level, secOpts, classicOpts, splitBytes, makeParity)),
            SetFooterStatus,
            closeOwnerOnCompletion: _launchedFromShellQuickAction);

        if (ok && res is not null)
        {
            SetFooterStatus($"Created {Path.GetFileName(res.Parts[0])} · {res.FileCount} file(s) · {FormatHumanBytes(res.TotalEncryptedBytes)}");
            RebuildUi();
        }
    }

    // ===================== PAGE 2: EXTRACT ===================================
    private Control BuildFullExtractPage()
    {
        var root = new StackPanel { Spacing = 10 };
        root.Children.Add(BuildTargetPickerHeaderStrip(
            "Extract Archive",
            "Select an archive (.qz, .pqc7z, .7z, .zip, .tar.zst, .tar) and choose where to extract its contents.",
            allowDirectoryPick: false,
            allowMultiFilePick: true,
            customFileBtnLabel: "Select Archive…"));

        string? selArc = _selectedTargets.FirstOrDefault(t => !t.IsDirectory && ShellIntegration.IsSupportedArchiveExtension(t.FullPath))?.FullPath
            ?? (File.Exists(_draftTargetArchive) ? _draftTargetArchive : null);

        if (selArc is not null && string.IsNullOrWhiteSpace(_draftExtractDest))
            _draftExtractDest = Path.Combine(Path.GetDirectoryName(selArc) ?? ".", CodecsAndVolumes.GetCleanArchiveStemName(selArc));

        var cols = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 32 };

        var left = new StackPanel { Spacing = 8 };
        left.Children.Add(FlushSectionHeader("SOURCE ARCHIVE & DESTINATION"));

        var arcBox = MakeTextInput(selArc ?? "", "Click 'Select Archive…' above to pick an archive");
        arcBox.IsReadOnly = true;
        left.Children.Add(LabeledField("Archive to extract", arcBox));

        var destBox = MakeTextInput(_draftExtractDest, "Destination folder");
        destBox.TextChanged += (_, _) => _draftExtractDest = destBox.Text ?? "";
        var browseDest = MakeOutlineButton("Browse…", compact: true);
        browseDest.Height = 36;
        browseDest.Click += async (_, _) =>
        {
            try
            {
                var d = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { AllowMultiple = false, Title = "Select Destination Folder" });
                if (d.Count > 0 && StepDialogs.ResolveStorageLocalPath(d[0]) is { Length: > 0 } localDest)
                {
                    _draftExtractDest = localDest;
                    destBox.Text = _draftExtractDest;
                }
            }
            catch (Exception ex)
            {
                await StepDialogs.ConfirmAsync(this, _preset, _settings, "Folder picker error", ex.Message, "Close");
            }
        };
        var destGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        destGrid.Children.Add(destBox);
        Grid.SetColumn(browseDest, 1);
        destGrid.Children.Add(browseDest);
        left.Children.Add(LabeledField("Destination directory", destGrid));

        var right = new StackPanel { Spacing = 8 };
        right.Children.Add(FlushSectionHeader("PATH & COLLISION OPTIONS"));

        var pathCombo = MakeOptionCombo(ExtractPathOptions, _draftExtractPaths);
        pathCombo.SelectionChanged += (_, _) => { if (pathCombo.SelectedItem is ComboOption c) _draftExtractPaths = c.Value; };
        var colCombo = MakeOptionCombo(ExtractCollisionOptions, _draftExtractCollision);
        colCombo.SelectionChanged += (_, _) => { if (colCombo.SelectedItem is ComboOption c) _draftExtractCollision = c.Value; };
        right.Children.Add(TwoColumnFields("Directory path mode", pathCombo, "Existing files policy", colCombo));

        var extractBtn = MakePrimaryButton("Extract Archive");
        extractBtn.Margin = new Thickness(0, 14, 0, 0);
        extractBtn.IsEnabled = selArc is not null;
        extractBtn.Click += async (_, _) =>
        {
            if (selArc is null) return;
            string dest = string.IsNullOrWhiteSpace(_draftExtractDest)
                ? Path.Combine(Path.GetDirectoryName(selArc) ?? ".", CodecsAndVolumes.GetCleanArchiveStemName(selArc))
                : _draftExtractDest.Trim();

            string? pw = await PromptPassphraseIfNeededAsync(selArc, "Unlock archive to extract");
            if (pw == "__CANCELLED__") return;

            var overwrite = _draftExtractCollision == "Ask"
                ? ExtractOverwriteMode.OverwriteExisting
                : Enum.Parse<ExtractOverwriteMode>(_draftExtractCollision);

            if (_draftExtractCollision == "Ask" && Directory.Exists(dest) && Directory.EnumerateFiles(dest, "*", CodecsAndVolumes.SafeRecursiveEnumOpts).Any())
            {
                bool confirmOw = await StepDialogs.ConfirmAsync(this, _preset, _settings, "Overwrite existing files?",
                    $"Destination '{dest}' already contains files. Overwrite colliding files?", "Extract & Overwrite");
                if (!confirmOw) return;
            }

            extractBtn.IsEnabled = false;
            try
            {
                var recKey = FindMatchingRecipientPrivateKey();
                var pMode = Enum.Parse<ExtractPathMode>(_draftExtractPaths);
                bool isQz = CodecsAndVolumes.IsQZipContainerPath(selArc);

                var (ok, extractedCount, _) = await StepDialogs.RunWithProgressModalAsync(
                    this,
                    _preset,
                    _settings,
                    $"Extracting {Path.GetFileName(selArc)}…",
                    "Extraction Complete",
                    "Extraction Failed",
                    cnt => $"Source Archive : {selArc}\nDestination    : {dest}\nFiles Extracted: {cnt:N0} verified file(s)",
                    () => Task.Run(() =>
                    {
                        if (!isQz)
                            return CodecsAndVolumes.ExtractLegacyArchiveCrossPlatform(selArc, dest).Count;
                        JsonObject? hwPriv = null;
                        try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { }
                        return CodecsAndVolumes.ExtractArchiveWith7ZipOptions(
                            selArc, dest, pw, recKey, hwPriv, pMode, overwrite).ExtractedFiles.Count;
                    }),
                    SetFooterStatus,
                    closeOwnerOnCompletion: _launchedFromShellQuickAction);

                if (ok)
                    SetFooterStatus($"Extracted {extractedCount} file(s) -> {dest}");
            }
            finally
            {
                extractBtn.IsEnabled = selArc is not null;
            }
        };
        right.Children.Add(extractBtn);

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    // ===================== PAGE 3: TEST ======================================
    private Control BuildFullTestPage()
    {
        var root = new StackPanel { Spacing = 10 };
        root.Children.Add(BuildTargetPickerHeaderStrip(
            "Test Archive Integrity",
            "Verify AEAD authentication tags, NIST FIPS 204/205 digital signatures, and dual SHA-384 + BLAKE3 digests.",
            allowDirectoryPick: false,
            allowMultiFilePick: true,
            customFileBtnLabel: "Select Archive…"));

        string? selArc = _selectedTargets.FirstOrDefault(t => !t.IsDirectory && ShellIntegration.IsSupportedArchiveExtension(t.FullPath))?.FullPath;
        var cols = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 32 };

        var left = new StackPanel { Spacing = 8 };
        left.Children.Add(FlushSectionHeader("TARGET ARCHIVE"));
        var arcBox = MakeTextInput(selArc ?? "", "Click 'Select Archive…' above to pick an archive to verify");
        arcBox.IsReadOnly = true;
        left.Children.Add(LabeledField("Archive path", arcBox));

        var testBtn = MakePrimaryButton("Run Cryptographic Integrity Test");
        testBtn.IsEnabled = selArc is not null;
        testBtn.Click += async (_, _) =>
        {
            if (selArc is null) return;
            string? pw = await PromptPassphraseIfNeededAsync(selArc, "Unlock archive for integrity test");
            if (pw == "__CANCELLED__") return;
            testBtn.IsEnabled = false;
            var recKey = FindMatchingRecipientPrivateKey();

            var (ok, rep, err) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Verifying {Path.GetFileName(selArc)}…",
                "Cryptographic Integrity Verified",
                "Integrity Verification Failed",
                r => $"Archive : {selArc}\nResult  : {r.Summary}",
                () => Task.Run(() => CodecsAndVolumes.TestArchiveIntegrity(selArc, pw, recKey)),
                SetFooterStatus);

            if (ok)
            {
                _lastTestOutput = rep.Summary;
                SetFooterStatus(rep.Summary);
            }
            else if (err is OperationCanceledException)
            {
                _lastTestOutput = "Integrity verification cancelled cleanly by operator.";
                SetFooterStatus("Integrity test cancelled.");
            }
            else if (err is not null)
            {
                _lastTestOutput = $"Integrity verification FAILED:\n{err.Message}";
                SetFooterStatus("Integrity verification FAILED.");
            }
            RebuildUi();
        };
        left.Children.Add(testBtn);

        var right = new StackPanel { Spacing = 8 };
        right.Children.Add(FlushSectionHeader("VERIFICATION REPORT"));
        right.Children.Add(ResultCard(string.IsNullOrWhiteSpace(_lastTestOutput)
            ? "No verification run yet — select an archive and click 'Run Cryptographic Integrity Test'."
            : _lastTestOutput, mono: true));

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    // ===================== PAGE 4: BROWSE ====================================
    private Control BuildFullBrowsePage()
    {
        var root = new StackPanel { Spacing = 10 };

        var pickBtn = MakeOutlineButton("Open Archive to Browse…", compact: false);
        pickBtn.Width = 210;
        pickBtn.Click += async (_, _) =>
        {
            try
            {
                var picked = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { AllowMultiple = false, Title = "Open Archive" });
                if (picked.Count == 0) return;
                if (StepDialogs.ResolveStorageLocalPath(picked[0]) is not { Length: > 0 } p) return;
                pickBtn.IsEnabled = false;
                await LoadArchiveIntoBrowserAsync(p);
            }
            catch (Exception ex)
            {
                await StepDialogs.ConfirmAsync(this, _preset, _settings, "Cannot browse archive", ex.Message, "Close");
            }
            finally
            {
                pickBtn.IsEnabled = true;
            }
        };

        var headGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 16 };
        headGrid.Children.Add(new StackPanel
        {
            Spacing = 2,
            Children =
            {
                Txt("Browse Archive Contents", 20, FontWeight.Bold, _preset.TxtPrimary),
                Txt(_browsingArchivePath is null
                    ? "Open any .qz, .pqc7z, .7z, .zip, .tar.zst, or .tar archive to inspect, rename, or remove entries."
                    : $"Archive: {_browsingArchivePath} ({_browsedArchiveEntries.Count:N0} entries)", 13, FontWeight.Normal, _preset.TxtSecondary),
            },
        });
        Grid.SetColumn(pickBtn, 1);
        headGrid.Children.Add(pickBtn);
        root.Children.Add(headGrid);

        var filterBar = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        var filterBox = MakeTextInput(_draftBrowseFilter, "Quick search filter inside archive (type filename or subfolder)…");
        var clearFilterBtn = MakeOutlineButton("Clear Filter", compact: true);
        clearFilterBtn.Height = 36;
        clearFilterBtn.IsEnabled = !string.IsNullOrEmpty(_draftBrowseFilter);
        clearFilterBtn.Click += (_, _) => { _draftBrowseFilter = ""; RebuildUi(); };
        filterBar.Children.Add(filterBox);
        Grid.SetColumn(clearFilterBtn, 1);
        filterBar.Children.Add(clearFilterBtn);
        root.Children.Add(filterBar);

        root.Children.Add(FlushSectionHeader("ARCHIVE ENTRIES"));

        var tableHead = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("34,2.8*,120,170,190"),
            Margin = new Thickness(12, 0),
        };
        tableHead.Children.Add(Txt("", 12, FontWeight.SemiBold, _preset.TxtSecondary));
        PlaceCol(tableHead, 1, VCenter(Txt("Entry Path", 12, FontWeight.SemiBold, _preset.TxtSecondary)));
        PlaceCol(tableHead, 2, VCenter(RightTxt("Size", 12, FontWeight.SemiBold, _preset.TxtSecondary)));
        PlaceCol(tableHead, 3, VCenter(Txt("  Modified (UTC)", 12, FontWeight.SemiBold, _preset.TxtSecondary)));
        PlaceCol(tableHead, 4, VCenter(Txt("  Integrity Digest", 12, FontWeight.SemiBold, _preset.TxtSecondary)));
        root.Children.Add(new Border
        {
            Height = 32,
            Background = ThemeManager.Brush(_preset.CardBg),
            Child = tableHead,
        });

        var rowsStack = new StackPanel();
        void PopulateFilteredBrowseRows()
        {
            rowsStack.Children.Clear();
            string q = (_draftBrowseFilter ?? "").Trim();
            var filtered = string.IsNullOrEmpty(q)
                ? _browsedArchiveEntries
                : _browsedArchiveEntries.Where(e => e.RelPath.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();

            if (_browsedArchiveEntries.Count == 0)
            {
                rowsStack.Children.Add(new Border
                {
                    Padding = new Thickness(14, 16),
                    Child = Txt("No archive loaded — click 'Open Archive to Browse…' above.", 13, FontWeight.Normal, _preset.TxtSecondary),
                });
                return;
            }
            if (filtered.Count == 0)
            {
                rowsStack.Children.Add(new Border
                {
                    Padding = new Thickness(14, 16),
                    Child = Txt($"No entries matched filter '{q}'.", 13, FontWeight.Normal, _preset.TxtSecondary),
                });
                return;
            }

            foreach (var it in filtered)
            {
                bool isSel = _selectedArchiveEntryPaths.Contains(it.RelPath);
                var rg = new Grid { ColumnDefinitions = new ColumnDefinitions("34,2.8*,120,170,190"), Margin = new Thickness(12, 0) };
                var chk = new CheckBox { IsChecked = isSel, VerticalAlignment = VerticalAlignment.Center };
                chk.IsCheckedChanged += (_, _) =>
                {
                    if (chk.IsChecked == true) _selectedArchiveEntryPaths.Add(it.RelPath);
                    else _selectedArchiveEntryPaths.Remove(it.RelPath);
                };
                rg.Children.Add(chk);
                PlaceCol(rg, 1, VCenter(Txt(it.RelPath, 13, FontWeight.Normal, _preset.TxtPrimary)));
                PlaceCol(rg, 2, VCenter(RightTxt(FormatHumanBytes(it.SizeBytes), 12.5, FontWeight.Normal, _preset.TxtSecondary, mono: true)));
                PlaceCol(rg, 3, VCenter(Txt("  " + it.ModifiedUtc, 12, FontWeight.Normal, _preset.TxtSecondary, mono: true)));
                PlaceCol(rg, 4, VCenter(Txt("  " + it.IntegrityDigest, 12, FontWeight.Normal, _preset.TxtMuted, mono: true)));

                rowsStack.Children.Add(new Border
                {
                    Height = 36,
                    Background = isSel ? ThemeManager.Brush(_preset.SelFill) : Brushes.Transparent,
                    BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
                    BorderThickness = new Thickness(0, 0, 0, 1),
                    Child = rg,
                });
            }
        }

        PopulateFilteredBrowseRows();
        filterBox.TextChanged += (_, _) =>
        {
            _draftBrowseFilter = filterBox.Text ?? "";
            clearFilterBtn.IsEnabled = !string.IsNullOrEmpty(_draftBrowseFilter);
            PopulateFilteredBrowseRows();
        };

        root.Children.Add(new ScrollViewer { MaxHeight = 360, Content = rowsStack });

        if (_browsingArchivePath is not null)
        {
            var actBar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, Margin = new Thickness(0, 8, 0, 0) };

            var extSelBtn = MakePrimaryButton("Extract Checked…");
            extSelBtn.Width = 175;
            extSelBtn.Height = 36;
            extSelBtn.Click += async (_, _) =>
            {
                if (_selectedArchiveEntryPaths.Count == 0)
                {
                    await StepDialogs.ShowAlertAsync(this, _preset, _settings, "No entries checked",
                        "Check one or more files in the table above to extract only those files without unpacking the entire archive.", "OK");
                    return;
                }
                var pickedDirs = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
                {
                    AllowMultiple = false,
                    Title = "Select Destination Folder for Checked Entry/Entries",
                });
                if (pickedDirs.Count == 0 || StepDialogs.ResolveStorageLocalPath(pickedDirs[0]) is not { Length: > 0 } destDir)
                    return;

                extSelBtn.IsEnabled = false;
                try
                {
                    string arcSnap = _browsingArchivePath;
                    string? pwSnap = _browsingArchivePassphraseInMem;
                    var selSnap = _selectedArchiveEntryPaths.ToList();
                    var recKey = FindMatchingRecipientPrivateKey();
                    var (ok, outFiles, _) = await StepDialogs.RunWithProgressModalAsync(
                        this,
                        _preset,
                        _settings,
                        $"Extracting {selSnap.Count} Selected File(s)…",
                        "Selective Extraction Complete",
                        "Selective Extraction Failed",
                        files => $"Source Archive : {arcSnap}\nDestination    : {destDir}\nExtracted      : {files.Count:N0} verified file(s)",
                        () => Task.Run(() => CodecsAndVolumes.ExtractSelectedEntriesUniversal(arcSnap, destDir, selSnap, pwSnap, recKey)),
                        SetFooterStatus);
                    if (ok && outFiles is not null)
                        SetFooterStatus($"Extracted {outFiles.Count} selected file(s) -> {destDir}");
                }
                finally
                {
                    extSelBtn.IsEnabled = true;
                }
            };
            actBar.Children.Add(extSelBtn);
            var renBtn = MakeOutlineButton("Rename Selected Entry…");
            renBtn.Width = 195;
            renBtn.Click += async (_, _) =>
            {
                if (_selectedArchiveEntryPaths.Count != 1)
                {
                    await StepDialogs.ShowAlertAsync(this, _preset, _settings, "Select one entry to rename",
                        "Check exactly one archive entry in the list above before clicking Rename.", "OK");
                    return;
                }
                string oldRel = _selectedArchiveEntryPaths.First();
                string? newRel = await StepDialogs.PromptTextAsync(this, _preset, _settings, "Rename entry", "New path inside archive", oldRel, "Rename");
                if (string.IsNullOrWhiteSpace(newRel) || newRel == oldRel) return;

                renBtn.IsEnabled = false;
                try
                {
                    string arcSnap = _browsingArchivePath;
                    string? pwSnap = _browsingArchivePassphraseInMem;
                    var recKey = FindMatchingRecipientPrivateKey();
                    var (ok, updated, _) = await StepDialogs.RunWithProgressModalAsync(
                        this,
                        _preset,
                        _settings,
                        $"Renaming Entry in {Path.GetFileName(arcSnap)}…",
                        "Entry Renamed & Re-Sealed",
                        "Rename Failed",
                        list => $"Archive : {arcSnap}\nRenamed : '{oldRel}' -> '{newRel}'\nEntries : {list.Count:N0}",
                        () => Task.Run(() =>
                        {
                            CodecsAndVolumes.RenameEntriesInArchive(arcSnap, [(oldRel, newRel)],
                                new ArchiveSecurityOptions { Passphrase = pwSnap }, recKey);
                            return CodecsAndVolumes.ListArchiveEntriesUniversal(arcSnap, pwSnap, recKey).ToList();
                        }),
                        SetFooterStatus);

                    if (ok && updated is not null)
                    {
                        _browsedArchiveEntries = updated;
                        _selectedArchiveEntryPaths.Clear();
                        SetFooterStatus($"Renamed '{oldRel}' -> '{newRel}'.");
                        RebuildUi();
                    }
                }
                finally
                {
                    renBtn.IsEnabled = true;
                }
            };

            var delBtn = MakeOutlineButton("Delete Selected Entries…", danger: true);
            delBtn.Width = 195;
            delBtn.Click += async (_, _) =>
            {
                if (_selectedArchiveEntryPaths.Count == 0)
                {
                    await StepDialogs.ShowAlertAsync(this, _preset, _settings, "No entries selected",
                        "Check one or more archive entries in the list above before clicking Delete.", "OK");
                    return;
                }
                bool confirmDel = await StepDialogs.ConfirmAsync(this, _preset, _settings, "Delete entries?",
                    $"Delete {_selectedArchiveEntryPaths.Count} selected entry/entries from {Path.GetFileName(_browsingArchivePath)}?", "Delete", destructive: true);
                if (!confirmDel) return;

                delBtn.IsEnabled = false;
                try
                {
                    string arcSnap = _browsingArchivePath;
                    string? pwSnap = _browsingArchivePassphraseInMem;
                    var toDelete = _selectedArchiveEntryPaths.ToList();
                    var recKey = FindMatchingRecipientPrivateKey();
                    var (ok, updated, _) = await StepDialogs.RunWithProgressModalAsync(
                        this,
                        _preset,
                        _settings,
                        $"Updating {Path.GetFileName(arcSnap)}…",
                        "Entries Deleted & Re-Sealed",
                        "Delete Failed",
                        list => $"Archive : {arcSnap}\nDeleted : {toDelete.Count:N0} entry/entries\nRemaining: {list.Count:N0}",
                        () => Task.Run(() =>
                        {
                            CodecsAndVolumes.DeleteEntriesFromArchive(arcSnap, toDelete,
                                new ArchiveSecurityOptions { Passphrase = pwSnap }, recKey);
                            return CodecsAndVolumes.ListArchiveEntriesUniversal(arcSnap, pwSnap, recKey).ToList();
                        }),
                        SetFooterStatus);

                    if (ok && updated is not null)
                    {
                        _browsedArchiveEntries = updated;
                        _selectedArchiveEntryPaths.Clear();
                        SetFooterStatus($"Deleted {toDelete.Count} entry/entries from {Path.GetFileName(arcSnap)}.");
                        RebuildUi();
                    }
                }
                finally
                {
                    delBtn.IsEnabled = true;
                }
            };
            actBar.Children.Add(renBtn);
            actBar.Children.Add(delBtn);
            root.Children.Add(actBar);
        }

        return root;
    }

    private void TryLoadArchiveEntries(string archivePath, string? passphrase)
    {
        _browsedArchiveEntries = CodecsAndVolumes.ListArchiveEntriesUniversal(archivePath, passphrase, FindMatchingRecipientPrivateKey()).ToList();
        _browsingArchivePath = archivePath;
        _browsingArchivePassphraseInMem = passphrase;
        _selectedArchiveEntryPaths.Clear();
        SetFooterStatus($"Loaded {_browsedArchiveEntries.Count} entries from {Path.GetFileName(archivePath)}.");
    }

    // ===================== PAGE 5: CHECKSUM ==================================
    private Control BuildFullChecksumPage()
    {
        var root = new StackPanel { Spacing = 10 };
        root.Children.Add(BuildTargetPickerHeaderStrip(
            "Post-Quantum File & Directory Checksums",
            "Select file(s) or a directory to compute BLAKE3-256, SHA-384, SHA-512, SHA-256, and CRC-32 digests (also available directly from right-click!)."));

        var cols = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,1.35*"), ColumnSpacing = 32 };

        var left = new StackPanel { Spacing = 8 };
        left.Children.Add(FlushSectionHeader("HASH ALGORITHM"));
        var algoCombo = MakeOptionCombo(HashAlgoOptions, _draftHashAlgo);
        algoCombo.SelectionChanged += (_, _) => { if (algoCombo.SelectedItem is ComboOption c) _draftHashAlgo = c.Value; };
        left.Children.Add(LabeledField("Digest suite", algoCombo));

        var runBtn = MakePrimaryButton("Compute Checksums");
        runBtn.IsEnabled = _selectedTargets.Count > 0;
        runBtn.Click += async (_, _) =>
        {
            runBtn.IsEnabled = false;
            string algo = _draftHashAlgo;
            var targetsSnap = _selectedTargets.ToList();

            var (ok, outputText, _) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                "Computing Post-Quantum Digests…",
                "Cryptographic Digests Computed",
                "Checksum Error",
                txt => txt,
                () => Task.Run(() =>
                {
                    var sb = new StringBuilder();
                    var allFiles = new List<(string DisplayName, string FullPath)>();
                    foreach (var t in targetsSnap)
                    {
                        if (!t.IsDirectory && File.Exists(t.FullPath))
                            allFiles.Add((Path.GetFileName(t.FullPath), t.FullPath));
                        else if (t.IsDirectory && Directory.Exists(t.FullPath))
                        {
                            foreach (string f in Directory.EnumerateFiles(t.FullPath, "*", CodecsAndVolumes.SafeRecursiveEnumOpts).OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
                                allFiles.Add(($"{Path.GetFileName(t.FullPath)}/{Path.GetRelativePath(t.FullPath, f).Replace('\\', '/')}", f));
                        }
                    }

                    for (int i = 0; i < allFiles.Count; i++)
                    {
                        var (disp, fp) = allFiles[i];
                        OperationProgressContext.Report(5 + (i * 90) / Math.Max(1, allFiles.Count), $"Hashing ({i + 1}/{allFiles.Count}): {disp}");
                        var rep = CodecsAndVolumes.ComputeFileChecksums(fp);
                        sb.AppendLine($"{disp} ({rep.SizeBytes:N0} B)");
                        if (algo is "ALL" or "BLAKE3") sb.AppendLine($"  BLAKE3-256 : {rep.Blake3Hex}");
                        if (algo is "ALL" or "SHA384") sb.AppendLine($"  SHA-384    : {rep.Sha384Hex}");
                        if (algo == "SHA512")          sb.AppendLine($"  SHA-512    : {rep.Sha512Hex}");
                        if (algo == "SHA256")          sb.AppendLine($"  SHA-256    : {rep.Sha256Hex}");
                        if (algo is "ALL" or "CRC32")  sb.AppendLine($"  CRC-32     : {rep.Crc32Hex}");
                    }
                    return sb.Length > 0 ? sb.ToString().TrimEnd() : "No regular files found in selection.";
                }),
                SetFooterStatus);

            if (ok && outputText is not null)
            {
                _lastChecksumOutput = outputText;
                SetFooterStatus("Computed cryptographic digests.");
            }
            RebuildUi();
        };
        left.Children.Add(runBtn);

        if (!string.IsNullOrWhiteSpace(_lastChecksumOutput))
        {
            var copyBtn = MakeOutlineButton("Copy All Digests");
            copyBtn.Click += async (_, _) =>
            {
                if (Clipboard is not null) await Clipboard.SetTextAsync(_lastChecksumOutput);
                SetFooterStatus("Copied digests to clipboard.");
            };
            left.Children.Add(copyBtn);
        }

        left.Children.Add(FlushSectionHeader("QUANTUM-SAFE MANIFEST EXPORT & VERIFY (.SHA384 / .B3)"));
        var expManifestBtn = MakeOutlineButton("Export .sha384 / .b3 Manifest…");
        expManifestBtn.IsEnabled = _selectedTargets.Count > 0;
        expManifestBtn.Click += async (_, _) =>
        {
            bool useB3 = _draftHashAlgo == "BLAKE3";
            string defExt = useB3 ? "b3" : (_draftHashAlgo == "SHA512" ? "sha512" : "sha384");
            string alg = useB3 ? "BLAKE3-256" : (_draftHashAlgo == "SHA512" ? "SHA-512" : "SHA-384");
            var saveFile = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                DefaultExtension = defExt,
                SuggestedFileName = $"integrity-manifest.{defExt}",
                Title = $"Export {alg} Checksum Manifest",
            });
            if (StepDialogs.ResolveStorageLocalPath(saveFile) is not { Length: > 0 } outPath)
                return;

            var pathsSnap = _selectedTargets.Select(t => t.FullPath).ToList();
            var (ok, res, _) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Exporting {alg} Checksum Manifest…",
                "Checksum Manifest Exported",
                "Manifest Export Failed",
                r => $"Manifest File : {r.ManifestPath}\nAlgorithm     : {r.Algorithm}\nFiles Hashed  : {r.FileCount:N0} ({FormatHumanBytes(r.TotalBytes)})",
                () => Task.Run(() => CodecsAndVolumes.ExportChecksumManifest(pathsSnap, alg, outPath)),
                SetFooterStatus);
            if (ok)
            {
                _lastChecksumOutput = $"Exported {res.Algorithm} manifest ({res.FileCount:N0} files · {FormatHumanBytes(res.TotalBytes)}):\n{res.ManifestPath}";
                RebuildUi();
            }
        };
        left.Children.Add(expManifestBtn);

        var verManifestBtn = MakeOutlineButton("Verify .sha384 / .b3 Manifest…");
        verManifestBtn.Click += async (_, _) =>
        {
            var picked = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                AllowMultiple = false,
                Title = "Select .sha384, .b3, or .sha512 Checksum Manifest",
            });
            if (picked.Count == 0 || StepDialogs.ResolveStorageLocalPath(picked[0]) is not { Length: > 0 } mfPath)
                return;

            var (ok, rep, _) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Verifying {Path.GetFileName(mfPath)}…",
                "Manifest Verification Complete",
                "Manifest Verification Failed",
                r => r.Failures.Count == 0
                    ? $"Manifest : {r.ManifestPath}\nResult   : ALL {r.VerifiedOkCount:N0} / {r.TotalEntries:N0} file(s) PASSED {r.Algorithm} verification ✓"
                    : $"Manifest : {r.ManifestPath}\nPassed   : {r.VerifiedOkCount:N0} / {r.TotalEntries:N0}\nFailures :\n  • {string.Join("\n  • ", r.Failures.Take(15))}",
                () => Task.Run(() => CodecsAndVolumes.VerifyChecksumManifest(mfPath)),
                SetFooterStatus);
            if (ok && rep is not null)
            {
                _lastChecksumOutput = rep.Failures.Count == 0
                    ? $"✓ MANIFEST PASS ({rep.Algorithm}): {rep.VerifiedOkCount:N0} / {rep.TotalEntries:N0} files verified intact.\n{rep.ManifestPath}"
                    : $"✕ MANIFEST MISMATCH ({rep.Algorithm}): {rep.Failures.Count} failure(s) out of {rep.TotalEntries:N0} entries:\n" + string.Join("\n", rep.Failures);
                RebuildUi();
            }
        };
        left.Children.Add(verManifestBtn);

        var right = new StackPanel { Spacing = 8 };
        right.Children.Add(FlushSectionHeader("COMPUTED DIGESTS"));
        right.Children.Add(ResultCard(string.IsNullOrWhiteSpace(_lastChecksumOutput)
            ? "Select one or more files and click 'Compute Checksums' (or right-click any file in Explorer -> QUBIT VAULT -> Compute PQC Hash for an instant popup window)."
            : _lastChecksumOutput, mono: true));

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    // ===================== PAGE 6: 3D ANIMATED USB VAULT & RAID-0 ============
    private Control BuildFull3DUsbVaultPage()
    {
        var root = new StackPanel { Spacing = 12 };

        // Collect all currently connected real USB drives + any explicitly mounted USB target folders
        var allDevices = new List<(string Root, string Name, string UniqueId, long TotalBytes, bool HasVault)>();
        foreach (var d in _detectedUsbDrives)
        {
            string uid = string.IsNullOrWhiteSpace(d.DeviceUniqueId)
                ? UsbVaultEngine.QueryVolumeUniqueId(d.RootPath, d.TotalBytes, d.RaidArrayUuid, d.RaidMemberIndex)
                : d.DeviceUniqueId;
            allDevices.Add((d.RootPath, d.VolumeLabel, uid, d.TotalBytes, d.HasPqcVault));
        }
        foreach (var m in _mountedUsbFolders)
        {
            if (allDevices.Any(d => string.Equals(d.Root, m.Root, StringComparison.OrdinalIgnoreCase)))
                continue;
            bool hasV = File.Exists(Path.Combine(m.Root, UsbVaultEngine.VaultDirName, "vault_header.json"));
            allDevices.Add((m.Root, m.Label, m.UniqueId, m.TotalBytes, hasV));
        }

        var extraSearchRoots = allDevices.Select(d => d.Root).ToList();

        // Inspect live vault security posture if an encrypted USB or RAID-0 member is connected or open
        string? vaultSeed = _openUsbVaultSeedRoot;
        if (!string.IsNullOrEmpty(vaultSeed) && !File.Exists(Path.Combine(vaultSeed, UsbVaultEngine.VaultDirName, "vault_header.json")))
            vaultSeed = null;
        vaultSeed ??= (!string.IsNullOrEmpty(_openUsbVaultArrayUuid)
                ? UsbVaultEngine.FindAnyAttachedMemberRootByArrayUuid(_openUsbVaultArrayUuid, null, extraSearchRoots)
                : null)
            ?? allDevices.FirstOrDefault(d => d.HasVault && _selectedUsbRoots.Contains(d.Root)).Root
            ?? allDevices.FirstOrDefault(d => d.HasVault).Root;

        UsbVaultSecurityPosture? posture = null;
        if (!string.IsNullOrEmpty(vaultSeed) && File.Exists(Path.Combine(vaultSeed, UsbVaultEngine.VaultDirName, "vault_header.json")))
        {
            try { posture = UsbVaultEngine.InspectVaultSecurityPosture(vaultSeed, extraSearchRoots); }
            catch { posture = null; }
        }

        bool isOpen = _openUsbVaultDek is not null && !string.IsNullOrEmpty(_openUsbVaultSeedRoot);

        // Build exact 3D visual nodes:
        // - If an initialized RAID-0 / Single USB Vault is active/detected, show its exact member drives (1 -> 1 USB; 3 -> 3 RAID-0 USBs, including any missing member slot!).
        // - Otherwise, if user checked >0 connected USBs for RAID-0 creation, show those exact connected USBs (1 -> 1 USB; 2..32 -> RAID-0 setup).
        // - Otherwise, show all currently connected physical USB drives (0 -> standby; 1 -> 1 USB; N -> N USBs).
        var visualNodes = new List<UsbVisualNode>();
        bool stageRaidMode = false;
        string stageHeader;

        if (posture is not null)
        {
            stageRaidMode = posture.MemberCount > 1;
            stageHeader = posture.MemberCount > 1
                ? $"3D QUANTUM RAID-0 TOPOLOGY · {posture.VaultLabel} ({posture.AttachedCount} OF {posture.MemberCount} USB DRIVES CONNECTED · {(isOpen ? "OPEN / UNLOCKED" : "SEALED")})"
                : $"3D SINGLE-USB VAULT · {posture.VaultLabel} (1 USB CONNECTED · {(isOpen ? "OPEN / UNLOCKED" : "SEALED")})";

            foreach (var mn in posture.MemberNodes)
            {
                if (mn.Attached)
                {
                    var match = allDevices.FirstOrDefault(d => string.Equals(d.Root, mn.MountPoint, StringComparison.OrdinalIgnoreCase));
                    string drv = FormatShortDriveLabel(mn.MountPoint);
                    string devName = !string.IsNullOrEmpty(match.Name) ? match.Name : posture.VaultLabel;
                    string uid = !string.IsNullOrEmpty(match.UniqueId)
                        ? match.UniqueId
                        : UsbVaultEngine.QueryVolumeUniqueId(mn.MountPoint, match.TotalBytes, posture.ArrayUuid, mn.MemberIndex);
                    string cap = match.TotalBytes > 0 ? FormatHumanBytes(match.TotalBytes) : "";
                    string badge = isOpen
                        ? (posture.MemberCount > 1 ? $"OPEN · RAID-0 #{mn.MemberIndex + 1}/{posture.MemberCount}" : "OPEN / UNLOCKED")
                        : (posture.MemberCount > 1 ? $"SEALED · RAID-0 #{mn.MemberIndex + 1}/{posture.MemberCount}" : "SEALED VAULT");
                    visualNodes.Add(new UsbVisualNode(drv, devName, uid, cap, badge, isOpen ? "open" : "raid_sealed", mn.MemberIndex, posture.MemberCount));
                }
                else
                {
                    string shortArr = posture.ArrayUuid.Replace("ARR-", "");
                    if (shortArr.Length > 6) shortArr = shortArr[..6];
                    visualNodes.Add(new UsbVisualNode("UNPLUGGED", $"Missing USB #{mn.MemberIndex + 1}", $"{shortArr}#M{mn.MemberIndex + 1}", "", "MISSING RAID-0 MEMBER", "missing", mn.MemberIndex, posture.MemberCount));
                }
            }
        }
        else
        {
            var chosen = allDevices.Where(d => _selectedUsbRoots.Contains(d.Root)).ToList();
            var displayList = chosen.Count > 0 ? chosen : allDevices;
            stageRaidMode = displayList.Count > 1;
            stageHeader = displayList.Count switch
            {
                0 => "LIVE 3D USB & QUANTUM RAID-0 TOPOLOGY · 0 USB DEVICES CONNECTED",
                1 => "LIVE 3D USB TOPOLOGY · 1 USB DEVICE CONNECTED (SINGLE-DRIVE MODE)",
                _ => $"LIVE 3D QUANTUM RAID-0 PREVIEW · {displayList.Count} USB DEVICES IN RAID-0 SETUP",
            };
            for (int i = 0; i < displayList.Count; i++)
            {
                var d = displayList[i];
                visualNodes.Add(new UsbVisualNode(
                    FormatShortDriveLabel(d.Root),
                    d.Name,
                    d.UniqueId,
                    FormatHumanBytes(d.TotalBytes),
                    displayList.Count > 1 ? $"RAID-0 SLOT #{i + 1}/{displayList.Count}" : "CONNECTED USB",
                    displayList.Count > 1 ? "raid_sealed" : "ready",
                    i,
                    displayList.Count));
            }
        }

        // Top Header + USB Scan / Mount Controls
        var topBtns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        var scanBtn = MakeOutlineButton("Scan USBs");
        scanBtn.Width = 115;
        scanBtn.Click += (_, _) =>
        {
            RefreshDetectedUsbDrives();
            SetFooterStatus($"USB bus scan complete: {_detectedUsbDrives.Count} removable USB drive(s) connected.");
            RebuildUi();
        };
        topBtns.Children.Add(scanBtn);

        var mountBtn = MakeOutlineButton("+ Select USB Drive / Path…");
        mountBtn.Width = 205;
        mountBtn.Click += async (_, _) =>
        {
            var pickedPaths = await StepDialogs.PromptAddTargetsDialogAsync(
                this, _preset, _settings, "Select or Enter Mounted USB Drive / Path", allowDirectories: true, allowFiles: false);
            if (pickedPaths.Count > 0)
            {
                foreach (string lp in pickedPaths)
                {
                    RegisterMountedUsbFolder(lp);
                    _selectedUsbRoots.Add(Path.GetFullPath(lp));
                }
                RebuildUi();
            }
        };
        topBtns.Children.Add(mountBtn);

        if (posture is not null)
        {
            var gateBtn = MakeOutlineButton("Open 3D Login Gate");
            gateBtn.Width = 165;
            gateBtn.Click += (_, _) =>
            {
                if (!string.IsNullOrEmpty(vaultSeed))
                    new VaultLoginWindow(vaultSeed, _settings).Show();
            };
            topBtns.Children.Add(gateBtn);
        }

        var pageHead = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 16 };
        pageHead.Children.Add(new StackPanel
        {
            Spacing = 2,
            Children =
            {
                Txt("3D USB Vault & Quantum RAID-0 Manager", 20, FontWeight.Bold, _preset.TxtPrimary),
                Txt("Live 3D topology of connected USB drives, non-overlapping device IDs, active System-Lock / Self-Destruct status, and RAID-0 provisioning.",
                    13, FontWeight.Normal, _preset.TxtSecondary),
            },
        });
        Grid.SetColumn(topBtns, 1);
        pageHead.Children.Add(topBtns);
        root.Children.Add(pageHead);

        // Live 3D Animated USB / RAID-0 Stage
        var usb3DStage = new UsbTopology3DControl
        {
            IsLightMode = _preset.IsLight,
            Height = visualNodes.Count > 5 ? 295 : 230,
        };
        usb3DStage.SetNodes(visualNodes, stageRaidMode, isOpen, stageHeader);
        _activeUsb3DStage = usb3DStage;
        root.Children.Add(usb3DStage);

        // Bottom 2-Column Flush Sections:
        //   Left  -> Live Encrypted USB / RAID-0 Security Status & Open Vault Session
        //   Right -> Provision / Configure Encrypted Single-USB or Multi-USB RAID-0
        var cols = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("1.08*,*"), ColumnSpacing = 30 };

        var left = new StackPanel { Spacing = 7 };
        left.Children.Add(FlushSectionHeader("ENCRYPTED USB / RAID-0 SECURITY STATUS & OPEN VAULT"));

        if (posture is null)
        {
            left.Children.Add(NotePill("No initialized Qubit Vault detected on the currently selected USB drive(s). Select 1 to 32 USB drives on the right to initialize an encrypted vault or Quantum RAID-0 array."));
        }
        else
        {
            // Clean structured security posture table showing System Lock, Self-Destruct rules, 2FA/SSO, and Quorum
            var specGrid = new SpacedGrid
            {
                ColumnDefinitions = new ColumnDefinitions("165,*"),
                RowDefinitions = new RowDefinitions("Auto,Auto,Auto,Auto,Auto,Auto"),
                ColumnSpacing = 12,
                RowSpacing = 6,
                Margin = new Thickness(0, 4, 0, 4),
            };

            string stateVal = isOpen
                ? $"OPEN / UNLOCKED · Epoch #{_openUsbVaultEpoch} · {_openUsbVaultFiles.Count:N0} encrypted file(s)"
                : (posture.AllMembersPresent ? "SEALED / LOCKED (Ready to Unlock)" : $"INCOMPLETE RAID-0 ({posture.AttachedCount} of {posture.MemberCount} USBs connected — cannot unlock)");
            string stateHex = isOpen ? "#10B981" : (posture.AllMembersPresent ? (_preset.IsLight ? "#5326BA" : "#C4B5FD") : "#DC2626");

            string topoVal = posture.MemberCount > 1
                ? $"{posture.MemberCount}-of-{posture.MemberCount} Quantum RAID-0 · Array {posture.ArrayUuid}"
                : $"1-of-1 Single-USB Vault · ID {posture.ArrayUuid}";

            string sysLockVal = posture.SystemLockEnabled
                ? $"ENABLED — Bound to System {ShortHw(posture.BoundHardwareId)} · {(posture.IsAuthorizedOnThisSystem ? "AUTHORIZED ON THIS SYSTEM ✓" : "UNAUTHORIZED SYSTEM ✕")}"
                : "DISABLED — Can be unlocked on any computer with valid credentials";
            string sysLockHex = !posture.SystemLockEnabled
                ? _preset.TxtSecondary
                : (posture.IsAuthorizedOnThisSystem ? "#10B981" : "#DC2626");

            string sdVal;
            string sdHex;
            if (posture.SelfDestructEnabled)
            {
                var parts = new List<string>();
                if (posture.MaxFailedAttempts > 0)
                    parts.Add($"Destroys RAID after {posture.MaxFailedAttempts} bad password tries (Recorded: {posture.FailedAttemptsRecorded}/{posture.MaxFailedAttempts})");
                if (posture.CountdownAfterFirstFailSec > 0)
                    parts.Add($"{posture.CountdownAfterFirstFailSec}s fail countdown");
                if (posture.SystemLockEnabled)
                    parts.Add(posture.WipeOnUnauthorizedSystem ? "Instant wipe on unauthorized system: ARMED" : "Unauthorized system attempts count toward wipe");
                if (posture.DuressPasswordEnabled)
                    parts.Add("Panic wipe password: ARMED");
                if (posture.InactivitySelfDestructDays > 0)
                    parts.Add($"Idle expiry: {posture.InactivitySelfDestructDays}d");
                sdVal = "ENABLED — " + string.Join(" · ", parts);
                sdHex = "#DC2626";
            }
            else
            {
                sdVal = "DISABLED — Vault will not auto-shred on failed password attempts";
                sdHex = _preset.TxtSecondary;
            }

            string mfaVal = $"2FA (TOTP): {(posture.Totp2FaRequired ? "REQUIRED" : "Off")}  ·  Recovery Key: {(posture.RecoveryKeyEnabled ? "ENABLED" : "Off")}  ·  Built-In USB EXE: Active";
            string cryptoVal = $"{posture.KemProfile} · {posture.SigProfile} · {posture.AeadProfile} · Argon2id {posture.Argon2MemoryKiB / 1024} MiB";

            AddPostureRow(specGrid, 0, "Vault State:", stateVal, stateHex, boldVal: true);
            AddPostureRow(specGrid, 1, "RAID-0 Topology:", topoVal, _preset.TxtPrimary);
            AddPostureRow(specGrid, 2, "System Lock:", sysLockVal, sysLockHex, boldVal: posture.SystemLockEnabled);
            AddPostureRow(specGrid, 3, "Self-Destruct:", sdVal, sdHex, boldVal: posture.SelfDestructEnabled);
            AddPostureRow(specGrid, 4, "Multi-Factor & Portable:", mfaVal, _preset.TxtPrimary);
            AddPostureRow(specGrid, 5, "Post-Quantum Suite:", cryptoVal, _preset.TxtSecondary);
            left.Children.Add(specGrid);

            if (!isOpen)
            {
                var unlockBtn = MakePrimaryButton(posture.MemberCount > 1
                    ? $"Unlock & Open {posture.MemberCount}-Drive Quantum RAID-0"
                    : "Unlock & Open Encrypted USB Vault");
                unlockBtn.IsEnabled = posture.AllMembersPresent;
                unlockBtn.Click += async (_, _) =>
                {
                    if (string.IsNullOrEmpty(vaultSeed)) return;
                    var creds = await StepDialogs.PromptUsbVaultUnlockAsync(this, _preset, _settings, posture);
                    if (creds is null) return;

                    unlockBtn.IsEnabled = false;
                    var (ok, unlockedRes, _) = await StepDialogs.RunWithProgressModalAsync(
                        this,
                        _preset,
                        _settings,
                        $"Unsealing {posture.VaultLabel}…",
                        "USB Vault Unlocked",
                        "USB Vault Authentication Failed",
                        u => $"Vault Label : {posture.VaultLabel}\nTopology    : {u.Info["member_count"]}-Drive Quantum RAID-0 (Epoch #{u.Info["pfs_ratchet_epoch"]})\nFiles Ready : {u.Listed.Count:N0} encrypted file(s)",
                        () => Task.Run(() =>
                        {
                            var (d, inf) = UsbVaultEngine.AuthenticateUsbVault(
                                vaultSeed, creds.Passphrase, creds.TotpCode, creds.SsoSubject, extraSearchRoots: extraSearchRoots);
                            OperationProgressContext.Report(85, "Reading & verifying encrypted RAID-0 index…");
                            var fl = UsbVaultEngine.VaultListFiles(vaultSeed, d, extraSearchRoots).ToList();
                            return (Dek: d, Info: inf, Listed: fl);
                        }),
                        SetFooterStatus,
                        hideOwnerWhileRunning: false);

                    if (ok)
                    {
                        _openUsbVaultSeedRoot = vaultSeed;
                        _openUsbVaultArrayUuid = unlockedRes.Info["array_uuid"]?.GetValue<string>() ?? posture.ArrayUuid;
                        _openUsbVaultMemberCount = unlockedRes.Info["member_count"]?.GetValue<int>() ?? posture.MemberCount;
                        _openUsbVaultDek = unlockedRes.Dek;
                        _openUsbVaultEpoch = unlockedRes.Info["pfs_ratchet_epoch"]?.GetValue<int>() ?? 1;
                        _openUsbVaultFiles = unlockedRes.Listed;
                        SetFooterStatus($"Unlocked {posture.VaultLabel} ({_openUsbVaultFiles.Count} encrypted file(s)).");
                    }
                    else
                    {
                        RefreshDetectedUsbDrives();
                    }
                    RebuildUi();
                };
                left.Children.Add(unlockBtn);

                if (posture.RecoveryKeyEnabled)
                {
                    var recUnlockBtn = MakeOutlineButton("Unlock with Emergency Recovery Key…");
                    recUnlockBtn.IsEnabled = posture.AllMembersPresent;
                    recUnlockBtn.Click += async (_, _) =>
                    {
                        if (string.IsNullOrEmpty(vaultSeed)) return;
                        string? recKey = await StepDialogs.PromptRecoveryKeyUnlockAsync(this, _preset, _settings, posture.VaultLabel);
                        if (string.IsNullOrWhiteSpace(recKey)) return;

                        recUnlockBtn.IsEnabled = false;
                        var (ok, unlockedRes, _) = await StepDialogs.RunWithProgressModalAsync(
                            this,
                            _preset,
                            _settings,
                            $"Recovering {posture.VaultLabel}…",
                            "USB Vault Recovered & Unlocked",
                            "Recovery Key Authentication Failed",
                            u => $"Vault Label : {posture.VaultLabel}\nMode        : Emergency Recovery Key Unlock\nFiles Ready : {u.Listed.Count:N0} encrypted file(s)",
                            () => Task.Run(() =>
                            {
                                var (d, inf) = UsbVaultEngine.AuthenticateUsbVaultWithRecoveryKey(vaultSeed, recKey, extraSearchRoots: extraSearchRoots);
                                var fl = UsbVaultEngine.VaultListFiles(vaultSeed, d, extraSearchRoots).ToList();
                                return (Dek: d, Info: inf, Listed: fl);
                            }),
                            SetFooterStatus,
                            hideOwnerWhileRunning: false);

                        if (ok)
                        {
                            _openUsbVaultSeedRoot = vaultSeed;
                            _openUsbVaultArrayUuid = unlockedRes.Info["array_uuid"]?.GetValue<string>() ?? posture.ArrayUuid;
                            _openUsbVaultMemberCount = unlockedRes.Info["member_count"]?.GetValue<int>() ?? posture.MemberCount;
                            _openUsbVaultDek = unlockedRes.Dek;
                            _openUsbVaultEpoch = 1;
                            _openUsbVaultFiles = unlockedRes.Listed;
                            SetFooterStatus($"Recovered & unlocked {posture.VaultLabel}.");
                        }
                        RebuildUi();
                    };
                    left.Children.Add(recUnlockBtn);
                }
            }
            else
            {
                var openActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 4, 0, 4) };
                var addVaultFilesBtn = MakePrimaryButton("+ Store Files in Vault");
                addVaultFilesBtn.Width = 192;
                addVaultFilesBtn.Height = 38;
                addVaultFilesBtn.Click += async (_, _) =>
                {
                    if (_openUsbVaultSeedRoot is null || _openUsbVaultDek is null) return;
                    var pickedPaths = await StepDialogs.PromptAddTargetsDialogAsync(
                        this, _preset, _settings, "Select Directory or Files to Encrypt into USB Vault", allowDirectories: true, allowFiles: true);
                    if (pickedPaths.Count == 0) return;
                    Interlocked.Increment(ref _activeMainVaultIoCount);
                    try
                    {
                        addVaultFilesBtn.IsEnabled = false;
                        string seedSnap = _openUsbVaultSeedRoot;
                        byte[] dekSnap = _openUsbVaultDek;
                        var pathsList = pickedPaths.ToList();

                        var (ok, storeRes, _) = await StepDialogs.RunWithProgressModalAsync(
                            this,
                            _preset,
                            _settings,
                            $"Striping Files Across {posture.MemberCount} USB Drive(s)…",
                            "Files Encrypted into USB Vault",
                            "USB Vault Store Failed",
                            r => $"Vault Label  : {posture.VaultLabel}\nRAID-0 Drives: {posture.MemberCount}\nVault Files  : {r.Listed.Count:N0} total encrypted file(s)",
                            () => Task.Run(() =>
                            {
                                int a = UsbVaultEngine.VaultStoreFiles(seedSnap, dekSnap, pathsList, extraSearchRoots);
                                var fl = UsbVaultEngine.VaultListFiles(seedSnap, dekSnap, extraSearchRoots).ToList();
                                return (Added: a, Listed: fl);
                            }),
                            SetFooterStatus);

                        if (ok)
                        {
                            _openUsbVaultFiles = storeRes.Listed;
                            SetFooterStatus($"Encrypted and striped {storeRes.Added} file(s) across {posture.MemberCount} USB drive(s).");
                            RebuildUi();
                        }
                        else
                        {
                            addVaultFilesBtn.IsEnabled = true;
                        }
                    }
                    finally
                    {
                        Interlocked.Decrement(ref _activeMainVaultIoCount);
                    }
                };

                var extractVaultBtn = MakeOutlineButton("Extract All…");
                extractVaultBtn.Width = 125;
                extractVaultBtn.Click += async (_, _) =>
                {
                    if (_openUsbVaultSeedRoot is null || _openUsbVaultDek is null) return;
                    var dest = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { AllowMultiple = false, Title = "Extract Vault Files To" });
                    if (dest.Count == 0 || StepDialogs.ResolveStorageLocalPath(dest[0]) is not { Length: > 0 } destPath) return;
                    Interlocked.Increment(ref _activeMainVaultIoCount);
                    try
                    {
                        extractVaultBtn.IsEnabled = false;
                        string seedSnap = _openUsbVaultSeedRoot;
                        byte[] dekSnap = _openUsbVaultDek;

                        var (ok, extracted, _) = await StepDialogs.RunWithProgressModalAsync(
                            this,
                            _preset,
                            _settings,
                            $"Decrypting Stripes from {posture.VaultLabel}…",
                            "USB Vault Extraction Complete",
                            "USB Vault Extraction Failed",
                            list => $"Vault Label    : {posture.VaultLabel}\nDestination    : {destPath}\nFiles Extracted: {list.Count:N0} verified file(s)",
                            () => Task.Run(() => UsbVaultEngine.VaultExtractFiles(seedSnap, dekSnap, destPath, extraSearchRoots: extraSearchRoots)),
                            SetFooterStatus);

                        if (ok && extracted is not null)
                            SetFooterStatus($"Extracted {extracted.Count} file(s) from {posture.VaultLabel}.");
                    }
                    finally
                    {
                        Interlocked.Decrement(ref _activeMainVaultIoCount);
                        extractVaultBtn.IsEnabled = true;
                    }
                };

                var rotateBtn = MakeOutlineButton("Password / 2FA…");
                rotateBtn.Width = 152;
                rotateBtn.Click += async (_, _) =>
                {
                    if (_openUsbVaultSeedRoot is null) return;
                    var rot = await StepDialogs.PromptUsbPasswordRotationAsync(this, _preset, _settings, posture);
                    if (rot is null) return;

                    Interlocked.Increment(ref _activeMainVaultIoCount);
                    try
                    {
                        string seedSnap = _openUsbVaultSeedRoot;
                        var (ok, rotInfo, _) = await StepDialogs.RunWithProgressModalAsync(
                            this,
                            _preset,
                            _settings,
                            $"Rotating Keyslots on {posture.VaultLabel}…",
                            "USB Vault Credentials Rotated",
                            "Credential Rotation Failed",
                            inf => $"Vault Label : {posture.VaultLabel}\nNew Epoch   : #{inf["pfs_ratchet_epoch"]}\nPhone 2FA   : {(inf["totp_2fa_required"]?.GetValue<bool>() == true ? "REQUIRED" : "Off")}",
                            () => Task.Run(() => UsbVaultEngine.RotateUsbVaultCredentials(
                                seedSnap,
                                rot.CurrentPassphrase,
                                rot.NewPassphrase,
                                rot.CurrentTotpCode,
                                rot.EnableTotpOverride,
                                rot.RotateTotpSecret,
                                rot.SsoSubject,
                                extraSearchRoots: extraSearchRoots)),
                            SetFooterStatus,
                            hideOwnerWhileRunning: false);

                        if (ok && rotInfo is not null)
                        {
                            _openUsbVaultEpoch = rotInfo["pfs_ratchet_epoch"]?.GetValue<int>() ?? (_openUsbVaultEpoch + 1);
                            string? newSec = rotInfo["totp_secret_base32"]?.GetValue<string>();
                            string? newUri = rotInfo["totp_uri"]?.GetValue<string>();
                            if (!string.IsNullOrEmpty(newSec) && !string.IsNullOrEmpty(newUri))
                            {
                                await StepDialogs.ShowTotpQrEnrollmentModalAsync(this, _preset, _settings, posture.VaultLabel, newSec, newUri);
                            }
                            SetFooterStatus($"Rotated credentials on {posture.VaultLabel} (Epoch #{_openUsbVaultEpoch}).");
                            RebuildUi();
                        }
                    }
                    finally
                    {
                        Interlocked.Decrement(ref _activeMainVaultIoCount);
                    }
                };

                var lockBtn = MakeOutlineButton("Lock Vault", danger: true);
                lockBtn.Width = 105;
                lockBtn.Click += (_, _) =>
                {
                    LockOpenUsbVaultSession(rebuild: true);
                    SetFooterStatus("USB Vault session locked and master key zeroized in memory.");
                };

                openActions.Children.Add(addVaultFilesBtn);
                openActions.Children.Add(extractVaultBtn);
                openActions.Children.Add(rotateBtn);
                openActions.Children.Add(lockBtn);
                left.Children.Add(openActions);

                // Table of encrypted files currently striped inside the open USB Vault
                var vfStack = new StackPanel { Spacing = 2 };
                if (_openUsbVaultFiles.Count == 0)
                {
                    vfStack.Children.Add(Txt("Vault is unlocked and empty — click '+ Store Files in Open Vault' to stripe encrypted files across the USB array.",
                        12.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true));
                }
                else
                {
                    foreach (var vf in _openUsbVaultFiles.Take(6))
                    {
                        var fr = new Grid { ColumnDefinitions = new ColumnDefinitions("*,95,105") };
                        fr.Children.Add(Txt(vf.RelPath, 12.5, FontWeight.Medium, _preset.TxtPrimary));
                        PlaceCol(fr, 1, RightTxt($"{vf.StripeCount} stripe(s)", 12, FontWeight.Normal, _preset.TxtSecondary, mono: true));
                        PlaceCol(fr, 2, RightTxt(FormatHumanBytes(vf.Size), 12, FontWeight.Normal, _preset.TxtSecondary, mono: true));
                        vfStack.Children.Add(fr);
                    }
                }
                left.Children.Add(new Border
                {
                    Padding = new Thickness(10, 8),
                    BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
                    BorderThickness = new Thickness(0, 1, 0, 0),
                    Child = vfStack,
                });
            }
        }

        // Right Column: Configure / Initialize New Single-USB or Multi-USB RAID-0 Vault
        var right = new StackPanel { Spacing = 6 };
        right.Children.Add(FlushSectionHeader("INITIALIZE NEW ENCRYPTED USB OR MULTI-USB RAID-0 (1–32 DRIVES)"));

        if (allDevices.Count == 0)
        {
            right.Children.Add(Txt("Plug in 1 to 32 USB flash drives or external USB SSDs and click 'Scan USBs' (or '+ Select USB Drive / Path…') above.",
                12.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true));
        }
        else
        {
            foreach (var dev in allDevices)
            {
                bool on = _selectedUsbRoots.Contains(dev.Root);
                string rowText = $"{FormatShortDriveLabel(dev.Root)} · {dev.Name} ({FormatHumanBytes(dev.TotalBytes)}) · ID {dev.UniqueId}";
                right.Children.Add(MakeCheckRow(rowText, on, v =>
                {
                    if (v) _selectedUsbRoots.Add(dev.Root);
                    else _selectedUsbRoots.Remove(dev.Root);
                    RebuildUi();
                }));
            }
        }

        var selectedForInit = allDevices.Where(d => _selectedUsbRoots.Contains(d.Root)).ToList();
        var lblBox = MakeTextInput(_draftUsbLabel, "QUBIT-VAULT-USB");
        lblBox.TextChanged += (_, _) => _draftUsbLabel = lblBox.Text ?? "QUBIT-VAULT-USB";
        var qBox = MakeTextInput(_draftUsbQuota, "98");
        qBox.TextChanged += (_, _) => _draftUsbQuota = qBox.Text ?? "98";
        var chaffBox = MakeTextInput(_draftUsbChaff, "0");
        chaffBox.TextChanged += (_, _) => _draftUsbChaff = chaffBox.Text ?? "0";
        right.Children.Add(ThreeColumnFields("Vault label", lblBox, "Partition quota (%)", qBox, "Decoy chaff (MB)", chaffBox));

        var existingDataMode = _draftUsbWipeExisting ? "wipe" : "seal";
        var existingDataCombo = MakeOptionCombo(UsbExistingDataOptions, existingDataMode);
        existingDataCombo.SelectionChanged += (_, _) =>
        {
            if (existingDataCombo.SelectedItem is ComboOption c)
            {
                _draftUsbWipeExisting = c.Value == "wipe";
                _draftUsbShredExisting = c.Value == "seal";
                RebuildUi();
            }
        };
        right.Children.Add(LabeledField("Existing files already on selected drive(s)", existingDataCombo));

        if (selectedForInit.Count > 0)
        {
            var probeRoots = selectedForInit.Select(d => d.Root).ToList();
            bool hasAnyLoose = UsbVaultEngine.HasAnyLooseUnencryptedEntries(probeRoots);
            if (!hasAnyLoose)
            {
                right.Children.Add(Txt("Detected on selected drive(s): 0 pre-existing files.", 12, FontWeight.Medium, _preset.TxtSecondary, wrap: true));
            }
            else
            {
                bool wipeSnap = _draftUsbWipeExisting;
                var looseInfoTxt = Txt(
                    "Checking pre-existing files on selected drive(s) in background…",
                    12,
                    FontWeight.Medium,
                    wipeSnap ? "#DC2626" : _preset.TxtSecondary,
                    wrap: true);
                right.Children.Add(looseInfoTxt);

                var cts = new CancellationTokenSource();
                _usbLooseProbeCts = cts;
                var token = cts.Token;
                _ = Task.Run(() =>
                {
                    int files = 0;
                    long bytes = 0;
                    var swProbe = Stopwatch.StartNew();
                    long lastUiMs = 0;
                    var safeEnum = CodecsAndVolumes.SafeRecursiveEnumOpts;

                    foreach (string r in probeRoots)
                    {
                        token.ThrowIfCancellationRequested();
                        if (string.IsNullOrWhiteSpace(r) || !Directory.Exists(r)) continue;
                        foreach (string loose in UsbVaultEngine.CollectLooseUnencryptedEntriesForPreview(r))
                        {
                            token.ThrowIfCancellationRequested();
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
                                        if ((files & 127) == 0)
                                        {
                                            token.ThrowIfCancellationRequested();
                                            if (swProbe.ElapsedMilliseconds - lastUiMs >= 250)
                                            {
                                                lastUiMs = swProbe.ElapsedMilliseconds;
                                                int fSnap = files;
                                                long bSnap = bytes;
                                                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                                                {
                                                    if (!token.IsCancellationRequested && !_windowClosed)
                                                        looseInfoTxt.Text = $"Scanning drive in background: {fSnap:N0} existing file(s) ({FormatHumanBytes(bSnap)}) counted so far…";
                                                });
                                            }
                                        }
                                        files++;
                                        try { bytes += new FileInfo(f).Length; } catch { }
                                    }
                                }
                            }
                            catch (OperationCanceledException) { throw; }
                            catch { }
                        }
                    }
                    return (files, bytes);
                }, token).ContinueWith(t =>
                {
                    if (t.IsCanceled || t.IsFaulted || token.IsCancellationRequested || _windowClosed)
                        return;
                    var (looseCount, looseBytes) = t.Result;
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        if (token.IsCancellationRequested || _windowClosed) return;
                        looseInfoTxt.Text = looseCount == 0
                            ? "Detected on selected drive(s): 0 pre-existing files."
                            : (wipeSnap
                                ? $"Detected {looseCount:N0} existing file(s) ({FormatHumanBytes(looseBytes)}) — will be permanently 3-pass wiped before empty vault starts."
                                : $"Detected {looseCount:N0} existing file(s) ({FormatHumanBytes(looseBytes)}) — will be encrypted file-by-file into vault & 3-pass shredded.");
                    });
                }, TaskContinuationOptions.ExecuteSynchronously);
            }
        }

        var locksWrap = new WrapPanel { Orientation = Orientation.Horizontal };
        var k1 = MakeCheckRow("System Lock (this PC only)", _draftUsbSystemLock, v => _draftUsbSystemLock = v); k1.Margin = new Thickness(0, 3, 18, 2);
        var k2 = MakeCheckRow("Built-in USB QubitVault.exe", _draftUsbIncludeApp, v => _draftUsbIncludeApp = v); k2.Margin = new Thickness(0, 3, 18, 2);
        var k3 = MakeCheckRow("Phone 2FA (QR Code)", _draftUsbTotp, v => _draftUsbTotp = v); k3.Margin = new Thickness(0, 3, 18, 2);
        var kRec = MakeCheckRow("Emergency Recovery Key (Opt-In)", _draftUsbRecoveryKey, v => _draftUsbRecoveryKey = v); kRec.Margin = new Thickness(0, 3, 18, 2);
        var kScrub = MakeCheckRow("Scrub free space after setup", _draftUsbScrubFreeSpace, v => _draftUsbScrubFreeSpace = v); kScrub.Margin = new Thickness(0, 3, 18, 2);
        var kSso = MakeCheckRow("SSO Identity", _draftUsbSso, v => { _draftUsbSso = v; RebuildUi(); }); kSso.Margin = new Thickness(0, 3, 0, 2);
        locksWrap.Children.Add(k1); locksWrap.Children.Add(k2); locksWrap.Children.Add(k3); locksWrap.Children.Add(kRec); locksWrap.Children.Add(kScrub); locksWrap.Children.Add(kSso);
        right.Children.Add(locksWrap);
        if (_draftUsbSso)
        {
            var ssoBox = MakeTextInput(_draftUsbSsoSubject, "operator@domain.local");
            ssoBox.TextChanged += (_, _) => _draftUsbSsoSubject = ssoBox.Text ?? "";
            right.Children.Add(LabeledField("Required SSO identity", ssoBox));
        }

        right.Children.Add(MakeCheckRow("Enable Self-Destruct Failsafe (destroys encrypted RAID on bad passwords or unauthorized system)",
            _draftUsbSelfDestruct, v => { _draftUsbSelfDestruct = v; RebuildUi(); }));

        if (_draftUsbSelfDestruct)
        {
            var triesBox = MakeTextInput(_draftUsbSdMaxTries, "5");
            triesBox.TextChanged += (_, _) => _draftUsbSdMaxTries = triesBox.Text ?? "5";
            var timerBox = MakeTextInput(_draftUsbSdTimer, "120");
            timerBox.TextChanged += (_, _) => _draftUsbSdTimer = timerBox.Text ?? "120";
            var idleBox = MakeTextInput(_draftUsbSdIdleDays, "0");
            idleBox.TextChanged += (_, _) => _draftUsbSdIdleDays = idleBox.Text ?? "0";
            right.Children.Add(ThreeColumnFields("Max bad passwords", triesBox, "Fail countdown (sec)", timerBox, "Idle expiry (days)", idleBox));
            right.Children.Add(MakeCheckRow("Instant self-destruct if unlock is attempted on an unauthorized System-Locked PC",
                _draftUsbSdWipeOnUnauthSystem, v => _draftUsbSdWipeOnUnauthSystem = v));
        }

        string initLabel = selectedForInit.Count > 1
            ? $"Review & Initialize {selectedForInit.Count}-Drive Quantum RAID-0"
            : "Review & Initialize Encrypted USB Vault";
        var initBtn = MakePrimaryButton(initLabel);
        initBtn.Margin = new Thickness(0, 6, 0, 0);
        initBtn.IsEnabled = selectedForInit.Count is >= 1 and <= 32;
        initBtn.Click += async (_, _) =>
        {
            if (selectedForInit.Count == 0) return;
            int quota = int.TryParse(_draftUsbQuota, out int qp) ? Math.Clamp(qp, 10, 99) : 98;
            int chaff = int.TryParse(_draftUsbChaff, out int cm) ? Math.Max(0, cm) : 0;
            int sdMax = int.TryParse(_draftUsbSdMaxTries, out int sm) ? Math.Max(1, sm) : 5;
            int sdSec = int.TryParse(_draftUsbSdTimer, out int st) ? Math.Max(0, st) : 120;
            int sdIdle = int.TryParse(_draftUsbSdIdleDays, out int si) ? Math.Max(0, si) : 0;

            var previewCfg = new VaultSetupConfig
            {
                VaultLabel = string.IsNullOrWhiteSpace(_draftUsbLabel) ? "QUBIT-VAULT-USB" : _draftUsbLabel.Trim(),
                BundlePortableAppOnUsb = _draftUsbIncludeApp,
                LockToThisHardwareId = _draftUsbSystemLock,
                EnableTotp2Fa = _draftUsbTotp,
                EnableSsoOidc = _draftUsbSso,
                SsoAllowedSubject = _draftUsbSsoSubject.Trim(),
                PartitionQuotaPct = quota,
                ChaffPreallocMb = chaff,
                SealExistingUsbFilesIntoVault = _draftUsbShredExisting && !_draftUsbWipeExisting,
                WipeExistingUnencryptedUsbFiles = _draftUsbWipeExisting,
                ScrubFreeSpaceAfterInit = _draftUsbScrubFreeSpace,
                GenerateEmergencyRecoveryKey = _draftUsbRecoveryKey,
                SelfDestruct = new SelfDestructPolicy
                {
                    Enabled = _draftUsbSelfDestruct,
                    MaxFailedAttempts = sdMax,
                    CountdownAfterFirstFailSec = sdSec,
                    InactivitySelfDestructDays = sdIdle,
                    WipeOnUnauthorizedSystem = _draftUsbSystemLock && _draftUsbSdWipeOnUnauthSystem,
                },
            };

            var approval = await StepDialogs.ConfirmUsbVaultSetupAsync(
                this,
                _preset,
                _settings,
                selectedForInit.Select(d => (d.Root, $"{FormatShortDriveLabel(d.Root)} · {d.Name} ({FormatHumanBytes(d.TotalBytes)}) · ID {d.UniqueId}")).ToList(),
                previewCfg);
            if (approval is null) return;

            LockOpenUsbVaultSession(rebuild: false);
            var finalCfg = previewCfg with
            {
                Passphrase = approval.Passphrase,
                DuressPassphrase = approval.DuressPassphrase,
                SelfDestruct = previewCfg.SelfDestruct with
                {
                    DuressPasswordEnabled = !string.IsNullOrEmpty(approval.DuressPassphrase),
                },
            };
            initBtn.IsEnabled = false;
            var rootsToInit = selectedForInit.Select(d => d.Root).ToList();

            var (ok, info, _) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Initializing {selectedForInit.Count}-Drive USB Vault…",
                "USB Vault Initialized",
                "USB Vault Setup Failed",
                inf =>
                {
                    string totpNote = inf["totp_secret_base32"]?.GetValue<string>() is { Length: > 0 } sec
                        ? $"\n2FA Secret  : {sec} (save in your Authenticator app)"
                        : "";
                    return $"Vault Label : {finalCfg.VaultLabel}\n" +
                           $"Array UUID  : {inf["array_uuid"]}\n" +
                           $"RAID-0 Mode : {selectedForInit.Count}-of-{selectedForInit.Count} USB drive(s) required\n" +
                           $"Drives      : {string.Join(", ", rootsToInit)}{totpNote}";
                },
                () => Task.Run(() => UsbVaultEngine.InitializeUsbPqcVault(rootsToInit, finalCfg)),
                SetFooterStatus);

            RefreshDetectedUsbDrives();
            if (ok && info is not null)
            {
                SetFooterStatus($"Initialized {selectedForInit.Count}-drive encrypted USB vault '{finalCfg.VaultLabel}'.");
                string? mintedSec = info["totp_secret_base32"]?.GetValue<string>();
                string? mintedUri = info["totp_uri"]?.GetValue<string>();
                if (!string.IsNullOrEmpty(mintedSec) && !string.IsNullOrEmpty(mintedUri))
                {
                    await StepDialogs.ShowTotpQrEnrollmentModalAsync(this, _preset, _settings, finalCfg.VaultLabel, mintedSec, mintedUri);
                }
                string? mintedRec = info["emergency_recovery_key"]?.GetValue<string>();
                if (!string.IsNullOrEmpty(mintedRec))
                {
                    await StepDialogs.ShowEmergencyRecoveryKeyModalAsync(this, _preset, _settings, finalCfg.VaultLabel, mintedRec);
                }
            }
            RebuildUi();
        };
        right.Children.Add(initBtn);

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    private static string ShortHw(string hw) =>
        string.IsNullOrEmpty(hw) ? "This PC" : (hw.Length > 16 ? hw[..16] + "…" : hw);

    private static string FormatShortDriveLabel(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "USB";
        if (path.Length <= 4 && path.Contains(':'))
            return path.TrimEnd('\\');
        string leaf = Path.GetFileName(path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        string root = (Path.GetPathRoot(path) ?? "").TrimEnd('\\');
        return string.IsNullOrEmpty(leaf) ? root : (string.IsNullOrEmpty(root) ? leaf : $"{root} ({leaf})");
    }

    private void AddPostureRow(Grid g, int row, string label, string val, string valHex, bool boldVal = false)
    {
        var l = Txt(label, 12.5, FontWeight.SemiBold, _preset.TxtSecondary);
        var v = Txt(val, 12.5, boldVal ? FontWeight.Bold : FontWeight.Normal, valHex, wrap: true);
        Grid.SetRow(l, row); Grid.SetColumn(l, 0);
        Grid.SetRow(v, row); Grid.SetColumn(v, 1);
        g.Children.Add(l);
        g.Children.Add(v);
    }

    // ===================== PAGE 6B: PQC APP VAULT ("APP SHIELD") =============
    private Control BuildFullAppVaultPage()
    {
        var root = new StackPanel { Spacing = 10 };

        var topBtns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        var pickShortcutBtn = MakeOutlineButton("+ Pick App Shortcut / EXE…");
        pickShortcutBtn.Width = 215;
        pickShortcutBtn.Click += async (_, _) =>
        {
            var picked = await StepDialogs.PromptAddTargetsDialogAsync(
                this, _preset, _settings, "Select Installed App Shortcut (.lnk) or Executable (.exe)", allowDirectories: false, allowFiles: true);
            if (picked.Count > 0)
            {
                string pickedPath = picked[0];
                string? existingVid = AppVaultEngine.TryExtractVaultIdFromShortcut(pickedPath);
                if (!string.IsNullOrWhiteSpace(existingVid))
                {
                    TryInspectAppVaultCandidate(pickedPath);
                }
                else
                {
                    var (ok, candRes, cancelled) = await StepDialogs.RunAutoClosingProgressIfSlowAsync(
                        this,
                        _preset,
                        _settings,
                        $"Inspecting {Path.GetFileNameWithoutExtension(pickedPath)}…",
                        () => Task.Run(() =>
                        {
                            OperationProgressContext.Report(25, $"Resolving shortcut & scanning application folders for {Path.GetFileName(pickedPath)}…");
                            return AppVaultEngine.InspectCandidateApplication(pickedPath);
                        }),
                        SetFooterStatus);
                    if (ok && candRes is not null)
                    {
                        _appVaultCandidate = candRes;
                        _draftAppVaultName = candRes.AppName;
                        _draftAppVaultSealProgram = true;
                        _draftAppVaultRoamingPath = candRes.DetectedAppDataRoamingDir ?? "";
                        _draftAppVaultSealRoaming = !string.IsNullOrEmpty(_draftAppVaultRoamingPath);
                        _draftAppVaultLocalPath = candRes.DetectedAppDataLocalDir ?? "";
                        _draftAppVaultSealLocal = !string.IsNullOrEmpty(_draftAppVaultLocalPath);
                        SetFooterStatus($"Inspected '{candRes.AppName}' ({candRes.EstimatedFileCount:N0} files · {FormatHumanBytes(candRes.EstimatedTotalBytes)}).");
                    }
                    else if (cancelled)
                    {
                        SetFooterStatus("Application inspection cancelled.");
                    }
                }
                RebuildUi();
            }
        };
        topBtns.Children.Add(pickShortcutBtn);

        var refreshVaultsBtn = MakeOutlineButton("Refresh Vaults");
        refreshVaultsBtn.Width = 135;
        refreshVaultsBtn.Click += (_, _) =>
        {
            SetFooterStatus("Refreshed PQC App Vaults.");
            RebuildUi();
        };
        topBtns.Children.Add(refreshVaultsBtn);

        var headGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 16 };
        headGrid.Children.Add(new StackPanel
        {
            Spacing = 2,
            Children =
            {
                Txt("PQC Application Mini-Vault (App Shield)", 20, FontWeight.Bold, _preset.TxtPrimary),
                Txt("Seal installed desktop apps (Signal, Telegram, Obsidian, wallets) and their AppData folders inside an ML-KEM-1024 container with isolated TEMP and auto-seal on exit or Win+L.",
                    13, FontWeight.Normal, _preset.TxtSecondary, wrap: true),
            },
        });
        Grid.SetColumn(topBtns, 1);
        headGrid.Children.Add(topBtns);
        root.Children.Add(headGrid);

        var cols = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("1.04*,*"), ColumnSpacing = 32 };

        // Left Column: Protected PQC App Vaults List
        var left = new StackPanel { Spacing = 8 };
        var vaults = AppVaultEngine.ListAppVaults(_auditAppVaultStateDirOverride);
        left.Children.Add(FlushSectionHeader($"PROTECTED PQC APP VAULTS ({vaults.Count})"));

        if (vaults.Count == 0)
        {
            left.Children.Add(NotePill("No applications are vaulted yet. Right-click any app shortcut (.lnk) or .exe in Explorer -> 'Lock Application in QZip App Vault...' or click '+ Pick App Shortcut / EXE…' above."));
        }
        else
        {
            string rowLineHex = _preset.IsLight ? "#EDF0F5" : "#1C2538";
            foreach (var v in vaults)
            {
                var rowGrid = new SpacedGrid
                {
                    ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"),
                    ColumnSpacing = 8,
                    VerticalAlignment = VerticalAlignment.Center,
                };

                string stateTag = !v.CurrentlyUnlocked
                    ? "SEALED"
                    : (v.HasRunningAppProcesses ? "● UNLOCKED / RUNNING" : "● OPEN SESSION (APP CLOSED)");
                string stateColor = !v.CurrentlyUnlocked
                    ? (_preset.IsLight ? "#5326BA" : "#C4B5FD")
                    : (v.HasRunningAppProcesses ? "#10B981" : "#D97706");
                string subLine = $"{AppVaultLauncherWindow.DescribeAuthMode(v.AuthMode)}  ·  {FormatHumanBytes(v.EncryptedPayloadBytes)}  ·  AppVaults\\{v.VaultId}";

                var infoStack = new StackPanel
                {
                    Spacing = 2,
                    Children =
                    {
                        new StackPanel
                        {
                            Orientation = Orientation.Horizontal,
                            Spacing = 10,
                            Children =
                            {
                                Txt(v.AppName, 14, FontWeight.Bold, _preset.TxtPrimary),
                                Txt(stateTag, 11.5, FontWeight.Bold, stateColor, mono: true),
                            },
                        },
                        Txt(subLine, 12, FontWeight.Normal, _preset.TxtSecondary),
                    },
                };
                rowGrid.Children.Add(infoStack);

                string vidSnap = v.VaultId;
                var vSnap = v;
                Button actionBtn;
                if (v.CurrentlyUnlocked)
                {
                    actionBtn = MakeOutlineButton("Force Stop & Seal", compact: true, danger: true);
                    actionBtn.Width = 142;
                    actionBtn.Height = 34;
                    actionBtn.Click += async (_, _) =>
                    {
                        var (ok, stoppedCnt, _) = await StepDialogs.RunWithProgressModalAsync(
                            this,
                            _preset,
                            _settings,
                            $"Stopping & Sealing {vSnap.AppName}…",
                            "Application Stopped & Vault Sealed",
                            "Force Stop & Seal Failed",
                            cnt => $"Application : {vSnap.AppName}\nProcesses   : {cnt} background process(es)/service(s) stopped\nStatus      : SEALED & ready to launch or unvault",
                            () => Task.Run(() => AppVaultEngine.ForceStopAndSealAppVault(vidSnap, _auditAppVaultStateDirOverride)),
                            SetFooterStatus);
                        if (ok)
                        {
                            SetFooterStatus($"Stopped '{vSnap.AppName}' and sealed vault '{vidSnap}' into ready state ({stoppedCnt} process(es) closed).");
                            RebuildUi();
                        }
                    };
                }
                else
                {
                    actionBtn = MakePrimaryButton("Unlock & Run");
                    actionBtn.Width = 132;
                    actionBtn.Height = 34;
                    actionBtn.FontSize = 12.5;
                    actionBtn.Click += (_, _) =>
                    {
                        var launcher = new AppVaultLauncherWindow(vidSnap, _settings, stateDirOverride: _auditAppVaultStateDirOverride);
                        launcher.VaultStateChanged += () => Avalonia.Threading.Dispatcher.UIThread.Post(RebuildUi);
                        launcher.Show();
                    };
                }
                Grid.SetColumn(actionBtn, 1);
                rowGrid.Children.Add(actionBtn);

                var restoreBtn = MakeOutlineButton("Unvault…", compact: true);
                restoreBtn.Height = 34;
                restoreBtn.Click += async (_, _) =>
                {
                    var auth = await StepDialogs.PromptAppVaultRestoreAuthAsync(this, _preset, _settings, vSnap);
                    if (auth is null) return;
                    IntPtr hwnd = TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
                    var (ok, _, _) = await StepDialogs.RunWithProgressModalAsync(
                        this,
                        _preset,
                        _settings,
                        $"Stopping & Restoring {vSnap.AppName}…",
                        "Application Restored to Normal",
                        "App Vault Restore Failed",
                        _ => $"Stopped any active background helpers and restored '{vSnap.AppName}' and its AppData folders back to normal unencrypted storage.",
                        () => Task.Run(() =>
                        {
                            AppVaultEngine.RestoreUnvaultedApplication(
                                vSnap.VaultId,
                                passphrase: auth.Value.Passphrase,
                                totpCode: auth.Value.TotpCode,
                                parentHwnd: hwnd,
                                stateDirOverride: _auditAppVaultStateDirOverride,
                                forceStopIfOpen: true);
                            return true;
                        }),
                        SetFooterStatus);
                    if (ok)
                    {
                        SetFooterStatus($"Restored '{vSnap.AppName}' back to normal unvaulted folders.");
                        RebuildUi();
                    }
                };
                Grid.SetColumn(restoreBtn, 2);
                rowGrid.Children.Add(restoreBtn);

                left.Children.Add(new Border
                {
                    Padding = new Thickness(0, 8, 0, 10),
                    BorderBrush = ThemeManager.Brush(rowLineHex),
                    BorderThickness = new Thickness(0, 0, 0, 1),
                    Child = rowGrid,
                });
            }
        }

        left.Children.Add(FlushSectionHeader("ZERO-DOCKER ISOLATION & SECURITY ARCHITECTURE"));
        left.Children.Add(Txt(
            "• Zero background RAM/CPU daemon overhead (< 5 MB shield watcher only while unlocked).\n" +
            "• Per-process TEMP / TMP environment isolation + temporary AppData folder junctions (zero impact on other PC apps).\n" +
            "• Current-user-only NTFS ACL + Windows Search indexer block + VirtualLock RAM DEK pinning.\n" +
            "• Zero-password P384 + ML-KEM-1024 public-key re-seal + 3-pass session shred on app close or Win+L.",
            12, FontWeight.Normal, _preset.TxtSecondary, wrap: true));

        // Right Column: Seal Installed Application Into PQC App Vault
        var right = new StackPanel { Spacing = 7 };
        right.Children.Add(FlushSectionHeader("SEAL INSTALLED APPLICATION IN PQC APP VAULT"));

        var cand = _appVaultCandidate;
        var exeDisplayBox = MakeTextInput(cand?.ResolvedExecutablePath ?? "", "Click '+ Pick App Shortcut / EXE…' above (or right-click any shortcut)");
        exeDisplayBox.IsReadOnly = true;
        right.Children.Add(LabeledField("Target application binary (auto-resolved from .lnk shortcut or .exe)", exeDisplayBox));

        var nameBox = MakeTextInput(_draftAppVaultName, "e.g. Signal");
        nameBox.TextChanged += (_, _) => _draftAppVaultName = nameBox.Text ?? "";
        var authCombo = MakeOptionCombo(AppVaultAuthModeOptions, _draftAppVaultAuthMode);
        authCombo.SelectionChanged += (_, _) =>
        {
            if (authCombo.SelectedItem is ComboOption c && c.Value != _draftAppVaultAuthMode)
            {
                _draftAppVaultAuthMode = c.Value;
                RebuildUi();
            }
        };
        right.Children.Add(TwoColumnFields("Application label", nameBox, "Unlock authentication method", authCombo));

        if (cand is not null)
        {
            right.Children.Add(MakeCheckRow(
                $"Seal application binary folder ({cand.AppProgramDir})",
                _draftAppVaultSealProgram,
                v => _draftAppVaultSealProgram = v));

            string roamLabel = !string.IsNullOrEmpty(_draftAppVaultRoamingPath)
                ? $"Seal AppData\\Roaming folder ({_draftAppVaultRoamingPath})"
                : "Seal AppData\\Roaming folder (none auto-detected — optional)";
            right.Children.Add(MakeCheckRow(roamLabel, _draftAppVaultSealRoaming && !string.IsNullOrEmpty(_draftAppVaultRoamingPath), v => _draftAppVaultSealRoaming = v));

            string localLabel = !string.IsNullOrEmpty(_draftAppVaultLocalPath)
                ? $"Seal AppData\\Local folder ({_draftAppVaultLocalPath})"
                : "Seal AppData\\Local folder (none auto-detected — optional)";
            right.Children.Add(MakeCheckRow(localLabel, _draftAppVaultSealLocal && !string.IsNullOrEmpty(_draftAppVaultLocalPath), v => _draftAppVaultSealLocal = v));
        }

        var idleCombo = MakeOptionCombo(IdleAutoLockOptions, _draftAppVaultIdleMins);
        idleCombo.SelectionChanged += (_, _) => { if (idleCombo.SelectedItem is ComboOption c) _draftAppVaultIdleMins = c.Value; };
        right.Children.Add(LabeledField("Optional idle auto-lock timer (Off by default so live apps like Signal aren't nagged)", idleCombo));

        right.Children.Add(MakeCheckRow(
            "Auto-seal & 3-pass shred session on app close, Win+L screen lock, and PC sleep",
            _draftAppVaultAutoSealOnLock,
            v => _draftAppVaultAutoSealOnLock = v));

        right.Children.Add(MakeCheckRow(
            "Replace / create launcher shortcut keeping application icon",
            _draftAppVaultCreateShortcut,
            v => _draftAppVaultCreateShortcut = v));

        string authHint = _draftAppVaultAuthMode switch
        {
            "WindowsHelloTpm"     => "Windows Hello / PIN mode binds decryption to this PC's Hardware TPM/DPAPI P384-MLKEM1024 seal — zero extra password to remember.",
            "TotpOnlyTpm"         => "Phone 2FA Code Only mode displays a QR code for Microsoft/Google Authenticator and binds your vault to this PC's Hardware TPM seal so typing ONLY your 6-digit phone code unlocks it safely!",
            "PasswordAndTotp"     => "Dual-factor mode requires both your Argon2id passphrase and the 6-digit rotating code from your phone Authenticator app.",
            "WindowsHelloAndTotp" => "Dual-factor hardware mode requires Windows Hello / PIN plus the 6-digit rotating code from your phone Authenticator app.",
            _                     => "Password mode seals your application and AppData with Argon2id (64 MiB) + P384-MLKEM1024 + Cascade AES-256-GCM/ChaCha20.",
        };
        right.Children.Add(NotePill(authHint));

        var sealAppBtn = MakePrimaryButton(cand is null ? "Select an Application Above to Seal" : $"Seal '{(string.IsNullOrWhiteSpace(_draftAppVaultName) ? cand.AppName : _draftAppVaultName)}' in PQC App Vault");
        sealAppBtn.IsEnabled = cand is not null;
        sealAppBtn.Margin = new Thickness(0, 6, 0, 0);
        sealAppBtn.Click += async (_, _) =>
        {
            if (cand is null) return;
            string displayAppName = string.IsNullOrWhiteSpace(_draftAppVaultName) ? cand.AppName : _draftAppVaultName.Trim();
            string? progDirTarget = _draftAppVaultSealProgram ? cand.AppProgramDir : null;
            string? roamDirTarget = (_draftAppVaultSealRoaming && !string.IsNullOrWhiteSpace(_draftAppVaultRoamingPath)) ? _draftAppVaultRoamingPath : null;
            string? localDirTarget = (_draftAppVaultSealLocal && !string.IsNullOrWhiteSpace(_draftAppVaultLocalPath)) ? _draftAppVaultLocalPath : null;

            // Pre-check if the target app (e.g. Signal in the system tray) is currently running and offer 1-click auto-close!
            bool autoCloseApproved = false;
            var runningProcs = AppVaultEngine.FindRunningTargetProcesses(
                cand.ResolvedExecutablePath, progDirTarget, roamDirTarget, localDirTarget);
            if (runningProcs.Count > 0)
            {
                bool okClose = await StepDialogs.ConfirmAsync(
                    this,
                    _preset,
                    _settings,
                    $"Close '{displayAppName}' First?",
                    $"'{displayAppName}' is currently open ({runningProcs.Count} running process{(runningProcs.Count == 1 ? "" : "es")}, including any background tray helpers).\n\n" +
                    $"Would you like QZip to close '{displayAppName}' cleanly for you now and place it into the Qubit Vault?",
                    $"Close {displayAppName} & Continue");
                if (!okClose)
                    return;
                autoCloseApproved = true;
            }

            var mode = Enum.Parse<AppVaultAuthMode>(_draftAppVaultAuthMode);
            bool needPw = mode is AppVaultAuthMode.PasswordOnly or AppVaultAuthMode.PasswordAndTotp;
            string pw = "";
            if (needPw)
            {
                string? entered = await StepDialogs.PromptPassphraseAsync(
                    this,
                    _preset,
                    _settings,
                    $"Set Passphrase for {displayAppName} App Vault",
                    "Minimum 8 characters. Required whenever launching this vaulted application.",
                    requireConfirm: true,
                    primaryLabel: "Seal Application");
                if (entered is null) return;
                if (entered.Length < 8)
                {
                    await StepDialogs.ShowAlertAsync(this, _preset, _settings, "Passphrase too short", "App Vault passphrase must be at least 8 characters.", "OK", isError: true);
                    return;
                }
                pw = entered;
            }

            // Re-check right after passphrase/options entry in case user didn't see prompt earlier or app was opened meanwhile
            if (!autoCloseApproved)
            {
                var runningNow = AppVaultEngine.FindRunningTargetProcesses(
                    cand.ResolvedExecutablePath, progDirTarget, roamDirTarget, localDirTarget);
                if (runningNow.Count > 0)
                {
                    bool okCloseNow = await StepDialogs.ConfirmAsync(
                        this,
                        _preset,
                        _settings,
                        $"Close '{displayAppName}' First?",
                        $"'{displayAppName}' is currently open ({runningNow.Count} running process{(runningNow.Count == 1 ? "" : "es")}). Close it cleanly now and continue?",
                        $"Close {displayAppName} & Continue");
                    if (!okCloseNow)
                        return;
                    autoCloseApproved = true;
                }
            }

            int idleM = int.TryParse(_draftAppVaultIdleMins, out int im) ? Math.Max(0, im) : 0;
            var createOpts = new AppVaultCreateOptions
            {
                AppName = displayAppName,
                ResolvedExecutablePath = cand.ResolvedExecutablePath,
                AppProgramDirToVault = progDirTarget,
                AppDataRoamingDirToVault = roamDirTarget,
                AppDataLocalDirToVault = localDirTarget,
                LaunchArguments = cand.LaunchArguments,
                ShortcutToReplacePath = _draftAppVaultCreateShortcut ? cand.OriginalShortcutPath : null,
                CreateDesktopShortcut = _draftAppVaultCreateShortcut,
                AuthMode = mode,
                Passphrase = pw,
                AutoSealOnScreenLockOrSleep = _draftAppVaultAutoSealOnLock,
                IdleAutoLockMinutes = idleM,
                AutoCloseRunningTargetApp = autoCloseApproved,
            };

            sealAppBtn.IsEnabled = false;
            var (ok, created, _) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Sealing {createOpts.AppName} in PQC App Vault…",
                "Application Sealed in PQC App Vault",
                "App Vault Creation Failed",
                c => $"Application  : {c.Summary.AppName}\nVault ID     : {c.Summary.VaultId}\nUnlock Mode  : {AppVaultLauncherWindow.DescribeAuthMode(c.Summary.AuthMode)}\nPayload Size : {FormatHumanBytes(c.Summary.EncryptedPayloadBytes)}\nShortcut     : {c.Summary.ShortcutLauncherPath}",
                () => Task.Run(() => AppVaultEngine.CreateAppVault(createOpts, _auditAppVaultStateDirOverride)),
                SetFooterStatus);

            if (ok)
            {
                _appVaultCandidate = null;
                SetFooterStatus($"Sealed '{createOpts.AppName}' inside PQC App Vault ({created.Summary.VaultId}).");
                if (!string.IsNullOrEmpty(created.TotpSecretBase32) && !string.IsNullOrEmpty(created.TotpOtpAuthUri))
                {
                    await StepDialogs.ShowTotpQrEnrollmentModalAsync(
                        this, _preset, _settings, createOpts.AppName, created.TotpSecretBase32, created.TotpOtpAuthUri);
                }
            }
            RebuildUi();
        };
        right.Children.Add(sealAppBtn);

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    // ===================== PAGE 7: KEYS ======================================
    private Control BuildFullKeysPage()
    {
        var root = new StackPanel { Spacing = 10 };
        root.Children.Add(Txt("NIST Post-Quantum Keyring", 20, FontWeight.Bold, _preset.TxtPrimary));
        root.Children.Add(Txt("Generate or import FIPS 203 Hybrid ML-KEM recipient keys and FIPS 204/205 ML-DSA / SLH-DSA signing keys.",
            13, FontWeight.Normal, _preset.TxtSecondary));

        var cols = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 32 };

        var left = new StackPanel { Spacing = 8 };
        left.Children.Add(FlushSectionHeader("GENERATE OR IMPORT NIST PQC KEYPAIR"));

        var purposeCombo = MakeOptionCombo(KeyPurposeOptions, _draftKeyPurpose);
        purposeCombo.SelectionChanged += (_, _) =>
        {
            if (purposeCombo.SelectedItem is ComboOption c && c.Value != _draftKeyPurpose)
            {
                _draftKeyPurpose = c.Value;
                _draftKeyProfile = _draftKeyPurpose == "KEM" ? "P384-MLKEM1024" : "MLDSA87-ECDSAP384";
                RebuildUi();
            }
        };
        var lblBox = MakeTextInput(_draftKeyLabel, "ops-key");
        lblBox.TextChanged += (_, _) => _draftKeyLabel = lblBox.Text ?? "ops-key";
        left.Children.Add(TwoColumnFields("Key purpose", purposeCombo, "Key label", lblBox));

        var profOpts = _draftKeyPurpose == "KEM" ? KemProfileOptions : SigProfileOptions;
        if (!profOpts.Any(p => p.Value == _draftKeyProfile)) _draftKeyProfile = profOpts[0].Value;
        var profCombo = MakeOptionCombo(profOpts, _draftKeyProfile);
        profCombo.SelectionChanged += (_, _) => { if (profCombo.SelectedItem is ComboOption c) _draftKeyProfile = c.Value; };
        left.Children.Add(LabeledField("NIST FIPS algorithm profile", profCombo));

        var genBtn = MakePrimaryButton("Generate NIST PQC Keypair");
        genBtn.Margin = new Thickness(0, 8, 0, 0);
        genBtn.Click += async (_, _) =>
        {
            genBtn.IsEnabled = false;
            string purposeSnap = _draftKeyPurpose;
            string profSnap = _draftKeyProfile;
            string lblSnap = _draftKeyLabel ?? "key";

            var (ok, kid, _) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Generating {profSnap} Keypair…",
                "Post-Quantum Keypair Generated",
                "Key Generation Failed",
                id => $"Key ID      : {id}\nPurpose     : {(purposeSnap == "KEM" ? "Recipient Encryption (FIPS 203 KEM)" : "Digital Signature (FIPS 204/205)")}\nProfile     : {profSnap}\nPublic Key  : {Path.Combine(_keyringDir, id + ".pub.json")}\nPrivate Key : {Path.Combine(_keyringDir, id + ".priv.json")}",
                () => Task.Run(() =>
                {
                    OperationProgressContext.Report(25, $"Sampling conditioned NIST SP 800-90A DRBG seed for {profSnap}…");
                    string cleanLbl = new string(lblSnap.Where(c => char.IsLetterOrDigit(c) || c is '-' or '_').Take(24).ToArray());
                    if (string.IsNullOrEmpty(cleanLbl)) cleanLbl = "key";
                    var (pub, priv) = purposeSnap == "KEM"
                        ? CryptoEngine.GenerateHybridKemKeypair(profSnap)
                        : CryptoEngine.GenerateSignatureKeypair(profSnap);
                    string id = $"{cleanLbl}-{pub["key_id"]!.GetValue<string>()[..8]}";
                    pub["key_id"] = id; priv["key_id"] = id;
                    OperationProgressContext.Report(85, "Saving public & private keypair atomically to local keyring…");
                    CodecsAndVolumes.AtomicWrite(Path.Combine(_keyringDir, $"{id}.pub.json"), CryptoEngine.CanonicalJsonBytes(pub));
                    CodecsAndVolumes.AtomicWrite(Path.Combine(_keyringDir, $"{id}.priv.json"), CryptoEngine.CanonicalJsonBytes(priv));
                    return id;
                }),
                SetFooterStatus);

            if (ok && kid is not null)
            {
                if (purposeSnap == "KEM") _draftRecipientKeyId = kid;
                else _draftSignatureKeyId = kid;
                SetFooterStatus($"Generated {profSnap} keypair '{kid}'.");
            }
            RebuildUi();
        };
        left.Children.Add(genBtn);

        var importBtn = MakeOutlineButton("Import Public Key (.pub.json)…");
        importBtn.Click += async (_, _) =>
        {
            var r = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { AllowMultiple = false, Title = "Import Public Key" });
            if (r.Count == 0 || StepDialogs.ResolveStorageLocalPath(r[0]) is not { Length: > 0 } keyPath) return;
            try
            {
                var obj = JsonNode.Parse(File.ReadAllText(keyPath))?.AsObject() ?? throw new ArgumentException("Invalid key JSON.");
                string kid = obj["key_id"]?.GetValue<string>() ?? Path.GetFileNameWithoutExtension(r[0].Name);
                string cleanKid = new string(kid.Where(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_').Take(48).ToArray());
                obj["key_id"] = cleanKid;
                string dstPath = Path.Combine(_keyringDir, $"{cleanKid}.pub.json");
                CodecsAndVolumes.AtomicWrite(dstPath, CryptoEngine.CanonicalJsonBytes(obj));
                SetFooterStatus($"Imported public key '{cleanKid}'.");
                RebuildUi();
                await StepDialogs.ShowAlertAsync(this, _preset, _settings, "Public Key Imported",
                    $"Imported key '{cleanKid}' into keyring:\n{dstPath}", "Done");
            }
            catch (Exception ex)
            {
                SetFooterStatus($"Import failed: {ex.Message}");
                await StepDialogs.ShowAlertAsync(this, _preset, _settings, "Key import failed", ex.Message, "Close", isError: true);
            }
        };
        left.Children.Add(importBtn);

        var right = new StackPanel { Spacing = 8 };
        var saved = LoadSavedKeys();
        right.Children.Add(FlushSectionHeader($"SAVED KEYS IN KEYRING ({saved.Count})"));
        string summary = saved.Count == 0
            ? "No keys saved yet — generate a recipient KEM or signature keypair on the left."
            : string.Join("\n", saved.Select(k => $"• {k.KeyId}  [{k.Kind}]  {k.Profile}  ({(k.HasPriv ? "Public + Private" : "Public only")})"));
        right.Children.Add(ResultCard(summary, mono: true));

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    // ===================== PAGE 8: COUNTER-FORENSIC CLEANER ==================
    private Control BuildFullCleanerPage()
    {
        var root = new StackPanel { Spacing = 8 };
        root.Children.Add(BuildTargetPickerHeaderStrip(
            "Counter-Forensic Drive Wiper, Shredder & Trace Scrubber",
            "Overwrite unallocated free space or removable drives (DoD 3/7-Pass, Schneier, Gutmann 35-Pass, PQC SSD), shred files + NTFS ADS/slack, and scrub forensic host artifacts."));

        var volumes = (_auditCleanerVolumesOverride is { Count: > 0 }
            ? _auditCleanerVolumesOverride
            : CounterForensicCleaner.ListAvailableVolumes()).ToList();

        if (volumes.Count > 0 && (string.IsNullOrWhiteSpace(_draftCleanerDriveRoot) ||
            !volumes.Any(v => string.Equals(v.RootPath, _draftCleanerDriveRoot, StringComparison.OrdinalIgnoreCase))))
        {
            _draftCleanerDriveRoot = volumes[0].RootPath;
        }

        var selectedVol = volumes.FirstOrDefault(v => string.Equals(v.RootPath, _draftCleanerDriveRoot, StringComparison.OrdinalIgnoreCase));
        if (selectedVol is { IsSystemOrBootVolume: true } && _draftCleanerWipeMode == "EntireRemovableVolume")
            _draftCleanerWipeMode = "FreeSpaceOnly";

        var cols = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("1.02*,1.08*"),
            ColumnSpacing = 32,
        };

        // ---------------------------------------------------------------------
        // LEFT COLUMN: CCLEANER-STYLE DRIVE FREE-SPACE & REMOVABLE VOLUME WIPER
        // ---------------------------------------------------------------------
        var left = new StackPanel { Spacing = 6 };
        left.Children.Add(FlushSectionHeader("DRIVE WIPER — FREE SPACE & REMOVABLE DRIVES (DOD / GUTMANN / PQC)"));

        var volOpts = volumes.Count == 0
            ? new List<ComboOption> { new("", "No ready local or removable volumes detected") }
            : volumes.Select(v =>
            {
                string tag = v.IsSystemOrBootVolume ? "OS · Free-Space Only" : (v.IsRemovableBus ? "Removable" : "Local");
                string fs = string.IsNullOrWhiteSpace(v.FileSystem) ? "FS" : v.FileSystem;
                return new ComboOption(
                    v.RootPath,
                    $"{v.RootPath} · {v.VolumeLabel} ({fs} · {FormatHumanBytes(v.AvailableFreeBytes)} free / {FormatHumanBytes(v.TotalBytes)}) [{tag}]");
            }).ToList();

        var volCombo = MakeOptionCombo(volOpts, _draftCleanerDriveRoot);
        volCombo.SelectionChanged += (_, _) =>
        {
            if (volCombo.SelectedItem is ComboOption c && !string.Equals(c.Value, _draftCleanerDriveRoot, StringComparison.OrdinalIgnoreCase))
            {
                _draftCleanerDriveRoot = c.Value;
                var pickedVol = volumes.FirstOrDefault(x => string.Equals(x.RootPath, _draftCleanerDriveRoot, StringComparison.OrdinalIgnoreCase));
                if (pickedVol is { IsSystemOrBootVolume: true })
                    _draftCleanerWipeMode = "FreeSpaceOnly";
                RebuildUi();
            }
        };

        var refreshDrivesBtn = MakeOutlineButton("Refresh", compact: true);
        refreshDrivesBtn.Height = 36;
        refreshDrivesBtn.Click += (_, _) =>
        {
            _auditCleanerVolumesOverride = null;
            SetFooterStatus("Refreshed mounted local and removable volumes.");
            RebuildUi();
        };

        var volGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        volGrid.Children.Add(volCombo);
        Grid.SetColumn(refreshDrivesBtn, 1);
        volGrid.Children.Add(refreshDrivesBtn);
        left.Children.Add(LabeledField("Target drive / partition", volGrid));

        var allowedModes = selectedVol is { IsSystemOrBootVolume: true }
            ? CleanerWipeModeOptions.Where(o => o.Value == "FreeSpaceOnly").ToArray()
            : CleanerWipeModeOptions;
        var modeCombo = MakeOptionCombo(allowedModes, _draftCleanerWipeMode);
        modeCombo.SelectionChanged += (_, _) =>
        {
            if (modeCombo.SelectedItem is ComboOption c && c.Value != _draftCleanerWipeMode)
            {
                _draftCleanerWipeMode = c.Value;
                RebuildUi();
            }
        };

        var stdCombo = MakeOptionCombo(CleanerStandardOptions, _draftCleanerStandard);
        stdCombo.SelectionChanged += (_, _) =>
        {
            if (stdCombo.SelectedItem is ComboOption c)
                _draftCleanerStandard = c.Value;
        };
        left.Children.Add(TwoColumnFields("Wipe mode", modeCombo, "Overwrite standard (passes)", stdCombo));

        left.Children.Add(MakeCheckRow(
            "Scrub NTFS $MFT resident file-table records & $I30 directory slack (destroys < 700 B deleted files/names)",
            _draftCleanerScrubMft, v => _draftCleanerScrubMft = v));
        left.Children.Add(MakeCheckRow(
            "Physical read-back sector verification pass + BLAKE3-256 sanitization receipt",
            _draftCleanerVerify, v => _draftCleanerVerify = v));

        bool isFullDriveWipe = _draftCleanerWipeMode == "EntireRemovableVolume" && selectedVol is { IsSystemOrBootVolume: false };
        string safetyLine = selectedVol is { IsSystemOrBootVolume: true }
            ? $"Active OS drive ({selectedVol.RootPath}) is hardware-locked to Free-Space + $MFT Wipe (live OS & user files stay untouched; 512 MB safety reserve kept)."
            : (isFullDriveWipe
                ? $"WARNING: Entire-Drive Wipe prompts for Administrator (UAC) permission, overwrites ALL files, protected OS folders & sectors on {selectedVol?.RootPath ?? _draftCleanerDriveRoot}, and leaves a clean formatted drive."
                : $"Free-Space Wipe overwrites only unallocated clusters and freed $MFT slots on {selectedVol?.RootPath ?? _draftCleanerDriveRoot} — existing live files are preserved.");
        left.Children.Add(Txt(safetyLine, 12, FontWeight.Medium, isFullDriveWipe ? "#DC2626" : _preset.TxtSecondary, wrap: true));

        var wipeDriveBtn = isFullDriveWipe
            ? MakeDangerSolidButton($"Permanently Wipe Entire Drive ({selectedVol?.RootPath ?? _draftCleanerDriveRoot})")
            : MakePrimaryButton($"Wipe Free Space & $MFT Slack ({selectedVol?.RootPath ?? _draftCleanerDriveRoot})");
        wipeDriveBtn.IsEnabled = selectedVol is not null && !string.IsNullOrWhiteSpace(_draftCleanerDriveRoot);
        wipeDriveBtn.Click += async (_, _) =>
        {
            if (selectedVol is null) return;
            var wipeStd = Enum.TryParse<WipeStandard>(_draftCleanerStandard, out var parsedStd)
                ? parsedStd
                : WipeStandard.Dod522022M_3Pass;
            var wipeMode = isFullDriveWipe ? DriveWipeMode.EntireRemovableVolume : DriveWipeMode.FreeSpaceOnly;
            string stdLabel = CounterForensicCleaner.DescribeStandard(wipeStd);

            string confirmTitle = isFullDriveWipe
                ? $"DESTROY ALL DATA ON {selectedVol.RootPath} ({selectedVol.VolumeLabel})?"
                : $"Start Multi-Pass Free-Space Wipe on {selectedVol.RootPath}?";
            string confirmBody = isFullDriveWipe
                ? $"This will request Administrator permission, permanently overwrite EVERY sector, file, and protected OS/NTFS folder (such as MSOCache / Windows) on {selectedVol.RootPath} ({selectedVol.VolumeLabel} · {FormatHumanBytes(selectedVol.TotalBytes)}) using:\n• {stdLabel}\nand initialize a clean empty filesystem.\n\nForensic recovery will be permanently impossible."
                : $"Overwrite {FormatHumanBytes(selectedVol.AvailableFreeBytes)} of unallocated free space{(_draftCleanerScrubMft ? " + NTFS $MFT resident records" : "")} on {selectedVol.RootPath} using:\n• {stdLabel}\n\nExisting live files will NOT be touched. Continue?";

            bool okGo = isFullDriveWipe
                ? await StepDialogs.ConfirmTypedPhraseAsync(
                    this,
                    _preset,
                    _settings,
                    confirmTitle,
                    confirmBody,
                    StepDialogs.EntireDriveDestroyPhrase,
                    "Destroy Entire Drive")
                : await StepDialogs.ConfirmAsync(
                    this,
                    _preset,
                    _settings,
                    confirmTitle,
                    confirmBody,
                    "Start Free-Space Wipe",
                    destructive: false);
            if (!okGo) return;

            wipeDriveBtn.IsEnabled = false;
            string targetRoot = selectedVol.RootPath;
            bool doMft = _draftCleanerScrubMft;
            bool doVerify = _draftCleanerVerify;

            var (ok, rep, err) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Sanitizing {targetRoot} ({stdLabel})…",
                "Drive Sanitization Complete",
                "Drive Sanitization Blocked / Failed",
                r => r.SummaryText,
                () => Task.Run(() => CounterForensicCleaner.WipeDriveOrFreeSpace(
                    targetRoot, wipeMode, wipeStd, doMft, doVerify)),
                SetFooterStatus,
                closeOwnerOnCompletion: _launchedFromShellQuickAction);

            if (ok && rep is not null)
                _lastCleanerOutput = rep.SummaryText;
            else if (err is OperationCanceledException)
                _lastCleanerOutput = $"Drive wipe on {targetRoot} cancelled cleanly by operator — all temporary wipe files were removed.";
            else if (err is not null)
                _lastCleanerOutput = $"Drive wipe aborted: {err.Message}";
            RebuildUi();
        };
        left.Children.Add(wipeDriveBtn);

        if (!string.IsNullOrWhiteSpace(_lastCleanerOutput))
        {
            left.Children.Add(FlushSectionHeader("LATEST BLAKE3-256 SANITIZATION RECEIPT"));
            left.Children.Add(Txt(_lastCleanerOutput, 11.5, FontWeight.Normal, _preset.TxtPrimary, wrap: true, mono: true));
        }

        // ---------------------------------------------------------------------
        // RIGHT COLUMN: PARANOID FILE SHREDDER + HOST FORENSIC TRACE SCRUBBER
        // ---------------------------------------------------------------------
        var right = new StackPanel { Spacing = 6 };
        right.Children.Add(FlushSectionHeader("PARANOID FILE & DIRECTORY SHREDDER (4 KB SLACK + NTFS ADS + $I30)"));

        right.Children.Add(Txt(
            "Select files or folders above (listed in the bottom table). Overwrites full payload + 4 KB cluster slack via unbuffered WriteThrough, destroys hidden NTFS Alternate Data Streams (ADS), zeros MACB timestamps to 2000-01-01, renames 3x randomly, and unlinks.",
            12, FontWeight.Normal, _preset.TxtSecondary, wrap: true));

        right.Children.Add(MakeCheckRow(
            "Enumerate & multi-pass destroy hidden NTFS Alternate Data Streams (:Stream:$DATA)",
            _draftCleanerScrubAds, v => _draftCleanerScrubAds = v));

        int selCount = _selectedTargets.Count;
        int selFiles = _selectedTargets.Sum(t => t.FileCount);
        long selBytes = _selectedTargets.Sum(t => t.TotalBytes);
        string shredLabel = selCount == 0
            ? "Permanently Shred Selected Target(s) (Select File/Folder Above)"
            : $"Permanently Shred {selCount} Target(s) ({selFiles:N0} file(s) · {FormatHumanBytes(selBytes)})";

        var shredBtn = MakeDangerSolidButton(shredLabel);
        shredBtn.Height = 38;
        shredBtn.IsEnabled = selCount > 0;
        shredBtn.Click += async (_, _) =>
        {
            if (_selectedTargets.Count == 0) return;
            var wipeStd = Enum.TryParse<WipeStandard>(_draftCleanerStandard, out var parsedStd)
                ? parsedStd
                : WipeStandard.Dod522022M_3Pass;
            string stdLabel = CounterForensicCleaner.DescribeStandard(wipeStd);
            var paths = _selectedTargets.Select(t => t.FullPath).ToList();

            bool okGo = await StepDialogs.ConfirmAsync(
                this, _preset, _settings,
                $"Permanently Shred {paths.Count} Selected Target(s)?",
                $"Targets ({selFiles:N0} file(s), {FormatHumanBytes(selBytes)}) will be overwritten up to 4 KB cluster boundaries, stripped of NTFS ADS & MACB timestamps, renamed 3x, and unlinked using:\n• {stdLabel}\n\nThis action CANNOT be undone by any forensic recovery tool.",
                "Permanently Shred",
                destructive: true);
            if (!okGo) return;

            shredBtn.IsEnabled = false;
            bool doVerify = _draftCleanerVerify;
            bool doAds = _draftCleanerScrubAds;

            var (ok, rep, err) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Shredding {paths.Count} Target(s) ({stdLabel})…",
                "Targets Permanently Shredded",
                "Shred Blocked / Failed",
                r => r.SummaryText,
                () => Task.Run(() => CounterForensicCleaner.ShredTargets(paths, wipeStd, doVerify, doAds)),
                SetFooterStatus,
                closeOwnerOnCompletion: _launchedFromShellQuickAction);

            if (ok && rep is not null)
            {
                _selectedTargets.Clear();
                _lastCleanerOutput = rep.SummaryText;
            }
            else if (err is OperationCanceledException)
            {
                _lastCleanerOutput = "Shred cancelled cleanly by operator.";
            }
            else if (err is not null)
            {
                _lastCleanerOutput = $"Shred blocked: {err.Message}";
            }
            RebuildUi();
        };
        right.Children.Add(shredBtn);

        var traceHdr = FlushSectionHeader("HOST FORENSIC TRACE & ARTIFACT SCRUBBER");
        traceHdr.Margin = new Thickness(0, 8, 0, 2);
        right.Children.Add(traceHdr);

        var traceGrid = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("*,*"),
            RowDefinitions = new RowDefinitions("Auto,Auto,Auto"),
            ColumnSpacing = 14,
            RowSpacing = 2,
        };
        PlaceGridCell(traceGrid, 0, 0, MakeCheckRow("Recycle Bin / Trash ($I paths & $R data)", _draftScrubRecycleBin, v => _draftScrubRecycleBin = v));
        PlaceGridCell(traceGrid, 0, 1, MakeCheckRow("Recent .lnk & JumpList USB/file history", _draftScrubRecent, v => _draftScrubRecent = v));
        PlaceGridCell(traceGrid, 1, 0, MakeCheckRow("Clear live OS Clipboard memory", _draftScrubClipboard, v => _draftScrubClipboard = v));
        PlaceGridCell(traceGrid, 1, 1, MakeCheckRow("Shred unlocked %TEMP% remnants (>10m)", _draftScrubTemp, v => _draftScrubTemp = v));
        PlaceGridCell(traceGrid, 2, 0, MakeCheckRow("Shred Explorer thumbcache previews", _draftScrubThumbs, v => _draftScrubThumbs = v));
        PlaceGridCell(traceGrid, 2, 1, MakeCheckRow("Flush OS DNS resolver cache", _draftScrubDns, v => _draftScrubDns = v));
        right.Children.Add(traceGrid);

        var scrubBtn = MakeOutlineButton("Scrub Selected Host Forensic Traces");
        scrubBtn.Height = 38;
        scrubBtn.Click += async (_, _) =>
        {
            var wipeStd = Enum.TryParse<WipeStandard>(_draftCleanerStandard, out var parsedStd)
                ? parsedStd
                : WipeStandard.Dod522022M_3Pass;
            string stdLabel = CounterForensicCleaner.DescribeStandard(wipeStd);

            bool okGo = await StepDialogs.ConfirmAsync(
                this, _preset, _settings,
                "Scrub Selected Host Forensic Traces?",
                $"Permanently multi-pass shred selected Recycle Bin, Recent/JumpList, Temp, Thumbnail, Clipboard, and DNS traces using:\n• {stdLabel}",
                "Scrub Traces",
                destructive: true);
            if (!okGo) return;

            scrubBtn.IsEnabled = false;
            bool clearedClip = false;
            if (_draftScrubClipboard && Clipboard is not null)
            {
                try { await Clipboard.ClearAsync(); clearedClip = true; } catch { }
            }

            var opts = new HostArtifactScrubOptions
            {
                ShredRecycleBin = _draftScrubRecycleBin,
                ScrubRecentLnkAndJumpLists = _draftScrubRecent,
                ShredThumbnailCaches = _draftScrubThumbs,
                ShredUnlockedTempRemnants = _draftScrubTemp,
                FlushDnsCache = _draftScrubDns,
            };

            var (ok, rep, err) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Scrubbing Host Forensic Traces ({stdLabel})…",
                "Host Forensic Traces Scrubbed",
                "Forensic Scrub Failed",
                r => r.SummaryText + (clearedClip ? "\nOS Clipboard RAM     : Cleared" : ""),
                () => Task.Run(() => CounterForensicCleaner.ScrubHostForensicArtifacts(opts, wipeStd)),
                SetFooterStatus);

            if (ok && rep is not null)
                _lastCleanerOutput = rep.SummaryText + (clearedClip ? "\nOS Clipboard RAM     : Cleared" : "");
            else if (err is OperationCanceledException)
                _lastCleanerOutput = "Forensic trace scrub cancelled cleanly by operator.";
            else if (err is not null)
                _lastCleanerOutput = $"Forensic scrub error: {err.Message}";
            RebuildUi();
        };
        right.Children.Add(scrubBtn);

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    private static void PlaceGridCell(Grid g, int row, int col, Control child)
    {
        Grid.SetRow(child, row);
        Grid.SetColumn(child, col);
        g.Children.Add(child);
    }

    private Button MakeDangerSolidButton(string label)
    {
        var b = new Button
        {
            Content = label,
            Height = 42,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(7),
            FontSize = 13.5,
            FontWeight = FontWeight.SemiBold,
            Background = ThemeManager.Brush("#DC2626"),
            Foreground = Brushes.White,
            BorderBrush = ThemeManager.Brush("#B91C1C"),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add("pqc-danger");
        return b;
    }

    // ===================== PAGE 9: TOOLS =====================================
    private Control BuildFullToolsPage()
    {
        var root = new StackPanel { Spacing = 10 };
        root.Children.Add(Txt("Diagnostics & Parity Recovery Tools", 20, FontWeight.Bold, _preset.TxtPrimary));
        root.Children.Add(Txt("Benchmark multi-core Post-Quantum throughput or heal damaged archives using GF(2^8) Reed-Solomon (.par) recovery files.",
            13, FontWeight.Normal, _preset.TxtSecondary));

        var cols = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,1.2*"), ColumnSpacing = 32 };

        var left = new StackPanel { Spacing = 10 };
        left.Children.Add(FlushSectionHeader("OPERATIONS"));

        var benchBtn = MakePrimaryButton("Run Multi-Core PQC & ZSTD Benchmark");
        benchBtn.Click += async (_, _) =>
        {
            benchBtn.IsEnabled = false;
            var (ok, outTxt, _) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                "Running Multi-Core PQC & ZSTD Benchmark…",
                "Benchmark Complete",
                "Benchmark Failed",
                txt => txt,
                () => Task.Run(() =>
                {
                    OperationProgressContext.Report(25, "Measuring ZSTD compression, Cascade AEAD, FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-87…");
                    var rep = CodecsAndVolumes.RunRealSystemBenchmark();
                    OperationProgressContext.Report(95, "Formatting benchmark throughput report…");
                    return (Report: rep, Text:
                        $"QUBIT VAULT Benchmark ({rep.CpuLogicalCores} Logical CPU Cores)\n" +
                        $"• ZSTD Compression         : {rep.ZstdCompressMBps,8:F1} MB/s\n" +
                        $"• ZSTD Decompression       : {rep.ZstdDecompressMBps,8:F1} MB/s\n" +
                        $"• Cascade 256-Bit AEAD     : {rep.Aes256GcmCascadeMBps,8:F1} MB/s\n" +
                        $"• FIPS 203 ML-KEM-1024     : {rep.MlKem1024OpsPerSec,8:F0} ops/sec\n" +
                        $"• FIPS 204 ML-DSA-87       : {rep.MlDsa87OpsPerSec,8:F0} ops/sec");
                }).ContinueWith(t => t.GetAwaiter().GetResult().Text),
                SetFooterStatus);

            if (ok && outTxt is not null)
                _lastToolOutput = outTxt;
            RebuildUi();
        };
        left.Children.Add(benchBtn);

        var repairBtn = MakeOutlineButton("Repair Damaged Archive with .par Parity File…");
        repairBtn.Click += async (_, _) =>
        {
            var picked = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { AllowMultiple = false, Title = "Select Archive or .par File" });
            if (picked.Count == 0 || StepDialogs.ResolveStorageLocalPath(picked[0]) is not { Length: > 0 } target) return;
            string parPath = target.EndsWith(".par", StringComparison.OrdinalIgnoreCase) ? target : target + ".par";
            string dataPath = target.EndsWith(".par", StringComparison.OrdinalIgnoreCase) ? target[..^4] : target;
            if (!File.Exists(parPath) || !File.Exists(dataPath))
            {
                string missingMsg = $"Missing companion file: both '{Path.GetFileName(dataPath)}' and '{Path.GetFileName(parPath)}' must be present.";
                _lastToolOutput = missingMsg;
                RebuildUi();
                await StepDialogs.ShowAlertAsync(this, _preset, _settings, "Missing .par or archive file", missingMsg, "Close", isError: true);
                return;
            }

            repairBtn.IsEnabled = false;
            var (ok, healedLen, err) = await StepDialogs.RunWithProgressModalAsync(
                this,
                _preset,
                _settings,
                $"Repairing {Path.GetFileName(dataPath)} via Reed-Solomon Parity…",
                "Archive Repaired & Verified",
                "Parity Repair Failed",
                len => $"Repaired Archive : {dataPath}\nParity File      : {parPath}\nRestored Size    : {len:N0} bytes (SHA-384 + BLAKE3 verified)",
                () => Task.Run(() =>
                {
                    OperationProgressContext.Report(20, $"Decoding GF(2^8) Reed-Solomon parity blocks for {Path.GetFileName(dataPath)}…");
                    return CodecsAndVolumes.RepairFileWithParityOnDisk(dataPath, parPath);
                }),
                SetFooterStatus);

            if (ok)
                _lastToolOutput = $"Successfully healed '{dataPath}' ({healedLen:N0} bytes) via GF(2^8) Reed-Solomon parity.";
            else if (err is OperationCanceledException)
                _lastToolOutput = "Parity repair cancelled cleanly by operator.";
            else if (err is not null)
                _lastToolOutput = $"Parity repair failed: {err.Message}";
            RebuildUi();
        };
        left.Children.Add(repairBtn);

        var right = new StackPanel { Spacing = 8 };
        right.Children.Add(FlushSectionHeader("DIAGNOSTIC OUTPUT"));
        right.Children.Add(ResultCard(string.IsNullOrWhiteSpace(_lastToolOutput)
            ? "Click 'Run Multi-Core PQC & ZSTD Benchmark' or select a .par file to heal damaged archive sectors."
            : _lastToolOutput, mono: true));

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    // ===================== PAGE 9: SETTINGS (USER vs SYSTEM SCOPE) ===========
    private Control BuildFullSettingsPage()
    {
        var root = new StackPanel { Spacing = 10 };
        root.Children.Add(Txt("Application & Integration Settings", 20, FontWeight.Bold, _preset.TxtPrimary));
        root.Children.Add(Txt("Configure theme, true 1:1 font scaling, and USER vs SYSTEM file-manager right-click integration.",
            13, FontWeight.Normal, _preset.TxtSecondary));

        var cols = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 32 };

        var left = new StackPanel { Spacing = 8 };
        left.Children.Add(FlushSectionHeader("APPEARANCE & TYPOGRAPHY"));

        var themeOpts = ThemeManager.Presets.Select(p => new ComboOption(p.Id, p.Name)).ToList();
        var themeCombo = MakeOptionCombo(themeOpts, _settings.ThemeId);

        var sizeOpts = new[] { 13, 14, 15, 16, 18 }.Select(px => new ComboOption(px.ToString(), $"{px} px")).ToList();
        var sizeCombo = MakeOptionCombo(sizeOpts, _settings.FontBodyPx.ToString());
        left.Children.Add(TwoColumnFields("Color theme", themeCombo, "True 1:1 text size", sizeCombo));

        left.Children.Add(FlushSectionHeader("SESSION SECURITY & AUTO-LOCK"));
        bool wantLockOnScreenLock = _settings.AutoLockOnScreenLockOrSleep;
        left.Children.Add(MakeCheckRow(
            "Auto-lock open USB / archive / App Vault sessions on Win+L screen lock & PC sleep",
            wantLockOnScreenLock,
            v => wantLockOnScreenLock = v));
        var globalIdleCombo = MakeOptionCombo(IdleAutoLockOptions, _settings.IdleAutoLockMinutes.ToString());
        left.Children.Add(LabeledField("Optional global idle auto-lock timer (Off by default)", globalIdleCombo));

        var right = new StackPanel { Spacing = 8 };
        var shellSt = ShellIntegration.GetStatus();
        right.Children.Add(FlushSectionHeader($"OS INTEGRATION & SCOPE (ACTIVE: {shellSt.InstalledScope.ToUpperInvariant()})"));

        var scopeCombo = MakeOptionCombo(InstallScopeOptions, _draftInstallScope);
        scopeCombo.SelectionChanged += (_, _) => { if (scopeCombo.SelectedItem is ComboOption c) _draftInstallScope = c.Value; };
        right.Children.Add(LabeledField("Installation & shell registration scope", scopeCombo));

        bool wantMenu = shellSt.ContextMenuInstalled;
        bool wantPath = shellSt.CliOnUserPath;
        bool wantUsbWatch = IsWindowsUsbWatcherRegistered();

        right.Children.Add(MakeCheckRow("Enable Explorer / Linux right-click 'QUBIT VAULT (QZip)' menu & PQC Hash popup", wantMenu, v => wantMenu = v));
        right.Children.Add(MakeCheckRow("Register 'qz' CLI command in PATH", wantPath, v => wantPath = v));
        if (OperatingSystem.IsWindows())
            right.Children.Add(MakeCheckRow("Watch for encrypted USB vaults automatically on insertion", wantUsbWatch, v => wantUsbWatch = v));

        var saveBtn = MakePrimaryButton("Save & Apply Preferences");
        saveBtn.Margin = new Thickness(0, 10, 0, 0);
        saveBtn.Click += async (_, _) =>
        {
            if (themeCombo.SelectedItem is ComboOption tc) _settings.ThemeId = tc.Value;
            if (sizeCombo.SelectedItem is ComboOption sc && int.TryParse(sc.Value, out int px))
            {
                _settings.FontBodyPx = px;
                _settings.FontTabPx = Math.Max(12, px - 1);
            }
            _settings.AutoLockOnScreenLockOrSleep = wantLockOnScreenLock;
            if (globalIdleCombo.SelectedItem is ComboOption ic && int.TryParse(ic.Value, out int idleM))
                _settings.IdleAutoLockMinutes = Math.Clamp(idleM, 0, 240);
            _settings = ThemeManager.Save(_settings, _settingsFilePath);

            bool sysWide = string.Equals(_draftInstallScope, "system", StringComparison.OrdinalIgnoreCase);
            try
            {
                if (sysWide && OperatingSystem.IsWindows() && !ShellIntegration.IsCurrentProcessElevated())
                {
                    // Elevate QubitVault.exe context-menu registration cleanly via UAC
                    var (guiExe, _, _) = ShellIntegration.ResolveAppBinaries();
                    string verbArg = wantMenu
                        ? $"context-menu --install --system{(wantPath ? "" : " --no-path")}"
                        : "context-menu --uninstall --system";
                    var psi = new ProcessStartInfo(guiExe, verbArg) { UseShellExecute = true, Verb = "runas" };
                    using var p = Process.Start(psi);
                    p?.WaitForExit();
                }
                else
                {
                    if (wantMenu)
                        ShellIntegration.InstallContextMenuAndAssociations(addCliToUserPath: wantPath, iconPngBytes: BrandAssets.GetCrowEmblemPngBytes(), systemWide: sysWide);
                    else
                        ShellIntegration.UninstallContextMenuAndAssociations(removeCliFromUserPath: false, systemWide: sysWide);

                    if (OperatingSystem.IsWindows() && !sysWide)
                        SetWindowsUsbWatcherRegistration(wantUsbWatch);
                }
                string doneScope = sysWide ? "Everyone / SYSTEM" : "Current User / USER";
                SetFooterStatus($"Applied preferences ({doneScope} scope).");
                RebuildUi();
                await StepDialogs.ShowAlertAsync(this, _preset, _settings, "Preferences Saved & Applied",
                    $"Theme, typography ({_settings.FontBodyPx} px), and OS integration ({doneScope} scope) were applied successfully.", "Done");
            }
            catch (Exception ex)
            {
                SetFooterStatus($"Saved UI preferences ({ex.Message})");
                RebuildUi();
                await StepDialogs.ShowAlertAsync(this, _preset, _settings, "Integration notice", ex.Message, "OK", isError: true);
            }
        };
        right.Children.Add(saveBtn);

        cols.Children.Add(left);
        Grid.SetColumn(right, 1);
        cols.Children.Add(right);
        root.Children.Add(cols);
        return root;
    }

    // -------------------------------------------------------------------------
    // ROW 3: BOTTOM DOCKED SELECTED-TARGETS TABLE (NO DEFAULT PRELOADED FOLDER!)
    // -------------------------------------------------------------------------
    private Control BuildBottomSelectedTargetsTable()
    {
        var outer = new Grid
        {
            RowDefinitions = new RowDefinitions("Auto,Auto,*"),
            Background = ThemeManager.Brush(_preset.ChromeBg, _settings.MasterBrightness),
        };

        int totalFiles = _selectedTargets.Sum(t => t.FileCount);
        long totalBytes = _selectedTargets.Sum(t => t.TotalBytes);
        string summaryRight = _selectedTargets.Count == 0
            ? "0 targets selected"
            : $"{_selectedTargets.Count} target(s)  ·  {totalFiles:N0} total file(s)  ·  {FormatHumanBytes(totalBytes)}";

        var topStrip = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,Auto"),
            Margin = new Thickness(26, 8, 26, 6),
        };
        topStrip.Children.Add(Txt("SELECTED ARCHIVE / OPERATION TARGETS", 11.5, FontWeight.Bold, _preset.TxtSecondary));
        var sumTxt = Txt(summaryRight, 12, FontWeight.SemiBold, _preset.IsLight ? "#5326BA" : "#C4B5FD", mono: true);
        Grid.SetColumn(sumTxt, 1);
        topStrip.Children.Add(sumTxt);
        outer.Children.Add(topStrip);

        // Table Column Headers: Drive | Directory Location | Selected Folder / File Name(s) | Files / Type | Total Size | Modified | Remove
        const string colSpec = "78,2.1*,2.1*,155,115,145,46";
        var headGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions(colSpec),
            Margin = new Thickness(26, 0),
            VerticalAlignment = VerticalAlignment.Center,
        };
        PlaceCol(headGrid, 0, Txt("Drive", 12, FontWeight.SemiBold, _preset.TxtSecondary));
        PlaceCol(headGrid, 1, Txt("Directory Location", 12, FontWeight.SemiBold, _preset.TxtSecondary));
        PlaceCol(headGrid, 2, Txt("Selected Folder / File Name(s)", 12, FontWeight.SemiBold, _preset.TxtSecondary));
        PlaceCol(headGrid, 3, RightTxt("Files / Type", 12, FontWeight.SemiBold, _preset.TxtSecondary));
        PlaceCol(headGrid, 4, RightTxt("Total Size", 12, FontWeight.SemiBold, _preset.TxtSecondary));
        PlaceCol(headGrid, 5, Txt("  Modified", 12, FontWeight.SemiBold, _preset.TxtSecondary));
        PlaceCol(headGrid, 6, Txt("", 12, FontWeight.SemiBold, _preset.TxtSecondary));

        var headBorder = new Border
        {
            Height = 32,
            Background = ThemeManager.Brush(_preset.CardBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 1, 0, 1),
            Child = headGrid,
        };
        Grid.SetRow(headBorder, 1);
        outer.Children.Add(headBorder);

        var rowsStack = new StackPanel();
        if (_selectedTargets.Count == 0)
        {
            rowsStack.Children.Add(new Border
            {
                Padding = new Thickness(26, 18),
                Child = Txt("No directory or files selected yet — click '+ Add' on the toolbar or '+ Select Directory…' / '+ Select File(s)…' / 'Enter Path…' above (or drag and drop targets here).",
                    13, FontWeight.Normal, _preset.TxtSecondary),
            });
        }
        else
        {
            string lineHex = _preset.IsLight ? "#EDF0F5" : "#1C2538";
            foreach (var item in _selectedTargets.ToList())
            {
                var rg = new Grid
                {
                    ColumnDefinitions = new ColumnDefinitions(colSpec),
                    Margin = new Thickness(26, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                };

                PlaceCol(rg, 0, VCenter(Txt(item.DriveLabel, 13, FontWeight.SemiBold, _preset.TxtPrimary, mono: true)));
                var dirCell = new Border
                {
                    ClipToBounds = true,
                    Margin = new Thickness(0, 0, 12, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = Txt(item.DirectoryLocation, 12.5, FontWeight.Normal, _preset.TxtSecondary, mono: true),
                };
                PlaceCol(rg, 1, dirCell);

                var nameGrid = new Grid
                {
                    ColumnDefinitions = new ColumnDefinitions("26,*"),
                    Margin = new Thickness(0, 0, 14, 0),
                    ClipToBounds = true,
                    VerticalAlignment = VerticalAlignment.Center,
                };
                nameGrid.Children.Add(MakeSvgIcon(
                    item.IsDirectory ? SvgFolder : (item.DisplayNames.EndsWith(".qz", StringComparison.OrdinalIgnoreCase) ? SvgLock : SvgDoc),
                    18,
                    item.IsDirectory ? "#CE931D" : _preset.BtnBg,
                    item.IsDirectory ? "#FFDA78" : null,
                    1.85));
                PlaceCol(nameGrid, 1, VCenter(Txt(item.DisplayNames, 13, FontWeight.Medium, _preset.TxtPrimary)));
                PlaceCol(rg, 2, nameGrid);
                PlaceCol(rg, 3, VCenter(RightTxt(item.CountAndTypeText, 12.5, FontWeight.Normal, _preset.TxtSecondary, mono: true)));
                PlaceCol(rg, 4, VCenter(RightTxt(FormatHumanBytes(item.TotalBytes), 12.5, FontWeight.SemiBold, _preset.TxtPrimary, mono: true)));
                PlaceCol(rg, 5, VCenter(Txt("  " + item.ModifiedLocal.ToString("MMM d, yyyy HH:mm", CultureInfo.InvariantCulture), 12, FontWeight.Normal, _preset.TxtSecondary, mono: true)));

                var remBtn = new Button
                {
                    Content = Txt("✕", 12, FontWeight.Bold, _preset.TxtMuted),
                    Width = 28,
                    Height = 26,
                    Padding = new Thickness(0),
                    CornerRadius = new CornerRadius(5),
                    Background = Brushes.Transparent,
                    BorderThickness = new Thickness(0),
                    HorizontalAlignment = HorizontalAlignment.Right,
                    HorizontalContentAlignment = HorizontalAlignment.Center,
                    VerticalContentAlignment = VerticalAlignment.Center,
                };
                remBtn.Classes.Add("pqc-nav");
                string targetFull = item.FullPath;
                remBtn.Click += (_, _) =>
                {
                    _selectedTargets.RemoveAll(x => string.Equals(x.FullPath, targetFull, StringComparison.OrdinalIgnoreCase));
                    RebuildUi();
                };
                PlaceCol(rg, 6, remBtn);

                rowsStack.Children.Add(new Border
                {
                    Height = 38,
                    BorderBrush = ThemeManager.Brush(lineHex),
                    BorderThickness = new Thickness(0, 0, 0, 1),
                    Child = rg,
                });
            }
        }

        var scroller = new ScrollViewer { Content = rowsStack };
        Grid.SetRow(scroller, 2);
        outer.Children.Add(scroller);

        return new Border
        {
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 1, 0, 0),
            Child = outer,
        };
    }

    // -------------------------------------------------------------------------
    // ROW 4: BOTTOM HEADER / FOOTER WITH CENTERED IGOR PAVLOV APACHE-2.0 CREDIT
    // -------------------------------------------------------------------------
    private Control BuildBottomAttributionFooter()
    {
        var g = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("185,*,250"),
            ColumnSpacing = 12,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var leftVer = Txt($"QZip {Program.VersionString} · Qubit Vault", 13, FontWeight.Normal, _preset.TxtSecondary);
        leftVer.VerticalAlignment = VerticalAlignment.Center;
        g.Children.Add(leftVer);

        var centerCredit = Txt(
            "Original 7-Zip created by Igor Pavlov (Apache-2.0 License) — Shoutout & thanks to Igor Pavlov  ·  Post-Quantum Engine by CROW Innovations",
            12.5, FontWeight.Medium, _preset.TxtSecondary);
        centerCredit.HorizontalAlignment = HorizontalAlignment.Center;
        centerCredit.VerticalAlignment = VerticalAlignment.Center;
        centerCredit.TextTrimming = TextTrimming.CharacterEllipsis;
        Grid.SetColumn(centerCredit, 1);
        g.Children.Add(centerCredit);

        _footerRightTxt = Txt(_footerStatus, 13, FontWeight.Normal, _preset.TxtSecondary);
        _footerRightTxt.HorizontalAlignment = HorizontalAlignment.Right;
        _footerRightTxt.VerticalAlignment = VerticalAlignment.Center;
        _footerRightTxt.TextTrimming = TextTrimming.CharacterEllipsis;
        Grid.SetColumn(_footerRightTxt, 2);
        g.Children.Add(_footerRightTxt);

        return new Border
        {
            Height = 38,
            Padding = new Thickness(26, 0),
            Background = ThemeManager.Brush(_preset.CardBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 1, 0, 0),
            Child = g,
        };
    }

    // =========================================================================
    // DRAG-AND-DROP, PASSPHRASE PROBING & KEYRING HELPERS
    // =========================================================================
    private async void OnWindowDragDrop(object? sender, DragEventArgs e)
    {
        var items = e.Data.GetFiles()?.Select(f => f.Path.LocalPath).Where(p => !string.IsNullOrEmpty(p)).ToList();
        if (items is null || items.Count == 0) return;
        await AddTargetPathsAsync(items);
    }

    private static string ClassifyFileType(string fileName)
    {
        string low = fileName.ToLowerInvariant();
        if (low.EndsWith(".qz") || low.EndsWith(".pqc7z")) return "QZip";
        if (low.EndsWith(".7z")) return "7-Zip";
        if (low.EndsWith(".zip")) return "ZIP";
        if (low.EndsWith(".tar.zst")) return "TAR.ZST";
        if (low.EndsWith(".tar")) return "TAR";
        if (low.EndsWith(".pdf")) return "PDF";
        if (low.EndsWith(".xlsx") || low.EndsWith(".csv")) return "Spreadsheet";
        if (low.EndsWith(".png") || low.EndsWith(".jpg") || low.EndsWith(".jpeg") || low.EndsWith(".webp")) return "Image";
        string ext = Path.GetExtension(fileName).TrimStart('.').ToUpperInvariant();
        return string.IsNullOrEmpty(ext) ? "File" : ext;
    }

    private static string FormatHumanBytes(long bytes)
    {
        if (bytes <= 0) return "0 B";
        double tb = bytes / (1024.0 * 1024.0 * 1024.0 * 1024.0);
        if (tb >= 1.0) return $"{tb:F1} TB";
        double gb = bytes / (1024.0 * 1024.0 * 1024.0);
        if (gb >= 1.0) return $"{gb:F1} GB";
        double mb = bytes / (1024.0 * 1024.0);
        if (mb >= 0.1) return mb >= 100 ? $"{mb:F0} MB" : $"{mb:F1} MB";
        double kb = bytes / 1024.0;
        return kb >= 1.0 ? $"{kb:F1} KB" : $"{bytes:N0} B";
    }

    private static bool IsWindowsUsbWatcherRegistered()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var rk = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", false);
            return (rk?.GetValue("QubitVaultUsbWatcher") is string v1 && !string.IsNullOrWhiteSpace(v1))
                || (rk?.GetValue("QubitVaultUsbAutoLogin") is string v2 && !string.IsNullOrWhiteSpace(v2));
        }
        catch { return false; }
    }

    private static void SetWindowsUsbWatcherRegistration(bool enabled)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            using var rk = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
            if (enabled)
            {
                var (guiExe, _, _) = ShellIntegration.ResolveAppBinaries();
                rk.SetValue("QubitVaultUsbWatcher", $"\"{guiExe}\" --watch-usb");
            }
            else
            {
                rk.DeleteValue("QubitVaultUsbWatcher", throwOnMissingValue: false);
                rk.DeleteValue("QubitVaultUsbAutoLogin", throwOnMissingValue: false);
            }
        }
        catch { }
    }

    private async Task<string?> PromptPassphraseIfNeededAsync(string archivePath, string promptTitle)
    {
        if (!CodecsAndVolumes.IsQZipContainerPath(archivePath))
            return null;
        try
        {
            // Read ONLY the tiny ~4 KB public header (never loading multi-GB archives into RAM!)
            var slots = CodecsAndVolumes.InspectQZipHeaderSlots(archivePath);
            if (slots.ContainsKey("argon2id"))
            {
                string? pw = await StepDialogs.PromptPassphraseAsync(this, _preset, _settings, promptTitle,
                    $"Enter the passphrase for {Path.GetFileName(archivePath)}.", requireConfirm: false, primaryLabel: "Unlock");
                return pw ?? "__CANCELLED__";
            }
        }
        catch { }
        return null;
    }

    private JsonObject? FindMatchingRecipientPrivateKey()
    {
        foreach (var k in LoadSavedKeys().Where(x => x.Kind == "KEM" && x.HasPriv))
        {
            try { return LoadKeyJson(k.KeyId, ".priv.json"); } catch { }
        }
        return null;
    }

    private static string SwapArchiveExtension(string name, string newFormat)
    {
        string trimmed = name.Trim();
        foreach (string ext in new[] { ".tar.zst", ".pqc7z", ".qz", ".7z", ".zip", ".tar" })
        {
            if (trimmed.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                return trimmed[..^ext.Length] + "." + newFormat;
        }
        return trimmed + "." + newFormat;
    }

    private static IReadOnlyList<string> SplitPaths(string? raw) =>
        string.IsNullOrWhiteSpace(raw)
            ? []
            : raw.Split([';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private List<(string KeyId, string Kind, string Profile, bool HasPriv)> LoadSavedKeys()
    {
        var list = new List<(string, string, string, bool)>();
        if (!Directory.Exists(_keyringDir)) return list;
        foreach (string p in Directory.EnumerateFiles(_keyringDir, "*.pub.json").OrderBy(x => x, StringComparer.Ordinal))
        {
            try
            {
                var obj = JsonNode.Parse(File.ReadAllText(p))?.AsObject();
                if (obj is null) continue;
                string kid = obj["key_id"]?.GetValue<string>() ?? Path.GetFileNameWithoutExtension(p);
                string kind = obj["type"]?.GetValue<string>() == "HYBRID_KEM_PUBLIC" ? "KEM" : "SIG";
                string prof = obj["profile"]?.GetValue<string>() ?? "";
                bool hasPriv = File.Exists(Path.Combine(_keyringDir, $"{kid}.priv.json"));
                list.Add((kid, kind, prof, hasPriv));
            }
            catch { }
        }
        return list;
    }

    private JsonObject LoadKeyJson(string keyId, string suffix)
    {
        if (!Regex.IsMatch(keyId, "^[A-Za-z0-9_-]{1,64}$"))
            throw new ArgumentException("Invalid key_id format.");
        string full = Path.GetFullPath(Path.Combine(_keyringDir, keyId + suffix));
        if (!full.StartsWith(Path.GetFullPath(_keyringDir), StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Blocked keyring path traversal.");
        return JsonNode.Parse(File.ReadAllText(full))!.AsObject();
    }

    // =========================================================================
    // FLUSH UI COMPONENT FACTORIES (ZERO BULKY CARD BOXES)
    // =========================================================================
    private Border FlushSectionHeader(string title) =>
        new()
        {
            Padding = new Thickness(0, 0, 0, 4),
            Margin = new Thickness(0, 2, 0, 4),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 0, 0, 1),
            Child = Txt(title, 11.5, FontWeight.Bold, _preset.TxtSecondary),
        };

    private StackPanel LabeledField(string label, Control input) =>
        new()
        {
            Spacing = 4,
            Children = { Txt(label, 12.5, FontWeight.Medium, _preset.TxtPrimary), input },
        };

    private Control TwoColumnFields(string l1, Control c1, string l2, Control c2)
    {
        var g = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 12 };
        g.Children.Add(LabeledField(l1, c1));
        var col2 = LabeledField(l2, c2);
        Grid.SetColumn(col2, 1);
        g.Children.Add(col2);
        return g;
    }

    private Control ThreeColumnFields(string l1, Control c1, string l2, Control c2, string l3, Control c3)
    {
        var g = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("1.2*,0.9*,0.9*"), ColumnSpacing = 12 };
        g.Children.Add(LabeledField(l1, c1));
        var col2 = LabeledField(l2, c2); Grid.SetColumn(col2, 1); g.Children.Add(col2);
        var col3 = LabeledField(l3, c3); Grid.SetColumn(col3, 2); g.Children.Add(col3);
        return g;
    }

    private static void PlaceCol(Grid g, int col, Control child)
    {
        Grid.SetColumn(child, col);
        g.Children.Add(child);
    }

    private static Control VCenter(Control c)
    {
        c.VerticalAlignment = VerticalAlignment.Center;
        return c;
    }

    private TextBlock RightTxt(string text, double size, FontWeight weight, string hex, bool mono = false)
    {
        var t = Txt(text, size, weight, hex, mono: mono);
        t.HorizontalAlignment = HorizontalAlignment.Right;
        t.TextAlignment = TextAlignment.Right;
        return t;
    }

    private static Viewbox MakeSvgIcon(string svgPath, double sizePx, string strokeHex, string? fillHex, double strokeWidth)
    {
        var path = new AvPath
        {
            Data = StreamGeometry.Parse(svgPath),
            Stroke = ThemeManager.Brush(strokeHex),
            StrokeThickness = strokeWidth,
            StrokeLineCap = PenLineCap.Round,
            StrokeJoin = PenLineJoin.Round,
            Fill = fillHex is not null ? ThemeManager.Brush(fillHex) : null,
            Stretch = Stretch.None,
        };
        var canvas = new Canvas { Width = 24, Height = 24 };
        canvas.Children.Add(path);
        return new Viewbox
        {
            Width = sizePx,
            Height = sizePx,
            Stretch = Stretch.Uniform,
            VerticalAlignment = VerticalAlignment.Center,
            Child = canvas,
        };
    }

    private TextBlock Txt(string text, double size, FontWeight weight, string hex, bool wrap = false, bool mono = false) =>
        new()
        {
            Text = text,
            FontSize = size,
            FontWeight = weight,
            Foreground = ThemeManager.Brush(hex),
            TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap,
            TextTrimming = wrap ? TextTrimming.None : TextTrimming.CharacterEllipsis,
            FontFamily = mono ? new FontFamily("Consolas, JetBrains Mono, monospace") : FontFamily.Default,
        };

    private Border NotePill(string text) =>
        new()
        {
            Margin = new Thickness(0, 4, 0, 2),
            Padding = new Thickness(12, 9),
            CornerRadius = new CornerRadius(7),
            Background = ThemeManager.Brush(_preset.MenuBg),
            Child = Txt(text, 12.5, FontWeight.Normal, _preset.IsLight ? "#4E319A" : "#E9D5FF", wrap: true),
        };

    private Border ResultCard(string text, bool mono = false) =>
        new()
        {
            Margin = new Thickness(0, 4, 0, 4),
            Padding = new Thickness(12, 10),
            CornerRadius = new CornerRadius(6),
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(1),
            Child = Txt(text, 12.5, FontWeight.Normal, _preset.TxtPrimary, wrap: true, mono: mono),
        };

    private TextBox MakeTextInput(string text, string watermark) =>
        new()
        {
            Text = text,
            Watermark = watermark,
            Height = 36,
            FontSize = _settings.FontBodyPx,
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 7),
            VerticalContentAlignment = VerticalAlignment.Center,
        };

    private ComboBox MakeOptionCombo(IReadOnlyList<ComboOption> items, string selectedValue)
    {
        int idx = 0;
        for (int i = 0; i < items.Count; i++)
        {
            if (string.Equals(items[i].Value, selectedValue, StringComparison.OrdinalIgnoreCase))
            {
                idx = i;
                break;
            }
        }
        return new ComboBox
        {
            ItemsSource = items,
            SelectedIndex = idx,
            Height = 36,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            FontSize = _settings.FontBodyPx,
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 5),
        };
    }

    private static void SelectComboValue(ComboBox cb, IReadOnlyList<ComboOption> items, string value)
    {
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i].Value == value) { cb.SelectedIndex = i; return; }
        }
    }

    private CheckBox MakeCheckRow(string label, bool isChecked, Action<bool> onChanged)
    {
        var chk = new CheckBox
        {
            IsChecked = isChecked,
            Margin = new Thickness(0, 4, 0, 2),
            Content = Txt(label, Math.Min(13.5, _settings.FontBodyPx), FontWeight.Normal, _preset.TxtPrimary, wrap: true),
        };
        chk.IsCheckedChanged += (_, _) => onChanged(chk.IsChecked == true);
        return chk;
    }

    private Button MakePrimaryButton(string label)
    {
        var b = new Button
        {
            Content = label,
            Height = 42,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(7),
            FontSize = 14,
            FontWeight = FontWeight.SemiBold,
            Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness),
            Foreground = ThemeManager.Brush(_preset.BtnFg),
            BorderBrush = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add("pqc-primary");
        return b;
    }

    private Button MakeOutlineButton(string label, bool compact = false, bool danger = false)
    {
        string fg = danger ? "#DC2626" : _preset.TxtPrimary;
        string border = danger ? "#FCA5A5" : _preset.BorderStrong;
        var b = new Button
        {
            Content = label,
            Height = compact ? 32 : 36,
            Padding = compact ? new Thickness(10, 0) : new Thickness(12, 0),
            HorizontalAlignment = compact ? HorizontalAlignment.Left : HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(6),
            FontSize = compact ? 12.5 : 13.5,
            FontWeight = FontWeight.Medium,
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(fg),
            BorderBrush = ThemeManager.Brush(border),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add(danger ? "pqc-danger" : "pqc-secondary");
        return b;
    }

    public static void OpenExternalUrlStatic(string url)
    {
        if (!url.StartsWith("https://", StringComparison.Ordinal)) return;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            else if (OperatingSystem.IsMacOS())
            {
                var psi = new ProcessStartInfo("open") { UseShellExecute = false, CreateNoWindow = true };
                psi.ArgumentList.Add(url);
                Process.Start(psi);
            }
            else
            {
                foreach (string opener in new[] { "xdg-open", "gio", "sensible-browser" })
                {
                    try
                    {
                        var psi = new ProcessStartInfo(opener) { UseShellExecute = false, CreateNoWindow = true };
                        if (opener == "gio") psi.ArgumentList.Add("open");
                        psi.ArgumentList.Add(url);
                        if (Process.Start(psi) is not null) break;
                    }
                    catch { /* try next Linux opener */ }
                }
            }
        }
        catch { }
    }
}
