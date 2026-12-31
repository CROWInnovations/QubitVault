using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Pqc7Zip.Core;
using AvPath = Avalonia.Controls.Shapes.Path;

namespace Pqc7Zip.App;

/// <summary>
/// Qubit Vault 2.1.0 Native Cross-Platform Desktop Interface (Windows & Linux).
/// Built to the exact visual & interaction specification of "Qubit Vault post-quantum encryption UI.png",
/// "QubitVault.html", and "QubitVault-AGY.md":
/// - Panoramic top QUBIT VAULT brand header + Light/Dark mode icon toggle + Settings + About popup.
/// - 78 px labeled colored-icon toolbar (Add, Extract, Test | Browse, Checksum | USB vault, Keys, Tools).
/// - Live Split File/Archive Browser (breadcrumbs, search, sortable columns, multi-select summary) on the left
///   + 402 px Contextual Task Pane with progressive disclosures and pinned #683AD7 primary action on the right
///   (collapsing to a slide-over drawer below 960 logical pixels).
/// - Bottom bar with "Qubit Vault 2.1.0" on the left, centered Apache-2.0 credit & shoutout to Igor Pavlov
///   (original creator of 7-Zip), and live verified status on the right.
/// </summary>
public sealed class MainWindow : Window
{
    public const string CrowUrl = "https://crowinnovations.com";

    // Exact SVG path data (24x24 viewBox) from QubitVault.html + Moon/Sun theme icons
    private const string SvgAdd      = "M 12,3 L 12,21 M 3,12 L 21,12";
    private const string SvgExtract  = "M 12,3 L 12,15 M 7,10 L 12,15 L 17,10 M 3,15 L 3,20 L 21,20 L 21,15";
    private const string SvgTest     = "M 12,2 L 3,6 L 3,12 C 4,18 7,20.5 12,22 C 17,20.5 20,18 21,12 L 21,6 Z M 8,12 L 11,15 L 16,9";
    private const string SvgFolder   = "M 3,19 L 3,5 L 10,5 L 12,8 L 21,8 L 21,19 Z";
    private const string SvgChecksum = "M 10,3 L 6,21 M 18,3 L 14,21 M 3,9 L 21,9 M 2,15 L 20,15";
    private const string SvgUsb      = "M 8,8 L 8,2 L 16,2 L 16,8 M 6,8 L 18,8 L 18,17 C 18,20.5 15.5,22 12,22 C 8.5,22 6,20.5 6,17 Z M 10,5 L 10,5.6 M 14,5 L 14,5.6 M 12,13 L 12,16";
    private const string SvgKeys     = "M 15.5,4.5 A 5.5,5.5 0 1 0 19.5,13.5 A 5.5,5.5 0 1 0 15.5,4.5 M 11.5,12.5 L 3,21 L 3,22 L 7,22 L 7,19 L 10,19 L 10,16 L 13,13";
    private const string SvgTools    = "M 14.7,6.3 A 5.5,5.5 0 0 0 9.5,14.5 L 3,21 L 5,22.5 L 11.5,16 A 5.5,5.5 0 0 0 19.7,10.8 L 16,14.5 L 13,11.5 L 16.7,7.8 Z";
    private const string SvgLock     = "M 5,10 L 19,10 L 19,21 L 5,21 Z M 8,10 L 8,7 A 4,4 0 0 1 16,7 L 16,10 M 12,14 L 12,17";
    private const string SvgDoc      = "M 5,2 L 14,2 L 19,7 L 19,22 L 5,22 Z M 14,2 L 14,8 L 19,8 M 9,13 L 15,13 M 9,17 L 13,17";
    private const string SvgUp       = "M 12,20 L 12,4 M 5,11 L 12,4 L 19,11";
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
        ("Keys",      "Keys",      SvgKeys,     "#A76416", null,      1.9, false),
        ("Tools",     "Tools",     SvgTools,    "#536582", null,      1.9, false),
    ];

    private static readonly ComboOption[] FormatOptions =
    [
        new("qz",      "QZip (.qz)"),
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
        new("5", "5 · Normal"),
        new("7", "7 · Maximum"),
        new("9", "9 · Ultra"),
    ];

    private static readonly ComboOption[] MethodOptions =
    [
        new("ZSTD",    "ZSTD"),
        new("LZMA2",   "LZMA2"),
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
        new("2g",   "2 GB"),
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
        new("700",  "700 MB"),
        new("4092", "4 GB (FAT32)"),
        new("4480", "4.4 GB (DVD)"),
    ];

    private static readonly ComboOption[] UpdateOptions =
    [
        new("AddAndReplace",   "Add and replace"),
        new("UpdateNewer",     "Update newer"),
        new("FreshenExisting", "Freshen existing"),
        new("Synchronize",     "Synchronize"),
    ];

    private static readonly ComboOption[] AccessMethodOptions =
    [
        new("Passphrase",    "Passphrase"),
        new("RecipientKey",  "Recipient key"),
        new("HardwareLock",  "Hardware lock"),
        new("Passphrase+HW", "Passphrase + Hardware lock"),
    ];

    private static readonly ComboOption[] CipherOptions =
    [
        new("CASCADE-AES256GCM-CHACHA20", "AES-256-GCM + ChaCha20"),
        new("AES-256-GCM",                "AES-256-GCM"),
        new("CHACHA20-POLY1305",          "ChaCha20-Poly1305"),
    ];

    private static readonly ComboOption[] KdfOptions =
    [
        new("65536",  "Argon2id · 64 MiB"),
        new("131072", "Argon2id · 128 MiB"),
        new("262144", "Argon2id · 256 MiB"),
    ];

    private static readonly ComboOption[] ExtractPathOptions =
    [
        new("FullPathnames",    "Full paths"),
        new("CurrentPathnames", "Relative paths"),
        new("FlatNoPathnames",  "Flat (no folder paths)"),
    ];

    private static readonly ComboOption[] ExtractCollisionOptions =
    [
        new("Ask",               "Ask each time"),
        new("SkipExisting",      "Skip"),
        new("AutoRename",        "Rename"),
        new("OverwriteExisting", "Overwrite"),
    ];

    private static readonly ComboOption[] HashAlgoOptions =
    [
        new("ALL",    "BLAKE3 + SHA-384"),
        new("BLAKE3", "BLAKE3-256"),
        new("SHA384", "SHA-384"),
        new("SHA256", "SHA-256"),
        new("SHA512", "SHA-512"),
        new("CRC32",  "CRC-32"),
    ];

    private static readonly ComboOption[] KeyPurposeOptions =
    [
        new("KEM", "Encryption"),
        new("SIG", "Signing"),
    ];

    private static readonly ComboOption[] KemProfileOptions =
    [
        new("P384-MLKEM1024",  "P384 + ML-KEM-1024 (FIPS 203)"),
        new("X25519-MLKEM768", "X25519 + ML-KEM-768 (FIPS 203)"),
    ];

    private static readonly ComboOption[] SigProfileOptions =
    [
        new("MLDSA87-ECDSAP384", "ML-DSA-87 + ECDSA-P384 (FIPS 204)"),
        new("MLDSA65-ED25519",   "ML-DSA-65 + Ed25519 (FIPS 204)"),
        new("SLHDSA-SHA2-128S",  "SLH-DSA-SHA2-128s (FIPS 205)"),
    ];

    private sealed record BrowserEntry(
        string FullPath,
        string Name,
        string TypeLabel,
        long SizeBytes,
        bool IsDirectory,
        DateTime ModifiedLocal,
        bool IsArchiveInnerEntry = false);

    private FortressUiSettings _settings;
    private FortressThemePreset _preset;
    private readonly string _settingsFilePath;
    private readonly string _keyringDir;

    // Navigation & selection state (preserved across toolbar tab switches)
    private string _currentFolder;
    private readonly Stack<string> _backHistory = new();
    private List<BrowserEntry> _allEntries = [];
    private readonly HashSet<string> _selectedPaths = new(StringComparer.OrdinalIgnoreCase);
    private string _searchQuery = "";
    private int _sortColumn = -1; // 0=Name, 1=Type, 2=Size, 3=Modified
    private int _sortDir = 1;
    private bool _editingPathBar;

    // Active archive browse session (when double-clicking an archive or clicking Browse -> View contents)
    private string? _browsingArchivePath;
    private string? _browsingArchivePassphraseInMem;

    // Active right-pane mode & preserved non-secret form drafts
    private string _activeMode = "Add";
    private bool _drawerOpenOnNarrow = true;
    private bool _isNarrowDrawerMode;
    private string _footerStatus = "Ready · QZip (.qz) Post-Quantum";

    // Preserved non-secret Add drafts
    private string _draftArchiveName = "";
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
    private bool _draftCompOptionsOpen;
    private bool _draftEncOptionsOpen;

    // Preserved Extract / Checksum / Keys / Tools / USB drafts
    private string _draftExtractDest = "";
    private string _draftExtractPaths = "FullPathnames";
    private string _draftExtractCollision = "Ask";
    private string _draftHashAlgo = "ALL";
    private string _lastToolOutput = "";
    private string _lastTestOutput = "";
    private string _lastChecksumOutput = "";
    private string _draftKeyPurpose = "KEM";
    private string _draftKeyLabel = "ops-key";
    private string _draftKeyProfile = "P384-MLKEM1024";

    // USB vault drafts (never destructive by default)
    private List<RemovableUsbDriveInfo> _detectedUsbDrives = [];
    private readonly List<string> _extraUsbFolders = [];
    private readonly HashSet<string> _selectedUsbRoots = new(StringComparer.OrdinalIgnoreCase);
    private string _draftUsbLabel = "QUBIT-VAULT-USB";
    private bool _draftUsbIncludeApp = true;
    private bool _draftUsbHwLock = true;
    private bool _draftUsbTotp;
    private bool _draftUsbSso;
    private string _draftUsbSsoSubject = "";
    private string _draftUsbQuota = "98";
    private string _draftUsbChaff = "0";
    private bool _draftUsbShredExisting = true;
    private bool _draftUsbWipeExisting;
    private bool _draftUsbSelfDestruct;
    private string _draftUsbSdTimer = "120";
    private string _draftUsbSdMaxTries = "5";
    private bool _draftUsbAccessOpen;
    private bool _draftUsbCapOpen;

    // Live UI references updated without full window teardown where appropriate
    private StackPanel? _fileRowsHost;
    private CheckBox? _selectAllVisibleChk;
    private TextBlock? _summaryBoldTxt;
    private TextBlock? _summaryRestTxt;
    private TextBlock? _footerRightTxt;

    public MainWindow(FortressUiSettings? initialSettings = null, string? settingsPathOverride = null)
    {
        _settingsFilePath = settingsPathOverride ?? ThemeManager.DefaultSettingsPath;
        _settings = initialSettings ?? ThemeManager.Load(_settingsFilePath);
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        _keyringDir = Path.Combine(CrossPlatformAuth.DefaultUserStateDir, "keyring_cs");
        Directory.CreateDirectory(_keyringDir);

        _currentFolder = ResolveInitialDirectory(_settings.LastFolder);
        LoadDirectoryEntries(_currentFolder, clearSelection: true);

        Icon = BrandAssets.GetWindowIcon();
        Title = $"Qubit Vault {Program.VersionString} — 7-Zip with Post-Quantum Encryption";
        Width = 1440;
        Height = 945;
        MinWidth = 760;
        MinHeight = 580;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        DragDrop.SetAllowDrop(this, true);
        AddHandler(DragDrop.DropEvent, OnWindowDragDrop);

        SizeChanged += (_, e) =>
        {
            bool shouldCollapse = e.NewSize.Width < 960;
            if (shouldCollapse != _isNarrowDrawerMode)
            {
                _isNarrowDrawerMode = shouldCollapse;
                RebuildUi();
            }
        };

        KeyDown += OnWindowKeyDown;

        RefreshDetectedUsbDrives();
        RebuildUi();
    }

    private static string ResolveInitialDirectory(string? candidate)
    {
        if (!string.IsNullOrWhiteSpace(candidate) && Directory.Exists(candidate))
            return Path.GetFullPath(candidate);
        string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        if (!string.IsNullOrWhiteSpace(docs) && Directory.Exists(docs))
            return Path.GetFullPath(docs);
        return Path.GetFullPath(Environment.CurrentDirectory);
    }

    public void ConfigureStartupAction(string actionFlag, string targetPath)
    {
        string full = Path.GetFullPath(targetPath);
        if (Directory.Exists(full))
        {
            if (actionFlag == "--usb-target")
            {
                if (!_extraUsbFolders.Contains(full, StringComparer.OrdinalIgnoreCase))
                    _extraUsbFolders.Add(full);
                _selectedUsbRoots.Clear();
                _selectedUsbRoots.Add(full);
                _activeMode = "USB vault";
            }
            else
            {
                string? parent = Directory.GetParent(full)?.FullName;
                if (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))
                {
                    NavigateToFolder(parent, pushHistory: false);
                    _selectedPaths.Add(full);
                    _draftArchiveName = Path.GetFileName(full) + ".qz";
                }
                else
                {
                    NavigateToFolder(full, pushHistory: false);
                }
                _activeMode = "Add";
            }
        }
        else if (File.Exists(full))
        {
            string dir = Path.GetDirectoryName(full) ?? _currentFolder;
            NavigateToFolder(dir, pushHistory: false);
            _selectedPaths.Clear();
            _selectedPaths.Add(full);
            switch (actionFlag)
            {
                case "--add-dialog":
                    _activeMode = "Add";
                    _draftArchiveName = Path.GetFileNameWithoutExtension(full) + ".qz";
                    break;
                case "--extract-dialog":
                    _activeMode = "Extract";
                    _draftExtractDest = Path.Combine(dir, Path.GetFileNameWithoutExtension(full));
                    break;
                case "--open-archive":
                    _activeMode = "Browse";
                    if (!CodecsAndVolumes.IsQZipContainerPath(full))
                        TryLoadArchiveIntoBrowser(full, null);
                    break;
                case "--hash-file":
                    _activeMode = "Checksum";
                    RunChecksumForSelection();
                    break;
                default:
                    _activeMode = "Add";
                    break;
            }
        }
        RebuildUi();
    }

    // Audit & headless test helpers (always backed by real temporary filesystem folders — zero fake data)
    public void NavigateToDirectoryForAudit(string realDirectoryPath, int[]? selectIndices = null, string? archiveNameOverride = null)
    {
        NavigateToFolder(Path.GetFullPath(realDirectoryPath), pushHistory: false);
        _selectedPaths.Clear();
        if (selectIndices is not null)
        {
            foreach (int idx in selectIndices)
            {
                if (idx >= 0 && idx < _allEntries.Count)
                    _selectedPaths.Add(_allEntries[idx].FullPath);
            }
        }
        if (!string.IsNullOrWhiteSpace(archiveNameOverride))
            _draftArchiveName = archiveNameOverride;
        RebuildUi();
    }

    public void SelectPageForAudit(string pageName, string? usbTargetsPreview = null, bool expandSelfDestruct = false, string? archiveSubtab = null)
    {
        _ = expandSelfDestruct;
        _ = archiveSubtab;
        if (usbTargetsPreview is not null)
        {
            foreach (string p in SplitPaths(usbTargetsPreview))
            {
                if (Directory.Exists(p) && !_extraUsbFolders.Contains(p, StringComparer.OrdinalIgnoreCase))
                    _extraUsbFolders.Add(p);
                _selectedUsbRoots.Add(p);
            }
        }
        _activeMode = pageName.Trim().ToLowerInvariant() switch
        {
            "extract"                 => "Extract",
            "test"                    => "Test",
            "browse"                  => "Browse",
            "checksum"                => "Checksum",
            "usbvault" or "usb vault" => "USB vault",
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

    private void ToggleLightDarkMode()
    {
        _settings.ThemeId = _preset.IsLight ? "qubit_vault_dark" : "qubit_vault_light";
        _settings = ThemeManager.Save(_settings, _settingsFilePath);
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        RebuildUi();
    }

    private void NavigateToFolder(string targetDir, bool pushHistory = true)
    {
        string full = Path.GetFullPath(targetDir);
        if (!Directory.Exists(full)) return;
        if (pushHistory && !string.Equals(_currentFolder, full, StringComparison.OrdinalIgnoreCase))
            _backHistory.Push(_currentFolder);

        _browsingArchivePath = null;
        _browsingArchivePassphraseInMem = null;
        _currentFolder = full;
        _settings.LastFolder = full;
        try { _settings = ThemeManager.Save(_settings, _settingsFilePath); } catch { }

        LoadDirectoryEntries(full, clearSelection: true);
        if (string.IsNullOrWhiteSpace(_draftArchiveName) || _draftArchiveName.EndsWith("." + _draftFormat, StringComparison.OrdinalIgnoreCase))
        {
            string folderLeaf = Path.GetFileName(full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (string.IsNullOrWhiteSpace(folderLeaf)) folderLeaf = "Archive";
            _draftArchiveName = $"{folderLeaf}.{_draftFormat}";
        }
    }

    private void LoadDirectoryEntries(string dir, bool clearSelection)
    {
        if (clearSelection) _selectedPaths.Clear();
        var list = new List<BrowserEntry>();
        try
        {
            var di = new DirectoryInfo(dir);
            foreach (var sub in di.EnumerateDirectories())
            {
                if ((sub.Attributes & FileAttributes.Hidden) != 0 || (sub.Attributes & FileAttributes.System) != 0)
                    continue;
                long dirBytes = MeasureImmediateDirectoryBytes(sub);
                list.Add(new BrowserEntry(sub.FullName, sub.Name, "Folder", dirBytes, true, sub.LastWriteTime));
            }
            foreach (var fi in di.EnumerateFiles())
            {
                if ((fi.Attributes & FileAttributes.Hidden) != 0 || (fi.Attributes & FileAttributes.System) != 0)
                    continue;
                list.Add(new BrowserEntry(fi.FullName, fi.Name, ClassifyFileType(fi.Name), fi.Length, false, fi.LastWriteTime));
            }
        }
        catch (Exception ex)
        {
            SetFooterStatus($"Folder access warning: {ex.Message}");
        }
        _allEntries = list;
    }

    private static long MeasureImmediateDirectoryBytes(DirectoryInfo di)
    {
        try
        {
            long sum = 0;
            int capped = 0;
            foreach (var f in di.EnumerateFiles("*", SearchOption.AllDirectories))
            {
                sum += f.Length;
                if (++capped >= 400) break;
            }
            return sum;
        }
        catch { return 0; }
    }

    private static string ClassifyFileType(string fileName)
    {
        string low = fileName.ToLowerInvariant();
        if (low.EndsWith(".qz") || low.EndsWith(".pqc7z")) return "QZip";
        if (low.EndsWith(".7z")) return "7-Zip";
        if (low.EndsWith(".zip")) return "ZIP";
        if (low.EndsWith(".tar.zst")) return "TAR.ZST";
        if (low.EndsWith(".tar")) return "TAR";
        if (low.EndsWith(".par")) return "Parity";
        if (low.EndsWith(".pdf")) return "PDF";
        if (low.EndsWith(".xlsx") || low.EndsWith(".xls") || low.EndsWith(".csv")) return "Excel";
        if (low.EndsWith(".png") || low.EndsWith(".jpg") || low.EndsWith(".jpeg") || low.EndsWith(".webp") || low.EndsWith(".svg")) return "Image";
        if (low.EndsWith(".txt") || low.EndsWith(".md") || low.EndsWith(".json") || low.EndsWith(".log")) return "Text";
        if (low.EndsWith(".exe") || low.EndsWith(".msi")) return "App";
        string ext = Path.GetExtension(fileName).TrimStart('.').ToUpperInvariant();
        return string.IsNullOrEmpty(ext) ? "File" : ext;
    }

    private static bool IsArchivePath(string path) =>
        ShellIntegration.IsSupportedArchiveExtension(path);

    private void RefreshDetectedUsbDrives()
    {
        try
        {
            _detectedUsbDrives = UsbVaultEngine.ScanUsbStorage().MountedDrives.ToList();
        }
        catch
        {
            _detectedUsbDrives = [];
        }
    }

    private void SetFooterStatus(string message)
    {
        _footerStatus = message;
        if (_footerRightTxt is not null)
            _footerRightTxt.Text = message;
    }

    // =========================================================================
    // MAIN 4-ROW SHELL REBUILD
    // =========================================================================
    private void RebuildUi()
    {
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness);
        FontSize = _settings.FontBodyPx;
        ThemeManager.ApplyInteractiveHoverStyles(this, _preset, _settings);

        var shell = new Grid
        {
            RowDefinitions = new RowDefinitions("Auto,Auto,*,Auto"),
        };

        // Row 0: Panoramic Top Brand Header + Light/Dark Icon + Settings + About
        shell.Children.Add(BuildTopBrandHeader());

        // Row 1: 78 px Labeled Vector-Icon Action Toolbar
        var toolbar = BuildActionToolbar();
        Grid.SetRow(toolbar, 1);
        shell.Children.Add(toolbar);

        // Row 2: Split Main Workspace (1fr File List + 402 px Right Contextual Task Pane, or Drawer < 960 px)
        var mainArea = BuildSplitMainWorkspace();
        Grid.SetRow(mainArea, 2);
        shell.Children.Add(mainArea);

        // Row 3: 38 px Bottom Status & Centered Igor Pavlov Apache-2.0 Attribution Bar
        var footer = BuildBottomAttributionFooter();
        Grid.SetRow(footer, 3);
        shell.Children.Add(footer);

        Content = shell;
        RenderFileRows();
    }

    // -------------------------------------------------------------------------
    // ROW 0: TOP BRAND HEADER BANNER + LIGHT/DARK ICON + SETTINGS + ABOUT
    // -------------------------------------------------------------------------
    private Control BuildTopBrandHeader()
    {
        var grid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,Auto"),
        };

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
                MaxHeight = 128,
                Stretch = Stretch.Uniform,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
            };
        }
        else
        {
            bannerHost.Child = new StackPanel
            {
                Margin = new Thickness(22, 16),
                Children =
                {
                    Txt("CROW INNOVATIONS", 10, FontWeight.Bold, _preset.TxtSecondary),
                    Txt("QUBIT VAULT", 24, FontWeight.Bold, _preset.TxtPrimary),
                },
            };
        }
        grid.Children.Add(bannerHost);

        // Right utility buttons: [Light/Dark Moon-Sun Icon]  [Settings]  [About]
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
        settingsBtn.Click += (_, _) =>
        {
            _activeMode = "Settings";
            _drawerOpenOnNarrow = true;
            RebuildUi();
        };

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
        };

        if (_isNarrowDrawerMode)
        {
            var drawerToggle = MakeHeaderUtilityButton(_drawerOpenOnNarrow ? "Hide pane" : "Task pane", isActive: _drawerOpenOnNarrow);
            drawerToggle.Click += (_, _) =>
            {
                _drawerOpenOnNarrow = !_drawerOpenOnNarrow;
                RebuildUi();
            };
            rightBar.Children.Add(drawerToggle);
        }

        rightBar.Children.Add(themeIconBtn);
        rightBar.Children.Add(settingsBtn);
        rightBar.Children.Add(aboutBtn);

        Grid.SetColumn(rightBar, 1);
        grid.Children.Add(rightBar);

        return new Border
        {
            Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 0, 0, 1),
            MinHeight = 96,
            MaxHeight = 132,
            Child = grid,
        };
    }

    private Button MakeHeaderUtilityButton(string label, bool isActive)
    {
        var fgHex = isActive ? (_preset.IsLight ? "#5326BA" : "#E9D5FF") : _preset.TxtPrimary;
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
    // ROW 1: 78 PX LABELED COLORED-ICON ACTION TOOLBAR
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
                    Height = 38,
                    Margin = new Thickness(12, 0),
                    Background = ThemeManager.Brush(_preset.BorderSubtle),
                    VerticalAlignment = VerticalAlignment.Center,
                });
            }

            bool active = string.Equals(_activeMode, item.Id, StringComparison.OrdinalIgnoreCase);
            string stroke = _preset.IsLight ? item.StrokeHex : LiftIconHexForDark(item.StrokeHex);
            string labelHex = active
                ? (_preset.IsLight ? "#5326BA" : "#E9D5FF")
                : _preset.TxtPrimary;

            var btnStack = new StackPanel
            {
                Spacing = 6,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Children =
                {
                    MakeSvgIcon(item.Svg, 27, stroke, item.FillHex, item.StrokeW),
                    new TextBlock
                    {
                        Text = item.Label,
                        FontSize = 13,
                        FontWeight = FontWeight.SemiBold,
                        Foreground = ThemeManager.Brush(labelHex),
                        HorizontalAlignment = HorizontalAlignment.Center,
                    },
                },
            };

            var btn = new Button
            {
                MinWidth = 84,
                Height = 62,
                Padding = new Thickness(12, 7),
                CornerRadius = new CornerRadius(7),
                Background = active ? ThemeManager.Brush(_preset.MenuBg) : Brushes.Transparent,
                BorderThickness = new Thickness(0),
                HorizontalContentAlignment = HorizontalAlignment.Center,
                VerticalContentAlignment = VerticalAlignment.Center,
                Content = btnStack,
            };
            btn.Classes.Add("pqc-nav");
            string modeTarget = item.Id;
            btn.Click += (_, _) =>
            {
                if (modeTarget == "USB vault") RefreshDetectedUsbDrives();
                _activeMode = modeTarget;
                _drawerOpenOnNarrow = true;
                RebuildUi();
            };
            strip.Children.Add(btn);
        }

        return new Border
        {
            Height = 78,
            Padding = new Thickness(16, 0),
            Background = ThemeManager.Brush(_preset.ChromeBg, _settings.MasterBrightness),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 0, 0, 1),
            Child = new ScrollViewer
            {
                HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
                Content = strip,
            },
        };
    }

    private static string LiftIconHexForDark(string lightHex) => lightHex switch
    {
        "#138557" => "#34D399",
        "#2069CE" => "#60A5FA",
        "#128878" => "#2DD4BF",
        "#B77812" => "#FBBF24",
        "#456080" => "#94A3B8",
        "#703BDD" => "#A78BFA",
        "#A76416" => "#F59E0B",
        "#536582" => "#94A3B8",
        _ => lightHex,
    };

    // -------------------------------------------------------------------------
    // ROW 2: SPLIT WORKSPACE (LEFT FILE BROWSER + 402 PX RIGHT TASK PANE)
    // -------------------------------------------------------------------------
    private Control BuildSplitMainWorkspace()
    {
        var leftBrowser = BuildLeftFileBrowser();
        var rightInspector = BuildRightContextualPane();

        if (_isNarrowDrawerMode)
        {
            var overlay = new Grid();
            overlay.Children.Add(leftBrowser);
            if (_drawerOpenOnNarrow)
            {
                var drawerCard = new Border
                {
                    Width = Math.Min(402, Math.Max(320, Width - 48)),
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Background = ThemeManager.Brush(_preset.ChromeBg, _settings.MasterBrightness),
                    BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
                    BorderThickness = new Thickness(1, 0, 0, 0),
                    Child = rightInspector,
                };
                overlay.Children.Add(drawerCard);
            }
            return overlay;
        }

        var split = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,402"),
        };
        split.Children.Add(leftBrowser);
        Grid.SetColumn(rightInspector, 1);
        split.Children.Add(rightInspector);
        return split;
    }

    private Control BuildLeftFileBrowser()
    {
        var outer = new Grid
        {
            RowDefinitions = new RowDefinitions("Auto,Auto,*,Auto"),
            Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness),
        };

        // 1. Breadcrumb & Search Bar (49 px)
        var barGrid = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"),
            ColumnSpacing = 10,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var leftNav = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            VerticalAlignment = VerticalAlignment.Center,
        };

        string? parentDir = Directory.GetParent(_currentFolder)?.FullName;
        var upBtn = new Button
        {
            Width = 32,
            Height = 32,
            Padding = new Thickness(0),
            CornerRadius = new CornerRadius(6),
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            IsEnabled = _browsingArchivePath is not null || !string.IsNullOrEmpty(parentDir),
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            Content = MakeSvgIcon(SvgUp, 18, _preset.TxtSecondary, null, 1.9),
        };
        upBtn.Classes.Add("pqc-nav");
        ToolTip.SetTip(upBtn, _browsingArchivePath is not null ? "Close archive and return to folder" : "Up one level");
        upBtn.Click += (_, _) =>
        {
            if (_browsingArchivePath is not null)
            {
                NavigateToFolder(_currentFolder, pushHistory: false);
                RebuildUi();
            }
            else if (!string.IsNullOrEmpty(parentDir))
            {
                NavigateToFolder(parentDir);
                RebuildUi();
            }
        };
        leftNav.Children.Add(upBtn);

        if (_browsingArchivePath is not null)
        {
            leftNav.Children.Add(MakeSvgIcon(SvgLock, 19, _preset.BtnBg, null, 1.9));
            leftNav.Children.Add(Txt(Path.GetFileName(_browsingArchivePath), 14, FontWeight.Bold, _preset.TxtPrimary));
            var closeArcBtn = MakeOutlineButton("Return to folder", compact: true);
            closeArcBtn.Click += (_, _) =>
            {
                NavigateToFolder(_currentFolder, pushHistory: false);
                RebuildUi();
            };
            leftNav.Children.Add(closeArcBtn);
        }
        else if (_editingPathBar)
        {
            var pathEditBox = MakeTextInput(_currentFolder, "Enter folder path...");
            pathEditBox.Width = 380;
            pathEditBox.KeyDown += (_, e) =>
            {
                if (e.Key == Key.Enter && !string.IsNullOrWhiteSpace(pathEditBox.Text) && Directory.Exists(pathEditBox.Text.Trim()))
                {
                    _editingPathBar = false;
                    NavigateToFolder(pathEditBox.Text.Trim());
                    RebuildUi();
                }
                else if (e.Key == Key.Escape)
                {
                    _editingPathBar = false;
                    RebuildUi();
                }
            };
            var goBtn = MakeOutlineButton("Go", compact: true);
            goBtn.Click += (_, _) =>
            {
                if (!string.IsNullOrWhiteSpace(pathEditBox.Text) && Directory.Exists(pathEditBox.Text.Trim()))
                {
                    _editingPathBar = false;
                    NavigateToFolder(pathEditBox.Text.Trim());
                    RebuildUi();
                }
            };
            leftNav.Children.Add(pathEditBox);
            leftNav.Children.Add(goBtn);
        }
        else
        {
            leftNav.Children.Add(MakeSvgIcon(SvgFolder, 20, "#BB821A", "#FFDA78", 1.8));
            foreach (var seg in BuildBreadcrumbSegments(_currentFolder))
            {
                if (seg.IsSeparator)
                {
                    var sep = Txt("›", 14, FontWeight.Normal, _preset.TxtMuted);
                    sep.VerticalAlignment = VerticalAlignment.Center;
                    sep.Margin = new Thickness(2, 0);
                    leftNav.Children.Add(sep);
                }
                else if (seg.IsCurrentLeaf)
                {
                    var leafBtn = new Button
                    {
                        Content = Txt(seg.Label, 14, FontWeight.Bold, _preset.TxtPrimary),
                        Padding = new Thickness(6, 4),
                        CornerRadius = new CornerRadius(5),
                        Background = Brushes.Transparent,
                        BorderThickness = new Thickness(0),
                    };
                    leafBtn.Classes.Add("pqc-nav");
                    ToolTip.SetTip(leafBtn, "Click to type or edit folder path");
                    leafBtn.Click += (_, _) => { _editingPathBar = true; RebuildUi(); };
                    leftNav.Children.Add(leafBtn);
                }
                else
                {
                    string target = seg.FullPath;
                    var crumbBtn = new Button
                    {
                        Content = Txt(seg.Label, 14, FontWeight.Normal, _preset.TxtSecondary),
                        Padding = new Thickness(6, 4),
                        CornerRadius = new CornerRadius(5),
                        Background = Brushes.Transparent,
                        BorderThickness = new Thickness(0),
                    };
                    crumbBtn.Classes.Add("pqc-nav");
                    crumbBtn.Click += (_, _) => { NavigateToFolder(target); RebuildUi(); };
                    leftNav.Children.Add(crumbBtn);
                }
            }

            var pickFolderBtn = new Button
            {
                Content = Txt("…", 13, FontWeight.Bold, _preset.TxtMuted),
                Height = 28,
                Padding = new Thickness(8, 0),
                CornerRadius = new CornerRadius(5),
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                VerticalContentAlignment = VerticalAlignment.Center,
            };
            pickFolderBtn.Classes.Add("pqc-nav");
            ToolTip.SetTip(pickFolderBtn, "Browse to another folder or drive");
            pickFolderBtn.Click += async (_, _) =>
            {
                var picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { AllowMultiple = false, Title = "Open Folder" });
                if (picked.Count > 0)
                {
                    NavigateToFolder(picked[0].Path.LocalPath);
                    RebuildUi();
                }
            };
            leftNav.Children.Add(pickFolderBtn);
        }

        barGrid.Children.Add(leftNav);

        var searchBox = MakeTextInput(_searchQuery, "Search files");
        searchBox.Width = 195;
        searchBox.Height = 35;
        searchBox.TextChanged += (_, _) =>
        {
            _searchQuery = searchBox.Text ?? "";
            RenderFileRows();
        };
        Grid.SetColumn(searchBox, 2);
        barGrid.Children.Add(searchBox);

        var barBorder = new Border
        {
            MinHeight = 56,
            Padding = new Thickness(22, 10),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 0, 0, 1),
            Child = barGrid,
        };
        outer.Children.Add(barBorder);

        // 2. Sortable Table Column Header (37 px)
        var headGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("32,2.2*,1*,0.85*,1.2*"),
            Margin = new Thickness(23, 0),
            VerticalAlignment = VerticalAlignment.Center,
        };

        _selectAllVisibleChk = new CheckBox { VerticalAlignment = VerticalAlignment.Center };
        _selectAllVisibleChk.Click += (_, _) =>
        {
            var vis = GetFilteredSortedEntries();
            bool checkAll = _selectAllVisibleChk.IsChecked == true;
            foreach (var e in vis)
            {
                if (checkAll) _selectedPaths.Add(e.FullPath);
                else _selectedPaths.Remove(e.FullPath);
            }
            RenderFileRows();
        };
        headGrid.Children.Add(_selectAllVisibleChk);

        string[] cols = ["Name", "Type", "Size", "Modified"];
        for (int i = 0; i < cols.Length; i++)
        {
            int colIdx = i;
            string arrow = _sortColumn == colIdx ? (_sortDir > 0 ? " ↑" : " ↓") : "";
            var colBtn = new Button
            {
                Content = Txt(cols[i] + arrow, 12, FontWeight.SemiBold, _preset.TxtSecondary),
                Padding = new Thickness(0),
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
            };
            colBtn.Click += (_, _) =>
            {
                _sortDir = _sortColumn == colIdx ? -_sortDir : 1;
                _sortColumn = colIdx;
                RebuildUi();
            };
            Grid.SetColumn(colBtn, i + 1);
            headGrid.Children.Add(colBtn);
        }

        var headBorder = new Border
        {
            Height = 37,
            Background = ThemeManager.Brush(_preset.CardBg),
            BorderBrush = ThemeManager.Brush(_preset.IsLight ? "#EDF0F5" : "#1C2538"),
            BorderThickness = new Thickness(0, 0, 0, 1),
            Child = headGrid,
        };
        Grid.SetRow(headBorder, 1);
        outer.Children.Add(headBorder);

        // 3. Scrollable File Rows
        _fileRowsHost = new StackPanel();
        var scroller = new ScrollViewer
        {
            Content = _fileRowsHost,
        };
        Grid.SetRow(scroller, 2);
        outer.Children.Add(scroller);

        // 4. Bottom Selection Summary Pill ("3 selected · 174.7 MB     Clear selection")
        _summaryBoldTxt = Txt("0 selected", 14, FontWeight.Bold, _preset.TxtPrimary);
        _summaryBoldTxt.VerticalAlignment = VerticalAlignment.Center;
        _summaryRestTxt = Txt("", 14, FontWeight.Normal, _preset.TxtSecondary);
        _summaryRestTxt.VerticalAlignment = VerticalAlignment.Center;

        var clearBtn = new Button
        {
            Content = Txt("Clear selection", 13.5, FontWeight.Medium, _preset.TxtPrimary),
            Padding = new Thickness(10, 5),
            CornerRadius = new CornerRadius(6),
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
        };
        clearBtn.Classes.Add("pqc-nav");
        clearBtn.Click += (_, _) =>
        {
            _selectedPaths.Clear();
            RenderFileRows();
        };

        var sumGrid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
        sumGrid.Children.Add(new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
            Children = { _summaryBoldTxt, _summaryRestTxt },
        });
        Grid.SetColumn(clearBtn, 1);
        sumGrid.Children.Add(clearBtn);

        var summaryPill = new Border
        {
            Margin = new Thickness(22, 16),
            Padding = new Thickness(16, 11),
            CornerRadius = new CornerRadius(8),
            Background = ThemeManager.Brush(_preset.IsLight ? "#F5F6FB" : "#151C2C"),
            Child = sumGrid,
        };
        Grid.SetRow(summaryPill, 3);
        outer.Children.Add(summaryPill);

        return outer;
    }

    private List<BrowserEntry> GetFilteredSortedEntries()
    {
        IEnumerable<BrowserEntry> q = _allEntries;
        if (!string.IsNullOrWhiteSpace(_searchQuery))
        {
            string s = _searchQuery.Trim();
            q = q.Where(e => e.Name.Contains(s, StringComparison.OrdinalIgnoreCase));
        }

        if (_sortColumn >= 0)
        {
            q = _sortColumn switch
            {
                0 => _sortDir > 0 ? q.OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase) : q.OrderByDescending(e => e.Name, StringComparer.OrdinalIgnoreCase),
                1 => _sortDir > 0 ? q.OrderBy(e => e.TypeLabel, StringComparer.OrdinalIgnoreCase) : q.OrderByDescending(e => e.TypeLabel, StringComparer.OrdinalIgnoreCase),
                2 => _sortDir > 0 ? q.OrderBy(e => e.SizeBytes) : q.OrderByDescending(e => e.SizeBytes),
                _ => _sortDir > 0 ? q.OrderBy(e => e.ModifiedLocal) : q.OrderByDescending(e => e.ModifiedLocal),
            };
        }
        return q.ToList();
    }

    private void RenderFileRows()
    {
        if (_fileRowsHost is null) return;
        _fileRowsHost.Children.Clear();

        var visible = GetFilteredSortedEntries();
        if (_selectAllVisibleChk is not null)
            _selectAllVisibleChk.IsChecked = visible.Count > 0 && visible.All(v => _selectedPaths.Contains(v.FullPath));

        if (visible.Count == 0)
        {
            _fileRowsHost.Children.Add(new Border
            {
                Margin = new Thickness(23, 18),
                Padding = new Thickness(16, 14),
                CornerRadius = new CornerRadius(8),
                Background = ThemeManager.Brush(_preset.CardBg),
                Child = Txt(
                    string.IsNullOrWhiteSpace(_searchQuery)
                        ? "This folder is empty."
                        : "No matches. Clear the search box to see all files.",
                    13.5, FontWeight.Normal, _preset.TxtSecondary),
            });
        }
        else
        {
            string rowLineHex = _preset.IsLight ? "#EDF0F5" : "#1C2538";
            foreach (var entry in visible)
            {
                bool isSel = _selectedPaths.Contains(entry.FullPath);
                var rowGrid = new Grid
                {
                    ColumnDefinitions = new ColumnDefinitions("32,2.2*,1*,0.85*,1.2*"),
                    Margin = new Thickness(23, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                };

                var chk = new CheckBox
                {
                    IsChecked = isSel,
                    VerticalAlignment = VerticalAlignment.Center,
                };
                chk.Click += (_, e) =>
                {
                    e.Handled = true;
                    ToggleEntrySelection(entry);
                };
                rowGrid.Children.Add(chk);

                var (svg, stroke, fill) = IconForEntry(entry);
                var nameCell = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    Spacing = 10,
                    VerticalAlignment = VerticalAlignment.Center,
                    Children =
                    {
                        MakeSvgIcon(svg, 21, stroke, fill, 1.85),
                        Txt(entry.Name, 14, FontWeight.Normal, _preset.TxtPrimary),
                    },
                };
                Grid.SetColumn(nameCell, 1);
                rowGrid.Children.Add(nameCell);

                var typeTxt = Txt(entry.TypeLabel, 13, FontWeight.Normal, _preset.TxtSecondary);
                typeTxt.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(typeTxt, 2);
                rowGrid.Children.Add(typeTxt);

                var sizeTxt = Txt(FormatHumanBytes(entry.SizeBytes, entry.IsDirectory), 13, FontWeight.Normal, _preset.TxtSecondary);
                sizeTxt.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(sizeTxt, 3);
                rowGrid.Children.Add(sizeTxt);

                var modTxt = Txt(entry.ModifiedLocal.ToString("MMM d, yyyy", CultureInfo.InvariantCulture), 13, FontWeight.Normal, _preset.TxtSecondary);
                modTxt.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(modTxt, 4);
                rowGrid.Children.Add(modTxt);

                var rowBorder = new Border
                {
                    Height = 49,
                    Background = isSel ? ThemeManager.Brush(_preset.SelFill) : Brushes.Transparent,
                    BorderBrush = ThemeManager.Brush(rowLineHex),
                    BorderThickness = new Thickness(0, 0, 0, 1),
                    Child = rowGrid,
                };
                if (!isSel) rowBorder.Classes.Add("qv-filerow");

                rowBorder.PointerPressed += (_, e) =>
                {
                    if (e.ClickCount >= 2)
                    {
                        OnEntryDoubleClicked(entry);
                        e.Handled = true;
                    }
                    else
                    {
                        ToggleEntrySelection(entry);
                    }
                };

                _fileRowsHost.Children.Add(rowBorder);
            }
        }

        UpdateSelectionSummary(visible);
    }

    private void ToggleEntrySelection(BrowserEntry entry)
    {
        if (!_selectedPaths.Remove(entry.FullPath))
            _selectedPaths.Add(entry.FullPath);

        // Auto-sync output/destination helper defaults when selecting a single archive
        if (_selectedPaths.Count == 1 && IsArchivePath(entry.FullPath) && !entry.IsArchiveInnerEntry)
        {
            _draftExtractDest = Path.GetFileNameWithoutExtension(entry.Name);
        }

        RenderFileRows();
    }

    private async void OnEntryDoubleClicked(BrowserEntry entry)
    {
        if (entry.IsArchiveInnerEntry) return;
        if (entry.IsDirectory && Directory.Exists(entry.FullPath))
        {
            NavigateToFolder(entry.FullPath);
            RebuildUi();
        }
        else if (IsArchivePath(entry.FullPath) && File.Exists(entry.FullPath))
        {
            await OpenArchiveInBrowseModeAsync(entry.FullPath);
        }
    }

    private void UpdateSelectionSummary(IReadOnlyList<BrowserEntry> visible)
    {
        if (_summaryBoldTxt is null || _summaryRestTxt is null) return;
        var visSet = new HashSet<string>(visible.Select(v => v.FullPath), StringComparer.OrdinalIgnoreCase);
        int totalSel = _selectedPaths.Count;
        int hiddenSel = _selectedPaths.Count(p => !visSet.Contains(p));

        long totalBytes = _allEntries
            .Where(e => _selectedPaths.Contains(e.FullPath))
            .Sum(e => e.SizeBytes);

        _summaryBoldTxt.Text = $"{totalSel} selected";
        string hiddenNote = hiddenSel > 0 ? $" ({hiddenSel} hidden by filter)" : "";
        _summaryRestTxt.Text = totalSel > 0
            ? $"{hiddenNote}  ·  {FormatHumanBytes(totalBytes, isDir: false, forceZeroLabel: true)}"
            : hiddenNote;
    }

    private (string Svg, string StrokeHex, string? FillHex) IconForEntry(BrowserEntry e)
    {
        if (e.IsDirectory)
            return (SvgFolder, _preset.IsLight ? "#CE931D" : "#FBBF24", "#FFDA78");
        return e.TypeLabel switch
        {
            "QZip"                   => (SvgLock, _preset.IsLight ? "#683AD7" : "#A78BFA", null),
            "7-Zip" or "ZIP" or "TAR" or "TAR.ZST" => (SvgDoc, _preset.IsLight ? "#5B46C6" : "#818CF8", null),
            "PDF"                    => (SvgDoc, "#DA554C", null),
            "Excel"                  => (SvgDoc, "#169565", null),
            "Image"                  => (SvgDoc, "#397BCA", null),
            _                        => (SvgDoc, _preset.IsLight ? "#75839A" : "#94A3B8", null),
        };
    }

    private static string FormatHumanBytes(long bytes, bool isDir, bool forceZeroLabel = false)
    {
        if (bytes <= 0)
            return forceZeroLabel ? "0.0 MB" : (isDir ? "—" : "0 B");
        double mb = bytes / (1024.0 * 1024.0);
        if (mb >= 1024.0)
            return $"{mb / 1024.0:F2} GB";
        if (mb >= 0.1)
            return mb >= 100 ? $"{mb:F0} MB" : $"{mb:F1} MB";
        double kb = bytes / 1024.0;
        return kb >= 1.0 ? $"{kb:F1} KB" : $"{bytes} B";
    }

    private sealed record CrumbSeg(string Label, string FullPath, bool IsSeparator, bool IsCurrentLeaf);

    private static IReadOnlyList<CrumbSeg> BuildBreadcrumbSegments(string fullDir)
    {
        var parts = new List<(string Label, string Path)>();
        var cur = new DirectoryInfo(fullDir);
        while (cur is not null)
        {
            string lbl = string.IsNullOrEmpty(cur.Name) ? cur.FullName.TrimEnd('\\', '/') : cur.Name.TrimEnd('\\', '/');
            parts.Add((lbl, cur.FullName));
            cur = cur.Parent;
        }
        parts.Reverse();

        // Show up to the trailing 3 segments cleanly (just like "Documents › Projects" in the reference design)
        int start = Math.Max(0, parts.Count - 2);
        var result = new List<CrumbSeg>();
        for (int i = start; i < parts.Count; i++)
        {
            if (i > start) result.Add(new CrumbSeg("›", "", true, false));
            result.Add(new CrumbSeg(parts[i].Label, parts[i].Path, false, i == parts.Count - 1));
        }
        return result;
    }

    // -------------------------------------------------------------------------
    // RIGHT 402 PX CONTEXTUAL TASK PANE (ROUTING ALL 8 COMMANDS + SETTINGS)
    // -------------------------------------------------------------------------
    private Control BuildRightContextualPane()
    {
        var formStack = new StackPanel { Spacing = 0, Margin = new Thickness(24, 22, 24, 12) };
        Button? pinnedPrimary = null;

        switch (_activeMode)
        {
            case "Add":
                pinnedPrimary = PopulateAddPane(formStack);
                break;
            case "Extract":
                pinnedPrimary = PopulateExtractPane(formStack);
                break;
            case "Test":
                pinnedPrimary = PopulateTestPane(formStack);
                break;
            case "Browse":
                pinnedPrimary = PopulateBrowsePane(formStack);
                break;
            case "Checksum":
                pinnedPrimary = PopulateChecksumPane(formStack);
                break;
            case "USB vault":
                pinnedPrimary = PopulateUsbVaultPane(formStack);
                break;
            case "Keys":
                pinnedPrimary = PopulateKeysPane(formStack);
                break;
            case "Tools":
                pinnedPrimary = PopulateToolsPane(formStack);
                break;
            case "Settings":
                pinnedPrimary = PopulateSettingsPane(formStack);
                break;
        }

        var paneGrid = new Grid
        {
            RowDefinitions = new RowDefinitions("*,Auto"),
        };

        paneGrid.Children.Add(new ScrollViewer
        {
            HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
            Content = formStack,
        });

        if (pinnedPrimary is not null)
        {
            var btnHost = new Border
            {
                Padding = new Thickness(24, 8, 24, 20),
                Child = pinnedPrimary,
            };
            Grid.SetRow(btnHost, 1);
            paneGrid.Children.Add(btnHost);
        }

        return new Border
        {
            Background = ThemeManager.Brush(_preset.ChromeBg, _settings.MasterBrightness),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(1, 0, 0, 0),
            Child = paneGrid,
        };
    }

    // ===================== 1. ADD ("Create archive") =========================
    private Button PopulateAddPane(StackPanel s)
    {
        s.Children.Add(PaneTitle("Create archive"));
        s.Children.Add(PaneSubtitle("Save selected items to a new archive."));

        if (string.IsNullOrWhiteSpace(_draftArchiveName))
        {
            string leaf = Path.GetFileName(_currentFolder.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            _draftArchiveName = (string.IsNullOrEmpty(leaf) ? "Archive" : leaf) + "." + _draftFormat;
        }

        s.Children.Add(FieldLabel("Archive name"));
        var nameBox = MakeTextInput(_draftArchiveName, "Projects.qz");
        nameBox.TextChanged += (_, _) => _draftArchiveName = nameBox.Text ?? "";
        var pickSaveBtn = MakeOutlineButton("…", compact: true);
        pickSaveBtn.Width = 36;
        pickSaveBtn.Height = 38;
        ToolTip.SetTip(pickSaveBtn, "Choose output archive path");
        pickSaveBtn.Click += async (_, _) =>
        {
            var f = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                DefaultExtension = _draftFormat,
                SuggestedFileName = Path.GetFileName(_draftArchiveName),
                Title = "Save Archive As",
            });
            if (f is not null)
            {
                _draftArchiveName = f.Path.LocalPath;
                nameBox.Text = _draftArchiveName;
            }
        };
        var nameGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 6 };
        nameGrid.Children.Add(nameBox);
        Grid.SetColumn(pickSaveBtn, 1);
        nameGrid.Children.Add(pickSaveBtn);
        s.Children.Add(nameGrid);

        // Side-by-side Format & Compression
        var fmtCombo = MakeOptionCombo(FormatOptions, _draftFormat);
        var lvlCombo = MakeOptionCombo(LevelOptions, _draftLevel);
        lvlCombo.SelectionChanged += (_, _) =>
        {
            if (lvlCombo.SelectedItem is ComboOption co) _draftLevel = co.Value;
        };

        bool suppressFmtConfirm = false;
        fmtCombo.SelectionChanged += async (_, _) =>
        {
            if (suppressFmtConfirm || fmtCombo.SelectedItem is not ComboOption nextFmt) return;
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
                    suppressFmtConfirm = true;
                    SelectComboValue(fmtCombo, FormatOptions, _draftFormat);
                    suppressFmtConfirm = false;
                    return;
                }
            }
            _draftFormat = nextFmt.Value;
            _draftArchiveName = SwapArchiveExtension(_draftArchiveName, _draftFormat);
            RebuildUi();
        };

        var fmtCol = new StackPanel { Children = { FieldLabel("Format"), fmtCombo } };
        var lvlCol = new StackPanel { Children = { FieldLabel("Compression"), lvlCombo } };
        var twoCol = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10 };
        twoCol.Children.Add(fmtCol);
        Grid.SetColumn(lvlCol, 1);
        twoCol.Children.Add(lvlCol);
        s.Children.Add(twoCol);

        // Progressive disclosure: ▸ Compression options
        var compBody = new StackPanel { Spacing = 2 };
        var methodCombo = MakeOptionCombo(MethodOptions, _draftMethod);
        methodCombo.SelectionChanged += (_, _) => { if (methodCombo.SelectedItem is ComboOption c) _draftMethod = c.Value; };
        var dictCombo = MakeOptionCombo(DictOptions, _draftDict);
        dictCombo.SelectionChanged += (_, _) => { if (dictCombo.SelectedItem is ComboOption c) _draftDict = c.Value; };
        var wordCombo = MakeOptionCombo(WordOptions, _draftWord);
        wordCombo.SelectionChanged += (_, _) => { if (wordCombo.SelectedItem is ComboOption c) _draftWord = c.Value; };
        var solidCombo = MakeOptionCombo(SolidOptions, _draftSolid);
        solidCombo.SelectionChanged += (_, _) => { if (solidCombo.SelectedItem is ComboOption c) _draftSolid = c.Value; };

        int maxT = Math.Max(1, Environment.ProcessorCount);
        var threadOpts = new List<ComboOption> { new("0", $"Auto ({maxT} threads)") };
        for (int t = 1; t <= maxT; t *= 2) threadOpts.Add(new ComboOption(t.ToString(), $"{t}"));
        var threadCombo = MakeOptionCombo(threadOpts, _draftThreads);
        threadCombo.SelectionChanged += (_, _) => { if (threadCombo.SelectedItem is ComboOption c) _draftThreads = c.Value; };

        var splitCombo = MakeOptionCombo(SplitOptions, _draftSplit);
        splitCombo.SelectionChanged += (_, _) => { if (splitCombo.SelectedItem is ComboOption c) _draftSplit = c.Value; };
        var updCombo = MakeOptionCombo(UpdateOptions, _draftUpdate);
        updCombo.SelectionChanged += (_, _) => { if (updCombo.SelectedItem is ComboOption c) _draftUpdate = c.Value; };

        compBody.Children.Add(FieldLabel("Method"));
        compBody.Children.Add(methodCombo);

        var dwGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10 };
        dwGrid.Children.Add(new StackPanel { Children = { FieldLabel("Dictionary"), dictCombo } });
        var wStack = new StackPanel { Children = { FieldLabel("Word size"), wordCombo } };
        Grid.SetColumn(wStack, 1);
        dwGrid.Children.Add(wStack);
        compBody.Children.Add(dwGrid);

        var stGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10 };
        stGrid.Children.Add(new StackPanel { Children = { FieldLabel("Solid block"), solidCombo } });
        var tStack = new StackPanel { Children = { FieldLabel("CPU threads"), threadCombo } };
        Grid.SetColumn(tStack, 1);
        stGrid.Children.Add(tStack);
        compBody.Children.Add(stGrid);

        compBody.Children.Add(FieldLabel("Split volumes"));
        compBody.Children.Add(splitCombo);
        compBody.Children.Add(FieldLabel("Update mode"));
        compBody.Children.Add(updCombo);

        var parChk = MakeCheckRow("Recovery parity (.par)", _draftParity, v => _draftParity = v);
        compBody.Children.Add(parChk);
        if (_draftFormat == "7z")
            compBody.Children.Add(MakeCheckRow("Create self-extracting archive (.exe)", _draftSfx, v => _draftSfx = v));
        compBody.Children.Add(MakeCheckRow("Delete source files after compression", _draftDeleteSource, v => _draftDeleteSource = v));

        s.Children.Add(MakeDisclosure("Compression options", _draftCompOptionsOpen, open => _draftCompOptionsOpen = open, compBody));

        // Encryption Section (shown in full PQC mode for .qz / .pqc7z; honest capability status for other formats)
        s.Children.Add(PaneDivider());

        bool isPqcFmt = _draftFormat is "qz" or "pqc7z";
        if (isPqcFmt)
        {
            s.Children.Add(SectionHeading(SvgLock, "Post-quantum encryption"));
            s.Children.Add(FieldLabel("Access method"));

            var accessCombo = MakeOptionCombo(AccessMethodOptions, _draftAccess);
            accessCombo.SelectionChanged += (_, _) =>
            {
                if (accessCombo.SelectedItem is ComboOption c && c.Value != _draftAccess)
                {
                    _draftAccess = c.Value;
                    RebuildUi();
                }
            };
            s.Children.Add(accessCombo);

            if (_draftAccess == "RecipientKey")
            {
                var savedKem = LoadSavedKeys().Where(k => k.Kind == "KEM").ToList();
                if (savedKem.Count == 0)
                {
                    s.Children.Add(NotePill("No recipient keys in keyring yet. Open Keys on the toolbar to generate a P384 + ML-KEM-1024 keypair."));
                }
                else
                {
                    var recOpts = savedKem.Select(k => new ComboOption(k.KeyId, $"{k.KeyId} · {k.Profile}")).ToList();
                    if (string.IsNullOrEmpty(_draftRecipientKeyId) || !recOpts.Any(o => o.Value == _draftRecipientKeyId))
                        _draftRecipientKeyId = recOpts[0].Value;
                    var recCombo = MakeOptionCombo(recOpts, _draftRecipientKeyId);
                    recCombo.SelectionChanged += (_, _) => { if (recCombo.SelectedItem is ComboOption c) _draftRecipientKeyId = c.Value; };
                    s.Children.Add(FieldLabel("Recipient"));
                    s.Children.Add(recCombo);
                }
            }
            else if (_draftAccess == "HardwareLock")
            {
                s.Children.Add(NotePill("Binds archive decryption to this device's FIPS 203 ML-KEM-1024 hardware key."));
            }
            else if (_draftAccess == "Passphrase+HW")
            {
                s.Children.Add(NotePill("Requires both your passphrase (next step) and this PC's ML-KEM-1024 hardware key."));
            }
            else
            {
                s.Children.Add(NotePill("Enter your passphrase at the next step."));
            }

            s.Children.Add(MakeCheckRow("Encrypt file names", _draftEncryptNames, v => _draftEncryptNames = v));

            var encBody = new StackPanel { Spacing = 2 };
            var cipherCombo = MakeOptionCombo(CipherOptions, _draftCipher);
            cipherCombo.SelectionChanged += (_, _) => { if (cipherCombo.SelectedItem is ComboOption c) _draftCipher = c.Value; };
            var kdfCombo = MakeOptionCombo(KdfOptions, _draftKdf);
            kdfCombo.SelectionChanged += (_, _) => { if (kdfCombo.SelectedItem is ComboOption c) _draftKdf = c.Value; };

            var sigList = new List<ComboOption> { new("", "Unsigned") };
            sigList.AddRange(LoadSavedKeys().Where(k => k.Kind == "SIG" && k.HasPriv)
                .Select(k => new ComboOption(k.KeyId, $"{k.KeyId} · {k.Profile}")));
            var sigCombo = MakeOptionCombo(sigList, _draftSignatureKeyId);
            sigCombo.SelectionChanged += (_, _) => { if (sigCombo.SelectedItem is ComboOption c) _draftSignatureKeyId = c.Value; };

            encBody.Children.Add(FieldLabel("Cipher"));
            encBody.Children.Add(cipherCombo);
            encBody.Children.Add(FieldLabel("Password KDF"));
            encBody.Children.Add(kdfCombo);
            encBody.Children.Add(FieldLabel("Signature"));
            encBody.Children.Add(sigCombo);

            s.Children.Add(MakeDisclosure("Encryption options", _draftEncOptionsOpen, open => _draftEncOptionsOpen = open, encBody));
            s.Children.Add(PaneDivider());
        }
        else if (_draftFormat == "7z")
        {
            s.Children.Add(NotePill("Classic .7z uses legacy AES-256-CBC (not Post-Quantum). Switch Format to QZip (.qz) for FIPS 203 ML-KEM-1024 protection."));
        }
        else
        {
            s.Children.Add(NotePill($".{_draftFormat} stores compressed files without Post-Quantum encryption. Switch Format to QZip (.qz) to encrypt."));
        }

        s.Children.Add(MakeCheckRow("Test archive after creation", _draftTestAfterCreate, v => _draftTestAfterCreate = v));

        var cta = MakePrimaryButton("Create archive");
        cta.Click += async (_, _) => await ExecuteCreateArchiveAsync();
        return cta;
    }

    private async Task ExecuteCreateArchiveAsync()
    {
        if (_browsingArchivePath is not null)
        {
            SetFooterStatus("Return to a folder before creating a new archive.");
            return;
        }

        var visibleSet = new HashSet<string>(GetFilteredSortedEntries().Select(e => e.FullPath), StringComparer.OrdinalIgnoreCase);
        var activeInputs = _selectedPaths.Where(p => visibleSet.Contains(p)).ToList();
        if (activeInputs.Count == 0)
        {
            await StepDialogs.ConfirmAsync(this, _preset, _settings, "Select items first",
                "Check one or more files or folders in the file list on the left before creating an archive.", "OK");
            return;
        }

        string rawOut = _draftArchiveName.Trim();
        if (string.IsNullOrEmpty(rawOut))
        {
            SetFooterStatus("Enter an archive name.");
            return;
        }
        string outPath = Path.IsPathRooted(rawOut) ? rawOut : Path.Combine(_currentFolder, rawOut);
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
                    passphrase = await StepDialogs.PromptPassphraseAsync(
                        this, _preset, _settings,
                        "Set archive passphrase",
                        $"Protect {Path.GetFileName(outPath)} with Argon2id + {_draftCipher} Post-Quantum encryption.",
                        requireConfirm: true,
                        primaryLabel: "Create archive");
                    if (passphrase is null) return;
                }
                else if (_draftAccess == "RecipientKey")
                {
                    if (string.IsNullOrEmpty(_draftRecipientKeyId))
                        throw new InvalidOperationException("Generate or select a Recipient key first.");
                    recPub = LoadKeyJson(_draftRecipientKeyId, ".pub.json");
                }

                if (_draftAccess is "HardwareLock" or "Passphrase+HW")
                    hwPub = CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity()["certificate"]!["kem_public"]!.AsObject();

                if (!string.IsNullOrEmpty(_draftSignatureKeyId))
                    sigPriv = LoadKeyJson(_draftSignatureKeyId, ".priv.json");
            }
            else if (_draftFormat == "7z")
            {
                // Optional passphrase for classic .7z only if user wants one? Keep classic .7z passphrase optional via confirm or unencrypted
            }

            int lvl = int.Parse(_draftLevel);
            int dictMb = int.Parse(_draftDict);
            int wordSz = int.Parse(_draftWord);
            int threads = int.Parse(_draftThreads);
            int splitMb = int.Parse(_draftSplit);
            int memKiB = int.Parse(_draftKdf);
            var upd = Enum.Parse<ArchiveUpdateMode>(_draftUpdate);

            SetFooterStatus($"Creating {Path.GetFileName(outPath)}...");
            var res = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                activeInputs,
                outPath,
                _draftMethod,
                lvl,
                new ArchiveSecurityOptions
                {
                    AeadProfile = _draftCipher,
                    Passphrase = passphrase,
                    Argon2MemoryKiB = memKiB,
                    RecipientKemPub = recPub,
                    SignerPriv = sigPriv,
                    HardwareKemPub = hwPub,
                },
                new Classic7ZipOptions
                {
                    ArchiveFormat = _draftFormat,
                    UpdateMode = upd,
                    DictionarySizeMb = dictMb,
                    WordSize = wordSz,
                    SolidBlockMode = _draftSolid,
                    CpuThreads = threads,
                    EncryptFileNames = _draftEncryptNames,
                    VerifyAfterCreation = _draftTestAfterCreate,
                    CreateSfx = _draftFormat == "7z" && _draftSfx,
                    DeleteSourceAfterArchiving = _draftDeleteSource,
                },
                splitMb > 0 ? (long)splitMb * 1024 * 1024 : 0,
                _draftParity);

            LoadDirectoryEntries(_currentFolder, clearSelection: false);
            RenderFileRows();
            SetFooterStatus($"Created {Path.GetFileName(res.Parts[0])} · {res.FileCount} item(s) · {FormatHumanBytes(res.TotalEncryptedBytes, false)}");
        }
        catch (Exception ex)
        {
            SetFooterStatus($"Archive error: {ex.Message}");
            await StepDialogs.ConfirmAsync(this, _preset, _settings, "Archive creation failed", ex.Message, "Close");
        }
    }

    // ===================== 2. EXTRACT ========================================
    private Button PopulateExtractPane(StackPanel s)
    {
        s.Children.Add(PaneTitle("Extract"));
        s.Children.Add(PaneSubtitle("Choose an archive in the file list."));

        string? selArc = GetSingleSelectedArchivePath();
        s.Children.Add(FieldLabel("Selected archive"));
        var arcBox = MakeTextInput(selArc is not null ? Path.GetFileName(selArc) : "", "Select a .qz, .7z, .zip, or .tar.zst archive");
        arcBox.IsReadOnly = true;
        var pickArcBtn = MakeOutlineButton("…", compact: true);
        pickArcBtn.Width = 36; pickArcBtn.Height = 38;
        pickArcBtn.Click += async (_, _) =>
        {
            var r = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { AllowMultiple = false, Title = "Select Archive" });
            if (r.Count > 0)
            {
                string p = r[0].Path.LocalPath;
                NavigateToFolder(Path.GetDirectoryName(p) ?? _currentFolder);
                _selectedPaths.Clear();
                _selectedPaths.Add(p);
                _draftExtractDest = Path.GetFileNameWithoutExtension(p);
                RebuildUi();
            }
        };
        var arcGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 6 };
        arcGrid.Children.Add(arcBox);
        Grid.SetColumn(pickArcBtn, 1);
        arcGrid.Children.Add(pickArcBtn);
        s.Children.Add(arcGrid);

        if (string.IsNullOrWhiteSpace(_draftExtractDest) && selArc is not null)
            _draftExtractDest = Path.GetFileNameWithoutExtension(selArc);

        s.Children.Add(FieldLabel("Destination"));
        var destBox = MakeTextInput(_draftExtractDest, "Destination folder");
        destBox.TextChanged += (_, _) => _draftExtractDest = destBox.Text ?? "";
        var pickDestBtn = MakeOutlineButton("…", compact: true);
        pickDestBtn.Width = 36; pickDestBtn.Height = 38;
        pickDestBtn.Click += async (_, _) =>
        {
            var d = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { AllowMultiple = false, Title = "Extract Destination" });
            if (d.Count > 0)
            {
                _draftExtractDest = d[0].Path.LocalPath;
                destBox.Text = _draftExtractDest;
            }
        };
        var destGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 6 };
        destGrid.Children.Add(destBox);
        Grid.SetColumn(pickDestBtn, 1);
        destGrid.Children.Add(pickDestBtn);
        s.Children.Add(destGrid);

        s.Children.Add(FieldLabel("Paths"));
        var pathCombo = MakeOptionCombo(ExtractPathOptions, _draftExtractPaths);
        pathCombo.SelectionChanged += (_, _) => { if (pathCombo.SelectedItem is ComboOption c) _draftExtractPaths = c.Value; };
        s.Children.Add(pathCombo);

        s.Children.Add(FieldLabel("Existing files"));
        var colCombo = MakeOptionCombo(ExtractCollisionOptions, _draftExtractCollision);
        colCombo.SelectionChanged += (_, _) => { if (colCombo.SelectedItem is ComboOption c) _draftExtractCollision = c.Value; };
        s.Children.Add(colCombo);

        var cta = MakePrimaryButton("Extract");
        cta.IsEnabled = selArc is not null;
        if (selArc is null)
            s.Children.Add(NotePill("Select one .qz, .pqc7z, .7z, .zip, or .tar archive in the left list to enable Extract."));

        cta.Click += async (_, _) =>
        {
            if (selArc is null) return;
            try
            {
                string rawDest = string.IsNullOrWhiteSpace(_draftExtractDest)
                    ? Path.GetFileNameWithoutExtension(selArc)
                    : _draftExtractDest.Trim();
                string dest = Path.IsPathRooted(rawDest) ? rawDest : Path.Combine(_currentFolder, rawDest);

                string? pw = await PromptPassphraseIfNeededAsync(selArc, "Unlock archive to extract");
                if (pw == "__CANCELLED__") return;

                var overwriteMode = _draftExtractCollision == "Ask"
                    ? ExtractOverwriteMode.OverwriteExisting
                    : Enum.Parse<ExtractOverwriteMode>(_draftExtractCollision);

                if (_draftExtractCollision == "Ask" && Directory.Exists(dest))
                {
                    var existing = Directory.GetFiles(dest, "*", SearchOption.AllDirectories);
                    if (existing.Length > 0)
                    {
                        string sample = string.Join(", ", existing.Take(4).Select(Path.GetFileName));
                        bool ok = await StepDialogs.ConfirmAsync(
                            this, _preset, _settings,
                            "Destination contains files",
                            $"Folder '{Path.GetFileName(dest)}' already has {existing.Length} file(s) ({sample}). Overwrite colliding files?",
                            "Overwrite & extract");
                        if (!ok) return;
                    }
                }

                var pathMode = Enum.Parse<ExtractPathMode>(_draftExtractPaths);
                JsonObject? hwPriv = null;
                try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { }
                var res = CodecsAndVolumes.ExtractArchiveWith7ZipOptions(
                    selArc, dest, pw, FindMatchingRecipientPrivateKey(), hwPriv, pathMode, overwriteMode);

                LoadDirectoryEntries(_currentFolder, clearSelection: false);
                RenderFileRows();
                SetFooterStatus($"Extracted {res.ExtractedFiles.Count} file(s) to {Path.GetFileName(dest)}");
            }
            catch (Exception ex)
            {
                SetFooterStatus($"Extract failed: {ex.Message}");
                await StepDialogs.ConfirmAsync(this, _preset, _settings, "Extraction error", ex.Message, "Close");
            }
        };
        return cta;
    }

    // ===================== 3. TEST ===========================================
    private Button PopulateTestPane(StackPanel s)
    {
        s.Children.Add(PaneTitle("Test"));
        s.Children.Add(PaneSubtitle("Check the selected archive for errors."));

        string? selArc = GetSingleSelectedArchivePath() ?? _browsingArchivePath;
        if (selArc is null)
        {
            s.Children.Add(NotePill("Select one archive (.qz, .pqc7z, .7z, .zip, .tar.zst, or .tar) in the file list to verify its integrity."));
        }
        else
        {
            s.Children.Add(FieldLabel("Target archive"));
            var box = MakeTextInput(Path.GetFileName(selArc), "");
            box.IsReadOnly = true;
            s.Children.Add(box);
        }

        if (!string.IsNullOrWhiteSpace(_lastTestOutput))
        {
            s.Children.Add(ResultCard(_lastTestOutput));
            var copyBtn = MakeOutlineButton("Copy result");
            copyBtn.Margin = new Thickness(0, 8, 0, 0);
            copyBtn.Click += async (_, _) =>
            {
                if (Clipboard is not null) await Clipboard.SetTextAsync(_lastTestOutput);
                SetFooterStatus("Copied integrity test report to clipboard.");
            };
            s.Children.Add(copyBtn);
        }

        var cta = MakePrimaryButton("Test");
        cta.IsEnabled = selArc is not null;
        cta.Click += async (_, _) =>
        {
            if (selArc is null) return;
            try
            {
                string? pw = await PromptPassphraseIfNeededAsync(selArc, "Unlock archive for integrity verification");
                if (pw == "__CANCELLED__") return;
                var (_, _, summary) = CodecsAndVolumes.TestArchiveIntegrity(selArc, pw, FindMatchingRecipientPrivateKey());
                _lastTestOutput = summary;
                SetFooterStatus(summary);
                RebuildUi();
            }
            catch (Exception ex)
            {
                _lastTestOutput = $"Integrity verification FAILED: {ex.Message}";
                SetFooterStatus(_lastTestOutput);
                RebuildUi();
            }
        };
        return cta;
    }

    // ===================== 4. BROWSE =========================================
    private Button PopulateBrowsePane(StackPanel s)
    {
        s.Children.Add(PaneTitle("Browse"));
        s.Children.Add(PaneSubtitle("Inspect and manage entries inside an archive."));

        string? selArc = _browsingArchivePath ?? GetSingleSelectedArchivePath();
        if (selArc is null)
        {
            s.Children.Add(NotePill("Select an archive in the file list (or double-click any archive) to view its contents."));
        }
        else
        {
            s.Children.Add(FieldLabel("Archive"));
            var box = MakeTextInput(Path.GetFileName(selArc), "");
            box.IsReadOnly = true;
            s.Children.Add(box);
        }

        if (_browsingArchivePath is not null)
        {
            s.Children.Add(NotePill($"Viewing {_allEntries.Count} entry/entries inside {Path.GetFileName(_browsingArchivePath)}."));

            var renBtn = MakeOutlineButton("Rename selected entry");
            renBtn.Margin = new Thickness(0, 8, 0, 0);
            renBtn.IsEnabled = _selectedPaths.Count == 1;
            renBtn.Click += async (_, _) =>
            {
                string oldRel = _selectedPaths.First();
                string? newRel = await StepDialogs.PromptTextAsync(this, _preset, _settings, "Rename archive entry", "New entry path", oldRel, "Rename");
                if (string.IsNullOrWhiteSpace(newRel) || newRel == oldRel) return;
                try
                {
                    CodecsAndVolumes.RenameEntriesInArchive(
                        _browsingArchivePath,
                        [(oldRel, newRel)],
                        new ArchiveSecurityOptions { Passphrase = _browsingArchivePassphraseInMem },
                        FindMatchingRecipientPrivateKey());
                    TryLoadArchiveIntoBrowser(_browsingArchivePath, _browsingArchivePassphraseInMem);
                    SetFooterStatus($"Renamed {oldRel} -> {newRel}");
                    RebuildUi();
                }
                catch (Exception ex) { SetFooterStatus($"Rename error: {ex.Message}"); }
            };
            s.Children.Add(renBtn);

            var delBtn = MakeOutlineButton("Delete selected entries", danger: true);
            delBtn.Margin = new Thickness(0, 8, 0, 0);
            delBtn.IsEnabled = _selectedPaths.Count > 0;
            delBtn.Click += async (_, _) =>
            {
                var targets = _selectedPaths.ToList();
                bool ok = await StepDialogs.ConfirmAsync(
                    this, _preset, _settings,
                    "Delete archive entries?",
                    $"Remove {targets.Count} selected item(s) permanently from {Path.GetFileName(_browsingArchivePath)}?",
                    "Delete entries",
                    destructive: true);
                if (!ok) return;
                try
                {
                    int removed = CodecsAndVolumes.DeleteEntriesFromArchive(
                        _browsingArchivePath,
                        targets,
                        new ArchiveSecurityOptions { Passphrase = _browsingArchivePassphraseInMem },
                        FindMatchingRecipientPrivateKey());
                    TryLoadArchiveIntoBrowser(_browsingArchivePath, _browsingArchivePassphraseInMem);
                    SetFooterStatus($"Removed {removed} entry/entries from {Path.GetFileName(_browsingArchivePath)}.");
                    RebuildUi();
                }
                catch (Exception ex) { SetFooterStatus($"Delete error: {ex.Message}"); }
            };
            s.Children.Add(delBtn);
        }

        var cta = MakePrimaryButton(_browsingArchivePath is not null ? "Return to folder" : "View contents");
        cta.IsEnabled = selArc is not null;
        cta.Click += async (_, _) =>
        {
            if (_browsingArchivePath is not null)
            {
                NavigateToFolder(_currentFolder, pushHistory: false);
                RebuildUi();
            }
            else if (selArc is not null)
            {
                await OpenArchiveInBrowseModeAsync(selArc);
            }
        };
        return cta;
    }

    private async Task OpenArchiveInBrowseModeAsync(string archivePath)
    {
        try
        {
            string? pw = await PromptPassphraseIfNeededAsync(archivePath, $"Unlock {Path.GetFileName(archivePath)} to browse contents");
            if (pw == "__CANCELLED__") return;
            _activeMode = "Browse";
            TryLoadArchiveIntoBrowser(archivePath, pw);
            RebuildUi();
        }
        catch (Exception ex)
        {
            SetFooterStatus($"Browse error: {ex.Message}");
            await StepDialogs.ConfirmAsync(this, _preset, _settings, "Cannot open archive", ex.Message, "Close");
        }
    }

    private void TryLoadArchiveIntoBrowser(string archivePath, string? passphrase)
    {
        var items = CodecsAndVolumes.ListArchiveEntriesUniversal(archivePath, passphrase, FindMatchingRecipientPrivateKey());
        _browsingArchivePath = archivePath;
        _browsingArchivePassphraseInMem = passphrase;
        _selectedPaths.Clear();
        _allEntries = items.Select(it =>
        {
            DateTime dt = DateTime.TryParse(it.ModifiedUtc, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed)
                ? parsed.ToLocalTime()
                : DateTime.Now;
            return new BrowserEntry(
                it.RelPath,
                it.RelPath,
                ClassifyFileType(it.RelPath),
                it.SizeBytes,
                false,
                dt,
                IsArchiveInnerEntry: true);
        }).ToList();
        SetFooterStatus($"Viewing {items.Count} item(s) inside {Path.GetFileName(archivePath)}");
    }

    // ===================== 5. CHECKSUM =======================================
    private Button PopulateChecksumPane(StackPanel s)
    {
        s.Children.Add(PaneTitle("Checksum"));
        s.Children.Add(PaneSubtitle("Select files to calculate their checksums."));

        s.Children.Add(FieldLabel("Algorithm"));
        var algoCombo = MakeOptionCombo(HashAlgoOptions, _draftHashAlgo);
        algoCombo.SelectionChanged += (_, _) => { if (algoCombo.SelectedItem is ComboOption c) _draftHashAlgo = c.Value; };
        s.Children.Add(algoCombo);

        int fileCount = _selectedPaths.Count(File.Exists);
        if (fileCount == 0)
            s.Children.Add(NotePill("Check one or more files in the file list on the left to compute cryptographic digests."));

        if (!string.IsNullOrWhiteSpace(_lastChecksumOutput))
        {
            s.Children.Add(ResultCard(_lastChecksumOutput, mono: true));
            var copyBtn = MakeOutlineButton("Copy checksums");
            copyBtn.Margin = new Thickness(0, 8, 0, 0);
            copyBtn.Click += async (_, _) =>
            {
                if (Clipboard is not null) await Clipboard.SetTextAsync(_lastChecksumOutput);
                SetFooterStatus("Copied checksums to clipboard.");
            };
            s.Children.Add(copyBtn);
        }

        var cta = MakePrimaryButton("Checksum");
        cta.IsEnabled = fileCount > 0;
        cta.Click += (_, _) =>
        {
            RunChecksumForSelection();
            RebuildUi();
        };
        return cta;
    }

    private void RunChecksumForSelection()
    {
        var files = _selectedPaths.Where(File.Exists).ToList();
        if (files.Count == 0) return;
        var sb = new StringBuilder();
        foreach (string f in files)
        {
            var rep = CodecsAndVolumes.ComputeFileChecksums(f);
            sb.AppendLine($"{Path.GetFileName(f)} ({rep.SizeBytes:N0} B)");
            if (_draftHashAlgo is "ALL" or "BLAKE3") sb.AppendLine($"  BLAKE3 : {rep.Blake3Hex}");
            if (_draftHashAlgo is "ALL" or "SHA384") sb.AppendLine($"  SHA384 : {rep.Sha384Hex[..48]}…");
            if (_draftHashAlgo == "SHA512")          sb.AppendLine($"  SHA512 : {rep.Sha512Hex[..48]}…");
            if (_draftHashAlgo == "SHA256")          sb.AppendLine($"  SHA256 : {rep.Sha256Hex}");
            if (_draftHashAlgo == "CRC32")           sb.AppendLine($"  CRC32  : {rep.Crc32Hex}");
        }
        _lastChecksumOutput = sb.ToString().TrimEnd();
        SetFooterStatus($"Calculated {_draftHashAlgo} checksum(s) for {files.Count} file(s).");
    }

    // ===================== 6. USB VAULT ======================================
    private Button PopulateUsbVaultPane(StackPanel s)
    {
        s.Children.Add(PaneTitle("USB vault"));
        s.Children.Add(PaneSubtitle("Choose drives for a portable vault."));

        var headRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"), ColumnSpacing = 6, Margin = new Thickness(0, 14, 0, 6) };
        headRow.Children.Add(SectionHeading(SvgUsb, "Available drives", noMargin: true));
        var refreshBtn = MakeOutlineButton("Refresh", compact: true);
        refreshBtn.Click += (_, _) =>
        {
            RefreshDetectedUsbDrives();
            SetFooterStatus($"Detected {_detectedUsbDrives.Count} removable USB drive(s).");
            RebuildUi();
        };
        Grid.SetColumn(refreshBtn, 1);
        headRow.Children.Add(refreshBtn);

        var addMountBtn = MakeOutlineButton("+ Mount", compact: true);
        ToolTip.SetTip(addMountBtn, "Select a mounted USB folder or partition path");
        addMountBtn.Click += async (_, _) =>
        {
            var r = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { AllowMultiple = false, Title = "Select USB Drive or Mount Folder" });
            if (r.Count > 0)
            {
                string p = r[0].Path.LocalPath;
                if (!_extraUsbFolders.Contains(p, StringComparer.OrdinalIgnoreCase))
                    _extraUsbFolders.Add(p);
                _selectedUsbRoots.Add(p);
                RebuildUi();
            }
        };
        Grid.SetColumn(addMountBtn, 2);
        headRow.Children.Add(addMountBtn);
        s.Children.Add(headRow);

        var allCandidates = new List<(string Root, string Label, bool HasVault)>();
        foreach (var d in _detectedUsbDrives)
        {
            string gb = $"{d.TotalBytes / (1024.0 * 1024 * 1024):F1} GB";
            string vTag = d.HasPqcVault ? " · Encrypted vault" : "";
            string cleanVol = string.IsNullOrWhiteSpace(d.VolumeLabel) ? "USB Drive" : d.VolumeLabel;
            allCandidates.Add((d.RootPath, $"{d.RootPath.TrimEnd('\\')}  {cleanVol} · {gb}{vTag}", d.HasPqcVault));
        }
        foreach (string extra in _extraUsbFolders)
        {
            if (allCandidates.Any(c => string.Equals(c.Root, extra, StringComparison.OrdinalIgnoreCase))) continue;
            bool hasV = File.Exists(Path.Combine(extra, UsbVaultEngine.VaultDirName, "vault_header.json"));
            string shortName = Path.GetFileName(extra.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (string.IsNullOrEmpty(shortName)) shortName = extra;
            allCandidates.Add((extra, $"{shortName} · Removable USB target{(hasV ? " · Encrypted vault" : "")}", hasV));
        }

        if (allCandidates.Count == 0)
        {
            s.Children.Add(Txt("No removable USB drives currently mounted. Plug in 1–32 USB drives and click Refresh.", 13, FontWeight.Normal, _preset.TxtSecondary, wrap: true));
        }
        else
        {
            foreach (var cand in allCandidates)
            {
                bool isChecked = _selectedUsbRoots.Contains(cand.Root);
                s.Children.Add(MakeCheckRow(cand.Label, isChecked, on =>
                {
                    if (on) _selectedUsbRoots.Add(cand.Root);
                    else _selectedUsbRoots.Remove(cand.Root);
                    RebuildUi();
                }));
            }
        }

        // Remove any disconnected selections
        var activeSelected = allCandidates.Where(c => _selectedUsbRoots.Contains(c.Root)).ToList();
        int n = activeSelected.Count;
        string raidMsg = n switch
        {
            0 => "No drives selected.",
            1 => "Single-drive vault (1 of 1 device required).",
            _ => $"{n} of {n} drives required (Quantum RAID-0). Losing any drive prevents access.",
        };
        s.Children.Add(NotePill(raidMsg));

        s.Children.Add(FieldLabel("Vault label"));
        var lblBox = MakeTextInput(_draftUsbLabel, "QUBIT-VAULT-USB");
        lblBox.TextChanged += (_, _) => _draftUsbLabel = lblBox.Text ?? "QUBIT-VAULT-USB";
        s.Children.Add(lblBox);

        s.Children.Add(MakeCheckRow("Include standalone app", _draftUsbIncludeApp, v => _draftUsbIncludeApp = v));

        // ▸ Access controls
        var accessBody = new StackPanel { Spacing = 2 };
        accessBody.Children.Add(MakeCheckRow("Hardware lock (this device's ML-KEM-1024 key)", _draftUsbHwLock, v => _draftUsbHwLock = v));
        accessBody.Children.Add(MakeCheckRow("Authenticator app (6-digit TOTP 2FA)", _draftUsbTotp, v => _draftUsbTotp = v));
        accessBody.Children.Add(MakeCheckRow("Single sign-on (SSO identity)", _draftUsbSso, v => { _draftUsbSso = v; RebuildUi(); }));
        if (_draftUsbSso)
        {
            accessBody.Children.Add(FieldLabel("Required SSO identity"));
            var ssoBox = MakeTextInput(_draftUsbSsoSubject, "operator@domain.local");
            ssoBox.TextChanged += (_, _) => _draftUsbSsoSubject = ssoBox.Text ?? "";
            accessBody.Children.Add(ssoBox);
        }
        accessBody.Children.Add(MakeCheckRow("Arm self-destruct policy on failed attempts", _draftUsbSelfDestruct, v => { _draftUsbSelfDestruct = v; RebuildUi(); }));
        if (_draftUsbSelfDestruct)
        {
            var sdGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10 };
            var tBox = MakeTextInput(_draftUsbSdTimer, "120");
            tBox.TextChanged += (_, _) => _draftUsbSdTimer = tBox.Text ?? "120";
            var mBox = MakeTextInput(_draftUsbSdMaxTries, "5");
            mBox.TextChanged += (_, _) => _draftUsbSdMaxTries = mBox.Text ?? "5";
            sdGrid.Children.Add(new StackPanel { Children = { FieldLabel("Countdown (sec)"), tBox } });
            var mCol = new StackPanel { Children = { FieldLabel("Max failed tries"), mBox } };
            Grid.SetColumn(mCol, 1);
            sdGrid.Children.Add(mCol);
            accessBody.Children.Add(sdGrid);
        }
        s.Children.Add(MakeDisclosure("Access controls", _draftUsbAccessOpen, o => _draftUsbAccessOpen = o, accessBody));

        // ▸ Capacity
        var capBody = new StackPanel { Spacing = 2 };
        var qBox = MakeTextInput(_draftUsbQuota, "98");
        qBox.TextChanged += (_, _) => _draftUsbQuota = qBox.Text ?? "98";
        var cBox = MakeTextInput(_draftUsbChaff, "0");
        cBox.TextChanged += (_, _) => _draftUsbChaff = cBox.Text ?? "0";
        var capGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10 };
        capGrid.Children.Add(new StackPanel { Children = { FieldLabel("Quota (%)"), qBox } });
        var chaffCol = new StackPanel { Children = { FieldLabel("Chaff (MB)"), cBox } };
        Grid.SetColumn(chaffCol, 1);
        capGrid.Children.Add(chaffCol);
        capBody.Children.Add(capGrid);

        capBody.Children.Add(MakeCheckRow("Encrypt & 3-pass shred existing USB files into vault", _draftUsbShredExisting, v =>
        {
            _draftUsbShredExisting = v;
            if (v) _draftUsbWipeExisting = false;
            RebuildUi();
        }));
        capBody.Children.Add(MakeCheckRow("Wipe existing unencrypted USB files (destructive)", _draftUsbWipeExisting, v =>
        {
            _draftUsbWipeExisting = v;
            if (v) _draftUsbShredExisting = false;
            RebuildUi();
        }));
        s.Children.Add(MakeDisclosure("Capacity", _draftUsbCapOpen, o => _draftUsbCapOpen = o, capBody));

        var warnTxt = Txt("Existing files may be migrated or removed during setup. Back up each drive first.", 12.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true);
        warnTxt.Margin = new Thickness(0, 10, 0, 10);
        s.Children.Add(warnTxt);

        var openLoginBtn = MakeOutlineButton("Open vault login");
        openLoginBtn.Click += async (_, _) =>
        {
            string? vaultRoot = activeSelected.FirstOrDefault(x => x.HasVault).Root
                ?? allCandidates.FirstOrDefault(x => x.HasVault).Root
                ?? activeSelected.FirstOrDefault().Root;
            if (string.IsNullOrEmpty(vaultRoot))
            {
                var picked = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { AllowMultiple = false, Title = "Select Encrypted USB Vault Drive" });
                if (picked.Count > 0) vaultRoot = picked[0].Path.LocalPath;
            }
            if (!string.IsNullOrEmpty(vaultRoot) && File.Exists(Path.Combine(vaultRoot, UsbVaultEngine.VaultDirName, "vault_header.json")))
            {
                var gate = new VaultLoginWindow(vaultRoot, _settings);
                gate.Show();
            }
            else
            {
                await StepDialogs.ConfirmAsync(this, _preset, _settings, "No initialized vault found",
                    "Select an already-encrypted Qubit Vault USB drive (containing .pqc_usb_vault) to open its login screen.", "Close");
            }
        };
        s.Children.Add(openLoginBtn);

        var cta = MakePrimaryButton("Review drive selection");
        cta.IsEnabled = activeSelected.Count is >= 1 and <= 32;
        cta.Click += async (_, _) =>
        {
            if (activeSelected.Count == 0) return;
            int quota = int.TryParse(_draftUsbQuota, out int qp) ? Math.Clamp(qp, 10, 99) : 98;
            int chaff = int.TryParse(_draftUsbChaff, out int cm) ? Math.Max(0, cm) : 0;
            int sdSec = int.TryParse(_draftUsbSdTimer, out int st) ? Math.Max(15, st) : 120;
            int sdMax = int.TryParse(_draftUsbSdMaxTries, out int sm) ? Math.Max(2, sm) : 5;

            var previewCfg = new VaultSetupConfig
            {
                VaultLabel = string.IsNullOrWhiteSpace(_draftUsbLabel) ? "QUBIT-VAULT-USB" : _draftUsbLabel.Trim(),
                BundlePortableAppOnUsb = _draftUsbIncludeApp,
                LockToThisHardwareId = _draftUsbHwLock,
                EnableTotp2Fa = _draftUsbTotp,
                EnableSsoOidc = _draftUsbSso,
                SsoAllowedSubject = _draftUsbSsoSubject.Trim(),
                PartitionQuotaPct = quota,
                ChaffPreallocMb = chaff,
                SealExistingUsbFilesIntoVault = _draftUsbShredExisting,
                WipeExistingUnencryptedUsbFiles = _draftUsbWipeExisting,
                SelfDestruct = new SelfDestructPolicy
                {
                    Enabled = _draftUsbSelfDestruct,
                    CountdownAfterFirstFailSec = sdSec,
                    MaxFailedAttempts = sdMax,
                },
            };

            var approval = await StepDialogs.ConfirmUsbVaultSetupAsync(
                this,
                _preset,
                _settings,
                activeSelected.Select(a => (a.Root, a.Label)).ToList(),
                previewCfg);
            if (approval is null) return;

            try
            {
                var finalCfg = previewCfg with
                {
                    Passphrase = approval.Passphrase,
                    DuressPassphrase = approval.DuressPassphrase,
                    SelfDestruct = previewCfg.SelfDestruct with
                    {
                        DuressPasswordEnabled = !string.IsNullOrEmpty(approval.DuressPassphrase),
                    },
                };
                var info = UsbVaultEngine.InitializeUsbPqcVault(activeSelected.Select(a => a.Root).ToList(), finalCfg);
                RefreshDetectedUsbDrives();
                string totpNote = info["totp_secret_base32"]?.GetValue<string>() is { Length: > 0 } sec
                    ? $"\n\nSave your 2FA Authenticator Secret now:\n{sec}"
                    : "";
                SetFooterStatus($"Initialized {activeSelected.Count}-drive USB vault '{finalCfg.VaultLabel}'.");
                RebuildUi();
                await StepDialogs.ConfirmAsync(this, _preset, _settings, "USB vault ready",
                    $"Initialized {activeSelected.Count}-of-{activeSelected.Count} Post-Quantum USB vault '{finalCfg.VaultLabel}'.{totpNote}", "Done");
            }
            catch (Exception ex)
            {
                SetFooterStatus($"USB vault error: {ex.Message}");
                await StepDialogs.ConfirmAsync(this, _preset, _settings, "USB vault setup failed", ex.Message, "Close");
            }
        };
        return cta;
    }

    // ===================== 7. KEYS ===========================================
    private Button PopulateKeysPane(StackPanel s)
    {
        s.Children.Add(PaneTitle("Keys"));
        s.Children.Add(PaneSubtitle("Set up a recipient or signing key."));

        s.Children.Add(FieldLabel("Key purpose"));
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
        s.Children.Add(purposeCombo);

        s.Children.Add(FieldLabel("Label"));
        var lblBox = MakeTextInput(_draftKeyLabel, "ops-key");
        lblBox.TextChanged += (_, _) => _draftKeyLabel = lblBox.Text ?? "ops-key";
        s.Children.Add(lblBox);

        var profOpts = _draftKeyPurpose == "KEM" ? KemProfileOptions : SigProfileOptions;
        if (!profOpts.Any(p => p.Value == _draftKeyProfile)) _draftKeyProfile = profOpts[0].Value;
        s.Children.Add(FieldLabel("Profile"));
        var profCombo = MakeOptionCombo(profOpts, _draftKeyProfile);
        profCombo.SelectionChanged += (_, _) => { if (profCombo.SelectedItem is ComboOption c) _draftKeyProfile = c.Value; };
        s.Children.Add(profCombo);

        var importBtn = MakeOutlineButton("Import public key…");
        importBtn.Margin = new Thickness(0, 14, 0, 0);
        importBtn.Click += async (_, _) =>
        {
            var r = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { AllowMultiple = false, Title = "Import .pub.json Key" });
            if (r.Count == 0) return;
            try
            {
                string raw = File.ReadAllText(r[0].Path.LocalPath);
                var obj = JsonNode.Parse(raw)?.AsObject() ?? throw new ArgumentException("Invalid JSON key bundle.");
                string kid = obj["key_id"]?.GetValue<string>() ?? Path.GetFileNameWithoutExtension(r[0].Name);
                string cleanKid = new string(kid.Where(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_').Take(48).ToArray());
                if (string.IsNullOrEmpty(cleanKid)) throw new ArgumentException("Invalid key_id.");
                obj["key_id"] = cleanKid;
                CodecsAndVolumes.AtomicWrite(Path.Combine(_keyringDir, $"{cleanKid}.pub.json"), CryptoEngine.CanonicalJsonBytes(obj));
                SetFooterStatus($"Imported public key '{cleanKid}'.");
                RebuildUi();
            }
            catch (Exception ex)
            {
                SetFooterStatus($"Key import failed: {ex.Message}");
            }
        };
        s.Children.Add(importBtn);

        var saved = LoadSavedKeys();
        if (saved.Count > 0)
        {
            s.Children.Add(PaneDivider());
            s.Children.Add(FieldLabel($"Saved keys in keyring ({saved.Count})"));
            string lines = string.Join("\n", saved.Take(8).Select(k => $"• {k.KeyId} ({k.Profile}{(k.HasPriv ? " · keypair" : " · public")})"));
            s.Children.Add(ResultCard(lines));
        }

        var cta = MakePrimaryButton("Generate key");
        cta.Click += (_, _) =>
        {
            try
            {
                string cleanLbl = new string((_draftKeyLabel ?? "key").Where(c => char.IsLetterOrDigit(c) || c is '-' or '_').Take(24).ToArray());
                if (string.IsNullOrEmpty(cleanLbl)) cleanLbl = "key";
                var (pub, priv) = _draftKeyPurpose == "KEM"
                    ? CryptoEngine.GenerateHybridKemKeypair(_draftKeyProfile)
                    : CryptoEngine.GenerateSignatureKeypair(_draftKeyProfile);
                string kid = $"{cleanLbl}-{pub["key_id"]!.GetValue<string>()[..8]}";
                pub["key_id"] = kid;
                priv["key_id"] = kid;
                CodecsAndVolumes.AtomicWrite(Path.Combine(_keyringDir, $"{kid}.pub.json"), CryptoEngine.CanonicalJsonBytes(pub));
                CodecsAndVolumes.AtomicWrite(Path.Combine(_keyringDir, $"{kid}.priv.json"), CryptoEngine.CanonicalJsonBytes(priv));
                if (_draftKeyPurpose == "KEM") _draftRecipientKeyId = kid;
                else _draftSignatureKeyId = kid;
                SetFooterStatus($"Generated {_draftKeyProfile} keypair '{kid}'.");
                RebuildUi();
            }
            catch (Exception ex)
            {
                SetFooterStatus($"Key generation error: {ex.Message}");
            }
        };
        return cta;
    }

    // ===================== 8. TOOLS ==========================================
    private Button? PopulateToolsPane(StackPanel s)
    {
        s.Children.Add(PaneTitle("Tools"));
        s.Children.Add(PaneSubtitle("Archive diagnostics and recovery."));

        var benchBtn = MakeOutlineButton("Benchmark");
        benchBtn.Margin = new Thickness(0, 12, 0, 0);
        benchBtn.Click += (_, _) =>
        {
            var rep = CodecsAndVolumes.RunRealSystemBenchmark();
            _lastToolOutput =
                $"System Benchmark ({rep.CpuLogicalCores} logical cores)\n" +
                $"• ZSTD Compress      : {rep.ZstdCompressMBps:F1} MB/s\n" +
                $"• ZSTD Decompress    : {rep.ZstdDecompressMBps:F1} MB/s\n" +
                $"• Cascade AEAD 256b  : {rep.Aes256GcmCascadeMBps:F1} MB/s\n" +
                $"• FIPS 203 ML-KEM    : {rep.MlKem1024OpsPerSec:F0} ops/s\n" +
                $"• FIPS 204 ML-DSA-87 : {rep.MlDsa87OpsPerSec:F0} ops/s";
            SetFooterStatus($"Benchmark complete · ZSTD {rep.ZstdCompressMBps:F0} MB/s · AEAD {rep.Aes256GcmCascadeMBps:F0} MB/s");
            RebuildUi();
        };
        s.Children.Add(benchBtn);

        var repairBtn = MakeOutlineButton("Repair recovery files");
        repairBtn.Margin = new Thickness(0, 10, 0, 0);
        repairBtn.Click += async (_, _) =>
        {
            string? target = _selectedPaths.FirstOrDefault(File.Exists);
            if (target is null)
            {
                var picked = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { AllowMultiple = false, Title = "Select Archive to Repair (.par required)" });
                if (picked.Count > 0) target = picked[0].Path.LocalPath;
            }
            if (string.IsNullOrEmpty(target)) return;
            string parPath = target.EndsWith(".par", StringComparison.OrdinalIgnoreCase) ? target : target + ".par";
            string dataPath = target.EndsWith(".par", StringComparison.OrdinalIgnoreCase) ? target[..^4] : target;
            if (!File.Exists(parPath) || !File.Exists(dataPath))
            {
                _lastToolOutput = $"Parity sidecar not found: expected both '{Path.GetFileName(dataPath)}' and '{Path.GetFileName(parPath)}'.";
                RebuildUi();
                return;
            }
            try
            {
                byte[] healed = CodecsAndVolumes.RepairWithParityFile(File.ReadAllBytes(dataPath), parPath);
                CodecsAndVolumes.AtomicWrite(dataPath, healed);
                _lastToolOutput = $"Healed '{Path.GetFileName(dataPath)}' ({healed.Length:N0} bytes) using Reed-Solomon GF(2^8) parity.";
                SetFooterStatus(_lastToolOutput);
                RebuildUi();
            }
            catch (Exception ex)
            {
                _lastToolOutput = $"Parity repair failed: {ex.Message}";
                SetFooterStatus(_lastToolOutput);
                RebuildUi();
            }
        };
        s.Children.Add(repairBtn);

        var intBtn = MakeOutlineButton("Integration settings");
        intBtn.Margin = new Thickness(0, 10, 0, 0);
        intBtn.Click += (_, _) =>
        {
            _activeMode = "Settings";
            RebuildUi();
        };
        s.Children.Add(intBtn);

        if (!string.IsNullOrWhiteSpace(_lastToolOutput))
            s.Children.Add(ResultCard(_lastToolOutput, mono: true));

        return null;
    }

    // ===================== 9. SETTINGS =======================================
    private Button PopulateSettingsPane(StackPanel s)
    {
        s.Children.Add(PaneTitle("Settings"));
        s.Children.Add(PaneSubtitle("Application preferences"));

        var themeOpts = ThemeManager.Presets.Select(p => new ComboOption(p.Id, p.Name)).ToList();
        s.Children.Add(FieldLabel("Theme"));
        var themeCombo = MakeOptionCombo(themeOpts, _settings.ThemeId);
        s.Children.Add(themeCombo);

        var sizeOpts = new[] { 13, 14, 15, 16, 18 }.Select(px => new ComboOption(px.ToString(), $"{px} px")).ToList();
        s.Children.Add(FieldLabel("Text size"));
        var sizeCombo = MakeOptionCombo(sizeOpts, _settings.FontBodyPx.ToString());
        s.Children.Add(sizeCombo);

        var shellSt = ShellIntegration.GetStatus();
        bool wantMenu = shellSt.ContextMenuInstalled;
        bool wantPath = shellSt.CliOnUserPath;
        bool wantUsbWatch = IsWindowsUsbWatcherRegistered();

        s.Children.Add(MakeCheckRow("File manager integration (Right-click QZip menu)", wantMenu, v => wantMenu = v));
        s.Children.Add(MakeCheckRow("Add 'qz' CLI to user PATH", wantPath, v => wantPath = v));
        if (OperatingSystem.IsWindows())
            s.Children.Add(MakeCheckRow("Watch for USB vaults automatically", wantUsbWatch, v => wantUsbWatch = v));

        var cta = MakePrimaryButton("Save preferences");
        cta.Click += (_, _) =>
        {
            if (themeCombo.SelectedItem is ComboOption tc) _settings.ThemeId = tc.Value;
            if (sizeCombo.SelectedItem is ComboOption sc && int.TryParse(sc.Value, out int px))
            {
                _settings.FontBodyPx = px;
                _settings.FontTabPx = Math.Max(12, px - 1);
            }
            _settings = ThemeManager.Save(_settings, _settingsFilePath);

            try
            {
                if (wantMenu)
                    ShellIntegration.InstallContextMenuAndAssociations(addCliToUserPath: wantPath, iconPngBytes: BrandAssets.GetCrowEmblemPngBytes());
                else
                    ShellIntegration.UninstallContextMenuAndAssociations(removeCliFromUserPath: false);

                if (OperatingSystem.IsWindows())
                    SetWindowsUsbWatcherRegistration(wantUsbWatch);

                SetFooterStatus("Saved preferences and updated system integration.");
            }
            catch (Exception ex)
            {
                SetFooterStatus($"Saved UI preferences ({ex.Message})");
            }
            RebuildUi();
        };
        return cta;
    }

    private static bool IsWindowsUsbWatcherRegistered()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var rk = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", false);
            return rk?.GetValue("QubitVaultUsbAutoLogin") is string val && !string.IsNullOrWhiteSpace(val);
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
                rk.SetValue("QubitVaultUsbAutoLogin", $"\"{guiExe}\" --watch-usb");
            }
            else
            {
                rk.DeleteValue("QubitVaultUsbAutoLogin", throwOnMissingValue: false);
            }
        }
        catch { }
    }

    // -------------------------------------------------------------------------
    // ROW 3: BOTTOM HEADER / FOOTER WITH CENTERED IGOR PAVLOV APACHE-2.0 CREDIT
    // -------------------------------------------------------------------------
    private Control BuildBottomAttributionFooter()
    {
        var g = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("155,*,245"),
            ColumnSpacing = 12,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var leftVer = Txt($"Qubit Vault {Program.VersionString}", 13, FontWeight.Normal, _preset.TxtSecondary);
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
            Padding = new Thickness(22, 0),
            Background = ThemeManager.Brush(_preset.CardBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 1, 0, 0),
            Child = g,
        };
    }

    // =========================================================================
    // DRAG-AND-DROP, KEYBOARD, PASSPHRASE DETECTION & KEYRING HELPERS
    // =========================================================================
    private void OnWindowDragDrop(object? sender, DragEventArgs e)
    {
        var items = e.Data.GetFiles()?.Select(f => f.Path.LocalPath).Where(p => !string.IsNullOrEmpty(p)).ToList();
        if (items is null || items.Count == 0) return;

        if (items.Count == 1 && Directory.Exists(items[0]))
        {
            NavigateToFolder(items[0]);
            RebuildUi();
            return;
        }

        string? parent = Path.GetDirectoryName(items[0]);
        if (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))
        {
            NavigateToFolder(parent);
            _selectedPaths.Clear();
            foreach (string p in items) _selectedPaths.Add(Path.GetFullPath(p));
            RebuildUi();
        }
    }

    private void OnWindowKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.KeyModifiers.HasFlag(KeyModifiers.Control) && e.Key == Key.A && TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement() is not TextBox)
        {
            foreach (var v in GetFilteredSortedEntries()) _selectedPaths.Add(v.FullPath);
            RenderFileRows();
            e.Handled = true;
        }
    }

    private string? GetSingleSelectedArchivePath()
    {
        if (_selectedPaths.Count != 1) return null;
        string p = _selectedPaths.First();
        return File.Exists(p) && IsArchivePath(p) ? p : null;
    }

    private async Task<string?> PromptPassphraseIfNeededAsync(string archivePath, string promptTitle)
    {
        if (!CodecsAndVolumes.IsQZipContainerPath(archivePath))
            return null;

        try
        {
            // Probe whether Hardware-ID or saved Recipient KEM key can unlock without passphrase,
            // or inspect header slot metadata to see if a passphrase slot is present.
            byte[] raw = CodecsAndVolumes.LoadContainerAssemblingSplits(archivePath);
            string txt = Encoding.UTF8.GetString(raw, 0, Math.Min(raw.Length, 16384));
            bool hasPassSlot = txt.Contains("\"passphrase_argon2id\"", StringComparison.Ordinal) ||
                               txt.Contains("\"argon2id_salt_b64\"", StringComparison.Ordinal) ||
                               txt.Contains("\"kdf_salt_b64\"", StringComparison.Ordinal) ||
                               txt.Contains("\"PASS\"", StringComparison.Ordinal);
            bool hasHwOrKem = txt.Contains("\"HARDWARE\"", StringComparison.Ordinal) ||
                              txt.Contains("\"RECIPIENT\"", StringComparison.Ordinal) ||
                              txt.Contains("\"kem_capsules\"", StringComparison.Ordinal);

            if (hasPassSlot && !hasHwOrKem)
            {
                string? pw = await StepDialogs.PromptPassphraseAsync(
                    this, _preset, _settings,
                    promptTitle,
                    $"Enter the passphrase for {Path.GetFileName(archivePath)}.",
                    requireConfirm: false,
                    primaryLabel: "Unlock");
                return pw ?? "__CANCELLED__";
            }

            // If both passphrase and hardware/recipient exist, try zero-prompt hardware/recipient test first
            if (hasPassSlot)
            {
                try
                {
                    _ = CodecsAndVolumes.ListArchiveEntriesUniversal(archivePath, null, FindMatchingRecipientPrivateKey());
                    return null;
                }
                catch
                {
                    string? pw = await StepDialogs.PromptPassphraseAsync(
                        this, _preset, _settings,
                        promptTitle,
                        $"Enter the passphrase for {Path.GetFileName(archivePath)}.",
                        requireConfirm: false,
                        primaryLabel: "Unlock");
                    return pw ?? "__CANCELLED__";
                }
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
    // CLEAN UI COMPONENT FACTORIES (MATCHING QubitVault.html TOKENS)
    // =========================================================================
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

    private TextBlock PaneTitle(string title)
    {
        var t = Txt(title, 21, FontWeight.Bold, _preset.TxtPrimary);
        t.Margin = new Thickness(0, 0, 0, 6);
        return t;
    }

    private TextBlock PaneSubtitle(string text)
    {
        var t = Txt(text, 13, FontWeight.Normal, _preset.TxtSecondary, wrap: true);
        t.Margin = new Thickness(0, 0, 0, 6);
        return t;
    }

    private TextBlock FieldLabel(string label)
    {
        var t = Txt(label, 13, FontWeight.Medium, _preset.TxtPrimary);
        t.Margin = new Thickness(0, 12, 0, 6);
        return t;
    }

    private Control SectionHeading(string svg, string title, bool noMargin = false)
    {
        var row = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Margin = noMargin ? new Thickness(0) : new Thickness(0, 4, 0, 6),
            VerticalAlignment = VerticalAlignment.Center,
            Children =
            {
                MakeSvgIcon(svg, 18, _preset.BtnBg, null, 2.0),
                Txt(title, 15, FontWeight.Bold, _preset.TxtPrimary),
            },
        };
        return row;
    }

    private Border PaneDivider() =>
        new()
        {
            Height = 1,
            Margin = new Thickness(0, 16),
            Background = ThemeManager.Brush(_preset.BorderSubtle),
        };

    private Border NotePill(string text) =>
        new()
        {
            Margin = new Thickness(0, 12, 0, 4),
            Padding = new Thickness(12, 11),
            CornerRadius = new CornerRadius(7),
            Background = ThemeManager.Brush(_preset.MenuBg),
            Child = Txt(text, 13, FontWeight.Normal, _preset.IsLight ? "#4E319A" : "#E9D5FF", wrap: true),
        };

    private Border ResultCard(string text, bool mono = false) =>
        new()
        {
            Margin = new Thickness(0, 12, 0, 4),
            Padding = new Thickness(12, 10),
            CornerRadius = new CornerRadius(7),
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(1),
            Child = Txt(text, 12, FontWeight.Normal, _preset.TxtPrimary, wrap: true, mono: mono),
        };

    private TextBox MakeTextInput(string text, string watermark) =>
        new()
        {
            Text = text,
            Watermark = watermark,
            Height = 38,
            FontSize = _settings.FontBodyPx,
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 8),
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
            Height = 38,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            FontSize = _settings.FontBodyPx,
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 6),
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
            Margin = new Thickness(0, 8, 0, 2),
            Content = Txt(label, _settings.FontBodyPx, FontWeight.Normal, _preset.TxtPrimary, wrap: true),
        };
        chk.IsCheckedChanged += (_, _) => onChanged(chk.IsChecked == true);
        return chk;
    }

    private Control MakeDisclosure(string title, bool initialOpen, Action<bool> onToggle, Control body)
    {
        bool open = initialOpen;
        string linkHex = _preset.IsLight ? "#5432AF" : "#C4B5FD";
        var labelTxt = Txt((open ? "▾  " : "▸  ") + title, 13, FontWeight.SemiBold, linkHex);

        var toggleBtn = new Button
        {
            Content = labelTxt,
            Padding = new Thickness(2, 6),
            Margin = new Thickness(0, 6, 0, 0),
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            HorizontalAlignment = HorizontalAlignment.Left,
        };

        body.IsVisible = open;
        body.Margin = new Thickness(0, 2, 0, 6);

        toggleBtn.Click += (_, _) =>
        {
            open = !open;
            labelTxt.Text = (open ? "▾  " : "▸  ") + title;
            body.IsVisible = open;
            onToggle(open);
        };

        return new StackPanel { Children = { toggleBtn, body } };
    }

    private Button MakePrimaryButton(string label)
    {
        var b = new Button
        {
            Content = label,
            Height = 44,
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
            Height = compact ? 32 : 38,
            Padding = compact ? new Thickness(10, 0) : new Thickness(12, 0),
            HorizontalAlignment = compact ? HorizontalAlignment.Left : HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(6),
            FontSize = compact ? 13 : 13.5,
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
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            else if (OperatingSystem.IsMacOS())
                Process.Start("open", url);
            else
                Process.Start("xdg-open", url);
        }
        catch { }
    }
}
