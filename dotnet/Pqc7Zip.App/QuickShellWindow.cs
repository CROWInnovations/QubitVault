using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Pqc7Zip.Core;

namespace Pqc7Zip.App;

public enum QuickShellAction
{
    QuickSealQz,
    QuickCreateZip,
    ExtractHere,
    ExtractToSubfolder,
    TestArchive,
    ComputePqcHash,
}

/// <summary>
/// Compact 7-Zip-style right-click Explorer / Linux file-manager popup dialog for QUBIT VAULT (QZip).
/// Opens ONLY a lightweight focused popup window (never the entire program!) for:
///   - Compute PQC Hash (BLAKE3-256, SHA-384, SHA-512, SHA-256, CRC-32 + instant compare/copy)
///   - Quick Seal to .qz (PQC-Enabled)
///   - Quick Add to .zip
///   - Extract Here / Extract to Subfolder / Test Archive Integrity
/// </summary>
public sealed class QuickShellWindow : Window
{
    private readonly FortressUiSettings _settings;
    private readonly FortressThemePreset _preset;
    private readonly QuickShellAction _action;
    private readonly string _targetPath;
    private readonly IReadOnlyList<string> _targetPaths;

    public QuickShellWindow(QuickShellAction action, string targetPath, FortressUiSettings? initialSettings = null)
        : this(action, [targetPath], initialSettings)
    {
    }

    public QuickShellWindow(QuickShellAction action, IReadOnlyList<string> targetPaths, FortressUiSettings? initialSettings = null)
    {
        if (targetPaths is null || targetPaths.Count == 0)
            throw new ArgumentException("At least one target path is required.");

        _action = action;
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var cleaned = targetPaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => Path.GetFullPath(Program.ValidateCliPath(p, "target")))
            .Distinct(cmp)
            .ToList();
        if (cleaned.Count == 0)
            throw new ArgumentException("No valid target paths provided.");

        _targetPaths = cleaned;
        _targetPath = cleaned[0];
        _settings = initialSettings ?? ThemeManager.Load();
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        bool isMulti = _targetPaths.Count > 1;

        Icon = BrandAssets.GetWindowIcon();
        Title = action switch
        {
            QuickShellAction.ComputePqcHash     => "QZip · PQC File Hash (BLAKE3 / SHA-384 / CRC-32)",
            QuickShellAction.QuickSealQz        => isMulti
                                                    ? $"QZip · Batch Seal {_targetPaths.Count} Items to .qz (1 Password for All)"
                                                    : "QZip · Quick Seal to .qz (Qubit Vault PQC)",
            QuickShellAction.QuickCreateZip     => isMulti
                                                    ? $"QZip · Batch Add {_targetPaths.Count} Items to .zip"
                                                    : "QZip · Add to .zip Archive",
            QuickShellAction.ExtractHere        => isMulti
                                                    ? $"QZip · Batch Extract {_targetPaths.Count} Archives Here"
                                                    : "QZip · Extract Here (Qubit Vault)",
            QuickShellAction.ExtractToSubfolder => isMulti
                                                    ? $"QZip · Batch Extract {_targetPaths.Count} Archives to Subfolders"
                                                    : "QZip · Extract to Subfolder (Qubit Vault)",
            _                                   => isMulti
                                                    ? $"QZip · Batch Test {_targetPaths.Count} Archives (Qz)"
                                                    : "QZip · Test Archive Integrity (Qz)",
        };

        Width = action == QuickShellAction.ComputePqcHash ? 640 : 600;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        ShowInTaskbar = true;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness);
        FontSize = _settings.FontBodyPx;
        ThemeManager.ApplyInteractiveHoverStyles(this, _preset, _settings);

        Content = BuildContent();
    }

    private Control BuildContent()
    {
        var root = new StackPanel { Spacing = 10, Margin = new Thickness(18, 16) };

        var headRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, VerticalAlignment = VerticalAlignment.Center };
        if (BrandAssets.GetCrowEmblemBitmap() is { } bmp)
            headRow.Children.Add(new Image { Source = bmp, Width = 34, Height = 34 });

        string subTitle = _action == QuickShellAction.ComputePqcHash
            ? "Post-Quantum Cryptographic Checksum & Hash Verifier"
            : "CROW Innovations · Post-Quantum 7-Zip Right-Click Action";

        headRow.Children.Add(new StackPanel
        {
            Spacing = 1,
            Children =
            {
                Txt($"QUBIT VAULT v{Program.VersionString} · QZip (qz)", 14.5, FontWeight.Bold, _preset.TxtPrimary),
                Txt(subTitle, 11.5, FontWeight.Normal, _preset.TxtSecondary),
            },
        });
        root.Children.Add(headRow);

        root.Children.Add(_action switch
        {
            QuickShellAction.ComputePqcHash => BuildPqcHashPopup(),
            QuickShellAction.QuickSealQz    => BuildQuickSealQzCard(),
            QuickShellAction.QuickCreateZip => BuildQuickZipCard(),
            _                               => BuildExtractOrTestCard(),
        });

        return root;
    }

    private Control BuildPqcHashPopup()
    {
        var panel = new StackPanel { Spacing = 7 };

        try
        {
            if (Directory.Exists(_targetPath))
            {
                var quickSample = Directory.EnumerateFiles(_targetPath, "*", CodecsAndVolumes.SafeRecursiveEnumOpts)
                    .Take(251)
                    .ToList();
                long quickProbeBytes = 0;
                foreach (string pf in quickSample.Take(250))
                {
                    try { quickProbeBytes += new FileInfo(pf).Length; } catch { }
                    if (quickProbeBytes > 64L * 1024 * 1024) break;
                }

                if (quickSample.Count <= 250 && quickProbeBytes <= 64L * 1024 * 1024)
                {
                    PopulateDirectoryHashPanel(panel, quickSample.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList());
                }
                else
                {
                    panel.Children.Add(Field("Directory / Drive", Txt(_targetPath, 12, FontWeight.SemiBold, _preset.TxtPrimary, mono: true, wrap: true)));
                    var (progTrack, progFill) = MakeInlineProgressBar();
                    progTrack.IsVisible = true;
                    SetInlineProgress(progFill, 3, _preset.BtnBg);
                    var st = MakeStatus();
                    SetStatus(st, "2% — Scanning & streaming BLAKE3-256 + SHA-384 digests…", false, singleLineFixed: true);
                    var cts = new CancellationTokenSource();
                    var cancelBtn = MakeBtn("Cancel Operation", primary: false);
                    cancelBtn.Click += (_, _) => { cancelBtn.IsEnabled = false; cancelBtn.Content = "Cancelling…"; try { cts.Cancel(); } catch { } };
                    Closing += (_, _) => { try { cts.Cancel(); } catch { } };
                    panel.Children.Add(progTrack);
                    panel.Children.Add(st);
                    panel.Children.Add(BtnRow(cancelBtn));

                    _ = Task.Run(() =>
                    {
                        using var scope = OperationProgressContext.PushScope((pct, msg) =>
                            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                            {
                                SetInlineProgress(progFill, pct, _preset.BtnBg);
                                if (!string.IsNullOrWhiteSpace(msg)) SetStatus(st, $"{pct}% — {msg}", false, singleLineFixed: true);
                            }), cts.Token);

                        var allFiles = Directory.EnumerateFiles(_targetPath, "*", CodecsAndVolumes.SafeRecursiveEnumOpts)
                            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                            .ToList();
                        long totalBytes = 0;
                        var manifestSb = new StringBuilder();
                        for (int i = 0; i < allFiles.Count; i++)
                        {
                            OperationProgressContext.ThrowIfCancellationRequested();
                            string f = allFiles[i];
                            using var itemRange = OperationProgressContext.PushScaledSubRange(i, allFiles.Count, Path.GetFileName(f));
                            var rep = CodecsAndVolumes.ComputeFileChecksums(f);
                            totalBytes += rep.SizeBytes;
                            string rel = Path.GetRelativePath(_targetPath, f).Replace('\\', '/');
                            manifestSb.Append(rel).Append('|').Append(rep.SizeBytes).Append('|').Append(rep.Blake3Hex).Append('\n');
                        }
                        byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestSb.ToString());
                        var dual = CryptoEngine.ComputeDualDigest(manifestBytes);
                        string dirSha256 = Convert.ToHexStringLower(SHA256.HashData(manifestBytes));
                        return (allFiles.Count, totalBytes, dual.Blake3, dual.Sha384, dirSha256);
                    }, cts.Token).ContinueWith(t =>
                    {
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                        {
                            panel.Children.Clear();
                            if (t.IsCanceled || t.Exception?.GetBaseException() is OperationCanceledException)
                            {
                                var cst = MakeStatus();
                                SetStatus(cst, "⏹ Checksum scan cancelled cleanly.", false);
                                var closeBtn = MakeBtn("Close", primary: true);
                                closeBtn.Click += (_, _) => Close();
                                panel.Children.Add(cst);
                                panel.Children.Add(BtnRow(closeBtn));
                                return;
                            }
                            if (t.IsFaulted)
                            {
                                var est = MakeStatus();
                                SetStatus(est, t.Exception?.GetBaseException().Message ?? "Hash error", true);
                                var closeBtn = MakeBtn("Close", primary: true);
                                closeBtn.Click += (_, _) => Close();
                                panel.Children.Add(est);
                                panel.Children.Add(BtnRow(closeBtn));
                                return;
                            }
                            var (fileCount, totalBytes, dirBlake3, dirSha384, dirSha256) = t.Result;
                            AppendDirectoryHashRows(panel, fileCount, totalBytes, dirBlake3, dirSha384, dirSha256);
                        });
                    });
                }
            }
            else if (File.Exists(_targetPath))
            {
                long fLen = new FileInfo(_targetPath).Length;
                if (fLen <= 64L * 1024 * 1024)
                {
                    var rep = CodecsAndVolumes.ComputeFileChecksums(_targetPath);
                    AppendFileHashRows(panel, rep);
                }
                else
                {
                    panel.Children.Add(Field("File", Txt(Path.GetFileName(_targetPath), 13, FontWeight.Bold, _preset.TxtPrimary)));
                    var (progTrack, progFill) = MakeInlineProgressBar();
                    progTrack.IsVisible = true;
                    SetInlineProgress(progFill, 3, _preset.BtnBg);
                    var st = MakeStatus();
                    SetStatus(st, $"2% — Streaming 64-bit digests for {fLen / 1048576.0:F1} MB…", false, singleLineFixed: true);
                    var cts = new CancellationTokenSource();
                    var cancelBtn = MakeBtn("Cancel Operation", primary: false);
                    cancelBtn.Click += (_, _) => { cancelBtn.IsEnabled = false; cancelBtn.Content = "Cancelling…"; try { cts.Cancel(); } catch { } };
                    Closing += (_, _) => { try { cts.Cancel(); } catch { } };
                    panel.Children.Add(progTrack);
                    panel.Children.Add(st);
                    panel.Children.Add(BtnRow(cancelBtn));

                    _ = Task.Run(() =>
                    {
                        using var scope = OperationProgressContext.PushScope((pct, msg) =>
                            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                            {
                                SetInlineProgress(progFill, pct, _preset.BtnBg);
                                if (!string.IsNullOrWhiteSpace(msg)) SetStatus(st, $"{pct}% — {msg}", false, singleLineFixed: true);
                            }), cts.Token);
                        return CodecsAndVolumes.ComputeFileChecksums(_targetPath);
                    }, cts.Token).ContinueWith(t =>
                    {
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                        {
                            panel.Children.Clear();
                            if (t.IsCanceled || t.Exception?.GetBaseException() is OperationCanceledException)
                            {
                                var cst = MakeStatus();
                                SetStatus(cst, "⏹ Checksum cancelled cleanly.", false);
                                var closeBtn = MakeBtn("Close", primary: true);
                                closeBtn.Click += (_, _) => Close();
                                panel.Children.Add(cst);
                                panel.Children.Add(BtnRow(closeBtn));
                                return;
                            }
                            if (t.IsFaulted)
                            {
                                var est = MakeStatus();
                                SetStatus(est, t.Exception?.GetBaseException().Message ?? "Hash error", true);
                                var closeBtn = MakeBtn("Close", primary: true);
                                closeBtn.Click += (_, _) => Close();
                                panel.Children.Add(est);
                                panel.Children.Add(BtnRow(closeBtn));
                                return;
                            }
                            AppendFileHashRows(panel, t.Result);
                        });
                    });
                }
            }
            else
            {
                var st = MakeStatus();
                SetStatus(st, $"Target not found: {_targetPath}", true);
                var closeBtn = MakeBtn("Close", primary: true);
                closeBtn.Click += (_, _) => Close();
                panel.Children.Add(st);
                panel.Children.Add(BtnRow(closeBtn));
            }
        }
        catch (Exception ex)
        {
            var st = MakeStatus();
            SetStatus(st, ex.Message, true);
            var closeBtn = MakeBtn("Close", primary: true);
            closeBtn.Click += (_, _) => Close();
            panel.Children.Add(st);
            panel.Children.Add(BtnRow(closeBtn));
        }

        return Card(panel);
    }

    private void PopulateDirectoryHashPanel(StackPanel panel, List<string> files)
    {
        long totalBytes = 0;
        var manifestSb = new StringBuilder();
        foreach (string f in files)
        {
            var rep = CodecsAndVolumes.ComputeFileChecksums(f);
            totalBytes += rep.SizeBytes;
            string rel = Path.GetRelativePath(_targetPath, f).Replace('\\', '/');
            manifestSb.Append(rel).Append('|').Append(rep.SizeBytes).Append('|').Append(rep.Blake3Hex).Append('\n');
        }
        byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestSb.ToString());
        var dual = CryptoEngine.ComputeDualDigest(manifestBytes);
        string dirSha256 = Convert.ToHexStringLower(SHA256.HashData(manifestBytes));
        AppendDirectoryHashRows(panel, files.Count, totalBytes, dual.Blake3, dual.Sha384, dirSha256);
    }

    private void AppendDirectoryHashRows(StackPanel panel, int count, long totalBytes, string dirBlake3, string dirSha384, string dirSha256)
    {
        panel.Children.Add(Field("Directory", Txt(_targetPath, 12, FontWeight.SemiBold, _preset.TxtPrimary, mono: true, wrap: true)));
        panel.Children.Add(Txt($"Contents: {count:N0} file(s)  ·  Total Size: {totalBytes:N0} bytes", 12, FontWeight.Normal, _preset.TxtSecondary));
        string reportText =
            $"Directory  : {_targetPath}\n" +
            $"Files      : {count} ({totalBytes:N0} bytes)\n" +
            $"BLAKE3-256 : {dirBlake3}\n" +
            $"SHA-384    : {dirSha384}\n" +
            $"SHA-256    : {dirSha256}";
        panel.Children.Add(MakeHashRow("BLAKE3-256 (PQC)", dirBlake3));
        panel.Children.Add(MakeHashRow("SHA-384 (NIST PQC)", dirSha384));
        panel.Children.Add(MakeHashRow("SHA-256", dirSha256));
        panel.Children.Add(BuildHashVerifyBox([("BLAKE3-256", dirBlake3), ("SHA-384", dirSha384), ("SHA-256", dirSha256)]));
        panel.Children.Add(BuildHashPopupButtons(reportText));
    }

    private void AppendFileHashRows(StackPanel panel, FileChecksumReport rep)
    {
        panel.Children.Add(Field("File", Txt(Path.GetFileName(_targetPath), 13, FontWeight.Bold, _preset.TxtPrimary)));
        panel.Children.Add(Txt($"Location: {Path.GetDirectoryName(_targetPath)}  ·  Size: {rep.SizeBytes:N0} bytes", 11.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true));
        string reportText =
            $"File       : {_targetPath}\n" +
            $"Size       : {rep.SizeBytes:N0} bytes\n" +
            $"BLAKE3-256 : {rep.Blake3Hex}\n" +
            $"SHA-384    : {rep.Sha384Hex}\n" +
            $"SHA-512    : {rep.Sha512Hex}\n" +
            $"SHA-256    : {rep.Sha256Hex}\n" +
            $"CRC-32     : {rep.Crc32Hex}";
        panel.Children.Add(MakeHashRow("BLAKE3-256 (PQC)", rep.Blake3Hex));
        panel.Children.Add(MakeHashRow("SHA-384 (NIST PQC)", rep.Sha384Hex));
        panel.Children.Add(MakeHashRow("SHA-512", rep.Sha512Hex));
        panel.Children.Add(MakeHashRow("SHA-256", rep.Sha256Hex));
        panel.Children.Add(MakeHashRow("CRC-32 (7-Zip)", rep.Crc32Hex));
        panel.Children.Add(BuildHashVerifyBox([
            ("BLAKE3-256", rep.Blake3Hex),
            ("SHA-384",    rep.Sha384Hex),
            ("SHA-512",    rep.Sha512Hex),
            ("SHA-256",    rep.Sha256Hex),
            ("CRC-32",     rep.Crc32Hex),
        ]));
        panel.Children.Add(BuildHashPopupButtons(reportText));
    }

    private Control MakeHashRow(string algoLabel, string hexValue)
    {
        var box = new TextBox
        {
            Text = hexValue,
            IsReadOnly = true,
            Height = 29,
            FontSize = 11.5,
            FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace"),
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(8, 4),
            VerticalContentAlignment = VerticalAlignment.Center,
        };

        var copyBtn = MakeBtn("Copy", primary: false);
        copyBtn.Height = 29;
        copyBtn.Padding = new Thickness(10, 0);
        copyBtn.Click += async (_, _) =>
        {
            if (Clipboard is not null) await Clipboard.SetTextAsync(hexValue);
            copyBtn.Content = "Copied";
        };

        var lbl = Txt(algoLabel, 11.5, FontWeight.SemiBold, _preset.TxtSecondary);
        lbl.VerticalAlignment = VerticalAlignment.Center;

        var g = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("132,*,Auto"),
            ColumnSpacing = 6,
        };
        g.Children.Add(lbl);
        Grid.SetColumn(box, 1);
        g.Children.Add(box);
        Grid.SetColumn(copyBtn, 2);
        g.Children.Add(copyBtn);
        return g;
    }

    private Control BuildHashVerifyBox(IReadOnlyList<(string Name, string Hex)> knownHashes)
    {
        var verifyInput = MakeInput("", "Paste an expected hash here to verify instant match...");
        verifyInput.Height = 30;
        var verdictTxt = Txt("", 12, FontWeight.Bold, _preset.TxtSecondary);
        verdictTxt.IsVisible = false;

        verifyInput.TextChanged += (_, _) =>
        {
            string cand = (verifyInput.Text ?? "").Trim().Replace(" ", "").Replace("-", "");
            if (string.IsNullOrEmpty(cand))
            {
                verdictTxt.IsVisible = false;
                return;
            }
            var hit = knownHashes.FirstOrDefault(h => string.Equals(h.Hex, cand, StringComparison.OrdinalIgnoreCase));
            verdictTxt.IsVisible = true;
            if (!string.IsNullOrEmpty(hit.Name))
            {
                verdictTxt.Text = $"✓ VERIFIED MATCH ({hit.Name})";
                verdictTxt.Foreground = ThemeManager.Brush("#10B981");
            }
            else
            {
                verdictTxt.Text = "✕ NO MATCH against BLAKE3 / SHA-384 / SHA-512 / SHA-256 / CRC-32";
                verdictTxt.Foreground = ThemeManager.Brush("#DC2626");
            }
        };

        return new StackPanel
        {
            Spacing = 4,
            Margin = new Thickness(0, 4, 0, 2),
            Children =
            {
                Txt("Verify Against Expected Hash", 11.5, FontWeight.SemiBold, _preset.TxtSecondary),
                verifyInput,
                verdictTxt,
            },
        };
    }

    private Control BuildHashPopupButtons(string allReportText)
    {
        var copyAllBtn = MakeBtn("Copy All Hashes", primary: false);
        copyAllBtn.Click += async (_, _) =>
        {
            if (Clipboard is not null) await Clipboard.SetTextAsync(allReportText);
            copyAllBtn.Content = "Copied All!";
        };
        var closeBtn = MakeBtn("Close", primary: true);
        closeBtn.Click += (_, _) => Close();
        return BtnRow(copyAllBtn, closeBtn);
    }

    public static string DefaultOutputArchiveForTarget(string targetPath, string ext)
    {
        string full = Path.GetFullPath(Program.ValidateCliPath(targetPath, "target"));
        string root = Path.GetPathRoot(full) ?? "";
        string trimmed = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string trimmedRoot = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        // Drive root (e.g. "I:\" -> "I_.qz" / "I_.zip" on Desktop, matching 7-Zip's "I_.7z" naming without writing onto the source drive root!)
        if (trimmed.Length <= trimmedRoot.Length)
        {
            string drvLetter = trimmedRoot.TrimEnd(':');
            string baseName = string.IsNullOrEmpty(drvLetter) ? "Drive" : (drvLetter + "_");
            string desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            string safeDir = !string.IsNullOrWhiteSpace(desk) && Directory.Exists(desk) ? desk : Path.GetTempPath();
            return Path.Combine(safeDir, baseName + ext);
        }

        if (File.Exists(trimmed))
        {
            string dir = Path.GetDirectoryName(trimmed) ?? ".";
            string stem = Path.GetFileNameWithoutExtension(trimmed);
            if (!string.IsNullOrEmpty(stem))
                return Path.Combine(dir, stem + ext);
        }
        return trimmed + ext;
    }

    /// <summary>
    /// Computes the per-item archive output path for batch mode while preventing same-folder stem collisions
    /// (e.g. archiving both folder 'Report' and file 'Report.pdf' in the same batch yields 'Report.qz' and 'Report.pdf.qz').
    /// </summary>
    public static string ResolveUniqueBatchOutputPath(string targetPath, string ext, HashSet<string> usedOutputsInBatch)
    {
        string normalizedExt = ext.StartsWith('.') ? ext : ("." + ext);
        string cand = DefaultOutputArchiveForTarget(targetPath, normalizedExt);
        if (usedOutputsInBatch.Add(cand))
            return cand;

        string fullTarget = Path.GetFullPath(targetPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (File.Exists(fullTarget) && !string.IsNullOrEmpty(Path.GetExtension(fullTarget)))
        {
            string withOrigExt = fullTarget + normalizedExt;
            if (usedOutputsInBatch.Add(withOrigExt))
                return withOrigExt;
        }

        string dir = Path.GetDirectoryName(cand) ?? ".";
        string baseStem = cand.EndsWith(normalizedExt, StringComparison.OrdinalIgnoreCase)
            ? Path.GetFileName(cand)[..^normalizedExt.Length]
            : Path.GetFileNameWithoutExtension(cand);

        for (int n = 2; n < 10_000; n++)
        {
            string numbered = Path.Combine(dir, $"{baseStem}_{n}{normalizedExt}");
            if (usedOutputsInBatch.Add(numbered))
                return numbered;
        }
        return Path.Combine(dir, $"{baseStem}_{Guid.NewGuid():N}{normalizedExt}");
    }

    private string FormatMultiTargetPreview()
    {
        var names = _targetPaths
            .Select(p =>
            {
                string trimmed = p.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                string nm = Path.GetFileName(trimmed);
                return string.IsNullOrEmpty(nm) ? p : nm;
            })
            .ToList();
        if (names.Count <= 4)
            return string.Join(", ", names);
        return $"{string.Join(", ", names.Take(4))}, +{names.Count - 4} more";
    }

    private Control BuildQuickSealQzCard()
    {
        bool isMulti = _targetPaths.Count > 1;
        string defaultCombinedOut = isMulti
            ? DefaultCombinedOutputForMultipleTargets(_targetPaths, ".qz")
            : DefaultOutputArchiveForTarget(_targetPath, ".qz");

        var outBox = MakeInput(defaultCombinedOut);
        var outField = Field(
            isMulti ? "Combined Output QZip Archive (.qz)" : "Output QZip Archive (.qz)",
            outBox);

        bool separatePerItem = isMulti; // Default for multi-folder highlight: 1 separate .qz per folder using 1 password!
        var batchModeCombo = new ComboBox
        {
            ItemsSource = new ComboOption[]
            {
                new("separate", $"Separate .qz archive per selected item ({_targetPaths.Count} .qz files · 1 password)"),
                new("combined", $"Combine all {_targetPaths.Count} selected items into one single .qz archive"),
            },
            SelectedIndex = 0,
            Height = 32,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
        };

        var perItemHint = Txt(
            $"Output: Creates <FolderName>.qz next to each of the {_targetPaths.Count} selected items (each sealed with its own unique 256-bit salt & DEK).",
            11.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true);

        var pass1 = MakeInput("", isMulti
            ? $"Enter ONE passphrase for all {_targetPaths.Count} .qz archives (or leave blank for no password)..."
            : "Enter passphrase (or leave blank for no password)...", password: true);
        var pass2 = MakeInput("", "Confirm passphrase (leave blank if none)...", password: true);
        var hwChk = new CheckBox
        {
            IsChecked = false,
            Content = Txt("Bind to this PC's Hardware-ID System Lock (ML-KEM-1024)", 12, FontWeight.Normal, _preset.TxtPrimary),
        };
        var parChk = new CheckBox
        {
            IsChecked = false,
            Content = Txt("Create Reed-Solomon Recovery Parity (.qz.par)", 12, FontWeight.Normal, _preset.TxtPrimary),
        };
        var (progTrack, progFill) = MakeInlineProgressBar();
        var status = MakeStatus();

        var sealBtn = MakeBtn(isMulti ? $"Seal {_targetPaths.Count} .qz Archives" : "Seal .qz Archive", primary: true);
        if (isMulti)
        {
            outField.IsVisible = false;
            batchModeCombo.SelectionChanged += (_, _) =>
            {
                separatePerItem = ((ComboOption?)batchModeCombo.SelectedItem)?.Value != "combined";
                outField.IsVisible = !separatePerItem;
                perItemHint.IsVisible = separatePerItem;
                sealBtn.Content = separatePerItem ? $"Seal {_targetPaths.Count} .qz Archives" : "Seal Combined .qz Archive";
            };
        }

        CancellationTokenSource? activeCts = null;
        var cancelBtn = MakeBtn("Cancel", primary: false);
        cancelBtn.Click += (_, _) =>
        {
            if (activeCts is not null)
            {
                cancelBtn.IsEnabled = false;
                cancelBtn.Content = "Cancelling…";
                try { activeCts.Cancel(); } catch { }
            }
            else
            {
                Close();
            }
        };
        Closing += (_, _) => { try { activeCts?.Cancel(); } catch { } };

        var formSection = new StackPanel { Spacing = 8 };
        if (isMulti)
        {
            formSection.Children.Add(Field($"Selected Targets ({_targetPaths.Count} items)", Txt(FormatMultiTargetPreview(), 11.5, FontWeight.SemiBold, _preset.TxtPrimary, mono: true, wrap: true)));
            formSection.Children.Add(Field("Multi-Item Archive Mode", batchModeCombo));
            formSection.Children.Add(perItemHint);
        }
        else
        {
            formSection.Children.Add(Field("Source Target", Txt(_targetPath, 11.5, FontWeight.Normal, _preset.TxtSecondary, mono: true)));
        }

        formSection.Children.Add(outField);
        formSection.Children.Add(Field(
            isMulti
                ? $"Shared Passphrase (applied once to all {_targetPaths.Count} archive(s) — or leave blank for no password)"
                : "Passphrase (Optional — leave blank to compress without password)",
            pass1));
        formSection.Children.Add(Field("Confirm Passphrase", pass2));
        formSection.Children.Add(hwChk);
        formSection.Children.Add(parChk);

        sealBtn.Click += async (_, _) =>
        {
            activeCts = new CancellationTokenSource();
            int completedInBatch = 0;
            try
            {
                string pw = pass1.Text ?? "";
                string pw2 = pass2.Text ?? "";
                if (pw != pw2)
                    throw new ArgumentException("Passphrases do not match.");

                bool useHw = hwChk.IsChecked == true;
                bool usePar = parChk.IsChecked == true;
                bool doSeparate = isMulti && separatePerItem;
                bool hasEncryption = !string.IsNullOrEmpty(pw) || useHw;
                string outTarget = (outBox.Text ?? defaultCombinedOut).Trim();
                // Collapse setup form inputs immediately so only the compact progress card remains on screen!
                formSection.IsVisible = false;
                sealBtn.IsVisible = false;
                sealBtn.IsEnabled = false;
                batchModeCombo.IsEnabled = false;
                progTrack.IsVisible = true;
                SetInlineProgress(progFill, 4, _preset.BtnBg);
                SetStatus(status, doSeparate
                    ? $"Sealing {_targetPaths.Count} separate .qz archives sequentially…"
                    : (hasEncryption ? "Streaming & PQC-encrypting .qz archive…" : "Streaming & compressing .qz archive (no password)…"),
                    false, singleLineFixed: true);

                using var sink = OperationProgressContext.PushScope((pct, msg) =>
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        SetInlineProgress(progFill, pct, _preset.BtnBg);
                        if (!string.IsNullOrWhiteSpace(msg)) SetStatus(status, $"{pct}% — {msg}", false, singleLineFixed: true);
                    }), activeCts.Token);

                if (doSeparate)
                {
                    var (createdArchives, totalFiles, totalBytes) = await Task.Run(() =>
                    {
                        JsonObject? hwPub = useHw
                            ? CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity()["certificate"]!["kem_public"]!.AsObject()
                            : null;
                        var secOpts = new ArchiveSecurityOptions
                        {
                            AeadProfile = "CASCADE-AES256GCM-CHACHA20",
                            Passphrase = string.IsNullOrEmpty(pw) ? null : pw,
                            HardwareKemPub = hwPub,
                        };
                        var classic = new Classic7ZipOptions { ArchiveFormat = "qz", VerifyAfterCreation = true };
                        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
                        var usedOutputs = new HashSet<string>(cmp);
                        var created = new List<string>(_targetPaths.Count);
                        int sumFiles = 0;
                        long sumBytes = 0;

                        for (int i = 0; i < _targetPaths.Count; i++)
                        {
                            OperationProgressContext.ThrowIfCancellationRequested();
                            string itemIn = _targetPaths[i];
                            string itemOut = ResolveUniqueBatchOutputPath(itemIn, ".qz", usedOutputs);
                            using (OperationProgressContext.PushScaledSubRange(i, _targetPaths.Count, Path.GetFileName(itemOut)))
                            {
                                var r = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                                    [itemIn], itemOut, "ZSTD", 5, secOpts, classic, createParity: usePar);
                                created.Add(Path.GetFileName(r.Parts[0]));
                                sumFiles += r.FileCount;
                                sumBytes += r.TotalEncryptedBytes;
                                Interlocked.Increment(ref completedInBatch);
                            }
                        }
                        return (created, sumFiles, sumBytes);
                    });

                    SetInlineProgress(progFill, 100, "#10B981");
                    string namesSummary = createdArchives.Count <= 4
                        ? string.Join(", ", createdArchives)
                        : $"{string.Join(", ", createdArchives.Take(4))}, +{createdArchives.Count - 4} more";
                    SetStatus(status,
                        $"✓ 100% — Sealed {createdArchives.Count} separate .qz archives ({totalFiles:N0} file(s) · {totalBytes:N0} B): {namesSummary}",
                        false);
                    cancelBtn.Content = "Done";
                    cancelBtn.IsEnabled = true;
                }
                else
                {
                    var res = await Task.Run(() =>
                    {
                        JsonObject? hwPub = useHw
                            ? CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity()["certificate"]!["kem_public"]!.AsObject()
                            : null;
                        return CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                            _targetPaths,
                            outTarget,
                            "ZSTD",
                            5,
                            new ArchiveSecurityOptions
                            {
                                AeadProfile = "CASCADE-AES256GCM-CHACHA20",
                                Passphrase = string.IsNullOrEmpty(pw) ? null : pw,
                                HardwareKemPub = hwPub,
                            },
                            new Classic7ZipOptions { ArchiveFormat = "qz", VerifyAfterCreation = true },
                            createParity: usePar);
                    });

                    SetInlineProgress(progFill, 100, "#10B981");
                    SetStatus(status, $"✓ 100% — Sealed {res.FileCount} file(s) -> {Path.GetFileName(res.Parts[0])} ({res.TotalEncryptedBytes:N0} B · BLAKE3 {res.ContainerDigests.Blake3[..12]}..)", false);
                    cancelBtn.Content = "Done";
                    cancelBtn.IsEnabled = true;
                }
            }
            catch (OperationCanceledException)
            {
                cancelBtn.Content = "Close";
                cancelBtn.IsEnabled = true;
                SetInlineProgress(progFill, 100, "#D97706");
                string partialNote = completedInBatch > 0 ? $" ({completedInBatch} of {_targetPaths.Count} finished before cancel)" : "";
                SetStatus(status, $"⏹ Cancelled cleanly{partialNote} — temporary staging files removed.", false);
            }
            catch (Exception ex)
            {
                formSection.IsVisible = true;
                sealBtn.IsVisible = true;
                sealBtn.IsEnabled = true;
                batchModeCombo.IsEnabled = true;
                cancelBtn.Content = "Cancel";
                cancelBtn.IsEnabled = true;
                progTrack.IsVisible = true;
                SetInlineProgress(progFill, 100, "#DC2626");
                SetStatus(status, ex.Message, true);
            }
            finally
            {
                activeCts?.Dispose();
                activeCts = null;
            }
        };

        var stack = new StackPanel
        {
            Spacing = 8,
            Children = { formSection, progTrack, status, BtnRow(cancelBtn, sealBtn) },
        };

        return Card(stack);
    }

    private static string DefaultCombinedOutputForMultipleTargets(IReadOnlyList<string> targets, string ext)
    {
        string first = Path.GetFullPath(targets[0]).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string? parent = Path.GetDirectoryName(first);
        if (!string.IsNullOrEmpty(parent))
        {
            string parentName = Path.GetFileName(parent.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (!string.IsNullOrEmpty(parentName))
                return Path.Combine(parent, parentName + ext);
        }
        return DefaultOutputArchiveForTarget(targets[0], ext);
    }

    private Control BuildQuickZipCard()
    {
        bool isMulti = _targetPaths.Count > 1;
        var (zipProgTrack, zipProgFill) = MakeInlineProgressBar();
        zipProgTrack.IsVisible = true;
        SetInlineProgress(zipProgFill, 8, _preset.BtnBg);
        var status = MakeStatus();
        SetStatus(status, isMulti
            ? $"Creating {_targetPaths.Count} separate .zip archives…"
            : $"Streaming {_targetPath} -> {Path.GetFileName(DefaultOutputArchiveForTarget(_targetPath, ".zip"))}…",
            false, singleLineFixed: true);
        var zipCts = new CancellationTokenSource();
        var closeBtn = MakeBtn("Cancel", primary: false);
        bool zipRunning = true;
        closeBtn.Click += (_, _) =>
        {
            if (zipRunning)
            {
                closeBtn.IsEnabled = false;
                closeBtn.Content = "Cancelling…";
                try { zipCts.Cancel(); } catch { }
            }
            else
            {
                Close();
            }
        };
        Closing += (_, _) => { try { zipCts.Cancel(); } catch { } };

        Opened += async (_, _) =>
        {
            try
            {
                using var scope = OperationProgressContext.PushScope((pct, msg) =>
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        SetInlineProgress(zipProgFill, pct, _preset.BtnBg);
                        if (!string.IsNullOrWhiteSpace(msg)) SetStatus(status, $"{pct}% — {msg}", false, singleLineFixed: true);
                    }), zipCts.Token);

                var (countCreated, totalItems, totalBytes, singlePath) = await Task.Run(() =>
                {
                    var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
                    var used = new HashSet<string>(cmp);
                    int sumFiles = 0;
                    long sumBytes = 0;
                    string lastOut = "";
                    for (int i = 0; i < _targetPaths.Count; i++)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        string itemIn = _targetPaths[i];
                        string outZip = ResolveUniqueBatchOutputPath(itemIn, ".zip", used);
                        lastOut = outZip;
                        using (OperationProgressContext.PushScaledSubRange(i, _targetPaths.Count, Path.GetFileName(outZip)))
                        {
                            var r = CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                                [itemIn], outZip, "DEFLATE", 5,
                                new ArchiveSecurityOptions(),
                                new Classic7ZipOptions { ArchiveFormat = "zip" });
                            sumFiles += r.FileCount;
                            sumBytes += r.TotalEncryptedBytes;
                        }
                    }
                    return (_targetPaths.Count, sumFiles, sumBytes, lastOut);
                });

                zipRunning = false;
                closeBtn.Content = "Close";
                closeBtn.IsEnabled = true;
                SetInlineProgress(zipProgFill, 100, "#10B981");
                SetStatus(status, countCreated == 1
                    ? $"✓ 100% — Created {singlePath} ({totalItems} item(s) · {totalBytes:N0} B)."
                    : $"✓ 100% — Created {countCreated} separate .zip archives ({totalItems:N0} file(s) · {totalBytes:N0} B).",
                    false);
            }
            catch (OperationCanceledException)
            {
                zipRunning = false;
                closeBtn.Content = "Close";
                closeBtn.IsEnabled = true;
                SetInlineProgress(zipProgFill, 100, "#D97706");
                SetStatus(status, "⏹ Cancelled cleanly — temporary staging files removed.", false);
            }
            catch (Exception ex)
            {
                zipRunning = false;
                closeBtn.Content = "Close";
                closeBtn.IsEnabled = true;
                SetInlineProgress(zipProgFill, 100, "#DC2626");
                SetStatus(status, ex.Message, true);
            }
            finally
            {
                zipCts.Dispose();
            }
        };

        return Card(new StackPanel { Spacing = 8, Children = { zipProgTrack, status, BtnRow(closeBtn) } });
    }

    private Control BuildExtractOrTestCard()
    {
        bool isMulti = _targetPaths.Count > 1;
        bool anyQzip = _targetPaths.Any(CodecsAndVolumes.IsQZipContainerPath);
        bool anyQzipNeedsPassphrase = false;
        foreach (string p in _targetPaths)
        {
            if (!CodecsAndVolumes.IsQZipContainerPath(p) || !File.Exists(p)) continue;
            try
            {
                if (CodecsAndVolumes.InspectQZipHeaderSlots(p).ContainsKey("argon2id"))
                {
                    anyQzipNeedsPassphrase = true;
                    break;
                }
            }
            catch
            {
                anyQzipNeedsPassphrase = true;
                break;
            }
        }

        string parentDir = Path.GetDirectoryName(_targetPath) ?? ".";
        string stem = CodecsAndVolumes.GetCleanArchiveStemName(_targetPath);
        string destDir = _action == QuickShellAction.ExtractToSubfolder
            ? Path.Combine(parentDir, stem)
            : parentDir;

        var passBox = MakeInput("", isMulti
            ? $"Shared passphrase for all {_targetPaths.Count} archives (leave blank if unencrypted)"
            : "Passphrase (leave blank if unencrypted or Hardware-Locked)", password: true);
        var overwriteCombo = new ComboBox
        {
            ItemsSource = new ComboOption[]
            {
                new("OverwriteExisting", "Overwrite existing files"),
                new("SkipExisting",      "Skip existing files"),
                new("AutoRename",        "Auto-rename extracting files"),
            },
            SelectedIndex = 0,
            Height = 32,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
        };
        var (opProgTrack, opProgFill) = MakeInlineProgressBar();
        var status = MakeStatus();
        CancellationTokenSource? opCts = null;
        var closeBtn = MakeBtn("Cancel", primary: false);
        closeBtn.Click += (_, _) =>
        {
            if (opCts is not null)
            {
                closeBtn.IsEnabled = false;
                closeBtn.Content = "Cancelling…";
                try { opCts.Cancel(); } catch { }
            }
            else
            {
                Close();
            }
        };
        Closing += (_, _) => { try { opCts?.Cancel(); } catch { } };

        string primaryLabel = _action == QuickShellAction.TestArchive
            ? (isMulti ? $"Test {_targetPaths.Count} Archives" : "Test Archive")
            : (isMulti ? $"Extract {_targetPaths.Count} Archives" : "Extract Now");
        var goBtn = MakeBtn(primaryLabel, primary: true);

        var formSection = new StackPanel
        {
            Spacing = 8,
            Children =
            {
                isMulti
                    ? Field($"Selected Archives ({_targetPaths.Count})", Txt(FormatMultiTargetPreview(), 11.5, FontWeight.SemiBold, _preset.TxtPrimary, mono: true, wrap: true))
                    : Field("Archive", Txt(_targetPath, 11.5, FontWeight.Normal, _preset.TxtSecondary, mono: true)),
            },
        };
        if (_action != QuickShellAction.TestArchive)
        {
            formSection.Children.Add(Field(
                isMulti ? "Destination Folder Policy" : "Destination Folder",
                Txt(isMulti
                    ? (_action == QuickShellAction.ExtractToSubfolder ? "Each archive extracts into its own <ArchiveName>\\ subfolder" : "Each archive extracts into its parent folder")
                    : destDir, 11.5, FontWeight.Normal, _preset.TxtSecondary, mono: !isMulti)));
            if (anyQzip) formSection.Children.Add(Field("Overwrite Mode (7-Zip Standard)", overwriteCombo));
        }
        if (anyQzip && anyQzipNeedsPassphrase) formSection.Children.Add(Field(isMulti ? "Shared QZip Passphrase" : "QZip Passphrase", passBox));

        async Task RunOperationAsync()
        {
            opCts = new CancellationTokenSource();
            try
            {
                formSection.IsVisible = false;
                goBtn.IsVisible = false;
                goBtn.IsEnabled = false;
                opProgTrack.IsVisible = true;
                SetInlineProgress(opProgFill, 8, _preset.BtnBg);
                string? pw = string.IsNullOrEmpty(passBox.Text) ? null : passBox.Text;
                var oMode = Enum.Parse<ExtractOverwriteMode>(((ComboOption?)overwriteCombo.SelectedItem)?.Value ?? "OverwriteExisting");
                SetStatus(status, isMulti
                    ? $"Processing {_targetPaths.Count} archives sequentially…"
                    : "Streaming & verifying archive…", false, singleLineFixed: true);

                using var sink = OperationProgressContext.PushScope((pct, msg) =>
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        SetInlineProgress(opProgFill, pct, _preset.BtnBg);
                        if (!string.IsNullOrWhiteSpace(msg)) SetStatus(status, $"{pct}% — {msg}", false, singleLineFixed: true);
                    }), opCts.Token);

                string msg = await Task.Run(() =>
                {
                    JsonObject? hwPriv = null;
                    try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }

                    int totalExtractedOrVerified = 0;
                    string lastSummary = "";

                    for (int i = 0; i < _targetPaths.Count; i++)
                    {
                        OperationProgressContext.ThrowIfCancellationRequested();
                        string itemArc = _targetPaths[i];
                        bool itemIsQz = CodecsAndVolumes.IsQZipContainerPath(itemArc);
                        string? itemPw = pw;
                        if (itemIsQz && File.Exists(itemArc))
                        {
                            try
                            {
                                if (!CodecsAndVolumes.InspectQZipHeaderSlots(itemArc).ContainsKey("argon2id"))
                                    itemPw = null;
                            }
                            catch { }
                        }

                        string itemParent = Path.GetDirectoryName(itemArc) ?? ".";
                        string itemDest = _action == QuickShellAction.ExtractToSubfolder
                            ? Path.Combine(itemParent, CodecsAndVolumes.GetCleanArchiveStemName(itemArc))
                            : itemParent;

                        using (OperationProgressContext.PushScaledSubRange(i, _targetPaths.Count, Path.GetFileName(itemArc)))
                        {
                            if (_action == QuickShellAction.TestArchive)
                            {
                                var (vf, _, summary) = CodecsAndVolumes.TestArchiveIntegrity(itemArc, itemPw);
                                totalExtractedOrVerified += vf;
                                lastSummary = summary;
                            }
                            else if (!itemIsQz)
                            {
                                var files = CodecsAndVolumes.ExtractLegacyArchiveCrossPlatform(itemArc, itemDest);
                                totalExtractedOrVerified += files.Count;
                                lastSummary = $"Extracted {files.Count} file(s) -> {itemDest}";
                            }
                            else
                            {
                                var res = CodecsAndVolumes.ExtractArchiveWith7ZipOptions(
                                    itemArc, itemDest, itemPw, hardwareKemPriv: hwPriv, overwriteMode: oMode);
                                totalExtractedOrVerified += res.ExtractedFiles.Count;
                                lastSummary = $"Verified & extracted {res.ExtractedFiles.Count} file(s) -> {itemDest}";
                            }
                        }
                    }

                    if (!isMulti)
                        return lastSummary;
                    return _action == QuickShellAction.TestArchive
                        ? $"Verified {_targetPaths.Count} archives ({totalExtractedOrVerified:N0} total file(s)) — Everything is Ok."
                        : $"Verified & extracted {_targetPaths.Count} archives ({totalExtractedOrVerified:N0} total file(s)).";
                });

                SetInlineProgress(opProgFill, 100, "#10B981");
                SetStatus(status, "✓ 100% — " + msg, false);
                closeBtn.Content = "Done";
                closeBtn.IsEnabled = true;
            }
            catch (OperationCanceledException)
            {
                closeBtn.Content = "Close";
                closeBtn.IsEnabled = true;
                SetInlineProgress(opProgFill, 100, "#D97706");
                SetStatus(status, "⏹ Cancelled cleanly — temporary staging files removed.", false);
            }
            catch (Exception ex)
            {
                formSection.IsVisible = true;
                goBtn.IsVisible = true;
                goBtn.IsEnabled = true;
                closeBtn.Content = "Cancel";
                closeBtn.IsEnabled = true;
                opProgTrack.IsVisible = true;
                SetInlineProgress(opProgFill, 100, "#DC2626");
                SetStatus(status, ex.Message, true);
            }
            finally
            {
                opCts?.Dispose();
                opCts = null;
            }
        }

        goBtn.Click += async (_, _) => await RunOperationAsync();
        if (!anyQzip && !anyQzipNeedsPassphrase) Opened += async (_, _) => await RunOperationAsync();

        var stack = new StackPanel
        {
            Spacing = 8,
            Children = { formSection, opProgTrack, status, BtnRow(closeBtn, goBtn) },
        };
        return Card(stack);
    }

    private (Border Track, Border Fill) MakeInlineProgressBar()
    {
        var fill = new Border
        {
            Height = 10,
            Width = 12,
            HorizontalAlignment = HorizontalAlignment.Left,
            CornerRadius = new CornerRadius(4),
            Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness),
        };
        var track = new Border
        {
            Height = 12,
            Width = 562,
            IsVisible = false,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            CornerRadius = new CornerRadius(5),
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            Child = fill,
        };
        return (track, fill);
    }

    private static void SetInlineProgress(Border fill, int pct, string colorHex)
    {
        fill.Width = Math.Max(10.0, (560.0 * Math.Clamp(pct, 0, 100)) / 100.0);
        fill.Background = ThemeManager.Brush(colorHex);
    }

    private Control Card(Control child) =>
        new Border
        {
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(0, 8, 0, 0),
            Child = child,
        };

    private TextBlock Txt(string text, double size, FontWeight weight, string hex, bool mono = false, bool wrap = false) =>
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

    private StackPanel Field(string label, Control input) =>
        new() { Spacing = 3, Children = { Txt(label, 11.5, FontWeight.SemiBold, _preset.TxtSecondary), input } };

    private TextBox MakeInput(string text, string watermark = "", bool password = false) =>
        new()
        {
            Text = text,
            Watermark = watermark,
            Height = 32,
            PasswordChar = password ? '●' : '\0',
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(9, 5),
        };

    private Button MakeBtn(string label, bool primary)
    {
        var b = new Button
        {
            Content = label,
            Height = 32,
            Padding = new Thickness(14, 0),
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(5),
            FontSize = 12.5,
            FontWeight = FontWeight.SemiBold,
            Background = primary ? ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness) : ThemeManager.Brush(_preset.InputBg),
            Foreground = primary ? ThemeManager.Brush(_preset.BtnFg) : ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = primary ? ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness) : ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add(primary ? "pqc-primary" : "pqc-secondary");
        return b;
    }

    private Border MakeStatus() =>
        new()
        {
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(3, 1, 1, 1),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(9, 6),
            IsVisible = false,
            Child = Txt("", 12, FontWeight.Normal, _preset.TxtPrimary, wrap: true),
        };

    private static void SetStatus(Border b, string msg, bool err, bool singleLineFixed = false)
    {
        b.BorderBrush = ThemeManager.Brush(err ? "#DC2626" : "#10B981");
        if (b.Child is TextBlock tb)
        {
            tb.Text = singleLineFixed ? StepDialogs.CompactStageMiddle(msg, 74) : msg;
            tb.TextWrapping = singleLineFixed ? TextWrapping.NoWrap : TextWrapping.Wrap;
            tb.TextTrimming = singleLineFixed ? TextTrimming.CharacterEllipsis : TextTrimming.None;
            tb.MaxLines = singleLineFixed ? 1 : 0;
        }
        b.IsVisible = true;
    }

    private static StackPanel BtnRow(params Button[] btns)
    {
        var sp = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            HorizontalAlignment = HorizontalAlignment.Right,
        };
        foreach (var b in btns) sp.Children.Add(b);
        return sp;
    }
}
