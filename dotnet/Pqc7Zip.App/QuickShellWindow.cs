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

    public QuickShellWindow(QuickShellAction action, string targetPath, FortressUiSettings? initialSettings = null)
    {
        _action = action;
        _targetPath = Path.GetFullPath(Program.ValidateCliPath(targetPath, "target"));
        _settings = initialSettings ?? ThemeManager.Load();
        _preset = ThemeManager.GetPreset(_settings.ThemeId);

        Icon = BrandAssets.GetWindowIcon();
        Title = action switch
        {
            QuickShellAction.ComputePqcHash     => "QUBIT VAULT · PQC File Hash (BLAKE3 / SHA-384 / CRC-32)",
            QuickShellAction.QuickSealQz        => "QUBIT VAULT · Quick Seal to .qz (PQC-Enabled)",
            QuickShellAction.QuickCreateZip     => "QUBIT VAULT · Add to .zip Archive",
            QuickShellAction.ExtractHere        => "QUBIT VAULT · Extract Here (QZip)",
            QuickShellAction.ExtractToSubfolder => "QUBIT VAULT · Extract to Subfolder (QZip)",
            _                                   => "QUBIT VAULT · Test Archive Integrity (Qz)",
        };

        Width = action == QuickShellAction.ComputePqcHash ? 640 : 600;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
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
                    var waitTxt = Txt("Streaming BLAKE3-256 & SHA-384 across directory/drive on background thread…", 12, FontWeight.SemiBold, _preset.TxtSecondary);
                    panel.Children.Add(waitTxt);
                    _ = Task.Run(() =>
                    {
                        var allFiles = Directory.EnumerateFiles(_targetPath, "*", CodecsAndVolumes.SafeRecursiveEnumOpts)
                            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                            .ToList();
                        long totalBytes = 0;
                        var manifestSb = new StringBuilder();
                        foreach (string f in allFiles)
                        {
                            var rep = CodecsAndVolumes.ComputeFileChecksums(f);
                            totalBytes += rep.SizeBytes;
                            string rel = Path.GetRelativePath(_targetPath, f).Replace('\\', '/');
                            manifestSb.Append(rel).Append('|').Append(rep.SizeBytes).Append('|').Append(rep.Blake3Hex).Append('\n');
                        }
                        byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestSb.ToString());
                        var dual = CryptoEngine.ComputeDualDigest(manifestBytes);
                        string dirSha256 = Convert.ToHexStringLower(SHA256.HashData(manifestBytes));
                        return (allFiles.Count, totalBytes, dual.Blake3, dual.Sha384, dirSha256);
                    }).ContinueWith(t =>
                    {
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                        {
                            panel.Children.Clear();
                            if (t.IsFaulted)
                            {
                                var st = MakeStatus();
                                SetStatus(st, t.Exception?.GetBaseException().Message ?? "Hash error", true);
                                panel.Children.Add(st);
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
                    panel.Children.Add(Txt($"Streaming 64-bit digests for {fLen:N0} bytes on background thread…", 12, FontWeight.SemiBold, _preset.TxtSecondary));
                    _ = Task.Run(() => CodecsAndVolumes.ComputeFileChecksums(_targetPath)).ContinueWith(t =>
                    {
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                        {
                            panel.Children.Clear();
                            if (t.IsFaulted)
                            {
                                var st = MakeStatus();
                                SetStatus(st, t.Exception?.GetBaseException().Message ?? "Hash error", true);
                                panel.Children.Add(st);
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

    private Control BuildQuickSealQzCard()
    {
        string defaultOut = DefaultOutputArchiveForTarget(_targetPath, ".qz");
        var outBox = MakeInput(defaultOut);
        var pass1 = MakeInput("", "Enter passphrase (or leave blank for no password)...", password: true);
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
        var sealBtn = MakeBtn("Seal .qz Archive", primary: true);
        sealBtn.Click += async (_, _) =>
        {
            activeCts = new CancellationTokenSource();
            try
            {
                string pw = pass1.Text ?? "";
                string pw2 = pass2.Text ?? "";
                if (pw != pw2)
                    throw new ArgumentException("Passphrases do not match.");

                bool useHw = hwChk.IsChecked == true;
                bool usePar = parChk.IsChecked == true;
                bool hasEncryption = !string.IsNullOrEmpty(pw) || useHw;
                string outTarget = (outBox.Text ?? defaultOut).Trim();
                sealBtn.IsEnabled = false;
                progTrack.IsVisible = true;
                SetInlineProgress(progFill, 5, _preset.BtnBg);
                SetStatus(status, hasEncryption ? "Streaming & PQC-encrypting .qz archive…" : "Streaming & compressing .qz archive (no password)…", false);

                using var sink = OperationProgressContext.PushScope((pct, msg) =>
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        SetInlineProgress(progFill, pct, _preset.BtnBg);
                        if (!string.IsNullOrWhiteSpace(msg)) SetStatus(status, $"{pct}% — {msg}", false, singleLineFixed: true);
                    }), activeCts.Token);

                var res = await Task.Run(() =>
                {
                    JsonObject? hwPub = useHw
                        ? CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity()["certificate"]!["kem_public"]!.AsObject()
                        : null;
                    return CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                        [_targetPath],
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
            catch (OperationCanceledException)
            {
                sealBtn.IsEnabled = true;
                cancelBtn.Content = "Close";
                cancelBtn.IsEnabled = true;
                SetInlineProgress(progFill, 100, "#D97706");
                SetStatus(status, "⏹ Cancelled cleanly — temporary staging files removed.", false);
            }
            catch (Exception ex)
            {
                sealBtn.IsEnabled = true;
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

        return Card(new StackPanel
        {
            Spacing = 8,
            Children =
            {
                Field("Source Target", Txt(_targetPath, 11.5, FontWeight.Normal, _preset.TxtSecondary, mono: true)),
                Field("Output QZip Archive (.qz)", outBox),
                Field("Passphrase (Optional — leave blank to compress without password)", pass1),
                Field("Confirm Passphrase", pass2),
                hwChk,
                parChk,
                progTrack,
                status,
                BtnRow(cancelBtn, sealBtn),
            },
        });
    }

    private Control BuildQuickZipCard()
    {
        string outZip = DefaultOutputArchiveForTarget(_targetPath, ".zip");
        var (zipProgTrack, zipProgFill) = MakeInlineProgressBar();
        zipProgTrack.IsVisible = true;
        SetInlineProgress(zipProgFill, 12, _preset.BtnBg);
        var status = MakeStatus();
        SetStatus(status, $"Streaming {_targetPath} -> {Path.GetFileName(outZip)}…", false);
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
                var res = await Task.Run(() => CodecsAndVolumes.CreateArchiveWith7ZipOptions(
                    [_targetPath], outZip, "DEFLATE", 5,
                    new ArchiveSecurityOptions(),
                    new Classic7ZipOptions { ArchiveFormat = "zip" }));
                zipRunning = false;
                closeBtn.Content = "Close";
                closeBtn.IsEnabled = true;
                SetInlineProgress(zipProgFill, 100, "#10B981");
                SetStatus(status, $"✓ 100% — Created {outZip} ({res.FileCount} item(s) · {res.TotalEncryptedBytes:N0} B).", false);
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
        bool isQzip = CodecsAndVolumes.IsQZipContainerPath(_targetPath);
        bool qzipNeedsPassphrase = false;
        if (isQzip && File.Exists(_targetPath))
        {
            try
            {
                qzipNeedsPassphrase = CodecsAndVolumes.InspectQZipHeaderSlots(_targetPath).ContainsKey("argon2id");
            }
            catch { qzipNeedsPassphrase = true; }
        }
        string parentDir = Path.GetDirectoryName(_targetPath) ?? ".";
        string stem = CodecsAndVolumes.GetCleanArchiveStemName(_targetPath);

        string destDir = _action == QuickShellAction.ExtractToSubfolder
            ? Path.Combine(parentDir, stem)
            : parentDir;

        var passBox = MakeInput("", "Passphrase (leave blank if unencrypted or Hardware-Locked)", password: true);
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

        string primaryLabel = _action == QuickShellAction.TestArchive ? "Test Archive" : "Extract Now";
        var goBtn = MakeBtn(primaryLabel, primary: true);

        async Task RunOperationAsync()
        {
            opCts = new CancellationTokenSource();
            try
            {
                goBtn.IsEnabled = false;
                opProgTrack.IsVisible = true;
                SetInlineProgress(opProgFill, 8, _preset.BtnBg);
                string? pw = string.IsNullOrEmpty(passBox.Text) ? null : passBox.Text;
                var oMode = Enum.Parse<ExtractOverwriteMode>(((ComboOption?)overwriteCombo.SelectedItem)?.Value ?? "OverwriteExisting");
                SetStatus(status, "Streaming & verifying archive…", false);

                using var sink = OperationProgressContext.PushScope((pct, msg) =>
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        SetInlineProgress(opProgFill, pct, _preset.BtnBg);
                        if (!string.IsNullOrWhiteSpace(msg)) SetStatus(status, $"{pct}% — {msg}", false, singleLineFixed: true);
                    }), opCts.Token);

                string msg = await Task.Run(() =>
                {
                    if (_action == QuickShellAction.TestArchive)
                    {
                        var (_, _, summary) = CodecsAndVolumes.TestArchiveIntegrity(_targetPath, pw);
                        return summary;
                    }
                    if (!isQzip)
                    {
                        var files = CodecsAndVolumes.ExtractLegacyArchiveCrossPlatform(_targetPath, destDir);
                        return $"Extracted {files.Count} file(s) -> {destDir}";
                    }
                    JsonObject? hwPriv = null;
                    try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }
                    var res = CodecsAndVolumes.ExtractArchiveWith7ZipOptions(
                        _targetPath, destDir, pw, hardwareKemPriv: hwPriv, overwriteMode: oMode);
                    return $"Verified & extracted {res.ExtractedFiles.Count} file(s) -> {destDir}";
                });

                SetInlineProgress(opProgFill, 100, "#10B981");
                SetStatus(status, "✓ 100% — " + msg, false);
                closeBtn.Content = "Done";
                closeBtn.IsEnabled = true;
            }
            catch (OperationCanceledException)
            {
                goBtn.IsEnabled = true;
                closeBtn.Content = "Close";
                closeBtn.IsEnabled = true;
                SetInlineProgress(opProgFill, 100, "#D97706");
                SetStatus(status, "⏹ Cancelled cleanly — temporary staging files removed.", false);
            }
            catch (Exception ex)
            {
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
        if (!isQzip) Opened += async (_, _) => await RunOperationAsync();

        var stack = new StackPanel
        {
            Spacing = 8,
            Children =
            {
                Field("Archive", Txt(_targetPath, 11.5, FontWeight.Normal, _preset.TxtSecondary, mono: true)),
            },
        };
        if (_action != QuickShellAction.TestArchive)
        {
            stack.Children.Add(Field("Destination Folder", Txt(destDir, 11.5, FontWeight.Normal, _preset.TxtSecondary, mono: true)));
            if (isQzip) stack.Children.Add(Field("Overwrite Mode (7-Zip Standard)", overwriteCombo));
        }
        if (isQzip && qzipNeedsPassphrase) stack.Children.Add(Field("QZip Passphrase", passBox));
        stack.Children.Add(opProgTrack);
        stack.Children.Add(status);
        stack.Children.Add(BtnRow(closeBtn, goBtn));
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
