using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Pqc7Zip.Core;

namespace Pqc7Zip.App;

/// <summary>
/// Standalone 3D Post-Quantum USB Vault & Multi-USB RAID-0 Login-Only Gate Window.
/// Zero workspace menu leakage prior to authentication; live 2-second RAID-0 USB drive presence polling.
/// </summary>
public sealed class VaultLoginWindow : Window
{
    private string _vaultRoot;
    private string? _activeArrayUuid;
    private int _requiredMemberCount = 1;
    private int _activeVaultIoCount;
    private readonly FortressUiSettings _settings;
    private readonly FortressThemePreset _preset;
    private readonly Lattice3DControl _lattice;
    private readonly Border _loginCard;
    private readonly Border _explorerCard;
    private readonly Border _raidStrip;
    private readonly TextBlock _raidHeadTxt;
    private readonly TextBlock _raidCountTxt;
    private readonly WrapPanel _raidNodesPanel;
    private readonly TextBox _passBox;
    private readonly StackPanel _totpGroup;
    private readonly TextBox _totpBox;
    private readonly StackPanel _ssoGroup;
    private readonly TextBox _ssoSubjectBox;
    private readonly TextBlock _errorTxt;
    private readonly Border _loginProgTrack;
    private readonly Border _loginProgFill;
    private readonly TextBlock _loginProgTxt;
    private readonly Button _unlockBtn;
    private readonly Button _recoveryUnlockBtn;

    private readonly TextBlock _expTitle;
    private readonly TextBlock _expEpoch;
    private readonly TextBox _addPathBox;
    private readonly TextBox _extractDirBox;
    private readonly Border _expProgTrack;
    private readonly Border _expProgFill;
    private readonly TextBlock _expStatusTxt;
    private readonly StackPanel _filesListPanel;

    private readonly DispatcherTimer _raidPollTimer;
    private byte[]? _unlockedDek;

    public VaultLoginWindow(string vaultRoot, FortressUiSettings? settings = null)
    {
        _vaultRoot = Path.GetFullPath(vaultRoot);
        _settings = settings ?? ThemeManager.Load();
        _preset = ThemeManager.GetPreset(_settings.ThemeId);

        Icon = BrandAssets.GetWindowIcon();
        Title = "QZip · Qubit Vault 3D Post-Quantum USB Gate";
        Width = 940;
        Height = 650;
        MinWidth = 680;
        MinHeight = 520;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness);
        FontSize = _settings.FontBodyPx;
        ThemeManager.ApplyInteractiveHoverStyles(this, _preset, _settings);

        var rootGrid = new Grid();
        _lattice = new Lattice3DControl { IsLightMode = _preset.IsLight };
        rootGrid.Children.Add(_lattice);

        // 1. Login Card (centered, compact, minimal-color)
        _raidHeadTxt = MakeText("RAID-0 ARRAY", 11, FontWeight.Bold, _preset.TxtSecondary);
        _raidCountTxt = MakeText("1 / 1 ATTACHED", 11, FontWeight.SemiBold, _preset.TxtMuted, mono: true);
        _raidNodesPanel = new WrapPanel { Orientation = Orientation.Horizontal };

        var scanGateBtn = MakeButton("Scan USBs");
        scanGateBtn.Height = 24;
        scanGateBtn.FontSize = 11;
        scanGateBtn.Padding = new Thickness(8, 0);
        ToolTip.SetTip(scanGateBtn, "Force an immediate hardware bus scan for attached RAID-0 USB drives");

        var raidHeaderGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"), ColumnSpacing = 8 };
        raidHeaderGrid.Children.Add(_raidHeadTxt);
        Grid.SetColumn(_raidCountTxt, 1);
        raidHeaderGrid.Children.Add(_raidCountTxt);
        Grid.SetColumn(scanGateBtn, 2);
        raidHeaderGrid.Children.Add(scanGateBtn);

        _raidStrip = new Border
        {
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(10, 8),
            IsVisible = false,
            Child = new StackPanel { Spacing = 6, Children = { raidHeaderGrid, _raidNodesPanel } },
        };

        _passBox = MakeInput("Enter vault passphrase...", password: true);
        _totpBox = MakeInput("000000", mono: true);
        _totpGroup = MakeField("2. Authenticator Code (6-Digit TOTP)", _totpBox);
        _totpGroup.IsVisible = false;

        _ssoSubjectBox = MakeInput("operator@domain.local");
        _ssoGroup = MakeField("Authorized SSO Identity Subject", _ssoSubjectBox);
        _ssoGroup.IsVisible = false;

        _errorTxt = new TextBlock
        {
            Foreground = ThemeManager.Brush("#DC2626"),
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            IsVisible = false,
        };

        _unlockBtn = MakeButton("Unseal Vault", primary: true);
        _unlockBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
        _unlockBtn.HorizontalContentAlignment = HorizontalAlignment.Center;
        _unlockBtn.Click += OnUnlockClicked;

        _recoveryUnlockBtn = MakeButton("Unlock with Emergency Recovery Key…");
        _recoveryUnlockBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
        _recoveryUnlockBtn.HorizontalContentAlignment = HorizontalAlignment.Center;
        _recoveryUnlockBtn.IsVisible = false;
        _recoveryUnlockBtn.Click += OnRecoveryUnlockClicked;

        void SubmitUnlockOnEnter(object? s, Avalonia.Input.KeyEventArgs ke)
        {
            if (ke.Key == Avalonia.Input.Key.Enter && _unlockBtn.IsEnabled)
            {
                ke.Handled = true;
                OnUnlockClicked(s, ke);
            }
        }
        _passBox.KeyDown += SubmitUnlockOnEnter;
        _totpBox.KeyDown += SubmitUnlockOnEnter;
        _ssoSubjectBox.KeyDown += SubmitUnlockOnEnter;

        var titleTxt = MakeText("QUBIT VAULT · USB GATE", 16.5, FontWeight.Bold, _preset.TxtPrimary);
        var subTxt = MakeText("Enter required credentials in sequence to unseal session keys.", 12, FontWeight.Normal, _preset.TxtMuted);
        var hwBadge = MakeMetaChip("Hardware Locked");
        hwBadge.IsVisible = false;

        var badgeRow = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto") };
        badgeRow.Children.Add(MakeMetaChip("QZip · FIPS 203 ML-KEM-1024"));
        Grid.SetColumn(hwBadge, 2);
        badgeRow.Children.Add(hwBadge);

        var brandTitleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, VerticalAlignment = VerticalAlignment.Center };
        if (BrandAssets.GetCrowEmblemBitmap() is { } crowBmp)
            brandTitleRow.Children.Add(new Image { Source = crowBmp, Width = 36, Height = 36 });
        brandTitleRow.Children.Add(new StackPanel { Spacing = 2, Children = { titleTxt, subTxt } });

        _loginProgFill = new Border
        {
            Height = 9,
            Width = 14,
            HorizontalAlignment = HorizontalAlignment.Left,
            CornerRadius = new CornerRadius(4),
            Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness),
        };
        _loginProgTrack = new Border
        {
            Height = 11,
            IsVisible = false,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            CornerRadius = new CornerRadius(5),
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            Child = _loginProgFill,
        };
        _loginProgTxt = MakeText("", 11.5, FontWeight.Medium, _preset.TxtSecondary);
        _loginProgTxt.IsVisible = false;

        _loginCard = new Border
        {
            Width = 455,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Background = ThemeManager.Brush(_preset.CardBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(18),
            Child = new StackPanel
            {
                Spacing = 11,
                Children =
                {
                    badgeRow,
                    brandTitleRow,
                    _raidStrip,
                    MakeField("1. Vault Passphrase", _passBox),
                    _totpGroup,
                    _ssoGroup,
                    _loginProgTrack,
                    _loginProgTxt,
                    _errorTxt,
                    _unlockBtn,
                    _recoveryUnlockBtn,
                },
            },
        };
        rootGrid.Children.Add(_loginCard);

        // 2. Unlocked Encrypted Vault Workspace Card
        _expTitle = MakeText("Unlocked QUBIT VAULT (QZip USB)", 15, FontWeight.Bold, _preset.TxtPrimary);
        _expEpoch = MakeText("PFS Ratchet Epoch: —", 11.5, FontWeight.Normal, _preset.TxtMuted, mono: true);
        var lockBtn = MakeButton("Lock Vault", danger: true);
        lockBtn.Click += (_, _) => LockVaultSession();

        var expTop = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
        expTop.Children.Add(new StackPanel { Spacing = 2, Children = { _expTitle, _expEpoch } });
        Grid.SetColumn(lockBtn, 1);
        expTop.Children.Add(lockBtn);

        _addPathBox = MakeInput("File or folder path to encrypt into vault...");
        var browseAddBtn = MakeButton("Browse...");
        browseAddBtn.Click += async (_, _) =>
        {
            var picked = await StepDialogs.PromptAddTargetsDialogAsync(
                this, _preset, _settings, "Add Directory or File to USB Vault", allowDirectories: true, allowFiles: true);
            if (picked.Count > 0) _addPathBox.Text = string.Join("; ", picked);
        };
        var addVaultBtn = MakeButton("Add to Vault", primary: true);
        addVaultBtn.Click += OnAddFileToVault;

        var addRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"), ColumnSpacing = 8 };
        addRow.Children.Add(_addPathBox);
        Grid.SetColumn(browseAddBtn, 1); addRow.Children.Add(browseAddBtn);
        Grid.SetColumn(addVaultBtn, 2); addRow.Children.Add(addVaultBtn);

        _extractDirBox = MakeInput("Destination folder on computer to decrypt into...");
        var browseExtBtn = MakeButton("Folder...");
        browseExtBtn.Click += async (_, _) =>
        {
            var dirs = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { AllowMultiple = false, Title = "Select Extraction Folder" });
            if (dirs.Count > 0 && StepDialogs.ResolveStorageLocalPath(dirs[0]) is { Length: > 0 } lp) _extractDirBox.Text = lp;
        };
        var extAllBtn = MakeButton("Decrypt All");
        extAllBtn.Click += OnExtractAllFromVault;

        var extRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"), ColumnSpacing = 8 };
        extRow.Children.Add(_extractDirBox);
        Grid.SetColumn(browseExtBtn, 1); extRow.Children.Add(browseExtBtn);
        Grid.SetColumn(extAllBtn, 2); extRow.Children.Add(extAllBtn);

        _expProgFill = new Border
        {
            Height = 10,
            Width = 14,
            HorizontalAlignment = HorizontalAlignment.Left,
            CornerRadius = new CornerRadius(4),
            Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness),
        };
        _expProgTrack = new Border
        {
            Height = 12,
            Width = 724,
            IsVisible = false,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            CornerRadius = new CornerRadius(5),
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            Child = _expProgFill,
        };

        _expStatusTxt = MakeText("", 12, FontWeight.SemiBold, _preset.TxtSecondary);
        _expStatusTxt.IsVisible = false;
        _filesListPanel = new StackPanel { Spacing = 2 };

        _explorerCard = new Border
        {
            Width = 760,
            MaxHeight = 575,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Background = ThemeManager.Brush(_preset.CardBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(16),
            IsVisible = false,
            Child = new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    expTop,
                    addRow,
                    extRow,
                    _expProgTrack,
                    _expStatusTxt,
                    new Border
                    {
                        Background = ThemeManager.Brush(_preset.InputBg),
                        BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(5),
                        Padding = new Thickness(8),
                        Height = 260,
                        Child = new ScrollViewer { Content = _filesListPanel },
                    },
                },
            },
        };
        rootGrid.Children.Add(_explorerCard);
        Content = rootGrid;

        HostSessionLockMonitor.EnsureStarted();
        Action<string> sessionLockHandler = reason =>
        {
            if (!_settings.AutoLockOnScreenLockOrSleep) return;
            Dispatcher.UIThread.Post(() =>
            {
                if (_unlockedDek is not null && Volatile.Read(ref _activeVaultIoCount) == 0)
                {
                    LockVaultSession();
                    _errorTxt.Text = $"Auto-locked for security ({reason}). Re-enter credentials to unseal.";
                    _errorTxt.IsVisible = true;
                }
            });
        };
        HostSessionLockMonitor.SessionLockedOrSuspending += sessionLockHandler;

        _raidPollTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _raidPollTimer.Tick += (_, _) => RefreshLoginMetadata(titleTxt, hwBadge);
        scanGateBtn.Click += (_, _) => RefreshLoginMetadata(titleTxt, hwBadge);
        RefreshLoginMetadata(titleTxt, hwBadge);
        _raidPollTimer.Start();

        Closed += (_, _) =>
        {
            _raidPollTimer.Stop();
            HostSessionLockMonitor.SessionLockedOrSuspending -= sessionLockHandler;
            CryptoEngine.Zeroize(_unlockedDek);
            _unlockedDek = null;
        };
    }

    private void RefreshLoginMetadata(TextBlock titleTxt, Control hwBadge)
    {
        if (CounterForensicCleaner.IsElevatedWipeActiveOnHost())
            return;

        if (_unlockedDek is not null)
        {
            // Live Yank Failsafe: while unlocked (and no active I/O call is mid-flight), verify all RAID-0 USBs remain plugged in!
            if (Volatile.Read(ref _activeVaultIoCount) > 0)
                return;

            var q = UsbVaultEngine.CheckUnlockedVaultQuorum(_activeArrayUuid, _vaultRoot, _requiredMemberCount);
            if (!q.QuorumIntact)
            {
                LockVaultSession();
                if (!string.IsNullOrEmpty(q.ActiveSeedRoot))
                    _vaultRoot = q.ActiveSeedRoot;
                _errorTxt.Text = $"Auto-locked for security: USB drive disconnected ({q.AttachedCount} of {q.RequiredCount} attached). Re-insert into ANY USB port to unlock.";
                _errorTxt.IsVisible = true;
                // Continue below to refresh the Login Gate drive badges immediately!
            }
            else if (_settings.IdleAutoLockMinutes > 0 && HostSessionLockMonitor.GetUserIdleSeconds() >= _settings.IdleAutoLockMinutes * 60.0)
            {
                LockVaultSession();
                _errorTxt.Text = $"Auto-locked after {_settings.IdleAutoLockMinutes} min of inactivity.";
                _errorTxt.IsVisible = true;
            }
            else
            {
                if (!string.IsNullOrEmpty(q.ActiveSeedRoot))
                    _vaultRoot = q.ActiveSeedRoot;
                return;
            }
        }

        try
        {
            if (!File.Exists(Path.Combine(_vaultRoot, UsbVaultEngine.VaultDirName, "vault_header.json"))
                && !string.IsNullOrEmpty(_activeArrayUuid))
            {
                string? reanchored = UsbVaultEngine.FindAnyAttachedMemberRootByArrayUuid(_activeArrayUuid, _vaultRoot);
                if (!string.IsNullOrEmpty(reanchored))
                    _vaultRoot = reanchored;
            }

            var meta = UsbVaultEngine.InspectVaultLoginMetadata(_vaultRoot);
            _activeArrayUuid = meta.ArrayUuid;
            _requiredMemberCount = meta.MemberCount;
            titleTxt.Text = meta.VaultLabel;
            hwBadge.IsVisible = meta.HardwareLocked;
            _totpGroup.IsVisible = meta.TotpRequired;
            _ssoGroup.IsVisible = meta.SsoRequired;
            _recoveryUnlockBtn.IsVisible = meta.RecoveryKeyEnabled;
            _recoveryUnlockBtn.IsEnabled = meta.AllMembersPresent;

            if (meta.MemberCount <= 1)
            {
                _raidStrip.IsVisible = false;
                _unlockBtn.IsEnabled = true;
                _unlockBtn.Content = "Unseal Vault";
            }
            else
            {
                _raidStrip.IsVisible = true;
                _raidHeadTxt.Text = $"RAID-0 ARRAY ({meta.MemberCount}-OF-{meta.MemberCount} REQUIRED)";
                _raidCountTxt.Text = $"{meta.AttachedCount} / {meta.MemberCount} ATTACHED";
                _raidNodesPanel.Children.Clear();
                foreach (var n in meta.MemberNodes)
                {
                    string shortMp = n.Attached
                        ? (n.MountPoint.Length <= 4 ? n.MountPoint : Path.GetFileName(n.MountPoint.TrimEnd(Path.DirectorySeparatorChar)))
                        : "Insert";
                    var chip = new Border
                    {
                        Background = ThemeManager.Brush(_preset.CardBg),
                        BorderBrush = ThemeManager.Brush(n.Attached ? _preset.BorderStrong : _preset.BorderSubtle),
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(4),
                        Padding = new Thickness(8, 3),
                        Margin = new Thickness(0, 0, 5, 4),
                        Child = MakeText($"USB #{n.MemberIndex + 1} · {shortMp}", 11, FontWeight.SemiBold,
                            n.Attached ? _preset.TxtPrimary : _preset.TxtMuted, mono: true),
                    };
                    _raidNodesPanel.Children.Add(chip);
                }
                _unlockBtn.IsEnabled = meta.AllMembersPresent;
                _unlockBtn.Content = meta.AllMembersPresent
                    ? $"Unseal {meta.MemberCount}-Drive Vault"
                    : $"Attach All {meta.MemberCount} USB Drives ({meta.AttachedCount}/{meta.MemberCount})";
            }
        }
        catch (Exception ex)
        {
            _errorTxt.Text = ex.Message;
            _errorTxt.IsVisible = true;
        }
    }

    private async void OnUnlockClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (!_unlockBtn.IsEnabled) return;
        string prevLabel = _unlockBtn.Content?.ToString() ?? "Unseal Vault";
        _unlockBtn.IsEnabled = false;
        _unlockBtn.Content = "Unsealing…";
        Interlocked.Increment(ref _activeVaultIoCount);
        try
        {
            string rootSnap = _vaultRoot;
            string pwSnap = _passBox.Text ?? "";
            string totpSnap = _totpBox.Text ?? "";
            string ssoSnap = _ssoSubjectBox.Text ?? "";

            _errorTxt.IsVisible = false;
            _loginProgTrack.IsVisible = true;
            _loginProgFill.Width = 24;
            _loginProgTxt.Text = "Deriving Argon2id & ML-KEM-1024 keyslots across USB array…";
            _loginProgTxt.IsVisible = true;

            using var sink = OperationProgressContext.PushSink((pct, msg) =>
                Dispatcher.UIThread.Post(() =>
                {
                    _loginProgFill.Width = Math.Max(18.0, (416.0 * Math.Clamp(pct, 0, 100)) / 100.0);
                    if (!string.IsNullOrWhiteSpace(msg)) _loginProgTxt.Text = $"{pct}% — {msg}";
                }));

            var (dek, info, listed) = await Task.Run(() =>
            {
                OperationProgressContext.Report(15, "Verifying PQC keyslots across attached USB drives…");
                var (d, inf) = UsbVaultEngine.AuthenticateUsbVault(rootSnap, pwSnap, totpSnap, ssoSnap);
                OperationProgressContext.Report(85, "Reading & verifying encrypted RAID-0 index…");
                var fl = UsbVaultEngine.VaultListFiles(rootSnap, d);
                return (d, inf, fl);
            });

            _unlockedDek = dek;
            _lattice.IsDeniedState = false;
            _errorTxt.IsVisible = false;
            _loginCard.IsVisible = false;
            _explorerCard.IsVisible = true;

            int mCnt = info["member_count"]?.GetValue<int>() ?? 1;
            _requiredMemberCount = mCnt;
            _activeArrayUuid = info["array_uuid"]?.GetValue<string>() ?? _activeArrayUuid;
            int epoch = info["pfs_ratchet_epoch"]?.GetValue<int>() ?? 2;
            _expTitle.Text = info["vault_label"]?.GetValue<string>() ?? "Unlocked PQC USB Vault";
            _expEpoch.Text = $"PFS Ratchet Epoch: #{epoch} · {(mCnt > 1 ? $"{mCnt}-Drive RAID-0" : "Single USB")}";
            RenderFilesList(listed);
        }
        catch (Exception ex)
        {
            _lattice.IsDeniedState = true;
            _errorTxt.Text = ex.Message.StartsWith("Quantum RAID-0 Array incomplete", StringComparison.Ordinal)
                ? ex.Message
                : "Authentication denied.";
            _errorTxt.IsVisible = true;
        }
        finally
        {
            _loginProgTrack.IsVisible = false;
            _loginProgTxt.IsVisible = false;
            Interlocked.Decrement(ref _activeVaultIoCount);
            if (_unlockedDek is null)
            {
                _unlockBtn.Content = prevLabel;
                _unlockBtn.IsEnabled = true;
            }
        }
    }

    private async void OnRecoveryUnlockClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        string? recKey = await StepDialogs.PromptRecoveryKeyUnlockAsync(this, _preset, _settings, _expTitle.Text ?? "USB Vault");
        if (string.IsNullOrWhiteSpace(recKey)) return;

        _recoveryUnlockBtn.IsEnabled = false;
        Interlocked.Increment(ref _activeVaultIoCount);
        try
        {
            string rootSnap = _vaultRoot;
            var (dek, info, listed) = await Task.Run(() =>
            {
                var (d, inf) = UsbVaultEngine.AuthenticateUsbVaultWithRecoveryKey(rootSnap, recKey);
                var fl = UsbVaultEngine.VaultListFiles(rootSnap, d);
                return (d, inf, fl);
            });

            _unlockedDek = dek;
            _lattice.IsDeniedState = false;
            _errorTxt.IsVisible = false;
            _loginCard.IsVisible = false;
            _explorerCard.IsVisible = true;

            int mCnt = info["member_count"]?.GetValue<int>() ?? 1;
            _requiredMemberCount = mCnt;
            _activeArrayUuid = info["array_uuid"]?.GetValue<string>() ?? _activeArrayUuid;
            _expTitle.Text = info["vault_label"]?.GetValue<string>() ?? "Recovered PQC USB Vault";
            _expEpoch.Text = $"UNLOCKED VIA EMERGENCY RECOVERY KEY · {(mCnt > 1 ? $"{mCnt}-Drive RAID-0" : "Single USB")}";
            RenderFilesList(listed);
        }
        catch (Exception ex)
        {
            _lattice.IsDeniedState = true;
            _errorTxt.Text = ex.Message;
            _errorTxt.IsVisible = true;
        }
        finally
        {
            _loginProgTrack.IsVisible = false;
            _loginProgTxt.IsVisible = false;
            Interlocked.Decrement(ref _activeVaultIoCount);
            _recoveryUnlockBtn.IsEnabled = true;
        }
    }

    private async void OnAddFileToVault(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (_unlockedDek is null || string.IsNullOrWhiteSpace(_addPathBox.Text)) return;
        Interlocked.Increment(ref _activeVaultIoCount);
        try
        {
            var (validTargets, parseErr) = StepDialogs.ParseAndValidateManualTargetPaths(_addPathBox.Text);
            if (parseErr is not null)
                throw new ArgumentException(parseErr);
            string rootSnap = _vaultRoot;
            byte[] dekSnap = _unlockedDek;
            _expProgTrack.IsVisible = true;
            _expProgFill.Width = 36;
            _expProgFill.Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness);
            _expStatusTxt.Foreground = ThemeManager.Brush(_preset.TxtSecondary);
            _expStatusTxt.Text = "Streaming & striping encrypted blocks across vault…";
            _expStatusTxt.IsVisible = true;

            using var sink = OperationProgressContext.PushSink((pct, msg) =>
                Dispatcher.UIThread.Post(() =>
                {
                    _expProgFill.Width = Math.Max(18.0, (722.0 * Math.Clamp(pct, 0, 100)) / 100.0);
                    if (!string.IsNullOrWhiteSpace(msg)) _expStatusTxt.Text = $"{pct}% — {msg}";
                }));

            var (count, listed) = await Task.Run(() =>
            {
                int c = UsbVaultEngine.VaultStoreFiles(rootSnap, dekSnap, validTargets);
                var fl = UsbVaultEngine.VaultListFiles(rootSnap, dekSnap);
                return (c, fl);
            });
            RenderFilesList(listed);
            _expProgFill.Width = 722;
            _expProgFill.Background = ThemeManager.Brush("#10B981");
            _expStatusTxt.Foreground = ThemeManager.Brush("#15803D");
            _expStatusTxt.Text = $"✓ 100% — Stored encrypted blocks across vault ({count} total file(s)).";
        }
        catch (Exception ex)
        {
            _expProgTrack.IsVisible = true;
            _expProgFill.Width = 722;
            _expProgFill.Background = ThemeManager.Brush("#DC2626");
            _expStatusTxt.Foreground = ThemeManager.Brush("#DC2626");
            _expStatusTxt.Text = $"✕ Error: {ex.Message}";
            _expStatusTxt.IsVisible = true;
        }
        finally
        {
            _loginProgTrack.IsVisible = false;
            _loginProgTxt.IsVisible = false;
            Interlocked.Decrement(ref _activeVaultIoCount);
        }
    }

    private async void OnExtractAllFromVault(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (_unlockedDek is null || string.IsNullOrWhiteSpace(_extractDirBox.Text)) return;
        Interlocked.Increment(ref _activeVaultIoCount);
        try
        {
            string cleanedDest = Environment.ExpandEnvironmentVariables(_extractDirBox.Text.Trim().Trim('"').Trim());
            string outD = UsbVaultEngine.ValidateSafeExtractionDestination(cleanedDest);
            string rootSnap = _vaultRoot;
            byte[] dekSnap = _unlockedDek;
            _expProgTrack.IsVisible = true;
            _expProgFill.Width = 36;
            _expProgFill.Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness);
            _expStatusTxt.Foreground = ThemeManager.Brush(_preset.TxtSecondary);
            _expStatusTxt.Text = "Reassembling & verifying encrypted stripes…";
            _expStatusTxt.IsVisible = true;

            using var sink = OperationProgressContext.PushSink((pct, msg) =>
                Dispatcher.UIThread.Post(() =>
                {
                    _expProgFill.Width = Math.Max(18.0, (722.0 * Math.Clamp(pct, 0, 100)) / 100.0);
                    if (!string.IsNullOrWhiteSpace(msg)) _expStatusTxt.Text = $"{pct}% — {msg}";
                }));

            var list = await Task.Run(() => UsbVaultEngine.VaultExtractFiles(rootSnap, dekSnap, outD));
            _expProgFill.Width = 722;
            _expProgFill.Background = ThemeManager.Brush("#10B981");
            _expStatusTxt.Foreground = ThemeManager.Brush("#15803D");
            _expStatusTxt.Text = $"✓ 100% — Decrypted & verified {list.Count} file(s) -> {outD}";
        }
        catch (Exception ex)
        {
            _expProgTrack.IsVisible = true;
            _expProgFill.Width = 722;
            _expProgFill.Background = ThemeManager.Brush("#DC2626");
            _expStatusTxt.Foreground = ThemeManager.Brush("#DC2626");
            _expStatusTxt.Text = $"✕ Error: {ex.Message}";
            _expStatusTxt.IsVisible = true;
        }
        finally
        {
            _loginProgTrack.IsVisible = false;
            _loginProgTxt.IsVisible = false;
            Interlocked.Decrement(ref _activeVaultIoCount);
        }
    }

    private void LockVaultSession()
    {
        CryptoEngine.Zeroize(_unlockedDek);
        _unlockedDek = null;
        _passBox.Text = "";
        _totpBox.Text = "";
        _explorerCard.IsVisible = false;
        _loginCard.IsVisible = true;
    }

    private void RenderFilesList(IReadOnlyList<VaultFileItem> files)
    {
        _filesListPanel.Children.Clear();
        var hdr = new Grid { ColumnDefinitions = new ColumnDefinitions("*,105,70,130") };
        hdr.Children.Add(MakeText("Encrypted Path", 11.5, FontWeight.Bold, _preset.TxtSecondary));
        var hSz = MakeText("Bytes", 11.5, FontWeight.Bold, _preset.TxtSecondary); hSz.HorizontalAlignment = HorizontalAlignment.Right;
        Grid.SetColumn(hSz, 1); hdr.Children.Add(hSz);
        var hSt = MakeText("Stripes", 11.5, FontWeight.Bold, _preset.TxtSecondary); hSt.HorizontalAlignment = HorizontalAlignment.Right;
        Grid.SetColumn(hSt, 2); hdr.Children.Add(hSt);
        var hBl = MakeText("  BLAKE3", 11.5, FontWeight.Bold, _preset.TxtSecondary);
        Grid.SetColumn(hBl, 3); hdr.Children.Add(hBl);
        _filesListPanel.Children.Add(hdr);

        if (files.Count == 0)
        {
            _filesListPanel.Children.Add(MakeText("Vault unlocked and empty — add files or folders above.", 12, FontWeight.Normal, _preset.TxtMuted));
            return;
        }

        foreach (var f in files)
        {
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,105,70,130"), Margin = new Thickness(0, 3, 0, 0) };
            row.Children.Add(MakeText(f.RelPath, 12, FontWeight.Normal, _preset.TxtPrimary));
            var cSz = MakeText(f.Size.ToString("N0"), 12, FontWeight.Normal, _preset.TxtSecondary, mono: true);
            cSz.HorizontalAlignment = HorizontalAlignment.Right;
            Grid.SetColumn(cSz, 1); row.Children.Add(cSz);
            var cSt = MakeText(f.StripeCount.ToString("N0"), 12, FontWeight.Normal, _preset.TxtSecondary, mono: true);
            cSt.HorizontalAlignment = HorizontalAlignment.Right;
            Grid.SetColumn(cSt, 2); row.Children.Add(cSt);
            var cBl = MakeText("  " + f.Blake3[..12] + "..", 12, FontWeight.Normal, _preset.TxtMuted, mono: true);
            Grid.SetColumn(cBl, 3); row.Children.Add(cBl);
            _filesListPanel.Children.Add(row);
        }
    }

    private TextBlock MakeText(string txt, double size, FontWeight weight, string hex, bool mono = false) =>
        new()
        {
            Text = txt,
            FontSize = size,
            FontWeight = weight,
            Foreground = ThemeManager.Brush(hex),
            FontFamily = mono ? new FontFamily("Consolas, JetBrains Mono, monospace") : FontFamily.Default,
        };

    private Border MakeMetaChip(string txt) =>
        new()
        {
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(8, 3),
            Child = MakeText(txt, 11, FontWeight.SemiBold, _preset.TxtMuted),
        };

    private StackPanel MakeField(string label, Control input) =>
        new()
        {
            Spacing = 4,
            Children = { MakeText(label, 11.5, FontWeight.SemiBold, _preset.TxtSecondary), input },
        };

    private TextBox MakeInput(string watermark, bool password = false, bool mono = false) =>
        new()
        {
            Watermark = watermark,
            Height = 32,
            FontSize = _settings.FontBodyPx,
            PasswordChar = password ? '●' : '\0',
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderSubtle),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(9, 5),
            FontFamily = mono ? new FontFamily("Consolas, JetBrains Mono, monospace") : FontFamily.Default,
        };

    private Button MakeButton(string label, bool primary = false, bool danger = false)
    {
        var btn = new Button
        {
            Content = label,
            Height = 32,
            Padding = new Thickness(13, 0),
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(5),
            FontSize = 12.5,
            FontWeight = FontWeight.SemiBold,
            Background = primary
                ? ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness)
                : (danger ? ThemeManager.Brush("#991B1B") : ThemeManager.Brush(_preset.MenuBg)),
            Foreground = primary || danger
                ? ThemeManager.Brush("#FFFFFF")
                : ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = primary
                ? ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness)
                : (danger ? ThemeManager.Brush("#B91C1C") : ThemeManager.Brush(_preset.BorderStrong)),
            BorderThickness = new Thickness(1),
        };
        btn.Classes.Add("pqc-lift");
        btn.Classes.Add(primary ? "pqc-primary" : (danger ? "pqc-danger" : "pqc-secondary"));
        return btn;
    }
}
