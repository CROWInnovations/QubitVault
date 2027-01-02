using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Pqc7Zip.Core;

namespace Pqc7Zip.App;

/// <summary>
/// Compact Standalone PQC App Vault Unlock Gate & Live Session Auto-Seal Shield Window.
/// - Invoked directly by vaulted application shortcuts ("QubitVault.exe" gui --app-vault "&lt;vaultId&gt;") or MainWindow.
/// - Prompts ONLY for the configured factor(s): Password, Windows Hello (TPM/PIN/Biometric), 6-Digit Phone Authenticator
///   Code Only (TPM-bound), or Dual-Factor.
/// - Once the isolated application starts, transitions into a compact minimizable shield monitor that automatically
///   re-seals (.qvault.new -> .qvault) and 3-pass shreds the cleartext session & isolated TEMP folder the moment the
///   application exits, when Win+L locks the screen, when the PC sleeps, or when the user clicks "Close App & Seal Now".
/// </summary>
public sealed class AppVaultLauncherWindow : Window
{
    private readonly string _vaultId;
    private readonly FortressUiSettings _settings;
    private readonly FortressThemePreset _preset;
    private readonly bool _closeWhenSealed;
    private readonly bool _startInUnvaultMode;
    private readonly string? _stateDirOverride;
    private AppVaultSummary? _summary;
    private AppVaultActiveSession? _activeSession;
    private int _sealingInProgress;
    private CancellationTokenSource? _watchCts;
    private readonly Action<string> _lockHandler;

    public event Action? VaultStateChanged;

    public AppVaultLauncherWindow(
        string vaultId,
        FortressUiSettings? settings = null,
        bool closeWhenSealed = true,
        bool startInUnvaultMode = false,
        string? stateDirOverride = null)
    {
        _vaultId = vaultId;
        _settings = settings ?? ThemeManager.Load();
        _preset = ThemeManager.GetPreset(_settings.ThemeId);
        _closeWhenSealed = closeWhenSealed;
        _startInUnvaultMode = startInUnvaultMode;
        _stateDirOverride = stateDirOverride;

        HostSessionLockMonitor.EnsureStarted();
        _lockHandler = OnHostLockedOrSuspending;
        HostSessionLockMonitor.SessionLockedOrSuspending += _lockHandler;

        Icon = BrandAssets.GetWindowIcon();
        Width = 530;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        ShowInTaskbar = true;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness);
        FontSize = _settings.FontBodyPx;
        ThemeManager.ApplyInteractiveHoverStyles(this, _preset, _settings);

        Closing += (_, e) =>
        {
            // While the unlocked application is actively running in the background, NEVER kill the user's app
            // if a window-close event occurs — stay completely hidden in the background until the app itself exits!
            if (_activeSession is not null && Volatile.Read(ref _sealingInProgress) == 0)
            {
                e.Cancel = true;
                ShowInTaskbar = false;
                Hide();
            }
            else if (Volatile.Read(ref _sealingInProgress) != 0 && _activeSession is not null)
            {
                // Prevent interrupting an active 3-pass re-seal mid-write
                e.Cancel = true;
            }
        };

        Closed += (_, _) =>
        {
            StopBackgroundSessionMonitor();
            HostSessionLockMonitor.SessionLockedOrSuspending -= _lockHandler;
        };

        _summary = AppVaultEngine.ListAppVaults(_stateDirOverride).FirstOrDefault(v => string.Equals(v.VaultId, _vaultId, StringComparison.OrdinalIgnoreCase));
        if (_summary is not null)
        {
            try
            {
                string? badgedIco = Directory.Exists(_summary.VaultDir)
                    ? (Directory.EnumerateFiles(_summary.VaultDir, "app_vault_v3_badge_*.*").FirstOrDefault()
                       ?? Directory.EnumerateFiles(_summary.VaultDir, "app_vault_v2_badge_*.*").FirstOrDefault()
                       ?? Directory.EnumerateFiles(_summary.VaultDir, "app_vault_badge_*.*").FirstOrDefault())
                    : null;
                if (!string.IsNullOrEmpty(badgedIco) && File.Exists(badgedIco))
                {
                    using var icoFs = File.OpenRead(badgedIco);
                    Icon = new WindowIcon(icoFs);
                }
            }
            catch { }
        }
        Title = _summary is null
            ? "QZip · Qubit Vault PQC App Vault"
            : (_startInUnvaultMode
                ? $"QZip · Unvault & Restore {_summary.AppName}"
                : $"QZip · Unlock {_summary.AppName}");
        BuildUnlockGateUi();
    }

    private void BuildUnlockGateUi()
    {
        if (_summary is null)
        {
            var errPanel = new StackPanel { Spacing = 12, Margin = new Thickness(24, 22) };
            errPanel.Children.Add(Txt("App Vault Not Found", 19, FontWeight.Bold, "#DC2626"));
            errPanel.Children.Add(Txt($"No PQC App Vault with ID '{_vaultId}' was found in your local vault store.", 13, FontWeight.Normal, _preset.TxtSecondary, wrap: true));
            var closeBtn = MakeBtn("Close", primary: true);
            closeBtn.Click += (_, _) => Close();
            errPanel.Children.Add(closeBtn);
            Content = errPanel;
            return;
        }

        // Safety belt: if opened in launch mode while the app is ALREADY unlocked and running, focus the running app
        // and close this gate without ever prompting or locking!
        if (!_startInUnvaultMode &&
            _summary.CurrentlyUnlocked &&
            _summary.HasRunningAppProcesses &&
            AppVaultEngine.TryFocusOrActivateAlreadyRunningAppVault(_vaultId, _stateDirOverride))
        {
            ShowInTaskbar = false;
            Dispatcher.UIThread.Post(Close);
            return;
        }

        var mode = _summary.AuthMode;
        bool needPw = mode is AppVaultAuthMode.PasswordOnly or AppVaultAuthMode.PasswordAndTotp;
        bool needHello = mode is AppVaultAuthMode.WindowsHelloTpm or AppVaultAuthMode.WindowsHelloAndTotp;
        bool needTotp = mode is AppVaultAuthMode.TotpOnlyTpm or AppVaultAuthMode.PasswordAndTotp or AppVaultAuthMode.WindowsHelloAndTotp;

        var root = new StackPanel { Spacing = 11, Margin = new Thickness(24, 20) };

        var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, VerticalAlignment = VerticalAlignment.Center };
        if (BrandAssets.GetCrowEmblemBitmap() is { } logo)
            titleRow.Children.Add(new Image { Source = logo, Width = 34, Height = 34 });
        titleRow.Children.Add(new StackPanel
        {
            Spacing = 2,
            Children =
            {
                Txt(_startInUnvaultMode ? $"Unvault & Restore {_summary.AppName}" : $"Unlock {_summary.AppName}", 19, FontWeight.Bold, _preset.TxtPrimary),
                Txt($"QZip · Qubit Vault · {DescribeAuthMode(mode)}", 12.5, FontWeight.Medium, _preset.IsLight ? "#5326BA" : "#C4B5FD"),
            },
        });
        root.Children.Add(titleRow);

        if (_startInUnvaultMode)
        {
            root.Children.Add(Txt(
                $"Authenticate below to permanently remove '{_summary.AppName}' from its PQC App Vault and restore its program & AppData folders and shortcut back to normal.",
                12.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true));
        }

        root.Children.Add(new Border
        {
            Height = 1,
            Background = ThemeManager.Brush(_preset.BorderSubtle),
            Margin = new Thickness(0, 2),
        });

        var formBody = new StackPanel { Spacing = 10 };

        TextBox? pwBox = null;
        if (needPw)
        {
            formBody.Children.Add(Txt("App Vault Passphrase", 12.5, FontWeight.Medium, _preset.TxtPrimary));
            pwBox = MakeInput("Enter passphrase…", password: true);
            formBody.Children.Add(pwBox);
        }

        TextBox? totpBox = null;
        if (needTotp)
        {
            string totpLabel = mode == AppVaultAuthMode.TotpOnlyTpm
                ? "6-Digit Phone Authenticator Code (Hardware-TPM Bound)"
                : "6-Digit Phone Authenticator Code (2FA)";
            formBody.Children.Add(Txt(totpLabel, 12.5, FontWeight.Medium, _preset.TxtPrimary));
            totpBox = MakeInput("000000", mono: true);
            totpBox.MaxLength = 8;
            formBody.Children.Add(totpBox);
        }

        if (needHello)
        {
            formBody.Children.Add(Txt(
                "Windows Hello / Windows Security will prompt to verify your PIN or biometric and unseal this PC's TPM PQC key.",
                12.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true));
        }

        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;
        formBody.Children.Add(errTxt);

        // Live 0–100% Streaming Progress Section (shown immediately on Unlock, Unvault, or Force Stop & Seal!)
        const double barWidth = 480.0;
        var progHeadTxt = Txt("Working…", 14, FontWeight.Bold, _preset.TxtPrimary);
        var progPctTxt = new TextBlock
        {
            Text = "2%  ·  0.0s",
            FontSize = 12.5,
            FontWeight = FontWeight.Bold,
            Foreground = ThemeManager.Brush(_preset.IsLight ? "#5326BA" : "#C4B5FD"),
            FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace"),
            HorizontalAlignment = HorizontalAlignment.Right,
        };
        var progTopGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        progTopGrid.Children.Add(progHeadTxt);
        Grid.SetColumn(progPctTxt, 1);
        progTopGrid.Children.Add(progPctTxt);

        var progFill = new Border
        {
            Height = 13,
            Width = 14,
            HorizontalAlignment = HorizontalAlignment.Left,
            CornerRadius = new CornerRadius(5),
            Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness),
        };
        var progTrack = new Border
        {
            Height = 15,
            Width = barWidth + 2,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            CornerRadius = new CornerRadius(6),
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            Child = progFill,
        };
        var progStageTxt = new TextBlock
        {
            Text = "Preparing PQC container…",
            Height = 20,
            MaxLines = 1,
            FontSize = 12.5,
            FontWeight = FontWeight.Medium,
            Foreground = ThemeManager.Brush(_preset.TxtSecondary),
            TextWrapping = TextWrapping.NoWrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        var progCancelBtn = MakeBtn("Cancel Operation", danger: true);
        progCancelBtn.Height = 36;
        CancellationTokenSource? activeOpCts = null;
        progCancelBtn.Click += (_, _) =>
        {
            if (activeOpCts is not null && !activeOpCts.IsCancellationRequested)
            {
                progCancelBtn.IsEnabled = false;
                progCancelBtn.Content = "Cancelling Safely…";
                try { activeOpCts.Cancel(); } catch { }
            }
        };

        var progSection = new StackPanel
        {
            Spacing = 8,
            IsVisible = false,
            Children = { progTopGrid, progTrack, progStageTxt, progCancelBtn },
        };

        string btnLabel = _startInUnvaultMode
            ? (needHello ? $"Verify Windows Hello & Unvault {_summary.AppName}" : $"Unvault & Restore {_summary.AppName}")
            : (needHello ? $"Verify Windows Hello & Launch {_summary.AppName}" : $"Unlock & Launch {_summary.AppName}");
        var cancelBtn = MakeBtn("Cancel");
        var launchBtn = MakeBtn(btnLabel, primary: !_startInUnvaultMode, danger: _startInUnvaultMode);
        Button? unvaultSecondaryBtn = null;
        if (!_startInUnvaultMode)
        {
            unvaultSecondaryBtn = MakeBtn($"Unvault & Restore Normal {_summary.AppName} (Remove Vault)…");
            unvaultSecondaryBtn.Height = 34;
            unvaultSecondaryBtn.FontSize = 12.5;
            unvaultSecondaryBtn.FontWeight = FontWeight.Medium;
        }

        Button? forceStopBtn = null;
        if (_summary.CurrentlyUnlocked)
        {
            forceStopBtn = MakeBtn($"Force Stop & Seal {_summary.AppName} (Ready State)", danger: true);
            forceStopBtn.Height = 34;
            forceStopBtn.FontSize = 12.5;
        }

        void SetControlsEnabled(bool enabled)
        {
            launchBtn.IsEnabled = enabled;
            cancelBtn.IsEnabled = enabled;
            if (unvaultSecondaryBtn is not null)
                unvaultSecondaryBtn.IsEnabled = enabled;
            if (forceStopBtn is not null)
                forceStopBtn.IsEnabled = enabled;
        }

        async Task<(bool Ok, T? Result, Exception? Err)> RunWithInlineProgressAsync<T>(
            string headerLabel,
            bool allowCancel,
            Func<Task<T>> work)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            int curPct = 2;
            long lastPostMs = 0;
            using var cts = new CancellationTokenSource();
            activeOpCts = allowCancel ? cts : null;

            formBody.IsVisible = false;
            progSection.IsVisible = true;
            progHeadTxt.Text = headerLabel;
            progFill.Width = Math.Max(12.0, barWidth * 0.03);
            progFill.Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness);
            progPctTxt.Text = "2%  ·  0.0s";
            progStageTxt.Text = "Starting…";
            progCancelBtn.IsVisible = allowCancel;
            progCancelBtn.IsEnabled = allowCancel;
            progCancelBtn.Content = "Cancel Operation";

            var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
            timer.Tick += (_, _) =>
            {
                progPctTxt.Text = cts.IsCancellationRequested
                    ? $"CANCELLING  ·  {sw.Elapsed.TotalSeconds:F1}s"
                    : $"{curPct}%  ·  {sw.Elapsed.TotalSeconds:F1}s";
            };
            timer.Start();

            try
            {
                using var scope = OperationProgressContext.PushScope((pct, msg) =>
                {
                    long now = sw.ElapsedMilliseconds;
                    if (pct < 99 && now - Interlocked.Read(ref lastPostMs) < 30)
                        return;
                    Interlocked.Exchange(ref lastPostMs, now);
                    Dispatcher.UIThread.Post(() =>
                    {
                        curPct = Math.Clamp(Math.Max(curPct, pct), 2, 99);
                        progFill.Width = Math.Max(12.0, (barWidth * curPct) / 100.0);
                        progPctTxt.Text = $"{curPct}%  ·  {sw.Elapsed.TotalSeconds:F1}s";
                        if (!string.IsNullOrWhiteSpace(msg))
                            progStageTxt.Text = StepDialogs.CompactStageMiddle(msg, 66);
                    });
                }, allowCancel ? cts.Token : CancellationToken.None);

                T val = await work();
                progFill.Width = barWidth;
                progFill.Background = ThemeManager.Brush("#10B981");
                progPctTxt.Text = $"100%  ·  {sw.Elapsed.TotalSeconds:F1}s";
                progStageTxt.Text = "✓ 100% Complete.";
                return (true, val, null);
            }
            catch (Exception ex)
            {
                formBody.IsVisible = true;
                progSection.IsVisible = false;
                return (false, default, ex);
            }
            finally
            {
                timer.Stop();
                activeOpCts = null;
            }
        }

        bool ValidateTypedInputs(out string pw, out string code)
        {
            pw = pwBox?.Text ?? "";
            code = (totpBox?.Text ?? "").Trim().Replace(" ", "");
            if (needPw && string.IsNullOrEmpty(pw))
            {
                errTxt.Text = "Enter your App Vault passphrase above first.";
                errTxt.IsVisible = true;
                pwBox?.Focus();
                return false;
            }
            if (needTotp && code.Length < 6)
            {
                errTxt.Text = "Enter the 6-digit code from your phone Authenticator app.";
                errTxt.IsVisible = true;
                totpBox?.Focus();
                return false;
            }
            errTxt.IsVisible = false;
            return true;
        }

        async Task ExecuteUnvaultAsync()
        {
            if (!launchBtn.IsEnabled || _summary is null) return;
            if (!ValidateTypedInputs(out string pw, out string code)) return;

            string openNotice = _summary.CurrentlyUnlocked
                ? $"\n\nNote: QZip will automatically stop any lingering '{_summary.AppName}' background processes/services and save open session files before restoring."
                : "";

            bool confirmed = await StepDialogs.ConfirmAsync(
                this,
                _preset,
                _settings,
                $"Unvault & Restore '{_summary.AppName}'?",
                $"This will verify your credentials, permanently remove the PQC App Vault for '{_summary.AppName}', and restore its program & AppData folders and shortcut back to normal unencrypted storage on disk.{openNotice}\n\nContinue?",
                $"Unvault {_summary.AppName}",
                destructive: true);
            if (!confirmed)
                return;

            SetControlsEnabled(false);
            IntPtr hwnd = TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
            string vid = _summary.VaultId;
            string appLabel = _summary.AppName;

            var (ok, _, err) = await RunWithInlineProgressAsync(
                $"Unvaulting & Restoring {appLabel}…",
                allowCancel: true,
                () => Task.Run(() =>
                {
                    AppVaultEngine.RestoreUnvaultedApplication(
                        vid,
                        passphrase: pw,
                        totpCode: code,
                        windowsHelloAlreadyVerified: false,
                        parentHwnd: hwnd,
                        stateDirOverride: _stateDirOverride);
                    return true;
                }));

            if (ok)
            {
                if (pwBox is not null) pwBox.Text = "";
                if (totpBox is not null) totpBox.Text = "";
                VaultStateChanged?.Invoke();
                await StepDialogs.ShowAlertAsync(
                    this,
                    _preset,
                    _settings,
                    "Application Unvaulted & Restored",
                    $"'{appLabel}' and its AppData folders were restored back to normal unvaulted storage, and its shortcut now opens normally without a vault prompt.",
                    "Done");
                Close();
            }
            else
            {
                errTxt.Text = err is OperationCanceledException
                    ? "Unvault operation cancelled cleanly — vault remains intact and encrypted."
                    : (err?.Message ?? "Unvault failed.");
                errTxt.IsVisible = true;
                SetControlsEnabled(true);
            }
        }

        async Task ExecuteUnlockAsync()
        {
            if (_startInUnvaultMode)
            {
                await ExecuteUnvaultAsync();
                return;
            }
            if (!launchBtn.IsEnabled || _summary is null) return;
            if (!ValidateTypedInputs(out string pw, out string code)) return;

            SetControlsEnabled(false);
            IntPtr hwnd = TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
            string vid = _summary.VaultId;
            string appLabel = _summary.AppName;

            var (ok, session, err) = await RunWithInlineProgressAsync(
                $"Unsealing & Launching {appLabel}…",
                allowCancel: true,
                () => Task.Run(() => AppVaultEngine.UnlockAndLaunchAppVault(
                    vid,
                    passphrase: pw,
                    totpCode: code,
                    windowsHelloAlreadyVerified: false,
                    parentHwnd: hwnd,
                    launchProcess: true,
                    stateDirOverride: _stateDirOverride)));

            if (ok && session is not null)
            {
                if (pwBox is not null) pwBox.Text = "";
                if (totpBox is not null) totpBox.Text = "";
                _activeSession = session;
                VaultStateChanged?.Invoke();
                PrepareAutoSealProgressUi(session);

                // Completely disappear from screen, taskbar, and Alt+Tab while the user uses their unlocked app!
                // Zero window clutter — only pops up a compact 0–100% progress bar when the app closes (or Win+L locks) to re-seal.
                ShowInTaskbar = false;
                Hide();
                StartBackgroundSessionMonitor();
            }
            else
            {
                errTxt.Text = err is OperationCanceledException
                    ? "Unlock cancelled cleanly — vault remains sealed."
                    : (err?.Message ?? "Unlock failed.");
                errTxt.IsVisible = true;
                SetControlsEnabled(true);
            }
        }

        cancelBtn.Click += (_, _) => Close();
        launchBtn.Click += async (_, _) => await ExecuteUnlockAsync();
        if (unvaultSecondaryBtn is not null)
            unvaultSecondaryBtn.Click += async (_, _) => await ExecuteUnvaultAsync();
        if (forceStopBtn is not null)
        {
            forceStopBtn.Click += async (_, _) =>
            {
                if (_summary is null) return;
                SetControlsEnabled(false);
                string vid = _summary.VaultId;
                string appLabel = _summary.AppName;

                var (ok, _, err) = await RunWithInlineProgressAsync(
                    $"Stopping & Sealing {appLabel}…",
                    allowCancel: false,
                    () => Task.Run(() => AppVaultEngine.ForceStopAndSealAppVault(vid, _stateDirOverride)));

                formBody.IsVisible = true;
                progSection.IsVisible = false;
                if (ok)
                {
                    _summary = AppVaultEngine.ListAppVaults(_stateDirOverride)
                        .FirstOrDefault(v => string.Equals(v.VaultId, vid, StringComparison.OrdinalIgnoreCase));
                    VaultStateChanged?.Invoke();
                    forceStopBtn.IsVisible = false;
                    await StepDialogs.ShowAlertAsync(
                        this,
                        _preset,
                        _settings,
                        "Application Stopped & Vault Sealed",
                        $"'{appLabel}' background processes were stopped and its session was safely re-sealed. It is now in a ready state to launch or unvault.",
                        "OK");
                }
                else if (err is not null)
                {
                    errTxt.Text = err.Message;
                    errTxt.IsVisible = true;
                }
                SetControlsEnabled(true);
            };
        }

        KeyDown += async (_, e) =>
        {
            if (_activeSession is not null) return;
            if (e.Key == Key.Escape)
            {
                if (activeOpCts is not null && !activeOpCts.IsCancellationRequested)
                {
                    try { activeOpCts.Cancel(); } catch { }
                }
                else if (cancelBtn.IsEnabled)
                {
                    Close();
                }
            }
            else if (e.Key == Key.Enter && launchBtn.IsEnabled && formBody.IsVisible)
            {
                e.Handled = true;
                await ExecuteUnlockAsync();
            }
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("0.40*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(launchBtn, 1);
        btnRow.Children.Add(launchBtn);
        formBody.Children.Add(btnRow);

        if (forceStopBtn is not null)
            formBody.Children.Add(forceStopBtn);
        if (unvaultSecondaryBtn is not null)
            formBody.Children.Add(unvaultSecondaryBtn);

        root.Children.Add(formBody);
        root.Children.Add(progSection);

        Content = root;
        Opened += (_, _) =>
        {
            if (pwBox is not null) pwBox.Focus();
            else if (totpBox is not null) totpBox.Focus();
            else launchBtn.Focus();
        };
    }

    private TextBlock? _liveMonitorStatusTxt;
    private TextBlock? _liveSealPctTxt;
    private Border? _liveSealBarTrack;
    private Border? _liveSealBarFill;

    private void PrepareAutoSealProgressUi(AppVaultActiveSession session)
    {
        Title = $"QZip · Sealing {session.AppName} Vault…";
        var root = new StackPanel { Spacing = 10, Margin = new Thickness(24, 20) };

        var headTxt = Txt($"Sealing {session.AppName} Back Into Qubit Vault…", 17, FontWeight.Bold, _preset.TxtPrimary);
        _liveSealPctTxt = new TextBlock
        {
            Text = "3%  ·  0.0s",
            FontSize = 12.5,
            FontWeight = FontWeight.Bold,
            Foreground = ThemeManager.Brush(_preset.IsLight ? "#5326BA" : "#C4B5FD"),
            FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace"),
            HorizontalAlignment = HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center,
        };
        var topRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        topRow.Children.Add(headTxt);
        Grid.SetColumn(_liveSealPctTxt, 1);
        topRow.Children.Add(_liveSealPctTxt);
        root.Children.Add(topRow);

        _liveSealBarFill = new Border
        {
            Height = 13,
            Width = 14,
            HorizontalAlignment = HorizontalAlignment.Left,
            CornerRadius = new CornerRadius(5),
            Background = ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness),
        };
        _liveSealBarTrack = new Border
        {
            Height = 15,
            Width = 482,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            CornerRadius = new CornerRadius(6),
            Background = ThemeManager.Brush(_preset.InputBg),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            Child = _liveSealBarFill,
        };
        root.Children.Add(_liveSealBarTrack);

        _liveMonitorStatusTxt = new TextBlock
        {
            Text = $"Re-encrypting changes & 3-pass shredding {session.AppName} session files…",
            Height = 20,
            MaxLines = 1,
            FontSize = 12.5,
            FontWeight = FontWeight.Medium,
            Foreground = ThemeManager.Brush(_preset.TxtSecondary),
            TextWrapping = TextWrapping.NoWrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        root.Children.Add(_liveMonitorStatusTxt);
        Content = root;
    }

    private void OnHostLockedOrSuspending(string reason)
    {
        var sess = _activeSession;
        if (sess is null || !sess.AutoSealOnScreenLockOrSleep)
            return;
        Dispatcher.UIThread.Post(async () =>
        {
            await SealRunningAppAsync(forceCloseApp: true, reason: $"{reason} detected — auto-sealing & shredding session…");
        });
    }

    private void StopBackgroundSessionMonitor()
    {
        var cts = Interlocked.Exchange(ref _watchCts, null);
        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            try { cts.Dispose(); } catch { }
        }
    }

    private void StartBackgroundSessionMonitor()
    {
        StopBackgroundSessionMonitor();
        var cts = new CancellationTokenSource();
        _watchCts = cts;
        var token = cts.Token;

        _ = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(900, token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                var sess = _activeSession;
                if (sess is null || Volatile.Read(ref _sealingInProgress) != 0)
                    return;

                if (!AppVaultEngine.IsAppVaultSessionProcessAlive(sess, _stateDirOverride))
                {
                    Dispatcher.UIThread.Post(async () =>
                    {
                        await SealRunningAppAsync(forceCloseApp: false, reason: $"{sess.AppName} closed — re-encrypting & 3-pass shredding session…");
                    });
                    return;
                }

                if (sess.IdleAutoLockMinutes > 0)
                {
                    double idleSec = HostSessionLockMonitor.GetUserIdleSeconds();
                    if (idleSec >= sess.IdleAutoLockMinutes * 60.0)
                    {
                        Dispatcher.UIThread.Post(async () =>
                        {
                            await SealRunningAppAsync(forceCloseApp: true, reason: $"Idle timeout ({sess.IdleAutoLockMinutes}m) — auto-sealing & shredding session…");
                        });
                        return;
                    }
                }
            }
        });
    }

    private async Task SealRunningAppAsync(bool forceCloseApp, string reason)
    {
        var sess = _activeSession;
        if (sess is null || Interlocked.Exchange(ref _sealingInProgress, 1) != 0)
            return;

        StopBackgroundSessionMonitor();
        // Pop up ONLY the compact 0–100% Sealing progress bar while re-encrypting & shredding after the app exits,
        // then close and exit automatically the instant it reaches 100%!
        ShowInTaskbar = true;
        if (!IsVisible)
            Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        if (_liveSealBarTrack is not null)
            _liveSealBarTrack.IsVisible = true;
        if (_liveSealPctTxt is not null)
        {
            _liveSealPctTxt.IsVisible = true;
            _liveSealPctTxt.Text = "3%  ·  0.0s";
        }
        if (_liveMonitorStatusTxt is not null)
        {
            _liveMonitorStatusTxt.Text = StepDialogs.CompactStageMiddle(reason, 66);
            _liveMonitorStatusTxt.Foreground = ThemeManager.Brush(_preset.IsLight ? "#5326BA" : "#C4B5FD");
        }

        var sw = System.Diagnostics.Stopwatch.StartNew();
        int curPct = 3;
        long lastPostMs = 0;
        var sealTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        sealTimer.Tick += (_, _) =>
        {
            if (_liveSealPctTxt is not null)
                _liveSealPctTxt.Text = $"{curPct}%  ·  {sw.Elapsed.TotalSeconds:F1}s";
        };
        sealTimer.Start();

        try
        {
            using var scope = OperationProgressContext.PushSink((pct, msg) =>
            {
                long now = sw.ElapsedMilliseconds;
                if (pct < 99 && now - Interlocked.Read(ref lastPostMs) < 30)
                    return;
                Interlocked.Exchange(ref lastPostMs, now);
                Dispatcher.UIThread.Post(() =>
                {
                    curPct = Math.Clamp(Math.Max(curPct, pct), 3, 99);
                    if (_liveSealBarFill is not null)
                        _liveSealBarFill.Width = Math.Max(14.0, (480.0 * curPct) / 100.0);
                    if (_liveSealPctTxt is not null)
                        _liveSealPctTxt.Text = $"{curPct}%  ·  {sw.Elapsed.TotalSeconds:F1}s";
                    if (_liveMonitorStatusTxt is not null && !string.IsNullOrWhiteSpace(msg))
                        _liveMonitorStatusTxt.Text = StepDialogs.CompactStageMiddle(msg, 66);
                });
            });

            await Task.Run(() => AppVaultEngine.SealActiveAppVaultSession(sess, forceCloseRunningApp: forceCloseApp, stateDirOverride: _stateDirOverride));
        }
        catch { /* ensure UI closes cleanly */ }
        finally
        {
            sealTimer.Stop();
            _activeSession = null;
            VaultStateChanged?.Invoke();
            if (_closeWhenSealed)
                Close();
        }
    }

    public static string DescribeAuthMode(AppVaultAuthMode mode) => mode switch
    {
        AppVaultAuthMode.WindowsHelloTpm     => "Windows Hello / PIN (TPM Seal)",
        AppVaultAuthMode.TotpOnlyTpm         => "6-Digit Phone 2FA Only (TPM-Bound)",
        AppVaultAuthMode.PasswordAndTotp     => "Password + Phone 2FA",
        AppVaultAuthMode.WindowsHelloAndTotp => "Windows Hello + Phone 2FA",
        _                                    => "Password Only (Argon2id 64 MiB)",
    };

    private TextBlock Txt(string text, double size, FontWeight weight, string hex, bool wrap = false) =>
        new()
        {
            Text = text,
            FontSize = size,
            FontWeight = weight,
            Foreground = ThemeManager.Brush(hex),
            TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap,
        };

    private TextBox MakeInput(string watermark, bool password = false, bool mono = false) =>
        new()
        {
            Watermark = watermark,
            Height = 36,
            FontSize = 14,
            PasswordChar = password ? '●' : '\0',
            Background = ThemeManager.Brush(_preset.InputBg),
            Foreground = ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(_preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 7),
            VerticalContentAlignment = VerticalAlignment.Center,
            FontFamily = mono ? new FontFamily("Consolas, JetBrains Mono, monospace") : FontFamily.Default,
        };

    private Button MakeBtn(string label, bool primary = false, bool danger = false)
    {
        var b = new Button
        {
            Content = label,
            Height = 40,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(7),
            FontSize = 13.5,
            FontWeight = FontWeight.SemiBold,
            Background = danger
                ? ThemeManager.Brush("#DC2626")
                : (primary ? ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness) : ThemeManager.Brush(_preset.InputBg)),
            Foreground = (primary || danger) ? Brushes.White : ThemeManager.Brush(_preset.TxtPrimary),
            BorderBrush = danger
                ? ThemeManager.Brush("#B91C1C")
                : (primary ? ThemeManager.Brush(_preset.BtnBg, _settings.ButtonBrightness) : ThemeManager.Brush(_preset.BorderStrong)),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add(danger ? "pqc-danger" : (primary ? "pqc-primary" : "pqc-secondary"));
        return b;
    }
}
