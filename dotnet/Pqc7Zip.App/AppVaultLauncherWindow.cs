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
    private readonly DispatcherTimer _watchTimer;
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
        Width = 495;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        ShowInTaskbar = true;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = ThemeManager.Brush(_preset.WindowBg, _settings.MasterBrightness);
        FontSize = _settings.FontBodyPx;
        ThemeManager.ApplyInteractiveHoverStyles(this, _preset, _settings);

        _watchTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1400) };
        _watchTimer.Tick += async (_, _) => await PollActiveSessionAsync();

        Closing += async (_, e) =>
        {
            if (_activeSession is not null && Volatile.Read(ref _sealingInProgress) == 0)
            {
                e.Cancel = true;
                await SealRunningAppAsync(forceCloseApp: true, reason: "Window closed — sealing PQC App Vault…");
            }
        };

        Closed += (_, _) =>
        {
            _watchTimer.Stop();
            HostSessionLockMonitor.SessionLockedOrSuspending -= _lockHandler;
        };

        _summary = AppVaultEngine.ListAppVaults(_stateDirOverride).FirstOrDefault(v => string.Equals(v.VaultId, _vaultId, StringComparison.OrdinalIgnoreCase));
        if (_summary is not null)
        {
            try
            {
                string? badgedIco = Directory.Exists(_summary.VaultDir)
                    ? Directory.EnumerateFiles(_summary.VaultDir, "app_vault_badge_*.*").FirstOrDefault()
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

        TextBox? pwBox = null;
        if (needPw)
        {
            root.Children.Add(Txt("App Vault Passphrase", 12.5, FontWeight.Medium, _preset.TxtPrimary));
            pwBox = MakeInput("Enter passphrase…", password: true);
            root.Children.Add(pwBox);
        }

        TextBox? totpBox = null;
        if (needTotp)
        {
            string totpLabel = mode == AppVaultAuthMode.TotpOnlyTpm
                ? "6-Digit Phone Authenticator Code (Hardware-TPM Bound)"
                : "6-Digit Phone Authenticator Code (2FA)";
            root.Children.Add(Txt(totpLabel, 12.5, FontWeight.Medium, _preset.TxtPrimary));
            totpBox = MakeInput("000000", mono: true);
            totpBox.MaxLength = 8;
            root.Children.Add(totpBox);
        }

        if (needHello)
        {
            root.Children.Add(Txt(
                "Windows Hello / Windows Security will prompt to verify your PIN or biometric and unseal this PC's TPM PQC key.",
                12.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true));
        }

        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;
        root.Children.Add(errTxt);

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
            string origPrimaryText = launchBtn.Content as string ?? btnLabel;
            if (_startInUnvaultMode)
                launchBtn.Content = "Restoring Normal Application…";
            else if (unvaultSecondaryBtn is not null)
                unvaultSecondaryBtn.Content = "Restoring Normal Application…";

            try
            {
                IntPtr hwnd = TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
                string vid = _summary.VaultId;
                string appLabel = _summary.AppName;
                await Task.Run(() => AppVaultEngine.RestoreUnvaultedApplication(
                    vid,
                    passphrase: pw,
                    totpCode: code,
                    windowsHelloAlreadyVerified: false,
                    parentHwnd: hwnd,
                    stateDirOverride: _stateDirOverride));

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
            catch (Exception ex)
            {
                errTxt.Text = ex.Message;
                errTxt.IsVisible = true;
                launchBtn.Content = origPrimaryText;
                if (unvaultSecondaryBtn is not null)
                    unvaultSecondaryBtn.Content = $"Unvault & Restore Normal {_summary.AppName} (Remove Vault)…";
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
            launchBtn.Content = "Unsealing PQC Container…";

            try
            {
                IntPtr hwnd = TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
                string vid = _summary.VaultId;
                var session = await Task.Run(() => AppVaultEngine.UnlockAndLaunchAppVault(
                    vid,
                    passphrase: pw,
                    totpCode: code,
                    windowsHelloAlreadyVerified: false,
                    parentHwnd: hwnd,
                    launchProcess: true,
                    stateDirOverride: _stateDirOverride));

                if (pwBox is not null) pwBox.Text = "";
                if (totpBox is not null) totpBox.Text = "";
                _activeSession = session;
                VaultStateChanged?.Invoke();
                BuildActiveMonitorUi(session);
                _watchTimer.Start();

                // Minimize out of the user's way so their unlocked app takes center stage
                WindowState = WindowState.Minimized;
            }
            catch (Exception ex)
            {
                errTxt.Text = ex.Message;
                errTxt.IsVisible = true;
                launchBtn.Content = btnLabel;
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
                forceStopBtn.Content = $"Stopping & Sealing {_summary.AppName}…";
                try
                {
                    string vid = _summary.VaultId;
                    string appLabel = _summary.AppName;
                    await Task.Run(() => AppVaultEngine.ForceStopAndSealAppVault(vid, _stateDirOverride));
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
                catch (Exception ex)
                {
                    errTxt.Text = ex.Message;
                    errTxt.IsVisible = true;
                }
                finally
                {
                    if (_summary is not null)
                        forceStopBtn.Content = $"Force Stop & Seal {_summary.AppName} (Ready State)";
                    SetControlsEnabled(true);
                }
            };
        }

        KeyDown += async (_, e) =>
        {
            if (_activeSession is not null) return;
            if (e.Key == Key.Escape && cancelBtn.IsEnabled) Close();
            else if (e.Key == Key.Enter && launchBtn.IsEnabled)
            {
                e.Handled = true;
                await ExecuteUnlockAsync();
            }
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("0.40*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(launchBtn, 1);
        btnRow.Children.Add(launchBtn);
        root.Children.Add(btnRow);

        if (forceStopBtn is not null)
            root.Children.Add(forceStopBtn);
        if (unvaultSecondaryBtn is not null)
            root.Children.Add(unvaultSecondaryBtn);

        Content = root;
        Opened += (_, _) =>
        {
            if (pwBox is not null) pwBox.Focus();
            else if (totpBox is not null) totpBox.Focus();
            else launchBtn.Focus();
        };
    }

    private TextBlock? _liveMonitorStatusTxt;

    private void BuildActiveMonitorUi(AppVaultActiveSession session)
    {
        Title = $"QZip Shield · {session.AppName} (Unlocked)";
        var root = new StackPanel { Spacing = 10, Margin = new Thickness(24, 20) };
        root.Children.Add(Txt($"● {session.AppName} — Active PQC App Shield", 17.5, FontWeight.Bold, "#10B981"));
        root.Children.Add(Txt(
            "Isolated TEMP/AppData active. Keep this shield minimized — closing the app (or pressing Win+L) automatically re-encrypts changes and 3-pass shreds all session files.",
            12.5, FontWeight.Normal, _preset.TxtSecondary, wrap: true));

        string policyLine = $"Auto-seal on app exit: ON  ·  Win+L / Sleep lock: {(session.AutoSealOnScreenLockOrSleep ? "ON" : "Off")}  ·  Idle timer: {(session.IdleAutoLockMinutes > 0 ? $"{session.IdleAutoLockMinutes} min" : "Off")}";
        root.Children.Add(Txt(policyLine, 12, FontWeight.SemiBold, _preset.TxtPrimary));

        _liveMonitorStatusTxt = Txt($"Monitoring PID #{session.PrimaryProcessId} (Win32 Job Object active)…", 12, FontWeight.Normal, _preset.TxtMuted);
        root.Children.Add(_liveMonitorStatusTxt);

        var sealNowBtn = MakeBtn($"Close {session.AppName} & Seal Vault Now", danger: true);
        sealNowBtn.Click += async (_, _) =>
        {
            sealNowBtn.IsEnabled = false;
            await SealRunningAppAsync(forceCloseApp: true, reason: $"Closing {session.AppName} & 3-pass shredding session…");
        };
        root.Children.Add(sealNowBtn);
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

    private async Task PollActiveSessionAsync()
    {
        var sess = _activeSession;
        if (sess is null || Volatile.Read(ref _sealingInProgress) != 0)
            return;

        if (!AppVaultEngine.IsAppVaultSessionProcessAlive(sess))
        {
            await SealRunningAppAsync(forceCloseApp: false, reason: $"{sess.AppName} closed — re-encrypting & 3-pass shredding session…");
            return;
        }

        if (sess.IdleAutoLockMinutes > 0)
        {
            double idleSec = HostSessionLockMonitor.GetUserIdleSeconds();
            if (idleSec >= sess.IdleAutoLockMinutes * 60.0)
            {
                await SealRunningAppAsync(forceCloseApp: true, reason: $"Idle timeout ({sess.IdleAutoLockMinutes}m) — auto-sealing & shredding session…");
            }
        }
    }

    private async Task SealRunningAppAsync(bool forceCloseApp, string reason)
    {
        var sess = _activeSession;
        if (sess is null || Interlocked.Exchange(ref _sealingInProgress, 1) != 0)
            return;

        _watchTimer.Stop();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        if (_liveMonitorStatusTxt is not null)
        {
            _liveMonitorStatusTxt.Text = reason;
            _liveMonitorStatusTxt.Foreground = ThemeManager.Brush(_preset.IsLight ? "#5326BA" : "#C4B5FD");
        }

        try
        {
            await Task.Run(() => AppVaultEngine.SealActiveAppVaultSession(sess, forceCloseRunningApp: forceCloseApp, stateDirOverride: _stateDirOverride));
        }
        catch { /* ensure UI closes cleanly */ }
        finally
        {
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
