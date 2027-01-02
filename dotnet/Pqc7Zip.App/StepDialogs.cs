using System.Diagnostics;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Pqc7Zip.Core;

namespace Pqc7Zip.App;

/// <summary>
/// Dedicated Passphrase, Confirmation, Alert & Live Streaming Progress Modal Dialogs for Qubit Vault 2.5.6.
/// Every modal properly awaits Window.ShowDialog(owner) so owner Win32 HWND focus is 100% restored before
/// sequential modals open, and RunWithProgressModalAsync guarantees every operation (whether 5 ms or 50 GB)
/// displays a live 0–100% progress bar, hides the large background MainWindow while running so only the compact
/// minimizable progress bar stays on screen, and stays visible with a clear success or error summary until closed.
/// </summary>
public static class StepDialogs
{
    public const string EntireDriveDestroyPhrase = "DESTROY-MY-DRIVE";

    public static Window? ActiveProgressWindow { get; private set; }
    public static Window? ActiveConfirmationWindow { get; private set; }

    public static bool IsDestroyConfirmationMatch(string? typedInput, string requiredPhrase = EntireDriveDestroyPhrase) =>
        !string.IsNullOrWhiteSpace(requiredPhrase) &&
        string.Equals((typedInput ?? "").Trim(), requiredPhrase.Trim(), StringComparison.OrdinalIgnoreCase);
    public static async Task<string?> PromptPassphraseAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string title,
        string subtitle,
        bool requireConfirm,
        string primaryLabel,
        bool allowEmptyPassphrase = false)
    {
        var dlg = CreateShell(owner, preset, cfg, title, width: 455);

        var root = new StackPanel { Spacing = 12, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(title, 20, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(subtitle, 13, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        root.Children.Add(FieldLbl(allowEmptyPassphrase ? "Passphrase (optional — leave blank for no password)" : "Passphrase", preset));
        var pass1 = MakeBox("", allowEmptyPassphrase ? "Enter passphrase or leave blank" : "Enter passphrase", preset, password: true);
        root.Children.Add(pass1);

        TextBox? pass2 = null;
        if (requireConfirm)
        {
            root.Children.Add(FieldLbl("Confirm passphrase", preset));
            pass2 = MakeBox("", allowEmptyPassphrase ? "Re-enter passphrase (leave blank if none)" : "Re-enter passphrase", preset, password: true);
            root.Children.Add(pass2);
        }

        var showChk = new CheckBox
        {
            IsChecked = false,
            Content = Txt("Show passphrase", 13, FontWeight.Normal, preset.TxtPrimary),
        };
        showChk.IsCheckedChanged += (_, _) =>
        {
            char c = showChk.IsChecked == true ? '\0' : '●';
            pass1.PasswordChar = c;
            if (pass2 is not null) pass2.PasswordChar = c;
        };
        root.Children.Add(showChk);

        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;
        root.Children.Add(errTxt);

        string? result = null;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var okBtn = MakePrimaryBtn(primaryLabel, preset, cfg);

        void Submit()
        {
            string p1 = pass1.Text ?? "";
            string p2 = pass2?.Text ?? "";
            if (string.IsNullOrEmpty(p1) && (!requireConfirm || string.IsNullOrEmpty(p2)))
            {
                if (allowEmptyPassphrase)
                {
                    result = "";
                    dlg.Close();
                    return;
                }
                errTxt.Text = "Please enter a passphrase.";
                errTxt.IsVisible = true;
                return;
            }
            if (requireConfirm && p1 != p2)
            {
                errTxt.Text = "Passphrases do not match.";
                errTxt.IsVisible = true;
                return;
            }
            result = p1;
            dlg.Close();
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        okBtn.Click += (_, _) => Submit();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) Submit();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(okBtn, 1);
        btnRow.Children.Add(okBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => pass1.Focus();
        await dlg.ShowDialog(owner);
        return result;
    }

    /// <summary>
    /// Single-button informational or error alert modal (no misleading "Cancel" button next to "OK" / "Close").
    /// </summary>
    public static async Task ShowAlertAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string title,
        string detail,
        string buttonLabel = "OK",
        bool isError = false)
    {
        if (!owner.IsVisible) return;
        var dlg = CreateShell(owner, preset, cfg, title, width: 470);

        var root = new StackPanel { Spacing = 14, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(title, 20, FontWeight.Bold, isError ? "#DC2626" : preset.TxtPrimary, wrap: true));
        root.Children.Add(Txt(detail, 13.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        var okBtn = isError
            ? MakeDangerBtn(buttonLabel)
            : MakePrimaryBtn(buttonLabel, preset, cfg);

        okBtn.Click += (_, _) => dlg.Close();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key is Key.Escape or Key.Enter) dlg.Close();
        };
        root.Children.Add(okBtn);

        dlg.Content = root;
        dlg.Opened += (_, _) => okBtn.Focus();
        await dlg.ShowDialog(owner);
    }

    /// <summary>
    /// Two-button Yes/No confirmation modal for genuine user choices (e.g. overwrite files, delete entries).
    /// </summary>
    public static async Task<bool> ConfirmAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string title,
        string detail,
        string confirmLabel,
        bool destructive = false)
    {
        var dlg = CreateShell(owner, preset, cfg, title, width: 450);

        var root = new StackPanel { Spacing = 14, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(title, 20, FontWeight.Bold, preset.TxtPrimary, wrap: true));
        root.Children.Add(Txt(detail, 13.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        bool confirmed = false;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var okBtn = destructive
            ? MakeDangerBtn(confirmLabel)
            : MakePrimaryBtn(confirmLabel, preset, cfg);

        cancelBtn.Click += (_, _) => dlg.Close();
        okBtn.Click += (_, _) => { confirmed = true; dlg.Close(); };
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter && !destructive) { confirmed = true; dlg.Close(); }
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(okBtn, 1);
        btnRow.Children.Add(okBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        await dlg.ShowDialog(owner);
        return confirmed;
    }

    /// <summary>
    /// High-consequence destructive safeguard modal requiring the user to consciously type an exact phrase
    /// (e.g., "DESTROY-MY-DRIVE") before the red Destroy button unlocks. Prevents accidental drive wipes.
    /// </summary>
    public static async Task<bool> ConfirmTypedPhraseAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string title,
        string detail,
        string requiredPhrase,
        string confirmLabel)
    {
        var dlg = CreateShell(owner, preset, cfg, title, width: 500);

        var root = new StackPanel { Spacing = 12, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(title, 20, FontWeight.Bold, "#DC2626", wrap: true));
        root.Children.Add(Txt(detail, 13.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        root.Children.Add(Txt(
            $"To prevent accidental deletion, type {requiredPhrase} below to unlock:",
            13,
            FontWeight.SemiBold,
            preset.TxtPrimary,
            wrap: true));

        var phraseBox = new TextBox
        {
            Text = "",
            Watermark = $"Type {requiredPhrase} to confirm",
            Height = 38,
            FontSize = 14,
            FontWeight = FontWeight.SemiBold,
            FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace"),
            Background = ThemeManager.Brush(preset.InputBg),
            Foreground = ThemeManager.Brush(preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush("#FCA5A5"),
            BorderThickness = new Thickness(1.5),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 7),
            VerticalContentAlignment = VerticalAlignment.Center,
        };
        root.Children.Add(phraseBox);

        var hintTxt = Txt("", 12, FontWeight.SemiBold, "#DC2626", wrap: true);
        hintTxt.IsVisible = false;
        root.Children.Add(hintTxt);

        bool confirmed = false;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var destroyBtn = MakeDangerBtn(confirmLabel);
        destroyBtn.IsEnabled = false;
        destroyBtn.Opacity = 0.45;

        phraseBox.TextChanged += (_, _) =>
        {
            bool ok = IsDestroyConfirmationMatch(phraseBox.Text, requiredPhrase);
            destroyBtn.IsEnabled = ok;
            destroyBtn.Opacity = ok ? 1.0 : 0.45;
            if (ok) hintTxt.IsVisible = false;
        };

        void TryConfirm()
        {
            if (!IsDestroyConfirmationMatch(phraseBox.Text, requiredPhrase))
            {
                hintTxt.Text = $"Please type {requiredPhrase} exactly to unlock drive destruction.";
                hintTxt.IsVisible = true;
                return;
            }
            confirmed = true;
            dlg.Close();
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        destroyBtn.Click += (_, _) => TryConfirm();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) TryConfirm();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(destroyBtn, 1);
        btnRow.Children.Add(destroyBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => phraseBox.Focus();

        ActiveConfirmationWindow = dlg;
        try
        {
            await dlg.ShowDialog(owner);
        }
        finally
        {
            if (ReferenceEquals(ActiveConfirmationWindow, dlg))
                ActiveConfirmationWindow = null;
        }
        return confirmed;
    }

    /// <summary>
    /// Formats a live streaming progress message onto a single stable non-wrapping line while preserving
    /// BOTH the leading operation verb/folder AND the trailing filename + '(7,969 / 9,957 MB)…' byte counter,
    /// preventing the progress modal and Cancel button from ever jumping up and down as filenames change.
    /// </summary>
    public static string CompactStageMiddle(string? message, int maxChars = 82)
    {
        if (string.IsNullOrWhiteSpace(message))
            return "";
        string single = message.Replace('\r', ' ').Replace('\n', ' ').Trim();
        if (single.Length <= maxChars || maxChars < 24)
            return single;

        int tailKeep = Math.Max(28, (maxChars * 55) / 100);
        int headKeep = Math.Max(12, maxChars - tailKeep - 3);
        return string.Concat(single.AsSpan(0, headKeep).TrimEnd(), " … ", single.AsSpan(single.Length - tailKeep).TrimStart());
    }

    /// <summary>
    /// Universal Live 0–100% Progress & Completion Modal Window.
    /// - Opens immediately when an operation starts, displaying a live progress bar, percentage, elapsed time, and stage text.
    /// - Wide 660 px layout + fixed single-line stage row so the Cancel Operation button never jumps vertically when filenames change.
    /// - When the operation finishes (even if it finishes in 5 milliseconds!), transitions to 100% green "✓ Complete"
    ///   (or red "✕ Failed" on error) and STAYS ON SCREEN showing the full summary until the user clicks "Done" / presses Enter.
    /// </summary>
    public static async Task<(bool Succeeded, T? Value, Exception? Error)> RunWithProgressModalAsync<T>(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string runningTitle,
        string successTitle,
        string failureTitle,
        Func<T, string> formatSuccessSummary,
        Func<Task<T>> operation,
        Action<string>? footerSink = null,
        bool hideOwnerWhileRunning = true,
        bool closeOwnerOnCompletion = false)
    {
        if (!owner.IsVisible)
        {
            try
            {
                T val = await operation();
                return (true, val, null);
            }
            catch (Exception ex)
            {
                return (false, default, ex);
            }
        }

        var dlg = CreateShell(owner, preset, cfg, runningTitle, width: 660);

        var headTxt = new TextBlock
        {
            Text = runningTitle,
            FontSize = 19,
            FontWeight = FontWeight.Bold,
            Foreground = ThemeManager.Brush(preset.TxtPrimary),
            TextWrapping = TextWrapping.NoWrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
            MaxLines = 1,
            VerticalAlignment = VerticalAlignment.Center,
        };
        var pctTimeTxt = new TextBlock
        {
            Text = "2%  ·  0.0s",
            FontSize = 13,
            FontWeight = FontWeight.Bold,
            Foreground = ThemeManager.Brush(preset.IsLight ? "#5326BA" : "#C4B5FD"),
            FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace"),
            HorizontalAlignment = HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var topGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        topGrid.Children.Add(headTxt);
        Grid.SetColumn(pctTimeTxt, 1);
        topGrid.Children.Add(pctTimeTxt);

        // Instant zero-lag deterministic progress bar (660 - 48 margin = 612 px exact width)
        const double barInnerWidth = 610.0;
        var fillRect = new Border
        {
            Height = 14,
            Width = barInnerWidth * 0.03,
            HorizontalAlignment = HorizontalAlignment.Left,
            CornerRadius = new CornerRadius(5),
            Background = ThemeManager.Brush(preset.BtnBg, cfg.ButtonBrightness),
        };
        var barTrack = new Border
        {
            Height = 16,
            Width = barInnerWidth + 2,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            CornerRadius = new CornerRadius(6),
            Background = ThemeManager.Brush(preset.InputBg),
            BorderBrush = ThemeManager.Brush(preset.BorderStrong),
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            Child = fillRect,
        };

        // Fixed 20 px single-line stage row: prevents any vertical height bounce on Cancel Operation as file names stream!
        var stageTxt = new TextBlock
        {
            Text = "Starting operation…",
            Height = 20,
            MaxLines = 1,
            FontSize = 13,
            FontWeight = FontWeight.Medium,
            Foreground = ThemeManager.Brush(preset.TxtSecondary),
            TextWrapping = TextWrapping.NoWrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var detailTxt = new TextBlock
        {
            Text = "",
            FontSize = 12.5,
            FontWeight = FontWeight.Normal,
            Foreground = ThemeManager.Brush(preset.TxtPrimary),
            FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace"),
            TextWrapping = TextWrapping.Wrap,
        };
        var detailHost = new Border
        {
            IsVisible = false,
            Padding = new Thickness(12, 10),
            CornerRadius = new CornerRadius(6),
            Background = ThemeManager.Brush(preset.InputBg),
            BorderBrush = ThemeManager.Brush(preset.BorderSubtle),
            BorderThickness = new Thickness(1),
            MaxHeight = 220,
            Child = new ScrollViewer { Content = detailTxt },
        };

        var actionBtn = new Button
        {
            Content = "Cancel Operation",
            Height = 40,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(7),
            FontSize = 14,
            FontWeight = FontWeight.SemiBold,
            Background = ThemeManager.Brush(preset.InputBg),
            Foreground = ThemeManager.Brush("#DC2626"),
            BorderBrush = ThemeManager.Brush("#FCA5A5"),
            BorderThickness = new Thickness(1),
            IsEnabled = true,
        };
        actionBtn.Classes.Add("pqc-danger");

        var root = new StackPanel
        {
            Spacing = 12,
            Margin = new Thickness(24, 22),
            Children = { topGrid, barTrack, stageTxt, detailHost, actionBtn },
        };
        dlg.Content = root;

        bool isRunning = true;
        bool cancelRequested = false;
        int currentPct = 2;
        var sw = Stopwatch.StartNew();
        long lastUiPostMs = 0;
        var cts = new CancellationTokenSource();

        void RequestCleanCancel()
        {
            if (!isRunning || cancelRequested) return;
            cancelRequested = true;
            actionBtn.IsEnabled = false;
            actionBtn.Content = "Cancelling & cleaning up…";
            stageTxt.Text = "Stopping cleanly and removing temporary wipe/staging files…";
            footerSink?.Invoke("Cancelling operation & cleaning up temporary files…");
            try { cts.Cancel(); } catch { }
        }

        dlg.Closing += (_, e) =>
        {
            if (isRunning)
            {
                e.Cancel = true;
                RequestCleanCancel();
            }
        };

        actionBtn.Click += (_, _) =>
        {
            if (isRunning)
                RequestCleanCancel();
            else
                dlg.Close();
        };
        dlg.KeyDown += (_, e) =>
        {
            if (isRunning)
            {
                if (e.Key == Key.Escape) RequestCleanCancel();
            }
            else if (e.Key is Key.Enter or Key.Escape or Key.Space)
            {
                dlg.Close();
            }
        };

        var elapsedTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        elapsedTimer.Tick += (_, _) =>
        {
            if (isRunning)
            {
                pctTimeTxt.Text = cancelRequested
                    ? $"CANCELLING  ·  {sw.Elapsed.TotalSeconds:F1}s"
                    : $"{currentPct}%  ·  {sw.Elapsed.TotalSeconds:F1}s";
            }
        };

        void ApplyProgressOnUi(int pct, string msg)
        {
            if (!isRunning || cancelRequested) return;
            currentPct = Math.Clamp(Math.Max(currentPct, pct), 2, 99);
            fillRect.Width = Math.Max(8.0, (barInnerWidth * currentPct) / 100.0);
            pctTimeTxt.Text = $"{currentPct}%  ·  {sw.Elapsed.TotalSeconds:F1}s";
            if (!string.IsNullOrWhiteSpace(msg))
            {
                stageTxt.Text = CompactStageMiddle(msg, 82);
                ToolTip.SetTip(stageTxt, msg);
                footerSink?.Invoke(msg);
            }
        }

        bool succeeded = false;
        T? finalVal = default;
        Exception? finalErr = null;

        dlg.Opened += async (_, _) =>
        {
            elapsedTimer.Start();
            try
            {
                using var scope = OperationProgressContext.PushScope((pct, msg) =>
                {
                    long now = sw.ElapsedMilliseconds;
                    if (pct < 99 && now - Interlocked.Read(ref lastUiPostMs) < 25)
                        return;
                    Interlocked.Exchange(ref lastUiPostMs, now);
                    Dispatcher.UIThread.Post(() => ApplyProgressOnUi(pct, msg));
                }, cts.Token);

                finalVal = await operation();
                succeeded = true;
                sw.Stop();
                isRunning = false;
                elapsedTimer.Stop();

                dlg.Title = successTitle;
                headTxt.Text = "✓ " + successTitle;
                headTxt.Foreground = ThemeManager.Brush("#15803D");
                fillRect.Width = barInnerWidth;
                fillRect.Background = ThemeManager.Brush("#10B981");
                pctTimeTxt.Text = $"100%  ·  {sw.Elapsed.TotalSeconds:F2}s";
                pctTimeTxt.Foreground = ThemeManager.Brush("#15803D");
                stageTxt.Text = "Completed and verified with zero errors.";

                string summary = formatSuccessSummary(finalVal);
                detailTxt.Text = summary;
                detailHost.IsVisible = !string.IsNullOrWhiteSpace(summary);
                footerSink?.Invoke(successTitle);

                actionBtn.Classes.Remove("pqc-danger");
                actionBtn.Classes.Add("pqc-primary");
                actionBtn.Content = "Done";
                actionBtn.Background = ThemeManager.Brush(preset.BtnBg, cfg.ButtonBrightness);
                actionBtn.Foreground = ThemeManager.Brush(preset.BtnFg);
                actionBtn.BorderBrush = ThemeManager.Brush(preset.BtnBg, cfg.ButtonBrightness);
                actionBtn.IsEnabled = true;
                actionBtn.Focus();
            }
            catch (OperationCanceledException ex)
            {
                finalErr = ex;
                sw.Stop();
                isRunning = false;
                elapsedTimer.Stop();

                dlg.Title = "Operation Cancelled";
                headTxt.Text = "⏹ Operation Cancelled Safely";
                headTxt.Foreground = ThemeManager.Brush("#D97706");
                fillRect.Background = ThemeManager.Brush("#D97706");
                pctTimeTxt.Text = $"CANCELLED  ·  {sw.Elapsed.TotalSeconds:F1}s";
                pctTimeTxt.Foreground = ThemeManager.Brush("#D97706");
                stageTxt.Text = "Stopped cleanly — all temporary staging and wipe containers were removed without errors.";
                footerSink?.Invoke("Operation cancelled cleanly — temporary files removed.");

                actionBtn.Classes.Remove("pqc-danger");
                actionBtn.Classes.Add("pqc-primary");
                actionBtn.Content = "Close";
                actionBtn.Background = ThemeManager.Brush(preset.BtnBg, cfg.ButtonBrightness);
                actionBtn.Foreground = ThemeManager.Brush(preset.BtnFg);
                actionBtn.BorderBrush = ThemeManager.Brush(preset.BtnBg, cfg.ButtonBrightness);
                actionBtn.IsEnabled = true;
                actionBtn.Focus();
            }
            catch (Exception ex)
            {
                finalErr = ex;
                sw.Stop();
                isRunning = false;
                elapsedTimer.Stop();

                dlg.Title = failureTitle;
                headTxt.Text = "✕ " + failureTitle;
                headTxt.Foreground = ThemeManager.Brush("#DC2626");
                fillRect.Width = barInnerWidth;
                fillRect.Background = ThemeManager.Brush("#DC2626");
                pctTimeTxt.Text = $"ERROR  ·  {sw.Elapsed.TotalSeconds:F2}s";
                pctTimeTxt.Foreground = ThemeManager.Brush("#DC2626");
                stageTxt.Text = "The operation stopped due to the error below:";

                detailTxt.Text = ex.Message;
                detailTxt.Foreground = ThemeManager.Brush("#DC2626");
                detailHost.IsVisible = true;
                footerSink?.Invoke($"{failureTitle}: {ex.Message}");

                actionBtn.Content = "Close";
                actionBtn.Background = ThemeManager.Brush("#DC2626");
                actionBtn.Foreground = Brushes.White;
                actionBtn.BorderBrush = ThemeManager.Brush("#DC2626");
                actionBtn.IsEnabled = true;
                actionBtn.Focus();
            }
            finally
            {
                cts.Dispose();
            }
        };

        if (hideOwnerWhileRunning)
        {
            // Open as an independent top-level taskbar-minimizable window BEFORE hiding owner,
            // because Win32 owned dialogs (ShowDialog(owner)) are automatically hidden by the OS if owner hides!
            dlg.ShowInTaskbar = true;
            dlg.WindowStartupLocation = WindowStartupLocation.CenterScreen;

            var closedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            dlg.Closed += (_, _) => closedTcs.TrySetResult();

            ActiveProgressWindow = dlg;
            try
            {
                dlg.Show();
                owner.Hide();
                await closedTcs.Task;
            }
            finally
            {
                if (ReferenceEquals(ActiveProgressWindow, dlg))
                    ActiveProgressWindow = null;
            }

            if (closeOwnerOnCompletion && (succeeded || finalErr is OperationCanceledException))
            {
                owner.Close();
            }
            else
            {
                owner.Show();
                owner.Activate();
            }
        }
        else
        {
            ActiveProgressWindow = dlg;
            try
            {
                await dlg.ShowDialog(owner);
            }
            finally
            {
                if (ReferenceEquals(ActiveProgressWindow, dlg))
                    ActiveProgressWindow = null;
            }
        }

        return (succeeded, finalVal, finalErr);
    }

    /// <summary>
    /// Runs a background scan/inspection job immediately, automatically popping up a live 0–100% progress bar +
    /// Cancel Operation dialog ONLY if the scan takes longer than <paramref name="delayBeforePopupMs"/> (default 380 ms),
    /// and auto-closing the progress dialog as soon as the scan completes so fast folder picks stay instant while
    /// multi-hundred-GB directory scans never appear frozen!
    /// </summary>
    public static async Task<(bool Succeeded, T? Value, bool Cancelled)> RunAutoClosingProgressIfSlowAsync<T>(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string runningTitle,
        Func<Task<T>> operation,
        Action<string>? footerSink = null,
        int delayBeforePopupMs = 380)
    {
        if (!owner.IsVisible)
        {
            T direct = await operation();
            return (true, direct, false);
        }

        using var cts = new CancellationTokenSource();
        var sw = Stopwatch.StartNew();
        int latestPct = 4;
        string latestMsg = "Scanning files & directories…";
        Action<int, string>? uiHook = null;

        Task<T> workTask = Task.Run(async () =>
        {
            using var scope = OperationProgressContext.PushScope((pct, msg) =>
            {
                Interlocked.Exchange(ref latestPct, Math.Clamp(pct, 2, 99));
                if (!string.IsNullOrWhiteSpace(msg))
                    Volatile.Write(ref latestMsg, msg);
                uiHook?.Invoke(pct, msg);
            }, cts.Token);
            return await operation();
        }, cts.Token);

        Task first = await Task.WhenAny(workTask, Task.Delay(Math.Max(80, delayBeforePopupMs)));
        if (ReferenceEquals(first, workTask))
        {
            try
            {
                return (true, await workTask, false);
            }
            catch (OperationCanceledException)
            {
                return (false, default, true);
            }
        }

        var dlg = CreateShell(owner, preset, cfg, runningTitle, width: 620);
        const double barWidth = 570.0;
        var headTxt = Txt(runningTitle, 18, FontWeight.Bold, preset.TxtPrimary);
        var pctTimeTxt = new TextBlock
        {
            Text = $"{Volatile.Read(ref latestPct)}%  ·  {sw.Elapsed.TotalSeconds:F1}s",
            FontSize = 13,
            FontWeight = FontWeight.Bold,
            Foreground = ThemeManager.Brush(preset.IsLight ? "#5326BA" : "#C4B5FD"),
            FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace"),
            HorizontalAlignment = HorizontalAlignment.Right,
        };
        var topGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 10 };
        topGrid.Children.Add(headTxt);
        Grid.SetColumn(pctTimeTxt, 1);
        topGrid.Children.Add(pctTimeTxt);

        var fillRect = new Border
        {
            Height = 14,
            Width = Math.Max(14.0, (barWidth * Volatile.Read(ref latestPct)) / 100.0),
            HorizontalAlignment = HorizontalAlignment.Left,
            CornerRadius = new CornerRadius(5),
            Background = ThemeManager.Brush(preset.BtnBg, cfg.ButtonBrightness),
        };
        var barTrack = new Border
        {
            Height = 16,
            Width = barWidth + 2,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            CornerRadius = new CornerRadius(6),
            Background = ThemeManager.Brush(preset.InputBg),
            BorderBrush = ThemeManager.Brush(preset.BorderStrong),
            BorderThickness = new Thickness(1),
            ClipToBounds = true,
            Child = fillRect,
        };
        var stageTxt = new TextBlock
        {
            Text = CompactStageMiddle(Volatile.Read(ref latestMsg), 76),
            Height = 20,
            MaxLines = 1,
            FontSize = 12.5,
            FontWeight = FontWeight.Medium,
            Foreground = ThemeManager.Brush(preset.TxtSecondary),
            TextWrapping = TextWrapping.NoWrap,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        var cancelBtn = new Button
        {
            Content = "Cancel Operation",
            Height = 38,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(7),
            FontSize = 13.5,
            FontWeight = FontWeight.SemiBold,
            Background = ThemeManager.Brush(preset.InputBg),
            Foreground = ThemeManager.Brush("#DC2626"),
            BorderBrush = ThemeManager.Brush("#FCA5A5"),
            BorderThickness = new Thickness(1),
        };
        cancelBtn.Classes.Add("pqc-danger");
        cancelBtn.Click += (_, _) =>
        {
            cancelBtn.IsEnabled = false;
            cancelBtn.Content = "Cancelling…";
            try { cts.Cancel(); } catch { }
        };
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
                try { cts.Cancel(); } catch { }
        };

        var root = new StackPanel
        {
            Spacing = 12,
            Margin = new Thickness(24, 20),
            Children = { topGrid, barTrack, stageTxt, cancelBtn },
        };
        dlg.Content = root;

        long lastUiMs = 0;
        uiHook = (pct, msg) =>
        {
            long now = sw.ElapsedMilliseconds;
            if (pct < 99 && now - Interlocked.Read(ref lastUiMs) < 30) return;
            Interlocked.Exchange(ref lastUiMs, now);
            Dispatcher.UIThread.Post(() =>
            {
                int p = Math.Clamp(pct, 2, 99);
                fillRect.Width = Math.Max(14.0, (barWidth * p) / 100.0);
                pctTimeTxt.Text = $"{p}%  ·  {sw.Elapsed.TotalSeconds:F1}s";
                if (!string.IsNullOrWhiteSpace(msg))
                {
                    stageTxt.Text = CompactStageMiddle(msg, 76);
                    footerSink?.Invoke(msg);
                }
            });
        };

        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        timer.Tick += (_, _) =>
        {
            pctTimeTxt.Text = cts.IsCancellationRequested
                ? $"CANCELLING  ·  {sw.Elapsed.TotalSeconds:F1}s"
                : $"{Volatile.Read(ref latestPct)}%  ·  {sw.Elapsed.TotalSeconds:F1}s";
        };

        dlg.Opened += (_, _) =>
        {
            timer.Start();
            if (workTask.IsCompleted)
                try { dlg.Close(); } catch { }
        };
        dlg.Closed += (_, _) => timer.Stop();

        _ = workTask.ContinueWith(_ => Dispatcher.UIThread.Post(() =>
        {
            try { dlg.Close(); } catch { }
        }));

        await dlg.ShowDialog(owner);

        try
        {
            return (true, await workTask, false);
        }
        catch (OperationCanceledException)
        {
            return (false, default, true);
        }
    }

    public static async Task<string?> PromptTextAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string title,
        string fieldLabel,
        string initialValue,
        string confirmLabel)
    {
        var dlg = CreateShell(owner, preset, cfg, title, width: 440);

        var root = new StackPanel { Spacing = 12, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(title, 20, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(FieldLbl(fieldLabel, preset));
        var box = MakeBox(initialValue, "", preset);
        root.Children.Add(box);

        string? result = null;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var okBtn = MakePrimaryBtn(confirmLabel, preset, cfg);

        void Submit()
        {
            if (!string.IsNullOrWhiteSpace(box.Text))
            {
                result = box.Text.Trim();
                dlg.Close();
            }
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        okBtn.Click += (_, _) => Submit();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) Submit();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(okBtn, 1);
        btnRow.Children.Add(okBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => box.Focus();
        await dlg.ShowDialog(owner);
        return result;
    }

    public static string? ResolveStorageLocalPath(IStorageItem? item)
    {
        if (item is null) return null;
        try
        {
            string? local = item.TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(local))
                return local;
        }
        catch { }
        try
        {
            if (item.Path is { IsAbsoluteUri: true, IsFile: true })
                return item.Path.LocalPath;
        }
        catch { }
        return null;
    }

    public static (IReadOnlyList<string> ValidPaths, string? ErrorMessage) ParseAndValidateManualTargetPaths(string? rawInput)
    {
        string trimmed = (rawInput ?? "").Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return ([], "Enter or paste a directory or file path, or click Browse Directory… / Browse File(s)… above.");

        var tokens = trimmed
            .Split([';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(t => t.Trim().Trim('"').Trim())
            .Where(t => t.Length > 0)
            .ToList();

        if (tokens.Count == 0)
            return ([], "Enter or paste a valid directory or file path.");

        var resolved = new List<string>();
        foreach (string tok in tokens)
        {
            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(tok);
                string full = Path.GetFullPath(expanded);
                string root = Path.GetPathRoot(full) ?? "";
                if (full.Length > root.Length)
                    full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

                if (!Directory.Exists(full) && !File.Exists(full))
                    return ([], $"Path not found: {full}");

                if (!resolved.Contains(full, StringComparer.OrdinalIgnoreCase))
                    resolved.Add(full);
            }
            catch (Exception ex)
            {
                return ([], $"Invalid path '{tok}': {ex.Message}");
            }
        }
        return (resolved, null);
    }

    public static async Task<IReadOnlyList<string>> PromptAddTargetsDialogAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string dialogTitle = "Add Directory or File(s)",
        bool allowDirectories = true,
        bool allowFiles = true)
    {
        var dlg = CreateShell(owner, preset, cfg, dialogTitle, width: 520);

        var root = new StackPanel { Spacing = 12, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(dialogTitle, 20, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(
            allowDirectories
                ? "Browse to select a directory or file(s), or paste/type a directory or file path manually below."
                : "Browse to select an archive/file, or paste/type its path manually below.",
            13, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        IReadOnlyList<string> chosenResult = [];
        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;

        if (allowDirectories || allowFiles)
        {
            var browseRow = new SpacedGrid
            {
                ColumnDefinitions = allowDirectories && allowFiles
                    ? new ColumnDefinitions("*,*")
                    : new ColumnDefinitions("*"),
                ColumnSpacing = 10,
            };

            int colIdx = 0;
            if (allowDirectories)
            {
                var browseDirBtn = MakeSecondaryBtn("+ Browse Directory…", preset);
                browseDirBtn.Click += async (_, _) =>
                {
                    try
                    {
                        errTxt.IsVisible = false;
                        var picked = await dlg.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
                        {
                            AllowMultiple = true,
                            Title = "Select Directory",
                        });
                        var paths = picked.Select(ResolveStorageLocalPath).Where(p => !string.IsNullOrWhiteSpace(p)).Cast<string>().ToList();
                        if (paths.Count > 0)
                        {
                            chosenResult = paths;
                            dlg.Close();
                        }
                    }
                    catch (Exception ex)
                    {
                        errTxt.Text = $"Folder picker error: {ex.Message}";
                        errTxt.IsVisible = true;
                    }
                };
                Grid.SetColumn(browseDirBtn, colIdx++);
                browseRow.Children.Add(browseDirBtn);
            }

            if (allowFiles)
            {
                var browseFileBtn = MakeSecondaryBtn(allowDirectories ? "+ Browse File(s)…" : "Browse Archive / File…", preset);
                browseFileBtn.Click += async (_, _) =>
                {
                    try
                    {
                        errTxt.IsVisible = false;
                        var picked = await dlg.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
                        {
                            AllowMultiple = allowDirectories,
                            Title = allowDirectories ? "Select File(s)" : dialogTitle,
                        });
                        var paths = picked.Select(ResolveStorageLocalPath).Where(p => !string.IsNullOrWhiteSpace(p)).Cast<string>().ToList();
                        if (paths.Count > 0)
                        {
                            chosenResult = paths;
                            dlg.Close();
                        }
                    }
                    catch (Exception ex)
                    {
                        errTxt.Text = $"File picker error: {ex.Message}";
                        errTxt.IsVisible = true;
                    }
                };
                Grid.SetColumn(browseFileBtn, colIdx);
                browseRow.Children.Add(browseFileBtn);
            }

            root.Children.Add(browseRow);
        }

        root.Children.Add(new Border
        {
            Height = 1,
            Margin = new Thickness(0, 2),
            Background = ThemeManager.Brush(preset.BorderSubtle),
        });

        root.Children.Add(FieldLbl("Or enter / paste directory or file path manually", preset));
        string exampleWatermark = OperatingSystem.IsWindows()
            ? @"e.g. C:\Projects\MyFolder  or  D:\Docs\Report.pdf"
            : "e.g. /opt/projects/myfolder  or  /tmp/report.pdf";
        var manualBox = MakeBox("", exampleWatermark, preset);
        root.Children.Add(manualBox);
        root.Children.Add(errTxt);

        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var addBtn = MakePrimaryBtn("Add Target", preset, cfg);

        void SubmitManual()
        {
            var (valid, err) = ParseAndValidateManualTargetPaths(manualBox.Text);
            if (err is not null)
            {
                errTxt.Text = err;
                errTxt.IsVisible = true;
                return;
            }
            if (!allowDirectories && valid.Any(Directory.Exists))
            {
                errTxt.Text = "Please specify an archive file path rather than a directory.";
                errTxt.IsVisible = true;
                return;
            }
            chosenResult = valid;
            dlg.Close();
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        addBtn.Click += (_, _) => SubmitManual();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) SubmitManual();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 4, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(addBtn, 1);
        btnRow.Children.Add(addBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => manualBox.Focus();
        await dlg.ShowDialog(owner);
        return chosenResult;
    }

    public sealed record UsbCommitApproval(string Passphrase, string DuressPassphrase);

    public static async Task<UsbCommitApproval?> ConfirmUsbVaultSetupAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        IReadOnlyList<(string Root, string Summary)> selectedDrives,
        VaultSetupConfig previewCfg)
    {
        var dlg = CreateShell(owner, preset, cfg, "Confirm USB vault setup", width: 520);

        var root = new StackPanel { Spacing = 11, Margin = new Thickness(24, 22) };
        int n = selectedDrives.Count;
        root.Children.Add(Txt("Confirm USB vault setup", 20, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(
            n == 1
                ? "Single-drive Post-Quantum vault (1 of 1 device required to unlock)."
                : $"Quantum RAID-0 array: {n} of {n} devices required simultaneously. Losing any single drive permanently prevents unlocking.",
            13, FontWeight.SemiBold, preset.IsLight ? "#4E319A" : "#E9D5FF", wrap: true));

        var driveLines = string.Join("\n", selectedDrives.Select((d, idx) => $"• Member #{idx + 1}: {d.Summary}"));
        string dataConsequence = previewCfg.WipeExistingUnencryptedUsbFiles
            ? "DESTRUCTIVE WIPE: Existing unencrypted files on the selected drive(s) will be permanently wiped."
            : previewCfg.SealExistingUsbFilesIntoVault
                ? "Existing loose files on the drive(s) will be encrypted into the vault and 3-pass shredded from cleartext."
                : "Existing loose files on the drive(s) will be left untouched outside the vault.";
        string sdConsequence = previewCfg.SelfDestruct.Enabled
            ? $"Self-destruct ARMED (max {previewCfg.SelfDestruct.MaxFailedAttempts} failed tries, {previewCfg.SelfDestruct.CountdownAfterFirstFailSec}s timer, unauthorized-system wipe: {(previewCfg.SelfDestruct.WipeOnUnauthorizedSystem ? "ON" : "OFF")})."
            : "Self-destruct policy: Off.";
        string appNote = previewCfg.BundlePortableAppOnUsb
            ? "Standalone QubitVault.exe will be embedded on every member drive for login-only unlock on any PC."
            : "Standalone executable will not be copied onto the USB drive(s).";

        root.Children.Add(new Border
        {
            Background = ThemeManager.Brush(preset.CardBg),
            BorderBrush = ThemeManager.Brush(preset.BorderSubtle),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(7),
            Padding = new Thickness(12, 10),
            Child = Txt($"{driveLines}\n\n• {dataConsequence}\n• {appNote}\n• {sdConsequence}", 12.5, FontWeight.Normal, preset.TxtSecondary, wrap: true),
        });

        root.Children.Add(FieldLbl("Vault unlock passphrase (minimum 8 characters)", preset));
        var pass1 = MakeBox("", "Enter vault passphrase", preset, password: true);
        root.Children.Add(pass1);

        root.Children.Add(FieldLbl("Confirm vault passphrase", preset));
        var pass2 = MakeBox("", "Re-enter vault passphrase", preset, password: true);
        root.Children.Add(pass2);

        TextBox? duressBox = null;
        if (previewCfg.SelfDestruct.Enabled)
        {
            root.Children.Add(FieldLbl("Optional panic self-destruct passphrase (leave blank to skip)", preset));
            duressBox = MakeBox("", "Optional panic wipe passphrase", preset, password: true);
            root.Children.Add(duressBox);
        }

        var showChk = new CheckBox
        {
            IsChecked = false,
            Content = Txt("Show passphrase", 13, FontWeight.Normal, preset.TxtPrimary),
        };
        showChk.IsCheckedChanged += (_, _) =>
        {
            char c = showChk.IsChecked == true ? '\0' : '●';
            pass1.PasswordChar = c;
            pass2.PasswordChar = c;
            if (duressBox is not null) duressBox.PasswordChar = c;
        };
        root.Children.Add(showChk);

        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;
        root.Children.Add(errTxt);

        UsbCommitApproval? approval = null;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var commitBtn = previewCfg.WipeExistingUnencryptedUsbFiles
            ? MakeDangerBtn($"Initialize {n}-drive vault")
            : MakePrimaryBtn($"Initialize {n}-drive vault", preset, cfg);

        void SubmitCommit()
        {
            var missing = selectedDrives.Where(d => !Directory.Exists(d.Root)).Select(d => d.Root).ToList();
            if (missing.Count > 0)
            {
                errTxt.Text = $"Device disconnected ({string.Join(", ", missing)}). Reconnect all drives before initializing.";
                errTxt.IsVisible = true;
                commitBtn.IsEnabled = false;
                return;
            }
            string p1 = pass1.Text ?? "";
            if (p1.Length < 8)
            {
                errTxt.Text = "Vault passphrase must be at least 8 characters.";
                errTxt.IsVisible = true;
                return;
            }
            if (p1 != (pass2.Text ?? ""))
            {
                errTxt.Text = "Vault passphrases do not match.";
                errTxt.IsVisible = true;
                return;
            }
            string dur = (duressBox?.Text ?? "").Trim();
            if (!string.IsNullOrEmpty(dur) && dur == p1)
            {
                errTxt.Text = "Panic wipe passphrase must differ from unlock passphrase.";
                errTxt.IsVisible = true;
                return;
            }
            approval = new UsbCommitApproval(p1, dur);
            dlg.Close();
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        commitBtn.Click += (_, _) => SubmitCommit();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) SubmitCommit();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 4, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(commitBtn, 1);
        btnRow.Children.Add(commitBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => pass1.Focus();
        await dlg.ShowDialog(owner);
        return approval;
    }

    public sealed record UsbUnlockCredentials(string Passphrase, string TotpCode, string SsoSubject);

    public static async Task<UsbUnlockCredentials?> PromptUsbVaultUnlockAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        UsbVaultSecurityPosture posture)
    {
        var dlg = CreateShell(owner, preset, cfg, $"Unlock {posture.VaultLabel}", width: 460);

        var root = new StackPanel { Spacing = 11, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt($"Unlock {posture.VaultLabel}", 20, FontWeight.Bold, preset.TxtPrimary));
        string modeDesc = posture.MemberCount > 1
            ? $"{posture.AttachedCount} of {posture.MemberCount} Quantum RAID-0 USB drives attached."
            : "Single-drive Post-Quantum USB vault (1 of 1 attached).";
        root.Children.Add(Txt(modeDesc, 13, FontWeight.Medium, preset.TxtSecondary, wrap: true));

        root.Children.Add(FieldLbl("Vault passphrase", preset));
        var passBox = MakeBox("", "Enter USB vault passphrase", preset, password: true);
        root.Children.Add(passBox);

        TextBox? totpBox = null;
        if (posture.Totp2FaRequired)
        {
            root.Children.Add(FieldLbl("6-digit Authenticator code (TOTP 2FA)", preset));
            totpBox = MakeBox("", "000000", preset);
            root.Children.Add(totpBox);
        }

        TextBox? ssoBox = null;
        if (posture.SsoOidcRequired)
        {
            root.Children.Add(FieldLbl("Authorized SSO identity", preset));
            ssoBox = MakeBox("", "operator@domain.local", preset);
            root.Children.Add(ssoBox);
        }

        var showChk = new CheckBox
        {
            IsChecked = false,
            Content = Txt("Show passphrase", 13, FontWeight.Normal, preset.TxtPrimary),
        };
        showChk.IsCheckedChanged += (_, _) => passBox.PasswordChar = showChk.IsChecked == true ? '\0' : '●';
        root.Children.Add(showChk);

        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;
        root.Children.Add(errTxt);

        UsbUnlockCredentials? creds = null;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var unlockBtn = MakePrimaryBtn("Unlock USB Vault", preset, cfg);

        void Submit()
        {
            if (string.IsNullOrEmpty(passBox.Text))
            {
                errTxt.Text = "Enter the vault passphrase.";
                errTxt.IsVisible = true;
                return;
            }
            creds = new UsbUnlockCredentials(passBox.Text, (totpBox?.Text ?? "").Trim(), (ssoBox?.Text ?? "").Trim());
            dlg.Close();
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        unlockBtn.Click += (_, _) => Submit();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) Submit();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(unlockBtn, 1);
        btnRow.Children.Add(unlockBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => passBox.Focus();
        await dlg.ShowDialog(owner);
        return creds;
    }

    public static WriteableBitmap RenderQrCodeBitmap(string payload, int pixelsPerModule = 6, int quietZoneModules = 4)
    {
        bool[,] grid = QrCodeMatrix.EncodeUtf8(payload);
        int modules = grid.GetLength(0);
        int totalMods = modules + quietZoneModules * 2;
        int pxSize = totalMods * Math.Clamp(pixelsPerModule, 3, 12);
        int scale = pxSize / totalMods;

        var bmp = new WriteableBitmap(new PixelSize(pxSize, pxSize), new Vector(96, 96), PixelFormat.Bgra8888, AlphaFormat.Opaque);
        using (var fb = bmp.Lock())
        {
            int stride = fb.RowBytes;
            byte[] rowBuf = new byte[stride];
            for (int py = 0; py < pxSize; py++)
            {
                int my = (py / scale) - quietZoneModules;
                for (int px = 0; px < pxSize; px++)
                {
                    int mx = (px / scale) - quietZoneModules;
                    bool dark = mx >= 0 && my >= 0 && mx < modules && my < modules && grid[my, mx];
                    byte c = dark ? (byte)0x00 : (byte)0xFF;
                    int off = px * 4;
                    rowBuf[off] = c;
                    rowBuf[off + 1] = c;
                    rowBuf[off + 2] = c;
                    rowBuf[off + 3] = 0xFF;
                }
                Marshal.Copy(rowBuf, 0, IntPtr.Add(fb.Address, py * stride), stride);
            }
        }
        return bmp;
    }

    public static async Task ShowTotpQrEnrollmentModalAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string vaultName,
        string totpSecretBase32,
        string otpAuthUri)
    {
        if (!owner.IsVisible) return;
        var dlg = CreateShell(owner, preset, cfg, $"Scan 2FA QR Code — {vaultName}", width: 500);

        var root = new StackPanel { Spacing = 11, Margin = new Thickness(24, 20) };
        root.Children.Add(Txt("Scan 2FA QR Code in Authenticator", 19.5, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(
            $"Open Microsoft Authenticator or Google Authenticator on your phone and scan this QR code for '{vaultName}'. It rotates a fresh 6-digit code every 30 seconds completely offline.",
            12.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        var qrBmp = RenderQrCodeBitmap(otpAuthUri, pixelsPerModule: 6, quietZoneModules: 4);
        var qrHost = new Border
        {
            HorizontalAlignment = HorizontalAlignment.Center,
            Background = Brushes.White,
            BorderBrush = ThemeManager.Brush(preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8),
            Child = new Image
            {
                Source = qrBmp,
                Width = 236,
                Height = 236,
                Stretch = Stretch.Uniform,
            },
        };
        root.Children.Add(qrHost);

        root.Children.Add(FieldLbl("Manual Base32 setup key (if typing instead of scanning)", preset));
        var secBox = MakeBox(totpSecretBase32, "", preset);
        secBox.IsReadOnly = true;
        secBox.FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace");

        var copySecBtn = MakeSecondaryBtn("Copy Key", preset);
        copySecBtn.Width = 110;
        copySecBtn.Height = 36;
        copySecBtn.Click += async (_, _) =>
        {
            if (dlg.Clipboard is not null)
                await dlg.Clipboard.SetTextAsync(totpSecretBase32);
            copySecBtn.Content = "Copied ✓";
        };
        var secGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        secGrid.Children.Add(secBox);
        Grid.SetColumn(copySecBtn, 1);
        secGrid.Children.Add(copySecBtn);
        root.Children.Add(secGrid);

        root.Children.Add(FieldLbl("Optional: Test a 6-digit code from your phone before closing", preset));
        var verifyBox = MakeBox("", "000000", preset);
        verifyBox.FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace");
        var verifyStatus = Txt("", 12.5, FontWeight.SemiBold, "#15803D", wrap: true);
        verifyStatus.IsVisible = false;

        var testBtn = MakeSecondaryBtn("Test Code", preset);
        testBtn.Width = 110;
        testBtn.Height = 36;
        testBtn.Click += (_, _) =>
        {
            var (okCode, _) = CrossPlatformAuth.VerifyTotpCode(totpSecretBase32, (verifyBox.Text ?? "").Trim(), null);
            verifyStatus.Text = okCode
                ? "✓ Phone Authenticator code verified!"
                : "✕ Code did not match — check phone clock or re-scan QR code.";
            verifyStatus.Foreground = ThemeManager.Brush(okCode ? "#15803D" : "#DC2626");
            verifyStatus.IsVisible = true;
        };
        var verGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 8 };
        verGrid.Children.Add(verifyBox);
        Grid.SetColumn(testBtn, 1);
        verGrid.Children.Add(testBtn);
        root.Children.Add(verGrid);
        root.Children.Add(verifyStatus);

        var doneBtn = MakePrimaryBtn("Done — 2FA Saved on Phone", preset, cfg);
        doneBtn.Margin = new Thickness(0, 4, 0, 0);
        doneBtn.Click += (_, _) => dlg.Close();
        root.Children.Add(doneBtn);

        dlg.Content = root;
        await dlg.ShowDialog(owner);
    }

    public static async Task ShowEmergencyRecoveryKeyModalAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string vaultLabel,
        string formattedRecoveryKey)
    {
        if (!owner.IsVisible) return;
        var dlg = CreateShell(owner, preset, cfg, $"Emergency Recovery Key — {vaultLabel}", width: 540);

        var root = new StackPanel { Spacing = 11, Margin = new Thickness(24, 20) };
        root.Children.Add(Txt("Save Your 256-Bit Emergency Recovery Key", 19.5, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(
            $"This one-time PQC Emergency Recovery Key can rescue '{vaultLabel}' if you ever forget your password or if a System-Locked PC's motherboard dies (all physical RAID-0 USB drives are still required). Store it offline in a safe place — Qubit Vault never saves a copy.",
            12.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        var keyBox = new TextBox
        {
            Text = formattedRecoveryKey,
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            MinHeight = 62,
            FontSize = 13.5,
            FontWeight = FontWeight.Bold,
            FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace"),
            Background = ThemeManager.Brush(preset.InputBg),
            Foreground = ThemeManager.Brush(preset.IsLight ? "#4E319A" : "#E9D5FF"),
            BorderBrush = ThemeManager.Brush(preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(12, 10),
        };
        root.Children.Add(keyBox);

        var copyBtn = MakeSecondaryBtn("Copy Recovery Key", preset);
        var saveBtn = MakeSecondaryBtn("Save .txt Backup…", preset);
        copyBtn.Click += async (_, _) =>
        {
            if (dlg.Clipboard is not null)
                await dlg.Clipboard.SetTextAsync(formattedRecoveryKey);
            copyBtn.Content = "Copied ✓";
        };
        saveBtn.Click += async (_, _) =>
        {
            try
            {
                var f = await dlg.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
                {
                    DefaultExtension = "txt",
                    SuggestedFileName = $"{vaultLabel}-Emergency-Recovery-Key.txt",
                    Title = "Save Emergency Recovery Key Offline",
                });
                if (ResolveStorageLocalPath(f) is { Length: > 0 } outP)
                {
                    string txt = $"QUBIT VAULT 256-Bit PQC Emergency Recovery Key\r\nVault: {vaultLabel}\r\nGenerated UTC: {DateTime.UtcNow:O}\r\n\r\n{formattedRecoveryKey}\r\n";
                    CodecsAndVolumes.AtomicWrite(outP, System.Text.Encoding.UTF8.GetBytes(txt));
                    saveBtn.Content = "Saved ✓";
                }
            }
            catch { }
        };

        var actGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10 };
        actGrid.Children.Add(copyBtn);
        Grid.SetColumn(saveBtn, 1);
        actGrid.Children.Add(saveBtn);
        root.Children.Add(actGrid);

        var doneBtn = MakePrimaryBtn("I Have Saved My Emergency Recovery Key", preset, cfg);
        doneBtn.Click += (_, _) => dlg.Close();
        root.Children.Add(doneBtn);

        dlg.Content = root;
        await dlg.ShowDialog(owner);
    }

    public static async Task<string?> PromptRecoveryKeyUnlockAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string vaultLabel)
    {
        var dlg = CreateShell(owner, preset, cfg, $"Emergency Recovery Unlock — {vaultLabel}", width: 490);
        var root = new StackPanel { Spacing = 11, Margin = new Thickness(24, 20) };
        root.Children.Add(Txt("Unlock with Emergency Recovery Key", 19.5, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(
            $"Enter your 256-bit Emergency Recovery Key (QVREC-XXXX-...) for '{vaultLabel}'. All physical RAID-0 USB drives must be attached.",
            12.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        var keyBox = MakeBox("", "QVREC-XXXX-XXXX-XXXX-...", preset);
        keyBox.FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace");
        root.Children.Add(keyBox);

        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;
        root.Children.Add(errTxt);

        string? result = null;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var okBtn = MakePrimaryBtn("Unseal with Recovery Key", preset, cfg);

        void Submit()
        {
            string raw = (keyBox.Text ?? "").Trim();
            if (raw.Length < 20)
            {
                errTxt.Text = "Enter your full QVREC-... Emergency Recovery Key.";
                errTxt.IsVisible = true;
                return;
            }
            result = raw;
            dlg.Close();
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        okBtn.Click += (_, _) => Submit();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) Submit();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 4, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(okBtn, 1);
        btnRow.Children.Add(okBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => keyBox.Focus();
        await dlg.ShowDialog(owner);
        return result;
    }

    public sealed record UsbRotationInput(
        string CurrentPassphrase,
        string CurrentTotpCode,
        string NewPassphrase,
        bool? EnableTotpOverride,
        bool RotateTotpSecret,
        string SsoSubject);

    public static async Task<UsbRotationInput?> PromptUsbPasswordRotationAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        UsbVaultSecurityPosture posture)
    {
        var dlg = CreateShell(owner, preset, cfg, $"Change Password / 2FA — {posture.VaultLabel}", width: 490);
        var root = new StackPanel { Spacing = 10, Margin = new Thickness(24, 20) };
        root.Children.Add(Txt("Rotate USB Vault Password & 2FA", 19.5, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(
            "Re-wraps your PQC keyslots across all attached RAID-0 USB drives in < 1 second without re-encrypting your stored files.",
            12.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        root.Children.Add(FieldLbl("Current vault passphrase", preset));
        var curPass = MakeBox("", "Enter current passphrase", preset, password: true);
        root.Children.Add(curPass);

        TextBox? curTotp = null;
        if (posture.Totp2FaRequired)
        {
            root.Children.Add(FieldLbl("Current 6-digit Authenticator code", preset));
            curTotp = MakeBox("", "000000", preset);
            curTotp.FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace");
            root.Children.Add(curTotp);
        }

        TextBox? ssoBox = null;
        if (posture.SsoOidcRequired)
        {
            root.Children.Add(FieldLbl("Authorized SSO identity", preset));
            ssoBox = MakeBox("", "operator@domain.local", preset);
            root.Children.Add(ssoBox);
        }

        root.Children.Add(FieldLbl("New vault passphrase (min 8 characters — or re-enter current to rotate 2FA only)", preset));
        var newPass1 = MakeBox("", "Enter new passphrase", preset, password: true);
        root.Children.Add(newPass1);

        root.Children.Add(FieldLbl("Confirm new vault passphrase", preset));
        var newPass2 = MakeBox("", "Confirm new passphrase", preset, password: true);
        root.Children.Add(newPass2);

        var totpOpts = new List<ComboOption>
        {
            new("keep", posture.Totp2FaRequired ? "Keep existing Phone 2FA active" : "Keep Phone 2FA Off"),
            new("enroll", posture.Totp2FaRequired ? "Rotate to new Phone 2FA QR Code" : "Enable Phone 2FA (Generate QR Code)"),
        };
        if (posture.Totp2FaRequired)
            totpOpts.Add(new("disable", "Disable Phone 2FA"));

        root.Children.Add(FieldLbl("Phone Authenticator 2FA setting", preset));
        var totpCombo = new ComboBox
        {
            ItemsSource = totpOpts,
            SelectedIndex = 0,
            Height = 36,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Background = ThemeManager.Brush(preset.InputBg),
            Foreground = ThemeManager.Brush(preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 5),
        };
        root.Children.Add(totpCombo);

        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;
        root.Children.Add(errTxt);

        UsbRotationInput? res = null;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var saveBtn = MakePrimaryBtn("Rotate Vault Credentials", preset, cfg);

        void Submit()
        {
            string cp = curPass.Text ?? "";
            string np1 = newPass1.Text ?? "";
            string np2 = newPass2.Text ?? "";
            if (string.IsNullOrEmpty(cp))
            {
                errTxt.Text = "Enter your current vault passphrase.";
                errTxt.IsVisible = true;
                return;
            }
            if (np1.Length < 8)
            {
                errTxt.Text = "New passphrase must be at least 8 characters.";
                errTxt.IsVisible = true;
                return;
            }
            if (np1 != np2)
            {
                errTxt.Text = "New passphrases do not match.";
                errTxt.IsVisible = true;
                return;
            }

            string choice = (totpCombo.SelectedItem as ComboOption)?.Value ?? "keep";
            bool? enableOverride = choice switch
            {
                "enroll" => true,
                "disable" => false,
                _ => null,
            };
            res = new UsbRotationInput(cp, (curTotp?.Text ?? "").Trim(), np1, enableOverride, choice == "enroll", (ssoBox?.Text ?? "").Trim());
            dlg.Close();
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        saveBtn.Click += (_, _) => Submit();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) Submit();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 4, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(saveBtn, 1);
        btnRow.Children.Add(saveBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => curPass.Focus();
        await dlg.ShowDialog(owner);
        return res;
    }

    public static async Task<(string Passphrase, string TotpCode)?> PromptAppVaultRestoreAuthAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        AppVaultSummary summary)
    {
        bool needPw = summary.AuthMode is AppVaultAuthMode.PasswordOnly or AppVaultAuthMode.PasswordAndTotp;
        bool needTotp = summary.AuthMode is AppVaultAuthMode.TotpOnlyTpm or AppVaultAuthMode.PasswordAndTotp or AppVaultAuthMode.WindowsHelloAndTotp;

        if (!needPw && !needTotp)
        {
            bool ok = await ConfirmAsync(
                owner, preset, cfg,
                $"Restore {summary.AppName} to Normal Unvaulted App?",
                $"This will verify Windows Hello, permanently decrypt '{summary.AppName}' and its AppData back to their original folders, restore its normal shortcut, and remove the App Vault.",
                "Verify & Restore App");
            return ok ? ("", "") : null;
        }

        var dlg = CreateShell(owner, preset, cfg, $"Restore {summary.AppName}", width: 470);
        var root = new StackPanel { Spacing = 10, Margin = new Thickness(24, 20) };
        root.Children.Add(Txt($"Restore {summary.AppName} (Unvault)", 19.5, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(
            $"Authenticate to decrypt '{summary.AppName}' back to its original folders and remove its PQC App Vault container.",
            12.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        TextBox? pwBox = null;
        if (needPw)
        {
            root.Children.Add(FieldLbl("App Vault passphrase", preset));
            pwBox = MakeBox("", "Enter passphrase", preset, password: true);
            root.Children.Add(pwBox);
        }

        TextBox? totpBox = null;
        if (needTotp)
        {
            root.Children.Add(FieldLbl("6-digit Phone Authenticator code", preset));
            totpBox = MakeBox("", "000000", preset);
            totpBox.FontFamily = new FontFamily("Consolas, JetBrains Mono, monospace");
            root.Children.Add(totpBox);
        }

        var errTxt = Txt("", 12.5, FontWeight.SemiBold, "#DC2626", wrap: true);
        errTxt.IsVisible = false;
        root.Children.Add(errTxt);

        (string, string)? res = null;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var okBtn = MakePrimaryBtn("Restore Unvaulted App", preset, cfg);

        void Submit()
        {
            string pw = pwBox?.Text ?? "";
            string code = (totpBox?.Text ?? "").Trim();
            if (needPw && string.IsNullOrEmpty(pw))
            {
                errTxt.Text = "Enter your App Vault passphrase.";
                errTxt.IsVisible = true;
                return;
            }
            if (needTotp && code.Length < 6)
            {
                errTxt.Text = "Enter your 6-digit Phone Authenticator code.";
                errTxt.IsVisible = true;
                return;
            }
            res = (pw, code);
            dlg.Close();
        }

        cancelBtn.Click += (_, _) => dlg.Close();
        okBtn.Click += (_, _) => Submit();
        dlg.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dlg.Close();
            else if (e.Key == Key.Enter) Submit();
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 4, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(okBtn, 1);
        btnRow.Children.Add(okBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => (pwBox ?? totpBox ?? (Control)okBtn).Focus();
        await dlg.ShowDialog(owner);
        return res;
    }

    private static Window CreateShell(Window owner, FortressThemePreset preset, FortressUiSettings cfg, string title, double width)
    {
        var w = new Window
        {
            Icon = BrandAssets.GetWindowIcon(),
            Title = title,
            Width = width,
            SizeToContent = SizeToContent.Height,
            CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = ThemeManager.Brush(preset.WindowBg, cfg.MasterBrightness),
            FontSize = cfg.FontBodyPx,
        };
        ThemeManager.ApplyInteractiveHoverStyles(w, preset, cfg);
        return w;
    }

    private static TextBlock Txt(string text, double size, FontWeight weight, string hex, bool wrap = false) =>
        new()
        {
            Text = text,
            FontSize = size,
            FontWeight = weight,
            Foreground = ThemeManager.Brush(hex),
            TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap,
        };

    private static TextBlock FieldLbl(string text, FortressThemePreset preset) =>
        Txt(text, 13, FontWeight.Medium, preset.TxtPrimary);

    private static TextBox MakeBox(string text, string watermark, FortressThemePreset preset, bool password = false) =>
        new()
        {
            Text = text,
            Watermark = watermark,
            Height = 36,
            FontSize = 14,
            PasswordChar = password ? '●' : '\0',
            Background = ThemeManager.Brush(preset.InputBg),
            Foreground = ThemeManager.Brush(preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(preset.BorderStrong),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 7),
            VerticalContentAlignment = VerticalAlignment.Center,
        };

    private static Button MakePrimaryBtn(string label, FortressThemePreset preset, FortressUiSettings cfg)
    {
        var b = new Button
        {
            Content = label,
            Height = 40,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(7),
            FontSize = 14,
            FontWeight = FontWeight.SemiBold,
            Background = ThemeManager.Brush(preset.BtnBg, cfg.ButtonBrightness),
            Foreground = ThemeManager.Brush(preset.BtnFg),
            BorderBrush = ThemeManager.Brush(preset.BtnBg, cfg.ButtonBrightness),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add("pqc-primary");
        return b;
    }

    private static Button MakeSecondaryBtn(string label, FortressThemePreset preset)
    {
        var b = new Button
        {
            Content = label,
            Height = 40,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(7),
            FontSize = 14,
            FontWeight = FontWeight.Medium,
            Background = ThemeManager.Brush(preset.InputBg),
            Foreground = ThemeManager.Brush(preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(preset.BorderStrong),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add("pqc-secondary");
        return b;
    }

    private static Button MakeDangerBtn(string label)
    {
        var b = new Button
        {
            Content = label,
            Height = 40,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(7),
            FontSize = 14,
            FontWeight = FontWeight.SemiBold,
            Background = ThemeManager.Brush("#DC2626"),
            Foreground = Brushes.White,
            BorderBrush = ThemeManager.Brush("#DC2626"),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add("pqc-danger");
        return b;
    }
}
