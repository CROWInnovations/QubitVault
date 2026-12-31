using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Pqc7Zip.Core;

namespace Pqc7Zip.App;

/// <summary>
/// Dedicated Passphrase & Confirmation Modal Dialogs for Qubit Vault 2.1.0.
/// Keeps secrets out of persistent drafts/logs and shows explicit confirmation steps
/// before dropping Post-Quantum protections, deleting entries, or initializing USB RAID-0 arrays.
/// </summary>
public static class StepDialogs
{
    public static Task<string?> PromptPassphraseAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string title,
        string subtitle,
        bool requireConfirm,
        string primaryLabel)
    {
        var tcs = new TaskCompletionSource<string?>();
        var dlg = CreateShell(owner, preset, cfg, title, width: 440);

        var root = new StackPanel { Spacing = 12, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(title, 20, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(subtitle, 13, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        root.Children.Add(FieldLbl("Passphrase", preset));
        var pass1 = MakeBox("", "Enter passphrase", preset, password: true);
        root.Children.Add(pass1);

        TextBox? pass2 = null;
        if (requireConfirm)
        {
            root.Children.Add(FieldLbl("Confirm passphrase", preset));
            pass2 = MakeBox("", "Re-enter passphrase", preset, password: true);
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
            if (string.IsNullOrEmpty(p1))
            {
                errTxt.Text = "Please enter a passphrase.";
                errTxt.IsVisible = true;
                return;
            }
            if (requireConfirm && p1 != (pass2?.Text ?? ""))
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
        dlg.Closed += (_, _) => tcs.TrySetResult(result);
        _ = dlg.ShowDialog(owner);
        return tcs.Task;
    }

    public static Task<bool> ConfirmAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string title,
        string detail,
        string confirmLabel,
        bool destructive = false)
    {
        var tcs = new TaskCompletionSource<bool>();
        var dlg = CreateShell(owner, preset, cfg, title, width: 450);

        var root = new StackPanel { Spacing = 14, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(title, 20, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(Txt(detail, 13.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        bool confirmed = false;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var okBtn = destructive
            ? MakeDangerBtn(confirmLabel)
            : MakePrimaryBtn(confirmLabel, preset, cfg);

        cancelBtn.Click += (_, _) => dlg.Close();
        okBtn.Click += (_, _) => { confirmed = true; dlg.Close(); };
        dlg.KeyDown += (_, e) => { if (e.Key == Key.Escape) dlg.Close(); };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(okBtn, 1);
        btnRow.Children.Add(okBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Closed += (_, _) => tcs.TrySetResult(confirmed);
        _ = dlg.ShowDialog(owner);
        return tcs.Task;
    }

    public static Task<string?> PromptTextAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        string title,
        string fieldLabel,
        string initialValue,
        string confirmLabel)
    {
        var tcs = new TaskCompletionSource<string?>();
        var dlg = CreateShell(owner, preset, cfg, title, width: 440);

        var root = new StackPanel { Spacing = 12, Margin = new Thickness(24, 22) };
        root.Children.Add(Txt(title, 20, FontWeight.Bold, preset.TxtPrimary));
        root.Children.Add(FieldLbl(fieldLabel, preset));
        var box = MakeBox(initialValue, "", preset);
        root.Children.Add(box);

        string? result = null;
        var cancelBtn = MakeSecondaryBtn("Cancel", preset);
        var okBtn = MakePrimaryBtn(confirmLabel, preset, cfg);
        cancelBtn.Click += (_, _) => dlg.Close();
        okBtn.Click += (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(box.Text))
            {
                result = box.Text.Trim();
                dlg.Close();
            }
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 6, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(okBtn, 1);
        btnRow.Children.Add(okBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => box.Focus();
        dlg.Closed += (_, _) => tcs.TrySetResult(result);
        _ = dlg.ShowDialog(owner);
        return tcs.Task;
    }

    public sealed record UsbCommitApproval(string Passphrase, string DuressPassphrase);

    public static Task<UsbCommitApproval?> ConfirmUsbVaultSetupAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        IReadOnlyList<(string Root, string Summary)> selectedDrives,
        VaultSetupConfig previewCfg)
    {
        var tcs = new TaskCompletionSource<UsbCommitApproval?>();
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

        cancelBtn.Click += (_, _) => dlg.Close();
        commitBtn.Click += (_, _) =>
        {
            // Revalidate every member root is still connected before commit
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
        };

        var btnRow = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 10, Margin = new Thickness(0, 4, 0, 0) };
        btnRow.Children.Add(cancelBtn);
        Grid.SetColumn(commitBtn, 1);
        btnRow.Children.Add(commitBtn);
        root.Children.Add(btnRow);

        dlg.Content = root;
        dlg.Opened += (_, _) => pass1.Focus();
        dlg.Closed += (_, _) => tcs.TrySetResult(approval);
        _ = dlg.ShowDialog(owner);
        return tcs.Task;
    }

    public sealed record UsbUnlockCredentials(string Passphrase, string TotpCode, string SsoSubject);

    public static Task<UsbUnlockCredentials?> PromptUsbVaultUnlockAsync(
        Window owner,
        FortressThemePreset preset,
        FortressUiSettings cfg,
        UsbVaultSecurityPosture posture)
    {
        var tcs = new TaskCompletionSource<UsbUnlockCredentials?>();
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
        dlg.Closed += (_, _) => tcs.TrySetResult(creds);
        _ = dlg.ShowDialog(owner);
        return tcs.Task;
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
