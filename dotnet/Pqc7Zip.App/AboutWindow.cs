using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace Pqc7Zip.App;

/// <summary>
/// Clean Modal "About Qubit Vault" Dialog matching the Qubit Vault 2.1.0 UI Redesign.
/// Displays the official QUBIT VAULT Post-Quantum USB Banner, CROW Innovations link,
/// NIST FIPS 203/204/205 Post-Quantum standards, and Igor Pavlov Apache-2.0 7-Zip attribution.
/// </summary>
public sealed class AboutWindow : Window
{
    public AboutWindow(FortressUiSettings? settings = null)
    {
        var cfg = settings ?? ThemeManager.Load();
        var preset = ThemeManager.GetPreset(cfg.ThemeId);

        Icon = BrandAssets.GetWindowIcon();
        Title = $"About QZip {Program.VersionString} (Qubit Vault)";
        Width = 640;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = ThemeManager.Brush(preset.WindowBg, cfg.MasterBrightness);
        FontSize = cfg.FontBodyPx;
        ThemeManager.ApplyInteractiveHoverStyles(this, preset, cfg);

        var root = new StackPanel { Spacing = 14, Margin = new Thickness(24, 22) };

        if (BrandAssets.GetUsbBannerBitmap() is { } bannerBmp)
        {
            root.Children.Add(new Border
            {
                Height = 190,
                Background = Brushes.White,
                BorderBrush = ThemeManager.Brush(preset.BorderSubtle),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                ClipToBounds = true,
                Child = new Image { Source = bannerBmp, Stretch = Stretch.UniformToFill },
            });
        }

        var headGrid = new SpacedGrid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        headGrid.Children.Add(new StackPanel
        {
            Spacing = 3,
            Children =
            {
                Txt($"QZip {Program.VersionString} — Qubit Vault (.qz)", 20, FontWeight.Bold, preset.TxtPrimary),
                Txt("Engineered by CROW Innovations  ·  https://crowinnovations.com", 13, FontWeight.SemiBold, preset.TxtSecondary, wrap: true),
            },
        });

        var visitBtn = MakeOutlineBtn("crowinnovations.com", preset);
        visitBtn.VerticalAlignment = VerticalAlignment.Center;
        visitBtn.Click += (_, _) => MainWindow.OpenExternalUrlStatic(MainWindow.CrowUrl);
        Grid.SetColumn(visitBtn, 1);
        headGrid.Children.Add(visitBtn);
        root.Children.Add(headGrid);

        root.Children.Add(Txt(
            "Future-proof cross-platform evolution of 7-Zip with full NIST Post-Quantum Cryptography (.qz) and self-contained 1–32 drive Multi-USB Quantum RAID-0 vaults.",
            13.5, FontWeight.Normal, preset.TxtSecondary, wrap: true));

        root.Children.Add(Hairline(preset));

        var specGrid = new SpacedGrid
        {
            ColumnDefinitions = new ColumnDefinitions("175,*"),
            RowDefinitions = new RowDefinitions("Auto,Auto,Auto,Auto"),
            ColumnSpacing = 12,
            RowSpacing = 7,
        };
        AddSpec(specGrid, 0, "Key exchange (FIPS 203)", "Hybrid ECDH-P384 + ML-KEM-1024 (HKDF-SHA-512) & X25519 + ML-KEM-768", preset);
        AddSpec(specGrid, 1, "Signatures (FIPS 204/205)", "Composite ML-DSA-87 + ECDSA-P384, ML-DSA-65 + ECDSA-P384, SLH-DSA-SHA2-128s", preset);
        AddSpec(specGrid, 2, "Encryption & KDF", "Argon2id (64–256 MiB) + Cascade AES-256-GCM + ChaCha20-Poly1305 + encrypted names", preset);
        AddSpec(specGrid, 3, "Integrity & recovery", "Dual SHA-384 + 256-bit BLAKE3 digests + GF(2^8) Reed-Solomon (.par) healing", preset);
        root.Children.Add(specGrid);

        root.Children.Add(Hairline(preset));

        root.Children.Add(new Border
        {
            Background = ThemeManager.Brush(preset.MenuBg),
            CornerRadius = new CornerRadius(7),
            Padding = new Thickness(14, 11),
            Child = Txt(
                "Apache-2.0 Attribution & Shoutout: Special credit and thanks to Igor Pavlov, original creator of 7-Zip (licensed under Apache-2.0 / LGPL). QZip (Qubit Vault) is an independent Post-Quantum Cryptography suite by CROW Innovations.",
                12.5, FontWeight.Medium, preset.IsLight ? "#4E319A" : "#E9D5FF", wrap: true),
        });

        var closeBtn = new Button
        {
            Content = "Close",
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
        closeBtn.Classes.Add("pqc-primary");
        closeBtn.Click += (_, _) => Close();
        root.Children.Add(closeBtn);

        Content = root;
    }

    private static Border Hairline(FortressThemePreset preset) =>
        new() { Height = 1, Background = ThemeManager.Brush(preset.BorderSubtle) };

    private static void AddSpec(Grid g, int row, string label, string val, FortressThemePreset preset)
    {
        var l = Txt(label, 13, FontWeight.SemiBold, preset.TxtPrimary);
        var v = Txt(val, 13, FontWeight.Normal, preset.TxtSecondary, wrap: true);
        Grid.SetRow(l, row); Grid.SetColumn(l, 0);
        Grid.SetRow(v, row); Grid.SetColumn(v, 1);
        g.Children.Add(l);
        g.Children.Add(v);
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

    private static Button MakeOutlineBtn(string label, FortressThemePreset preset)
    {
        var b = new Button
        {
            Content = label,
            Height = 34,
            Padding = new Thickness(12, 0),
            VerticalContentAlignment = VerticalAlignment.Center,
            CornerRadius = new CornerRadius(6),
            FontSize = 13,
            FontWeight = FontWeight.SemiBold,
            Background = ThemeManager.Brush(preset.InputBg),
            Foreground = ThemeManager.Brush(preset.TxtPrimary),
            BorderBrush = ThemeManager.Brush(preset.BorderStrong),
            BorderThickness = new Thickness(1),
        };
        b.Classes.Add("pqc-secondary");
        return b;
    }
}
