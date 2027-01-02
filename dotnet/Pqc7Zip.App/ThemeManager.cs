using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using Pqc7Zip.Core;

namespace Pqc7Zip.App;

public sealed record ComboOption(string Value, string Label)
{
    public override string ToString() => Label;
}

public sealed class SpacedGrid : Grid
{
    public double ColumnSpacing { get; set; }
    public double RowSpacing { get; set; }

    protected override Size MeasureOverride(Size availableSize)
    {
        foreach (Control child in Children)
        {
            int col = GetColumn(child);
            int row = GetRow(child);
            double left = col > 0 ? ColumnSpacing : 0;
            double top = row > 0 ? RowSpacing : 0;
            var cur = child.Margin;
            if (Math.Abs(cur.Left - left) > 0.01 || Math.Abs(cur.Top - top) > 0.01)
                child.Margin = new Thickness(left, top, cur.Right, cur.Bottom);
        }
        return base.MeasureOverride(availableSize);
    }
}

public sealed record FortressThemePreset(
    string Id,
    string Tier,
    string Name,
    bool IsLight,
    string BtnBg,
    string BtnFg,
    string WindowBg,
    string ChromeBg,
    string CardBg,
    string InputBg,
    string MenuBg,
    string BorderSubtle,
    string BorderStrong,
    string TxtPrimary,
    string TxtSecondary,
    string TxtMuted,
    string SelFill,
    string SelBorder);

public sealed class FortressUiSettings
{
    public int SchemaVersion { get; set; } = 2;
    public string ThemeId { get; set; } = "qubit_vault_light";
    public bool CalmInactiveTabs { get; set; } = true;
    public bool NeutralSlateTables { get; set; } = true;
    public string SelectionIntensity { get; set; } = "balanced";
    public string? CustomCardHex { get; set; }
    public int MasterBrightness { get; set; } = 100;
    public int ButtonBrightness { get; set; } = 100;
    public int FontBodyPx { get; set; } = 14;
    public int FontTabPx { get; set; } = 13;
    public string SidebarDock { get; set; } = "right";
    public string LastFolder { get; set; } = "";
    public bool AutoLockOnScreenLockOrSleep { get; set; } = true;
    public int IdleAutoLockMinutes { get; set; } = 0;
}

public static class ThemeManager
{
    private static readonly Regex HexRe = new("^#[0-9A-Fa-f]{6}$", RegexOptions.Compiled);

    public static readonly IReadOnlyList<FortressThemePreset> Presets =
    [
        // Default Qubit Vault 2.1.0 Light Mode (exact palette from Qubit Vault post-quantum encryption UI.png & QubitVault.html)
        new("qubit_vault_light", "QUBIT · DEFAULT", "Qubit Vault · Daylight Violet (Default)", true,
            "#683AD7", "#FFFFFF", "#FFFFFF", "#FAFBFE", "#F7F8FC", "#FFFFFF", "#EEE9FF",
            "#DFE3ED", "#CCD3E1", "#20283D", "#58667F", "#75839A", "#F1EDFF", "#683AD7"),

        // Paired Qubit Vault 2.1.0 Dark Mode (toggled via Header Moon/Sun Icon)
        new("qubit_vault_dark", "QUBIT · DARK", "Qubit Vault · Midnight Violet", false,
            "#7C4DFF", "#FFFFFF", "#0F1420", "#151C2C", "#121826", "#192236", "#261E47",
            "#253047", "#354463", "#EEF2FF", "#9AA8C2", "#7B8AA6", "#221B40", "#8B5CF6"),

        // Retained FORTRESS theme choices
        new("soc_nordic_slate", "CALM · MINIMAL", "Nordic Sentinel · Arctic Steel", false,
            "#2563EB", "#F8FAFC", "#0B0F16", "#0E131C", "#121823", "#090D13", "#18202F",
            "#212B3B", "#2E3B50", "#D8E0EA", "#9AA6B8", "#7F8EA3", "#1A293E", "#64748B"),

        new("soc_midnight_cyan", "CALM · SLATE", "Midnight SOC · Clean Slate", false,
            "#2563EB", "#F8FAFC", "#0C1017", "#0F141D", "#121823", "#0A0E14", "#18202F",
            "#212B3B", "#2E3B50", "#D8E0EA", "#9AA6B8", "#7F8EA3", "#1A2B45", "#64748B"),

        new("soc_stealth_emerald", "CALM · TACTICAL", "Stealth Ops · Emerald CTA", false,
            "#059669", "#F8FAFC", "#0B1014", "#0E1419", "#121920", "#090D11", "#17212A",
            "#202C36", "#2D3D4B", "#D8E0E6", "#9AA8B2", "#7E8E99", "#14312C", "#059669"),

        new("console_domain_coded", "NEUTRAL · EXECUTIVE", "Enterprise SOC · Neutral", false,
            "#1D4ED8", "#F8FAFC", "#0D111A", "#101622", "#141B29", "#0A0E16", "#1A2334",
            "#232E42", "#32405A", "#DCE3EC", "#9EAAB9", "#8290A4", "#1B2E4B", "#3B82F6"),

        new("console_cobalt_command", "NEUTRAL · COBALT", "Cobalt Command · Blue-Team", false,
            "#2563EB", "#F8FAFC", "#0B111E", "#0E1525", "#121A2D", "#090E18", "#18233B",
            "#21304D", "#2F4369", "#DAE2EE", "#9CA9BE", "#8191AA", "#1D3561", "#3B82F6"),

        new("console_daylight_soc", "NEUTRAL · LIGHT", "Daylight Briefing · Alabaster", true,
            "#1D4ED8", "#FFFFFF", "#F3F5F8", "#EAEFF5", "#FFFFFF", "#F8FAFC", "#E8EEF5",
            "#D5DCE6", "#B8C4D4", "#0F172A", "#334155", "#5B6B7F", "#E2E8F0", "#475569"),

        new("tactical_command_bold", "BOLD · CONTRAST", "Command Wall · High-Contrast", false,
            "#0284C7", "#FFFFFF", "#090D14", "#0C121C", "#101826", "#070A10", "#162236",
            "#243550", "#364F73", "#E6ECF2", "#AEBCCE", "#8D9EB3", "#1B3B63", "#0284C7"),

        new("classic_fortress", "BOLD · SLATE", "Classic FORTRESS · Steel", false,
            "#334155", "#F8FAFC", "#0C1016", "#0F141C", "#131923", "#0A0D13", "#1B2330",
            "#242E3D", "#354357", "#DCE2E9", "#9EA9B7", "#818E9E", "#1F2937", "#94A3B8"),
    ];

    public static string DefaultSettingsPath =>
        Path.Combine(CrossPlatformAuth.DefaultUserStateDir, "fortress_avalonia_settings.json");

    public static FortressUiSettings Load(string? path = null)
    {
        string p = path ?? DefaultSettingsPath;
        if (File.Exists(p))
        {
            try
            {
                var loaded = JsonSerializer.Deserialize<FortressUiSettings>(File.ReadAllText(p));
                if (loaded is not null)
                {
                    // Migrate SchemaVersion < 2 to the v2.1.0 Light Mode default matching Qubit Vault UI redesign
                    if (loaded.SchemaVersion < 2)
                    {
                        loaded.SchemaVersion = 2;
                        loaded.ThemeId = "qubit_vault_light";
                        loaded.FontBodyPx = 14;
                        loaded.FontTabPx = 13;
                        return Save(loaded, p);
                    }
                    return Sanitize(loaded);
                }
            }
            catch { /* fallback */ }
        }
        return new FortressUiSettings();
    }

    public static FortressUiSettings Save(FortressUiSettings input, string? path = null)
    {
        var clean = Sanitize(input);
        string p = path ?? DefaultSettingsPath;
        CodecsAndVolumes.AtomicWrite(p, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(clean, new JsonSerializerOptions { WriteIndented = true })));
        return clean;
    }

    public static FortressUiSettings Sanitize(FortressUiSettings s)
    {
        string tid = Presets.Any(p => p.Id == s.ThemeId) ? s.ThemeId : "qubit_vault_light";
        string? customHex = (!string.IsNullOrWhiteSpace(s.CustomCardHex) && HexRe.IsMatch(s.CustomCardHex.Trim()))
            ? s.CustomCardHex.Trim().ToUpperInvariant()
            : null;
        return new FortressUiSettings
        {
            SchemaVersion = 2,
            ThemeId = tid,
            CalmInactiveTabs = s.CalmInactiveTabs,
            NeutralSlateTables = s.NeutralSlateTables,
            SelectionIntensity = s.SelectionIntensity is "calm" or "balanced" or "bold" ? s.SelectionIntensity : "balanced",
            CustomCardHex = customHex,
            MasterBrightness = Math.Clamp(s.MasterBrightness, 45, 125),
            ButtonBrightness = Math.Clamp(s.ButtonBrightness, 45, 130),
            FontBodyPx = Math.Clamp(s.FontBodyPx, 11, 18),
            FontTabPx = Math.Clamp(s.FontTabPx, 11, 20),
            SidebarDock = s.SidebarDock == "left" ? "left" : "right",
            LastFolder = s.LastFolder ?? "",
            AutoLockOnScreenLockOrSleep = s.AutoLockOnScreenLockOrSleep,
            IdleAutoLockMinutes = Math.Clamp(s.IdleAutoLockMinutes, 0, 240),
        };
    }

    public static FortressThemePreset GetPreset(string id) =>
        Presets.FirstOrDefault(p => p.Id == id) ?? Presets[0];

    public static ISolidColorBrush Brush(string hex, int brightnessPct = 100)
    {
        var c = Color.Parse(HexRe.IsMatch(hex) ? hex : "#FFFFFF");
        if (brightnessPct != 100)
        {
            double f = Math.Clamp(brightnessPct, 45, 135) / 100.0;
            byte r = (byte)Math.Clamp((int)Math.Round(c.R * f), 0, 255);
            byte g = (byte)Math.Clamp((int)Math.Round(c.G * f), 0, 255);
            byte b = (byte)Math.Clamp((int)Math.Round(c.B * f), 0, 255);
            c = Color.FromRgb(r, g, b);
        }
        return new SolidColorBrush(c);
    }

    public static void ApplyInteractiveHoverStyles(Window window, FortressThemePreset preset, FortressUiSettings settings)
    {
        window.Styles.Clear();

        var primaryHover  = preset.Id == "qubit_vault_light"
            ? Brush("#5324B4")
            : Brush(preset.BtnBg, Math.Min(135, settings.ButtonBrightness + 14));
        var primaryPress  = Brush(preset.BtnBg, Math.Max(45, settings.ButtonBrightness - 12));
        var hoverRing     = Brush(preset.IsLight ? "#956FFF" : "#A78BFA");

        var secHover      = Brush(preset.IsLight ? "#EEE9FF" : "#261E47");
        var secHoverFg    = Brush(preset.IsLight ? "#5326BA" : "#E9D5FF");
        var secPress      = Brush(preset.InputBg);

        var navHover      = Brush(preset.IsLight ? "#EEE9FF" : "#261E47");
        var navHoverFg    = Brush(preset.IsLight ? "#5326BA" : "#E9D5FF");

        var sPriOver = new Style(x => x.OfType<Button>().Class("pqc-primary").Class(":pointerover").Template().OfType<ContentPresenter>());
        sPriOver.Setters.Add(new Setter(ContentPresenter.BackgroundProperty, primaryHover));
        sPriOver.Setters.Add(new Setter(ContentPresenter.BorderBrushProperty, hoverRing));
        sPriOver.Setters.Add(new Setter(ContentPresenter.ForegroundProperty, Brush(preset.BtnFg)));

        var sPriPress = new Style(x => x.OfType<Button>().Class("pqc-primary").Class(":pressed").Template().OfType<ContentPresenter>());
        sPriPress.Setters.Add(new Setter(ContentPresenter.BackgroundProperty, primaryPress));
        sPriPress.Setters.Add(new Setter(ContentPresenter.ForegroundProperty, Brush(preset.BtnFg)));

        var sSecOver = new Style(x => x.OfType<Button>().Class("pqc-secondary").Class(":pointerover").Template().OfType<ContentPresenter>());
        sSecOver.Setters.Add(new Setter(ContentPresenter.BackgroundProperty, secHover));
        sSecOver.Setters.Add(new Setter(ContentPresenter.BorderBrushProperty, hoverRing));
        sSecOver.Setters.Add(new Setter(ContentPresenter.ForegroundProperty, secHoverFg));

        var sSecPress = new Style(x => x.OfType<Button>().Class("pqc-secondary").Class(":pressed").Template().OfType<ContentPresenter>());
        sSecPress.Setters.Add(new Setter(ContentPresenter.BackgroundProperty, secPress));

        var sDngOver = new Style(x => x.OfType<Button>().Class("pqc-danger").Class(":pointerover").Template().OfType<ContentPresenter>());
        sDngOver.Setters.Add(new Setter(ContentPresenter.BackgroundProperty, Brush("#DC2626")));
        sDngOver.Setters.Add(new Setter(ContentPresenter.BorderBrushProperty, Brush("#FCA5A5")));
        sDngOver.Setters.Add(new Setter(ContentPresenter.ForegroundProperty, Brush("#FFFFFF")));

        var sNavOver = new Style(x => x.OfType<Button>().Class("pqc-nav").Class(":pointerover").Template().OfType<ContentPresenter>());
        sNavOver.Setters.Add(new Setter(ContentPresenter.BackgroundProperty, navHover));
        sNavOver.Setters.Add(new Setter(ContentPresenter.ForegroundProperty, navHoverFg));

        var sRowOver = new Style(x => x.OfType<Border>().Class("qv-filerow").Class(":pointerover"));
        sRowOver.Setters.Add(new Setter(Border.BackgroundProperty, Brush(preset.IsLight ? "#F7F6FC" : "#1A2236")));

        // Style CheckBox border & #683AD7 purple checked fill matching Qubit Vault post-quantum encryption UI.png
        var sChkBase = new Style(x => x.OfType<CheckBox>().Template().OfType<Border>().Name("NormalRectangle"));
        sChkBase.Setters.Add(new Setter(Border.BorderBrushProperty, Brush(preset.IsLight ? "#B8C2D6" : "#4B5B7C")));
        sChkBase.Setters.Add(new Setter(Border.CornerRadiusProperty, new CornerRadius(4)));

        var sChkChecked = new Style(x => x.OfType<CheckBox>().Class(":checked").Template().OfType<Border>().Name("NormalRectangle"));
        sChkChecked.Setters.Add(new Setter(Border.BackgroundProperty, Brush(preset.BtnBg, settings.ButtonBrightness)));
        sChkChecked.Setters.Add(new Setter(Border.BorderBrushProperty, Brush(preset.BtnBg, settings.ButtonBrightness)));

        var hand = new Cursor(StandardCursorType.Hand);
        foreach (var ctrlStyle in new[]
        {
            new Style(x => x.OfType<Button>()) { Setters = { new Setter(InputElement.CursorProperty, hand) } },
            new Style(x => x.OfType<ComboBox>()) { Setters = { new Setter(InputElement.CursorProperty, hand) } },
            new Style(x => x.OfType<CheckBox>()) { Setters = { new Setter(InputElement.CursorProperty, hand) } },
        })
        {
            window.Styles.Add(ctrlStyle);
        }

        window.Styles.Add(sPriOver);
        window.Styles.Add(sPriPress);
        window.Styles.Add(sSecOver);
        window.Styles.Add(sSecPress);
        window.Styles.Add(sDngOver);
        window.Styles.Add(sNavOver);
        window.Styles.Add(sRowOver);
        window.Styles.Add(sChkBase);
        window.Styles.Add(sChkChecked);
    }
}
