using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.Platform;

namespace Pqc7Zip.App;

/// <summary>
/// Loads embedded QUBIT VAULT (QZip) brand artwork ("Qubit Vault crow.png",
/// "Qubit Vault post-quantum USB banner.png", and "qubit_vault.ico") from
/// compiled Avalonia resources so standalone binaries require zero external image files.
/// </summary>
public static class BrandAssets
{
    private static Bitmap? _crowEmblem;
    private static Bitmap? _usbBanner;
    private static Bitmap? _headerBannerLight;
    private static Bitmap? _headerBannerDark;

    private static Stream? TryOpenAssetStream(string fileName)
    {
        string asmName = typeof(BrandAssets).Assembly.GetName().Name ?? "qz";
        foreach (string host in new[] { asmName, "qz", "pqc7z" }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var uri = new Uri($"avares://{host}/Assets/{fileName}");
                if (AssetLoader.Exists(uri))
                    return AssetLoader.Open(uri);
            }
            catch { /* try next */ }
        }

        string localCand = Path.Combine(AppContext.BaseDirectory, "Assets", fileName);
        if (File.Exists(localCand))
            return File.OpenRead(localCand);

        return null;
    }

    public static Bitmap? GetCrowEmblemBitmap()
    {
        if (_crowEmblem is not null) return _crowEmblem;
        using var s = TryOpenAssetStream("qubit_vault_crow.png");
        if (s is null) return null;
        _crowEmblem = new Bitmap(s);
        return _crowEmblem;
    }

    public static Bitmap? GetUsbBannerBitmap()
    {
        if (_usbBanner is not null) return _usbBanner;
        using var s = TryOpenAssetStream("qubit_vault_banner.png");
        if (s is null) return null;
        _usbBanner = new Bitmap(s);
        return _usbBanner;
    }

    public static Bitmap? GetHeaderBannerBitmap(bool isDark)
    {
        if (isDark)
        {
            if (_headerBannerDark is not null) return _headerBannerDark;
            using var sd = TryOpenAssetStream("qubit_vault_header_banner_dark.png");
            if (sd is not null)
            {
                _headerBannerDark = new Bitmap(sd);
                return _headerBannerDark;
            }
        }

        if (_headerBannerLight is not null) return _headerBannerLight;
        using var sl = TryOpenAssetStream("qubit_vault_header_banner.png") ?? TryOpenAssetStream("qubit_vault_banner.png");
        if (sl is null) return null;
        _headerBannerLight = new Bitmap(sl);
        return _headerBannerLight;
    }

    public static WindowIcon? GetWindowIcon()
    {
        using var ico = TryOpenAssetStream("qubit_vault.ico") ?? TryOpenAssetStream("qubit_vault_crow.png");
        return ico is not null ? new WindowIcon(ico) : null;
    }

    public static byte[]? GetCrowEmblemPngBytes()
    {
        using var s = TryOpenAssetStream("qubit_vault_crow.png");
        if (s is null) return null;
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }
}
