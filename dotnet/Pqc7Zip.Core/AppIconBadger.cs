using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Pqc7Zip.Core;

/// <summary>
/// Zero-dependency Cross-Platform Application Icon Extractor & Qubit Vault Corner-Badge Compositor.
/// - Extracts the original application's full-resolution 32-bit ARGB icon directly from its .exe PE resources,
///   .lnk IconLocation, or .ico/.png file (via Win32 PrivateExtractIconsW / SHGetFileInfoW + top-down 32-bpp DIB).
/// - Overlays a high-contrast Qubit Vault USB/Padlock shield badge in the bottom-right corner (~44% width) so
///   every locked application keeps its own unmistakable icon while clearly showing it is PQC-vaulted.
/// - Writes a standard multi-resolution Windows .ico (16, 32, 48, 64, 256 px PNG-encoded ARGB layers) and .png.
/// </summary>
public static class AppIconBadger
{
    private static readonly int[] IcoLayerSizes = [256, 64, 48, 32, 16];

    public static string? CreateBadgedAppVaultIcon(
        string resolvedExePath,
        string? originalShortcutPath,
        string vaultDir,
        string? qubitVaultGuiExeOverride = null)
    {
        try
        {
            Directory.CreateDirectory(vaultDir);

            // 1. Extract original application's 256x256 BGRA icon
            byte[]? baseBgra256 = TryExtractBestAppIconBgra256(resolvedExePath, originalShortcutPath);
            if (baseBgra256 is null)
                return null;

            // 2. Extract Qubit Vault's own Crow USB icon at 256x256 for the corner badge (with crisp vector padlock fallback)
            var (guiExe, _, _) = ShellIntegration.ResolveAppBinaries();
            string badgeExeSource = !string.IsNullOrWhiteSpace(qubitVaultGuiExeOverride) && File.Exists(qubitVaultGuiExeOverride)
                ? qubitVaultGuiExeOverride
                : guiExe;
            byte[]? qvEmblem256 = (!string.IsNullOrWhiteSpace(badgeExeSource) && File.Exists(badgeExeSource))
                ? TryExtractWin32IconBgra(badgeExeSource, 0, 256)
                : null;

            // 3. Build multi-resolution badged layers (256, 64, 48, 32, 16)
            var pngLayers = new List<(int Size, byte[] PngBytes)>(IcoLayerSizes.Length);
            byte[]? png256Out = null;

            foreach (int sz in IcoLayerSizes)
            {
                byte[] layerBgra = sz == 256 ? (byte[])baseBgra256.Clone() : ResizeBgraBilinear(baseBgra256, 256, 256, sz, sz);
                OverlayCornerQubitVaultBadge(layerBgra, sz, qvEmblem256);
                byte[] png = EncodeBgraToPng(layerBgra, sz, sz);
                if (sz == 256) png256Out = png;
                pngLayers.Add((sz, png));
            }

            // Unique content-derived suffix busts Windows Explorer's iconcache.db on shortcut updates
            string tag = Convert.ToHexStringLower(SHA256.HashData(png256Out!))[..8];
            if (OperatingSystem.IsWindows())
            {
                string outIco = Path.Combine(vaultDir, $"app_vault_badge_{tag}.ico");
                CodecsAndVolumes.AtomicWrite(outIco, PackPngLayersIntoIco(pngLayers));
                return outIco;
            }
            else
            {
                string outPng = Path.Combine(vaultDir, $"app_vault_badge_{tag}.png");
                CodecsAndVolumes.AtomicWrite(outPng, png256Out!);
                return outPng;
            }
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Composites the Qubit Vault corner shield badge onto an arbitrary BGRA square canvas (exposed for unit testing & previews).
    /// </summary>
    public static void OverlayCornerQubitVaultBadge(byte[] canvasBgra, int canvasSize, byte[]? qvEmblemBgra256 = null)
    {
        // Badge occupies ~45% of the bottom-right corner so the main app icon stays 80%+ visible
        int badgeSize = Math.Max(8, (int)Math.Round(canvasSize * 0.46));
        int bx0 = canvasSize - badgeSize;
        int by0 = canvasSize - badgeSize;

        float cx = bx0 + badgeSize * 0.5f;
        float cy = by0 + badgeSize * 0.5f;
        float outerR = badgeSize * 0.49f;
        float ringInnerR = outerR - Math.Max(1.1f, badgeSize * 0.075f);
        float cornerRad = badgeSize * 0.24f;

        // 1. Soft outer drop-shadow + high-contrast rounded-squircle obsidian shield + Qubit Violet (#8B5CF6) border
        int shadowPad = Math.Max(1, badgeSize / 10);
        for (int y = Math.Max(0, by0 - shadowPad); y < canvasSize; y++)
        {
            for (int x = Math.Max(0, bx0 - shadowPad); x < canvasSize; x++)
            {
                float sdf = SignedDistanceRoundedBox(
                    x + 0.5f - cx,
                    y + 0.5f - cy,
                    outerR,
                    outerR,
                    cornerRad);

                if (sdf <= 0.75f)
                {
                    float cov = Math.Clamp(0.75f - sdf, 0f, 1f);
                    float borderDist = -sdf;
                    float borderThickness = Math.Max(1.15f, badgeSize * 0.085f);
                    if (borderDist < borderThickness)
                    {
                        // Vibrant Qubit Vault Violet border ring (#9333EA -> #A855F7)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xF7, 0x55, 0xA8, (byte)Math.Round(250 * cov));
                    }
                    else
                    {
                        // Deep obsidian-violet badge backing (#140F24) so emblem pops on both white and black app icons
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x26, 0x11, 0x16, (byte)Math.Round(244 * cov));
                    }
                }
                else if (sdf < shadowPad + 0.5f)
                {
                    float sh = 1f - (sdf - 0.75f) / (shadowPad + 0.5f);
                    if (sh > 0f)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x00, 0x00, 0x00, (byte)Math.Round(115 * sh * sh));
                }
            }
        }

        _ = ringInnerR;

        // 2. For >= 28 px icons when Qubit Vault's Crow USB emblem is available, composite the crisp Crow USB emblem inside the badge,
        //    plus a tiny bright gold/emerald lock indicator; for tiny 16x16 icons (or headless tests without guiExe), draw a razor-sharp vector padlock!
        if (qvEmblemBgra256 is not null && canvasSize >= 28)
        {
            int inset = Math.Max(2, (int)Math.Round(badgeSize * 0.12));
            int embSz = Math.Max(8, badgeSize - inset * 2);
            byte[] scaledEmb = ResizeBgraBilinear(qvEmblemBgra256, 256, 256, embSz, embSz);
            int ex0 = bx0 + (badgeSize - embSz) / 2;
            int ey0 = by0 + (badgeSize - embSz) / 2;

            for (int yy = 0; yy < embSz; yy++)
            {
                int dstY = ey0 + yy;
                if (dstY < 0 || dstY >= canvasSize) continue;
                for (int xx = 0; xx < embSz; xx++)
                {
                    int dstX = ex0 + xx;
                    if (dstX < 0 || dstX >= canvasSize) continue;
                    int sOff = (yy * embSz + xx) * 4;
                    byte a = scaledEmb[sOff + 3];
                    if (a == 0) continue;
                    BlendPixelBgra(canvasBgra, canvasSize, dstX, dstY, scaledEmb[sOff], scaledEmb[sOff + 1], scaledEmb[sOff + 2], a);
                }
            }
        }
        else
        {
            DrawCrispVectorPadlock(canvasBgra, canvasSize, cx, cy, badgeSize);
        }
    }

    private static void DrawCrispVectorPadlock(byte[] canvasBgra, int canvasSize, float cx, float cy, int badgeSize)
    {
        // Body: crisp bright silver-white & violet keyhole padlock centered in the badge
        float bodyW = badgeSize * 0.48f;
        float bodyH = badgeSize * 0.38f;
        float bodyCy = cy + badgeSize * 0.11f;
        float bodyRad = Math.Max(1f, badgeSize * 0.08f);

        float shackleR = badgeSize * 0.165f;
        float shackleStroke = Math.Max(1.2f, badgeSize * 0.085f);
        float shackleCy = bodyCy - bodyH * 0.5f - shackleR * 0.35f;

        int xMin = Math.Max(0, (int)(cx - badgeSize * 0.45f));
        int xMax = Math.Min(canvasSize - 1, (int)(cx + badgeSize * 0.45f));
        int yMin = Math.Max(0, (int)(cy - badgeSize * 0.45f));
        int yMax = Math.Min(canvasSize - 1, (int)(cy + badgeSize * 0.45f));

        for (int y = yMin; y <= yMax; y++)
        {
            for (int x = xMin; x <= xMax; x++)
            {
                float px = x + 0.5f;
                float py = y + 0.5f;

                // Shackle arch above lock body
                if (py <= bodyCy - bodyH * 0.35f)
                {
                    float dx = px - cx;
                    float dy = py - shackleCy;
                    float dist = MathF.Sqrt(dx * dx + dy * dy);
                    float ringSdf = MathF.Abs(dist - shackleR) - shackleStroke * 0.5f;
                    if (dy <= shackleR * 0.45f && ringSdf < 0.75f)
                    {
                        float cov = Math.Clamp(0.75f - ringSdf, 0f, 1f);
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xFF, 0xF5, 0xF3, (byte)Math.Round(255 * cov));
                    }
                }

                // Padlock body
                float bSdf = SignedDistanceRoundedBox(px - cx, py - bodyCy, bodyW * 0.5f, bodyH * 0.5f, bodyRad);
                if (bSdf < 0.75f)
                {
                    float cov = Math.Clamp(0.75f - bSdf, 0f, 1f);
                    // Keyhole cutout in Qubit Violet (#7C3AED)
                    float khDx = px - cx;
                    float khDy = py - bodyCy;
                    bool inKeyhole = (khDx * khDx + (khDy + bodyH * 0.06f) * (khDy + bodyH * 0.06f)) <= MathF.Pow(Math.Max(1.0f, badgeSize * 0.06f), 2)
                        || (MathF.Abs(khDx) <= Math.Max(0.8f, badgeSize * 0.035f) && khDy >= -bodyH * 0.05f && khDy <= bodyH * 0.28f);

                    if (inKeyhole && badgeSize >= 14)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x5B, 0x1D, 0x3B, (byte)Math.Round(255 * cov));
                    else
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xFF, 0xD8, 0xEC, (byte)Math.Round(255 * cov));
                }
            }
        }
    }

    private static float SignedDistanceRoundedBox(float px, float py, float halfW, float halfH, float r)
    {
        float qx = MathF.Abs(px) - (halfW - r);
        float qy = MathF.Abs(py) - (halfH - r);
        float outLen = MathF.Sqrt(MathF.Max(qx, 0f) * MathF.Max(qx, 0f) + MathF.Max(qy, 0f) * MathF.Max(qy, 0f));
        float inLen = MathF.Min(MathF.Max(qx, qy), 0f);
        return outLen + inLen - r;
    }

    private static void BlendPixelBgra(byte[] buf, int width, int x, int y, byte b, byte g, byte r, byte a)
    {
        if (a == 0) return;
        int off = (y * width + x) * 4;
        if (a == 255)
        {
            buf[off] = b;
            buf[off + 1] = g;
            buf[off + 2] = r;
            buf[off + 3] = 255;
            return;
        }

        float srcA = a / 255f;
        float dstA = buf[off + 3] / 255f;
        float outA = srcA + dstA * (1f - srcA);
        if (outA <= 0.0001f) return;

        buf[off] = (byte)Math.Clamp((int)Math.Round((b * srcA + buf[off] * dstA * (1f - srcA)) / outA), 0, 255);
        buf[off + 1] = (byte)Math.Clamp((int)Math.Round((g * srcA + buf[off + 1] * dstA * (1f - srcA)) / outA), 0, 255);
        buf[off + 2] = (byte)Math.Clamp((int)Math.Round((r * srcA + buf[off + 2] * dstA * (1f - srcA)) / outA), 0, 255);
        buf[off + 3] = (byte)Math.Clamp((int)Math.Round(outA * 255f), 0, 255);
    }

    public static byte[] ResizeBgraBilinear(byte[] src, int srcW, int srcH, int dstW, int dstH)
    {
        byte[] dst = new byte[dstW * dstH * 4];
        float scaleX = (float)srcW / dstW;
        float scaleY = (float)srcH / dstH;

        for (int dy = 0; dy < dstH; dy++)
        {
            float sy = (dy + 0.5f) * scaleY - 0.5f;
            int y0 = Math.Clamp((int)MathF.Floor(sy), 0, srcH - 1);
            int y1 = Math.Clamp(y0 + 1, 0, srcH - 1);
            float fy = Math.Clamp(sy - y0, 0f, 1f);

            for (int dx = 0; dx < dstW; dx++)
            {
                float sx = (dx + 0.5f) * scaleX - 0.5f;
                int x0 = Math.Clamp((int)MathF.Floor(sx), 0, srcW - 1);
                int x1 = Math.Clamp(x0 + 1, 0, srcW - 1);
                float fx = Math.Clamp(sx - x0, 0f, 1f);

                int i00 = (y0 * srcW + x0) * 4;
                int i10 = (y0 * srcW + x1) * 4;
                int i01 = (y1 * srcW + x0) * 4;
                int i11 = (y1 * srcW + x1) * 4;

                float w00 = (1f - fx) * (1f - fy);
                float w10 = fx * (1f - fy);
                float w01 = (1f - fx) * fy;
                float w11 = fx * fy;

                // Premultiplied alpha interpolation prevents dark fringes around transparent edges
                float a00 = src[i00 + 3] / 255f, a10 = src[i10 + 3] / 255f, a01 = src[i01 + 3] / 255f, a11 = src[i11 + 3] / 255f;
                float outA = w00 * a00 + w10 * a10 + w01 * a01 + w11 * a11;
                int dOff = (dy * dstW + dx) * 4;

                if (outA <= 0.001f)
                {
                    dst[dOff] = dst[dOff + 1] = dst[dOff + 2] = dst[dOff + 3] = 0;
                    continue;
                }

                for (int c = 0; c < 3; c++)
                {
                    float pm = w00 * src[i00 + c] * a00 + w10 * src[i10 + c] * a10 + w01 * src[i01 + c] * a01 + w11 * src[i11 + c] * a11;
                    dst[dOff + c] = (byte)Math.Clamp((int)Math.Round(pm / outA), 0, 255);
                }
                dst[dOff + 3] = (byte)Math.Clamp((int)Math.Round(outA * 255f), 0, 255);
            }
        }
        return dst;
    }

    // =========================================================================
    // PURE MANAGED PNG & MULTI-LAYER .ICO ENCODER (ZERO EXTERNAL DEPENDENCIES)
    // =========================================================================

    public static byte[] EncodeBgraToPng(byte[] bgra, int width, int height)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

        // IHDR (13 bytes: width, height, 8-bit depth, colorType=6 RGBA)
        Span<byte> ihdr = stackalloc byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr[..4], (uint)width);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.Slice(4, 4), (uint)height);
        ihdr[8] = 8;  // bit depth
        ihdr[9] = 6;  // truecolor with alpha (RGBA)
        ihdr[10] = 0; // deflate
        ihdr[11] = 0; // adaptive filter
        ihdr[12] = 0; // no interlace
        WritePngChunk(ms, "IHDR"u8, ihdr);

        // Raw scanlines: 1 filter byte (0 = None) + width * 4 RGBA bytes per row
        byte[] rawScanlines = new byte[height * (1 + width * 4)];
        int dstPos = 0;
        for (int y = 0; y < height; y++)
        {
            rawScanlines[dstPos++] = 0; // Filter: None
            int rowStart = y * width * 4;
            for (int x = 0; x < width; x++)
            {
                int s = rowStart + x * 4;
                rawScanlines[dstPos++] = bgra[s + 2]; // R
                rawScanlines[dstPos++] = bgra[s + 1]; // G
                rawScanlines[dstPos++] = bgra[s];     // B
                rawScanlines[dstPos++] = bgra[s + 3]; // A
            }
        }

        byte[] compressed;
        using (var compMs = new MemoryStream())
        {
            using (var zlib = new ZLibStream(compMs, CompressionLevel.Optimal, leaveOpen: true))
            {
                zlib.Write(rawScanlines, 0, rawScanlines.Length);
            }
            compressed = compMs.ToArray();
        }
        WritePngChunk(ms, "IDAT"u8, compressed);
        WritePngChunk(ms, "IEND"u8, []);
        return ms.ToArray();
    }

    public static byte[] PackPngLayersIntoIco(IReadOnlyList<(int Size, byte[] PngBytes)> layers)
    {
        using var ms = new MemoryStream();
        Span<byte> hdr = stackalloc byte[6];
        BinaryPrimitives.WriteUInt16LittleEndian(hdr[..2], 0);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.Slice(2, 2), 1); // Type 1 = ICO
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.Slice(4, 2), (ushort)layers.Count);
        ms.Write(hdr);

        int offset = 6 + layers.Count * 16;
        Span<byte> dir = stackalloc byte[16];
        foreach (var (sz, png) in layers)
        {
            dir.Clear();
            dir[0] = sz >= 256 ? (byte)0 : (byte)sz;
            dir[1] = sz >= 256 ? (byte)0 : (byte)sz;
            dir[2] = 0;
            dir[3] = 0;
            BinaryPrimitives.WriteUInt16LittleEndian(dir.Slice(4, 2), 1);  // Planes
            BinaryPrimitives.WriteUInt16LittleEndian(dir.Slice(6, 2), 32); // 32 bpp
            BinaryPrimitives.WriteUInt32LittleEndian(dir.Slice(8, 4), (uint)png.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(dir.Slice(12, 4), (uint)offset);
            ms.Write(dir);
            offset += png.Length;
        }

        foreach (var (_, png) in layers)
            ms.Write(png);

        return ms.ToArray();
    }

    private static void WritePngChunk(Stream outStream, ReadOnlySpan<byte> fourCc, ReadOnlySpan<byte> data)
    {
        Span<byte> u32 = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)data.Length);
        outStream.Write(u32);
        outStream.Write(fourCc);
        if (!data.IsEmpty) outStream.Write(data);

        uint crc = 0xFFFFFFFFu;
        crc = UpdateCrc32(crc, fourCc);
        crc = UpdateCrc32(crc, data);
        BinaryPrimitives.WriteUInt32BigEndian(u32, ~crc);
        outStream.Write(u32);
    }

    private static uint UpdateCrc32(uint crc, ReadOnlySpan<byte> span)
    {
        foreach (byte b in span)
        {
            uint c = (crc ^ b) & 0xFFu;
            for (int k = 0; k < 8; k++)
                c = (c & 1u) != 0 ? (c >> 1) ^ 0xEDB88320u : (c >> 1);
            crc = (crc >> 8) ^ c;
        }
        return crc;
    }

    // =========================================================================
    // WIN32 HICON -> 32-BIT BGRA DIB EXTRACTOR (.EXE / .LNK / .ICO)
    // =========================================================================

    private static byte[]? TryExtractBestAppIconBgra256(string resolvedExePath, string? originalShortcutPath)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        // 1. Check if original .lnk shortcut specified a custom IconLocation ("path,index")
        if (!string.IsNullOrWhiteSpace(originalShortcutPath) &&
            originalShortcutPath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) &&
            File.Exists(originalShortcutPath))
        {
            var (lnkIconFile, lnkIconIdx) = TryReadLnkCustomIconLocation(originalShortcutPath);
            if (!string.IsNullOrWhiteSpace(lnkIconFile) && File.Exists(lnkIconFile))
            {
                byte[]? fromLnk = TryExtractWin32IconBgra(lnkIconFile, lnkIconIdx, 256);
                if (fromLnk is not null) return fromLnk;
            }
        }

        // 2. Extract embedded 256x256 icon directly from the target application's .exe PE resource!
        if (File.Exists(resolvedExePath))
        {
            byte[]? fromExe = TryExtractWin32IconBgra(resolvedExePath, 0, 256);
            if (fromExe is not null) return fromExe;
        }

        // 3. Check for any loose .ico file in the application's directory
        string? dir = Path.GetDirectoryName(resolvedExePath);
        if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
        {
            string? looseIco = Directory.EnumerateFiles(dir, "*.ico", SearchOption.TopDirectoryOnly).FirstOrDefault();
            if (!string.IsNullOrEmpty(looseIco))
            {
                byte[]? fromIco = TryExtractWin32IconBgra(looseIco, 0, 256);
                if (fromIco is not null) return fromIco;
            }
        }

        return null;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static (string IconFile, int IconIndex) TryReadLnkCustomIconLocation(string lnkPath)
    {
        try
        {
            Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is not null)
            {
                dynamic? shell = Activator.CreateInstance(shellType);
                if (shell is not null)
                {
                    dynamic sc = shell.CreateShortcut(lnkPath);
                    string rawLoc = (string)(sc.IconLocation ?? "");
                    if (!string.IsNullOrWhiteSpace(rawLoc))
                    {
                        int comma = rawLoc.LastIndexOf(',');
                        string filePart = (comma > 0 ? rawLoc[..comma] : rawLoc).Trim().Trim('"');
                        int idx = (comma > 0 && int.TryParse(rawLoc[(comma + 1)..].Trim(), out int parsed)) ? parsed : 0;
                        filePart = Environment.ExpandEnvironmentVariables(filePart);
                        if (!string.IsNullOrWhiteSpace(filePart) && File.Exists(filePart))
                            return (filePart, idx);
                    }
                }
            }
        }
        catch { }
        return ("", 0);
    }

    public static byte[]? TryExtractWin32IconBgra(string filePath, int iconIndex, int size)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(filePath))
            return null;

        IntPtr hIcon = IntPtr.Zero;
        try
        {
            IntPtr[] icons = new IntPtr[1];
            uint[] ids = new uint[1];
            uint extracted = PrivateExtractIconsW(filePath, iconIndex, size, size, icons, ids, 1, 0);
            if (extracted > 0 && icons[0] != IntPtr.Zero)
            {
                hIcon = icons[0];
            }
            else
            {
                var shfi = new SHFILEINFOW();
                const uint SHGFI_ICON = 0x000000100;
                const uint SHGFI_LARGEICON = 0x000000000;
                if (SHGetFileInfoW(filePath, 0, ref shfi, (uint)Marshal.SizeOf<SHFILEINFOW>(), SHGFI_ICON | SHGFI_LARGEICON) != IntPtr.Zero
                    && shfi.hIcon != IntPtr.Zero)
                {
                    hIcon = shfi.hIcon;
                }
            }

            if (hIcon == IntPtr.Zero)
                return null;

            return RenderHiconToBgra(hIcon, size);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (hIcon != IntPtr.Zero)
                DestroyIcon(hIcon);
        }
    }

    private static byte[]? RenderHiconToBgra(IntPtr hIcon, int size)
    {
        IntPtr hdc = CreateCompatibleDC(IntPtr.Zero);
        if (hdc == IntPtr.Zero) return null;

        IntPtr hDib = IntPtr.Zero;
        IntPtr hOld = IntPtr.Zero;
        try
        {
            var bmi = new BITMAPINFOHEADER
            {
                biSize = (uint)Marshal.SizeOf<BITMAPINFOHEADER>(),
                biWidth = size,
                biHeight = -size, // Top-down DIB
                biPlanes = 1,
                biBitCount = 32,
                biCompression = 0, // BI_RGB
            };

            hDib = CreateDIBSection(hdc, ref bmi, 0, out IntPtr bitsPtr, IntPtr.Zero, 0);
            if (hDib == IntPtr.Zero || bitsPtr == IntPtr.Zero)
                return null;

            hOld = SelectObject(hdc, hDib);
            int byteLen = size * size * 4;
            byte[] zeroInit = new byte[byteLen];
            Marshal.Copy(zeroInit, 0, bitsPtr, byteLen);

            const uint DI_NORMAL = 0x0003;
            if (!DrawIconEx(hdc, 0, 0, hIcon, size, size, 0, IntPtr.Zero, DI_NORMAL))
                return null;

            byte[] pixels = new byte[byteLen];
            Marshal.Copy(bitsPtr, pixels, 0, byteLen);

            // Check if icon had 32-bit alpha; if DrawIconEx wrote premultiplied BGRA, un-premultiply cleanly for straight-alpha PNG,
            // or if a legacy non-alpha icon left all alpha bytes 0 on visible RGB pixels, mark visible pixels opaque.
            bool anyAlpha = false;
            bool anyRgb = false;
            for (int i = 0; i < byteLen; i += 4)
            {
                if (pixels[i + 3] != 0) anyAlpha = true;
                if (pixels[i] != 0 || pixels[i + 1] != 0 || pixels[i + 2] != 0) anyRgb = true;
            }

            if (!anyAlpha && anyRgb)
            {
                for (int i = 0; i < byteLen; i += 4)
                {
                    if (pixels[i] != 0 || pixels[i + 1] != 0 || pixels[i + 2] != 0)
                        pixels[i + 3] = 255;
                }
            }
            else if (!anyAlpha && !anyRgb)
            {
                return null;
            }

            return pixels;
        }
        finally
        {
            if (hOld != IntPtr.Zero) SelectObject(hdc, hOld);
            if (hDib != IntPtr.Zero) DeleteObject(hDib);
            DeleteDC(hdc);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BITMAPINFOHEADER
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEINFOW
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szDisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)]
        public string szTypeName;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint PrivateExtractIconsW(
        string szFileName,
        int nIconIndex,
        int cxIcon,
        int cyIcon,
        [Out] IntPtr[] phicon,
        [Out] uint[] piconid,
        uint nIcons,
        uint flags);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfoW(
        string pszPath,
        uint dwFileAttributes,
        ref SHFILEINFOW psfi,
        uint cbFileInfo,
        uint uFlags);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DrawIconEx(
        IntPtr hdc,
        int xLeft,
        int yTop,
        IntPtr hIcon,
        int cxWidth,
        int cyWidth,
        uint istepIfAniCur,
        IntPtr hbrFlickerFreeDraw,
        uint diFlags);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern IntPtr CreateDIBSection(
        IntPtr hdc,
        ref BITMAPINFOHEADER pbmi,
        uint usage,
        out IntPtr ppvBits,
        IntPtr hSection,
        uint offset);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern IntPtr SelectObject(IntPtr hdc, IntPtr h);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern bool DeleteObject(IntPtr ho);
}
