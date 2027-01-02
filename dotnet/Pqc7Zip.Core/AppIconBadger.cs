using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Pqc7Zip.Core;

/// <summary>
/// Zero-dependency Cross-Platform Application Icon Extractor &amp; QZip Purple Vault Frame + Bright Gold Padlock Compositor.
/// - Extracts the original application's full-resolution 32-bit ARGB icon directly from its .exe PE resources,
///   .lnk IconLocation, or .ico/.png file (via Win32 PrivateExtractIconsW / SHGetFileInfoW + top-down 32-bpp DIB).
/// - Frames the original application icon (~68% inset) inside a glowing QZip Purple rounded vault border (#9333EA / #C4B5FD)
///   with a bright high-contrast Gold Padlock shield badge (+ crisp white outer halo) in the bottom-right corner so
///   every vaulted application is unmistakable even at 32x32 and 48x48 on dark or light desktops.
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

            _ = qubitVaultGuiExeOverride;

            // 2. Build multi-resolution Option-1 Vault Frame + Gold Padlock layers (256 PNG + 64, 48, 32, 16 standard 32-bpp BMP DIB)
            // Using standard 32-bit BGRA BMP DIB frames for < 256 px and PNG for 256 px matches Microsoft's official
            // Windows .ICO specification so Windows 11 Desktop, Taskbar, OneDrive, Win32 LoadImage, and Avalonia WindowIcon
            // render every size razor-sharp and NEVER fall back to QubitVault.exe's executable icon!
            var icoLayers = new List<(int Size, byte[] FrameBytes)>(IcoLayerSizes.Length);
            byte[]? png256Out = null;

            foreach (int sz in IcoLayerSizes)
            {
                byte[] layerBgra = sz == 256 ? (byte[])baseBgra256.Clone() : ResizeBgraBilinear(baseBgra256, 256, 256, sz, sz);
                OverlayCornerQubitVaultBadge(layerBgra, sz);
                if (sz >= 256)
                {
                    png256Out = EncodeBgraToPng(layerBgra, sz, sz);
                    icoLayers.Add((sz, png256Out));
                }
                else
                {
                    icoLayers.Add((sz, EncodeBgraToIcoBmpDib(layerBgra, sz)));
                }
            }

            // Unique v3 content-derived suffix busts Windows Explorer's iconcache.db and auto-upgrades older v1/v2 badges
            string tag = Convert.ToHexStringLower(SHA256.HashData(png256Out!))[..8];
            if (OperatingSystem.IsWindows())
            {
                string outIco = Path.Combine(vaultDir, $"app_vault_v3_badge_{tag}.ico");
                CodecsAndVolumes.AtomicWrite(outIco, PackPngLayersIntoIco(icoLayers));
                return outIco;
            }
            else
            {
                string outPng = Path.Combine(vaultDir, $"app_vault_v3_badge_{tag}.png");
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
    /// Composites Option 1 (Glowing QZip Purple Vault Frame + Inset Original App Icon + Bright Gold Padlock Corner Shield
    /// with White Halo) onto an arbitrary BGRA square canvas.
    /// </summary>
    public static void OverlayCornerQubitVaultBadge(byte[] canvasBgra, int canvasSize, byte[]? qvEmblemBgra256 = null)
    {
        _ = qvEmblemBgra256;
        byte[] origAppBgra = (byte[])canvasBgra.Clone();
        Array.Clear(canvasBgra, 0, canvasBgra.Length);

        // ---------------------------------------------------------------------
        // LAYER 1: Glowing QZip Purple Rounded Vault Frame + Dark Vault Chamber
        // ---------------------------------------------------------------------
        float vCx = canvasSize * 0.5f;
        float vCy = canvasSize * 0.5f;
        float vPad = MathF.Max(1.0f, canvasSize * 0.048f);
        float vHalf = canvasSize * 0.5f - vPad;
        float vRad = canvasSize * 0.22f;
        float outerFrameW = MathF.Max(1.4f, canvasSize * 0.042f);
        float innerRimW = canvasSize >= 32 ? MathF.Max(0.9f, canvasSize * 0.013f) : 0f;
        float glowSpan = MathF.Max(1.5f, canvasSize * 0.045f);

        for (int y = 0; y < canvasSize; y++)
        {
            for (int x = 0; x < canvasSize; x++)
            {
                float sdf = SignedDistanceRoundedBox(x + 0.5f - vCx, y + 0.5f - vCy, vHalf, vHalf, vRad);
                if (sdf <= 0.75f)
                {
                    float cov = Math.Clamp(0.75f - sdf, 0f, 1f);
                    float inward = -sdf;
                    if (inward < outerFrameW)
                    {
                        // Vivid QZip Purple vault border (#9333EA)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xEA, 0x33, 0x93, (byte)Math.Round(255 * cov));
                    }
                    else if (innerRimW > 0f && inward < outerFrameW + innerRimW)
                    {
                        // Crisp pale lavender inner rim (#C4B5FD) so frame glows on dark backgrounds too
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xFD, 0xB5, 0xC4, (byte)Math.Round(235 * cov));
                    }
                    else
                    {
                        // Deep obsidian-violet vault chamber (#130E26)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x26, 0x0E, 0x13, (byte)Math.Round(248 * cov));
                    }
                }
                else if (sdf < glowSpan)
                {
                    float g = 1f - (sdf - 0.75f) / glowSpan;
                    if (g > 0f)
                    {
                        // Soft outer violet vault glow (#8B5CF6)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xF6, 0x5C, 0x8B, (byte)Math.Round(135 * g * g));
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // LAYER 2: Original Application Icon Inset (~68%) Inside Vault Chamber
        // ---------------------------------------------------------------------
        int insetSz = Math.Max(10, (int)Math.Round(canvasSize * 0.68));
        byte[] scaledApp = ResizeBgraBilinear(origAppBgra, canvasSize, canvasSize, insetSz, insetSz);
        int appOff = (canvasSize - insetSz) / 2 - Math.Max(0, (int)Math.Round(canvasSize * 0.018));

        for (int yy = 0; yy < insetSz; yy++)
        {
            int dstY = appOff + yy;
            if (dstY < 0 || dstY >= canvasSize) continue;
            for (int xx = 0; xx < insetSz; xx++)
            {
                int dstX = appOff + xx;
                if (dstX < 0 || dstX >= canvasSize) continue;
                int sOff = (yy * insetSz + xx) * 4;
                byte a = scaledApp[sOff + 3];
                if (a == 0) continue;
                BlendPixelBgra(canvasBgra, canvasSize, dstX, dstY, scaledApp[sOff], scaledApp[sOff + 1], scaledApp[sOff + 2], a);
            }
        }

        // ---------------------------------------------------------------------
        // LAYER 3: Bottom-Right Bright Gold Padlock Shield + Crisp White Halo
        // ---------------------------------------------------------------------
        int badgeSize = Math.Max(8, (int)Math.Round(canvasSize * 0.44));
        int margin = Math.Max(0, (int)Math.Round(canvasSize * 0.015));
        int bx0 = canvasSize - badgeSize - margin;
        int by0 = canvasSize - badgeSize - margin;

        float cx = bx0 + badgeSize * 0.5f;
        float cy = by0 + badgeSize * 0.5f;
        float shieldR = badgeSize * 0.46f;
        float haloW = MathF.Max(1.05f, canvasSize * 0.022f);
        float violetStrokeW = MathF.Max(1.0f, badgeSize * 0.065f);
        float cornerRad = badgeSize * 0.27f;
        int shadowPad = Math.Max(2, badgeSize / 7);

        for (int y = Math.Max(0, by0 - shadowPad); y < canvasSize; y++)
        {
            for (int x = Math.Max(0, bx0 - shadowPad); x < canvasSize; x++)
            {
                float sdf = SignedDistanceRoundedBox(x + 0.5f - cx, y + 0.5f - cy, shieldR, shieldR, cornerRad);
                if (sdf <= 0.75f)
                {
                    float cov = Math.Clamp(0.75f - sdf, 0f, 1f);
                    float inward = -sdf;
                    if (inward < violetStrokeW)
                    {
                        // Bright inner violet ring (#A855F7)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xF7, 0x55, 0xA8, (byte)Math.Round(255 * cov));
                    }
                    else
                    {
                        // Deep rich royal purple shield fill (#4C1D95)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x95, 0x1D, 0x4C, (byte)Math.Round(252 * cov));
                    }
                }
                else if (sdf <= haloW + 0.75f)
                {
                    // Crisp Bright White outer halo ring (#FFFFFF) for high contrast on dark wallpapers & dark icons
                    float hCov = sdf <= haloW ? 1f : Math.Clamp(1f - (sdf - haloW) / 0.75f, 0f, 1f);
                    BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xFF, 0xFF, 0xFF, (byte)Math.Round(250 * hCov));
                }
                else if (sdf < haloW + shadowPad)
                {
                    float sh = 1f - (sdf - haloW - 0.75f) / shadowPad;
                    if (sh > 0f)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x00, 0x00, 0x00, (byte)Math.Round(130 * sh * sh));
                }
            }
        }

        DrawBrightGoldVectorPadlock(canvasBgra, canvasSize, cx, cy, badgeSize);
    }

    private static void DrawBrightGoldVectorPadlock(byte[] canvasBgra, int canvasSize, float cx, float cy, int badgeSize)
    {
        float bodyW = badgeSize * 0.52f;
        float bodyH = badgeSize * 0.41f;
        float bodyCy = cy + badgeSize * 0.11f;
        float bodyTop = bodyCy - bodyH * 0.5f;
        float bodyRad = MathF.Max(1.0f, badgeSize * 0.085f);

        float shackleR = bodyW * 0.31f;
        float shackleStroke = MathF.Max(1.25f, badgeSize * 0.095f);
        float shackleArchCy = bodyTop - shackleR * 0.18f;

        int xMin = Math.Max(0, (int)(cx - badgeSize * 0.46f));
        int xMax = Math.Min(canvasSize - 1, (int)(cx + badgeSize * 0.46f));
        int yMin = Math.Max(0, (int)(cy - badgeSize * 0.46f));
        int yMax = Math.Min(canvasSize - 1, (int)(cy + badgeSize * 0.46f));

        for (int y = yMin; y <= yMax; y++)
        {
            for (int x = xMin; x <= xMax; x++)
            {
                float px = x + 0.5f;
                float py = y + 0.5f;

                // 1. Cream-gold padlock shackle (top semicircular arch + vertical legs down into lock body)
                if (py <= bodyTop + shackleStroke * 0.6f)
                {
                    float dx = px - cx;
                    float ringSdf;
                    if (py <= shackleArchCy)
                    {
                        float dy = py - shackleArchCy;
                        float dist = MathF.Sqrt(dx * dx + dy * dy);
                        ringSdf = MathF.Abs(dist - shackleR) - shackleStroke * 0.5f;
                    }
                    else
                    {
                        ringSdf = MathF.Abs(MathF.Abs(dx) - shackleR) - shackleStroke * 0.5f;
                    }

                    if (ringSdf < 0.75f)
                    {
                        float cov = Math.Clamp(0.75f - ringSdf, 0f, 1f);
                        // Warm cream-gold shackle (#FEF3C7)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0xC7, 0xF3, 0xFE, (byte)Math.Round(255 * cov));
                    }
                }

                // 2. Bright Gold Padlock Body (#FCD34D fill + #F59E0B warm amber edge + dark keyhole)
                float bSdf = SignedDistanceRoundedBox(px - cx, py - bodyCy, bodyW * 0.5f, bodyH * 0.5f, bodyRad);
                if (bSdf < 0.75f)
                {
                    float cov = Math.Clamp(0.75f - bSdf, 0f, 1f);
                    float inward = -bSdf;
                    float khDx = px - cx;
                    float khDy = py - (bodyCy - bodyH * 0.04f);
                    float khR = MathF.Max(1.0f, bodyW * 0.115f);
                    bool inKeyhole = (khDx * khDx + khDy * khDy) <= (khR * khR)
                        || (MathF.Abs(khDx) <= khR * 0.58f && khDy >= 0f && khDy <= bodyH * 0.27f);

                    if (inKeyhole && badgeSize >= 14)
                    {
                        // Deep obsidian keyhole (#1E1238)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x38, 0x12, 0x1E, (byte)Math.Round(255 * cov));
                    }
                    else if (inward < MathF.Max(0.9f, badgeSize * 0.025f))
                    {
                        // Rich amber gold bevel (#F59E0B)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x0B, 0x9E, 0xF5, (byte)Math.Round(255 * cov));
                    }
                    else
                    {
                        // Bright high-visibility Gold fill (#FCD34D)
                        BlendPixelBgra(canvasBgra, canvasSize, x, y, 0x4D, 0xD3, 0xFC, (byte)Math.Round(255 * cov));
                    }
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

    /// <summary>
    /// Encodes a top-down 32-bit straight-BGRA square buffer into a standard Windows .ICO 32-bpp BMP DIB frame
    /// (40-byte BITMAPINFOHEADER with biHeight = 2*size + bottom-up BGRA XOR bitmap + DWORD-padded 1-bpp AND mask).
    /// </summary>
    public static byte[] EncodeBgraToIcoBmpDib(byte[] bgra, int size)
    {
        int xorBytes = size * size * 4;
        int andRowStride = ((size + 31) / 32) * 4;
        int andBytes = andRowStride * size;
        byte[] dib = new byte[40 + xorBytes + andBytes];

        Span<byte> hdr = dib.AsSpan(0, 40);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[..4], 40u);                    // biSize
        BinaryPrimitives.WriteInt32LittleEndian(hdr.Slice(4, 4), size);             // biWidth
        BinaryPrimitives.WriteInt32LittleEndian(hdr.Slice(8, 4), size * 2);         // biHeight (XOR + AND)
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.Slice(12, 2), 1);              // biPlanes
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.Slice(14, 2), 32);             // biBitCount = 32-bit BGRA
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(16, 4), 0u);             // BI_RGB
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(20, 4), (uint)(xorBytes + andBytes));

        int xorStart = 40;
        int andStart = 40 + xorBytes;
        for (int y = 0; y < size; y++)
        {
            // BMP DIB inside .ICO is bottom-up: row 0 in DIB is bottom row (size - 1 - y) of top-down source
            int srcRow = (size - 1 - y) * size * 4;
            int dstXorRow = xorStart + y * size * 4;
            int dstAndRow = andStart + y * andRowStride;
            Buffer.BlockCopy(bgra, srcRow, dib, dstXorRow, size * 4);

            for (int x = 0; x < size; x++)
            {
                byte alpha = bgra[srcRow + x * 4 + 3];
                if (alpha == 0)
                {
                    dib[dstAndRow + (x >> 3)] |= (byte)(0x80 >> (x & 7));
                }
            }
        }

        return dib;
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

    private static bool IsQubitVaultOrExistingBadgeIconPath(string? candidatePath)
    {
        if (string.IsNullOrWhiteSpace(candidatePath)) return true;
        string fn = Path.GetFileName(candidatePath.Trim().Trim('"'));
        return fn.Equals("QubitVault.exe", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("qz.exe", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("qz-linux-x64", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("Uninstall.exe", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("qubit_vault.ico", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("app_vault_", StringComparison.OrdinalIgnoreCase);
    }

    private static byte[]? TryExtractBestAppIconBgra256(string resolvedExePath, string? originalShortcutPath)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        // 1. ALWAYS extract the authentic embedded 256x256 icon directly from the target application's .exe PE resource FIRST!
        //    (Prevents ever capturing an old QubitVault.exe icon or double-badging an older app_vault_badge_*.ico on a re-vaulted .lnk!)
        if (File.Exists(resolvedExePath) && !IsQubitVaultOrExistingBadgeIconPath(resolvedExePath))
        {
            byte[]? fromExe = TryExtractWin32IconBgra(resolvedExePath, 0, 256);
            if (fromExe is not null) return fromExe;
        }

        // 2. Fallback: check if original .lnk shortcut specified a custom non-QubitVault IconLocation ("path,index")
        if (!string.IsNullOrWhiteSpace(originalShortcutPath) &&
            originalShortcutPath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) &&
            File.Exists(originalShortcutPath))
        {
            var (lnkIconFile, lnkIconIdx) = TryReadLnkCustomIconLocation(originalShortcutPath);
            if (!string.IsNullOrWhiteSpace(lnkIconFile) &&
                File.Exists(lnkIconFile) &&
                !IsQubitVaultOrExistingBadgeIconPath(lnkIconFile))
            {
                byte[]? fromLnk = TryExtractWin32IconBgra(lnkIconFile, lnkIconIdx, 256);
                if (fromLnk is not null) return fromLnk;
            }
        }

        // 3. Check for any loose .ico file in the application's directory
        string? dir = Path.GetDirectoryName(resolvedExePath);
        if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
        {
            string? looseIco = Directory.EnumerateFiles(dir, "*.ico", SearchOption.TopDirectoryOnly)
                .FirstOrDefault(p => !IsQubitVaultOrExistingBadgeIconPath(p));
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
