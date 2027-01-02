using System.Text;

namespace Pqc7Zip.Core;

/// <summary>
/// Pure zero-dependency ISO/IEC 18004 QR Code Matrix Generator (Versions 1..12, Byte Mode, ECC Level L/M)
/// for offline scannable RFC 6238 TOTP 2FA enrollment (Microsoft Authenticator / Google Authenticator)
/// with zero third-party packages or network calls.
/// </summary>
public static class QrCodeMatrix
{
    // Total codewords & ECC codewords per single block / multi-block table for ECC Level L (1..12)
    // Using Level L (7% recovery) keeps module grid crisp and large for 110..260 byte otpauth:// URIs!
    private static readonly (int Version, int TotalDataBytes, int EccPerBlock, int NumBlocksG1, int DataPerBlockG1, int NumBlocksG2, int DataPerBlockG2, int[] AlignCenters)[] VersionTableL =
    [
        (1,  19,  7,  1, 19,  0, 0,   []),
        (2,  34,  10, 1, 34,  0, 0,   [6, 18]),
        (3,  55,  15, 1, 55,  0, 0,   [6, 22]),
        (4,  80,  20, 1, 80,  0, 0,   [6, 26]),
        (5,  108, 26, 1, 108, 0, 0,   [6, 30]),
        (6,  136, 18, 2, 68,  0, 0,   [6, 34]),
        (7,  156, 20, 2, 78,  0, 0,   [6, 22, 38]),
        (8,  194, 24, 2, 97,  0, 0,   [6, 24, 42]),
        (9,  232, 30, 2, 116, 0, 0,   [6, 26, 46]),
        (10, 274, 18, 2, 68,  2, 69,  [6, 28, 50]),
        (11, 324, 20, 4, 81,  0, 0,   [6, 30, 54]),
        (12, 370, 24, 2, 92,  2, 93,  [6, 32, 58]),
    ];

    public static bool[,] EncodeUtf8(string payload)
    {
        if (string.IsNullOrEmpty(payload))
            throw new ArgumentException("QR payload cannot be empty.");

        byte[] utf8 = Encoding.UTF8.GetBytes(payload);
        var spec = SelectVersion(utf8.Length);
        int ver = spec.Version;
        int size = ver * 4 + 17;

        byte[] dataCw = BuildDataCodewords(utf8, spec);
        byte[] allCw = InterleaveWithEcc(dataCw, spec);

        bool[,] modules = new bool[size, size];
        bool[,] isFunc = new bool[size, size];

        DrawFunctionPatterns(modules, isFunc, ver, spec.AlignCenters);
        DrawCodewords(modules, isFunc, allCw);

        int bestMask = 0;
        int bestPenalty = int.MaxValue;
        bool[,]? bestGrid = null;

        for (int mask = 0; mask < 8; mask++)
        {
            bool[,] cand = (bool[,])modules.Clone();
            ApplyMask(cand, isFunc, mask);
            DrawFormatBits(cand, isFunc, mask);
            if (ver >= 7)
                DrawVersionBits(cand, isFunc, ver);

            int pen = ComputeMaskPenalty(cand);
            if (pen < bestPenalty)
            {
                bestPenalty = pen;
                bestMask = mask;
                bestGrid = cand;
            }
        }

        _ = bestMask;
        return bestGrid!;
    }

    private static (int Version, int TotalDataBytes, int EccPerBlock, int NumBlocksG1, int DataPerBlockG1, int NumBlocksG2, int DataPerBlockG2, int[] AlignCenters)
        SelectVersion(int byteLen)
    {
        foreach (var v in VersionTableL)
        {
            int countBits = v.Version <= 9 ? 8 : 16;
            int neededBits = 4 + countBits + (byteLen * 8);
            if (neededBits <= v.TotalDataBytes * 8)
                return v;
        }
        throw new ArgumentException($"QR payload length ({byteLen} bytes) exceeds supported offline QR capacity (366 bytes).");
    }

    private static byte[] BuildDataCodewords(byte[] utf8, (int Version, int TotalDataBytes, int EccPerBlock, int NumBlocksG1, int DataPerBlockG1, int NumBlocksG2, int DataPerBlockG2, int[] AlignCenters) spec)
    {
        int capBits = spec.TotalDataBytes * 8;
        var bits = new List<int>(capBits);

        static void AppendBits(List<int> dst, int val, int len)
        {
            for (int i = len - 1; i >= 0; i--)
                dst.Add((val >> i) & 1);
        }

        // Byte mode indicator = 0100
        AppendBits(bits, 0b0100, 4);
        AppendBits(bits, utf8.Length, spec.Version <= 9 ? 8 : 16);
        foreach (byte b in utf8)
            AppendBits(bits, b, 8);

        int terminator = Math.Min(4, capBits - bits.Count);
        AppendBits(bits, 0, terminator);
        while (bits.Count % 8 != 0)
            bits.Add(0);

        byte[] padBytes = [0xEC, 0x11];
        int pIdx = 0;
        while (bits.Count < capBits)
            AppendBits(bits, padBytes[pIdx++ & 1], 8);

        byte[] outBytes = new byte[spec.TotalDataBytes];
        for (int i = 0; i < outBytes.Length; i++)
        {
            int v = 0;
            for (int b = 0; b < 8; b++)
                v = (v << 1) | bits[i * 8 + b];
            outBytes[i] = (byte)v;
        }
        return outBytes;
    }

    private static byte[] InterleaveWithEcc(byte[] data, (int Version, int TotalDataBytes, int EccPerBlock, int NumBlocksG1, int DataPerBlockG1, int NumBlocksG2, int DataPerBlockG2, int[] AlignCenters) spec)
    {
        int totalBlocks = spec.NumBlocksG1 + spec.NumBlocksG2;
        var dataBlocks = new List<byte[]>(totalBlocks);
        var eccBlocks = new List<byte[]>(totalBlocks);
        byte[] gen = BuildReedSolomonGenerator(spec.EccPerBlock);

        int pos = 0;
        for (int i = 0; i < totalBlocks; i++)
        {
            int len = i < spec.NumBlocksG1 ? spec.DataPerBlockG1 : spec.DataPerBlockG2;
            byte[] blk = data.AsSpan(pos, len).ToArray();
            pos += len;
            dataBlocks.Add(blk);
            eccBlocks.Add(ComputeReedSolomonRemainder(blk, gen));
        }

        var result = new List<byte>(spec.TotalDataBytes + totalBlocks * spec.EccPerBlock);
        int maxDataLen = Math.Max(spec.DataPerBlockG1, spec.DataPerBlockG2);
        for (int col = 0; col < maxDataLen; col++)
        {
            foreach (byte[] blk in dataBlocks)
                if (col < blk.Length) result.Add(blk[col]);
        }
        for (int col = 0; col < spec.EccPerBlock; col++)
        {
            foreach (byte[] eblk in eccBlocks)
                result.Add(eblk[col]);
        }
        return result.ToArray();
    }

    private static byte GfMul(byte x, byte y)
    {
        int z = 0;
        for (int i = 7; i >= 0; i--)
        {
            z = (z << 1) ^ ((z >> 7) * 0x11D);
            z ^= ((y >> i) & 1) * x;
        }
        return (byte)z;
    }

    private static byte[] BuildReedSolomonGenerator(int degree)
    {
        byte[] res = new byte[degree];
        res[degree - 1] = 1;
        byte root = 1;
        for (int i = 0; i < degree; i++)
        {
            for (int j = 0; j < degree; j++)
            {
                res[j] = GfMul(res[j], root);
                if (j + 1 < degree)
                    res[j] ^= res[j + 1];
            }
            root = GfMul(root, 0x02);
        }
        return res;
    }

    private static byte[] ComputeReedSolomonRemainder(byte[] data, byte[] gen)
    {
        byte[] rem = new byte[gen.Length];
        foreach (byte b in data)
        {
            byte factor = (byte)(b ^ rem[0]);
            Array.Copy(rem, 1, rem, 0, rem.Length - 1);
            rem[^1] = 0;
            for (int j = 0; j < gen.Length; j++)
                rem[j] ^= GfMul(gen[j], factor);
        }
        return rem;
    }

    private static void SetFuncModule(bool[,] mod, bool[,] isFunc, int x, int y, bool dark)
    {
        mod[y, x] = dark;
        isFunc[y, x] = true;
    }

    private static void DrawFinder(bool[,] mod, bool[,] isFunc, int cx, int cy)
    {
        int size = mod.GetLength(0);
        for (int dy = -4; dy <= 4; dy++)
        {
            for (int dx = -4; dx <= 4; dx++)
            {
                int xx = cx + dx, yy = cy + dy;
                if (xx < 0 || xx >= size || yy < 0 || yy >= size) continue;
                int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                SetFuncModule(mod, isFunc, xx, yy, dist != 2 && dist != 4);
            }
        }
    }

    private static void DrawAlignment(bool[,] mod, bool[,] isFunc, int cx, int cy)
    {
        for (int dy = -2; dy <= 2; dy++)
            for (int dx = -2; dx <= 2; dx++)
                SetFuncModule(mod, isFunc, cx + dx, cy + dy, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
    }

    private static void DrawFunctionPatterns(bool[,] mod, bool[,] isFunc, int ver, int[] align)
    {
        int size = mod.GetLength(0);
        for (int i = 0; i < size; i++)
        {
            SetFuncModule(mod, isFunc, 6, i, i % 2 == 0);
            SetFuncModule(mod, isFunc, i, 6, i % 2 == 0);
        }

        DrawFinder(mod, isFunc, 3, 3);
        DrawFinder(mod, isFunc, size - 4, 3);
        DrawFinder(mod, isFunc, 3, size - 4);

        for (int i = 0; i < align.Length; i++)
        {
            for (int j = 0; j < align.Length; j++)
            {
                if ((i == 0 && j == 0) || (i == 0 && j == align.Length - 1) || (i == align.Length - 1 && j == 0))
                    continue;
                DrawAlignment(mod, isFunc, align[i], align[j]);
            }
        }

        // Reserve format bits + dark module
        for (int i = 0; i <= 8; i++)
        {
            if (i != 6)
            {
                SetFuncModule(mod, isFunc, 8, i, false);
                SetFuncModule(mod, isFunc, i, 8, false);
            }
        }
        for (int i = 0; i < 8; i++)
        {
            SetFuncModule(mod, isFunc, size - 1 - i, 8, false);
            if (i < 7)
                SetFuncModule(mod, isFunc, 8, size - 1 - i, false);
        }
        SetFuncModule(mod, isFunc, 8, size - 8, true);

        if (ver >= 7)
        {
            for (int i = 0; i < 6; i++)
            {
                for (int j = 0; j < 3; j++)
                {
                    SetFuncModule(mod, isFunc, size - 11 + j, i, false);
                    SetFuncModule(mod, isFunc, i, size - 11 + j, false);
                }
            }
        }
    }

    private static void DrawCodewords(bool[,] mod, bool[,] isFunc, byte[] codewords)
    {
        int size = mod.GetLength(0);
        int bitIdx = 0;
        int totalBits = codewords.Length * 8;

        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;
            for (int vert = 0; vert < size; vert++)
            {
                for (int j = 0; j < 2; j++)
                {
                    int x = right - j;
                    bool upward = ((right + 1) & 2) == 0;
                    int y = upward ? size - 1 - vert : vert;
                    if (!isFunc[y, x] && bitIdx < totalBits)
                    {
                        mod[y, x] = ((codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) != 0;
                        bitIdx++;
                    }
                }
            }
        }
    }

    private static void ApplyMask(bool[,] mod, bool[,] isFunc, int mask)
    {
        int size = mod.GetLength(0);
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                if (isFunc[y, x]) continue;
                bool inv = mask switch
                {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (y / 2 + x / 3) % 2 == 0,
                    5 => (x * y % 2 + x * y % 3) == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                if (inv) mod[y, x] = !mod[y, x];
            }
        }
    }

    private static void DrawFormatBits(bool[,] mod, bool[,] isFunc, int mask)
    {
        int size = mod.GetLength(0);
        // ECC Level L format bits = 01
        int data = (0b01 << 3) | mask;
        int rem = data;
        for (int i = 0; i < 10; i++)
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        int bits = ((data << 10) | rem) ^ 0x5412;

        static bool Bit(int v, int i) => ((v >> i) & 1) != 0;

        for (int i = 0; i <= 5; i++) SetFuncModule(mod, isFunc, 8, i, Bit(bits, i));
        SetFuncModule(mod, isFunc, 8, 7, Bit(bits, 6));
        SetFuncModule(mod, isFunc, 8, 8, Bit(bits, 7));
        SetFuncModule(mod, isFunc, 7, 8, Bit(bits, 8));
        for (int i = 9; i < 15; i++) SetFuncModule(mod, isFunc, 14 - i, 8, Bit(bits, i));

        for (int i = 0; i < 8; i++) SetFuncModule(mod, isFunc, size - 1 - i, 8, Bit(bits, i));
        for (int i = 8; i < 15; i++) SetFuncModule(mod, isFunc, 8, size - 15 + i, Bit(bits, i));
        SetFuncModule(mod, isFunc, 8, size - 8, true);
    }

    private static void DrawVersionBits(bool[,] mod, bool[,] isFunc, int ver)
    {
        int size = mod.GetLength(0);
        int rem = ver;
        for (int i = 0; i < 12; i++)
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        int bits = (ver << 12) | rem;
        for (int i = 0; i < 18; i++)
        {
            bool dark = ((bits >> i) & 1) != 0;
            int a = size - 11 + (i % 3);
            int b = i / 3;
            SetFuncModule(mod, isFunc, a, b, dark);
            SetFuncModule(mod, isFunc, b, a, dark);
        }
    }

    private static int ComputeMaskPenalty(bool[,] mod)
    {
        int size = mod.GetLength(0);
        int penalty = 0;

        // Rule 1: runs of >= 5 identical modules in rows/cols
        for (int y = 0; y < size; y++)
        {
            int run = 1;
            for (int x = 1; x < size; x++)
            {
                if (mod[y, x] == mod[y, x - 1])
                {
                    run++;
                    if (run == 5) penalty += 3;
                    else if (run > 5) penalty++;
                }
                else run = 1;
            }
        }
        for (int x = 0; x < size; x++)
        {
            int run = 1;
            for (int y = 1; y < size; y++)
            {
                if (mod[y, x] == mod[y - 1, x])
                {
                    run++;
                    if (run == 5) penalty += 3;
                    else if (run > 5) penalty++;
                }
                else run = 1;
            }
        }

        // Rule 2: 2x2 blocks
        for (int y = 0; y < size - 1; y++)
            for (int x = 0; x < size - 1; x++)
                if (mod[y, x] == mod[y, x + 1] && mod[y, x] == mod[y + 1, x] && mod[y, x] == mod[y + 1, x + 1])
                    penalty += 3;

        // Rule 4: dark ratio balance
        int dark = 0;
        foreach (bool m in mod) if (m) dark++;
        int total = size * size;
        int k = Math.Abs(dark * 20 - total * 10) / total;
        penalty += k * 10;
        return penalty;
    }
}
