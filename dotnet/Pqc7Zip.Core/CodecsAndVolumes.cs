using System.Buffers.Binary;
using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using K4os.Compression.LZ4;
using K4os.Compression.LZ4.Streams;
using SharpCompress.Archives;
using SharpCompress.Common;
using SharpCompress.Compressors.LZMA;
using ZstdSharp;

namespace Pqc7Zip.Core;

public enum ArchiveUpdateMode
{
    AddAndReplace,
    UpdateNewer,
    FreshenExisting,
    Synchronize,
}

public enum ExtractPathMode
{
    FullPathnames,
    CurrentPathnames,
    FlatNoPathnames,
}

public enum ExtractOverwriteMode
{
    OverwriteExisting,
    SkipExisting,
    AutoRename,
}

public sealed record Classic7ZipOptions
{
    public string ArchiveFormat { get; init; } = "qz";    // qz (default), pqc7z, 7z, zip, tar, tar.zst
    public ArchiveUpdateMode UpdateMode { get; init; } = ArchiveUpdateMode.AddAndReplace;
    public int DictionarySizeMb { get; init; } = 16;
    public int WordSize { get; init; } = 64;
    public string SolidBlockMode { get; init; } = "2g";   // off, 64m, 256m, 1g, 2g, on
    public int CpuThreads { get; init; } = 0;             // 0 = Auto (All Cores)
    public bool EncryptFileNames { get; init; } = true;
    public bool VerifyAfterCreation { get; init; } = true;
    public bool DeleteSourceAfterArchiving { get; init; }
    public bool CreateSfx { get; init; }
}

public sealed record ArchiveListingItem(
    string RelPath,
    long SizeBytes,
    string ModifiedUtc,
    string IntegrityDigest,
    bool IsPqcEncrypted);

public sealed record FileChecksumReport(
    string FilePath,
    long SizeBytes,
    string Crc32Hex,
    string Sha256Hex,
    string Sha384Hex,
    string Sha512Hex,
    string Blake3Hex);

public sealed record BenchmarkReport(
    double ZstdCompressMBps,
    double ZstdDecompressMBps,
    double Aes256GcmCascadeMBps,
    double MlKem1024OpsPerSec,
    double MlDsa87OpsPerSec,
    int CpuLogicalCores);

public sealed record ArchiveCreateResult(
    IReadOnlyList<string> Parts,
    long TotalEncryptedBytes,
    int FileCount,
    long UncompressedBytes,
    long CompressedBytes,
    string Codec,
    DualDigest ContainerDigests,
    string? ParityFile);

public sealed record ArchiveExtractResult(
    JsonObject Manifest,
    JsonObject SecurityAudit,
    IReadOnlyList<string> ExtractedFiles);

public static class CodecsAndVolumes
{
    public static readonly string[] Codecs = ["ZSTD", "LZMA2", "BROTLI", "LZ4", "STORE"];
    public const long MaxTotalExtractBytes = 2L * 1024 * 1024 * 1024; // 2 GiB streaming cap
    public const int MaxParityArchiveBytes = 256 * 1024 * 1024;       // 256 MiB Reed-Solomon cap
    public const int MaxSplitParts = 1000;

    private static readonly HashSet<string> WindowsReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    public static void AtomicWrite(string targetPath, ReadOnlySpan<byte> data)
    {
        string full = Path.GetFullPath(targetPath);
        string dir = Path.GetDirectoryName(full) ?? throw new ArgumentException("Invalid target path.");
        Directory.CreateDirectory(dir);
        string tmp = Path.Combine(dir, $".pqc7z_{Guid.NewGuid():N}.tmp");
        try
        {
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough))
            {
                fs.Write(data);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, full, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* ignore */ }
            throw;
        }
    }

    public static string SanitizeAndResolveExtractPath(string destRoot, string rawRelPath)
    {
        if (string.IsNullOrEmpty(rawRelPath) || rawRelPath.Length > 1024)
            throw new ArgumentException("Invalid or oversized archive member path.");
        if (rawRelPath.Contains(':') || rawRelPath.Any(ch => ch < 32))
            throw new ArgumentException($"Blocked illegal character, drive, or ADS in member path: {rawRelPath}");
        if (rawRelPath.StartsWith('/') || rawRelPath.StartsWith('\\'))
            throw new ArgumentException($"Blocked absolute or UNC member path: {rawRelPath}");

        string[] parts = rawRelPath.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
            throw new ArgumentException("Empty member path components.");

        foreach (string seg in parts)
        {
            if (seg is "." or ".." || seg.Length > 240)
                throw new ArgumentException($"Blocked traversal or oversized path segment: {seg}");
            if (seg.EndsWith(' ') || seg.EndsWith('.'))
                throw new ArgumentException($"Blocked trailing dot/space path segment: {seg}");
            string stem = seg.Split('.', 2)[0];
            if (WindowsReservedNames.Contains(stem))
                throw new ArgumentException($"Blocked reserved device filename: {seg}");
        }

        string rootFull = Path.GetFullPath(destRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        string cur = Path.GetFullPath(destRoot);
        for (int i = 0; i < parts.Length - 1; i++)
        {
            cur = Path.Combine(cur, parts[i]);
            if (Directory.Exists(cur) && new DirectoryInfo(cur).LinkTarget is not null)
                throw new ArgumentException($"Blocked symlink directory escape along path: {cur}");
        }

        string combined = Path.GetFullPath(Path.Combine([Path.GetFullPath(destRoot), .. parts]));
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!combined.StartsWith(rootFull, cmp))
            throw new ArgumentException($"Blocked path escape outside destination root: {rawRelPath}");
        if (File.Exists(combined) && new FileInfo(combined).LinkTarget is not null)
            throw new ArgumentException($"Blocked overwriting symlink target: {combined}");
        return combined;
    }

    public static byte[] CompressBytes(string codec, byte[] raw, int level = 6)
    {
        string c = (codec ?? "ZSTD").ToUpperInvariant();
        if (c is "LZMA" or "PPMD" or "BZIP2" or "DEFLATE")
        {
            if (c == "DEFLATE")
            {
                using var ms = new MemoryStream();
                using (var ds = new DeflateStream(ms, level >= 7 ? CompressionLevel.SmallestSize : CompressionLevel.Optimal, leaveOpen: true))
                    ds.Write(raw);
                return ms.ToArray();
            }
            c = "LZMA2"; // Managed cross-platform high-ratio fallback inside .pqc7z containers
        }
        if (c == "STORE")
            return raw.ToArray();

        if (c == "ZSTD")
        {
            int lvl = Math.Clamp(level, 1, 22);
            using var comp = new Compressor(lvl);
            return comp.Wrap(raw).ToArray();
        }
        if (c == "BROTLI")
        {
            int q = Math.Clamp(level, 1, 11);
            using var ms = new MemoryStream();
            using (var bs = new BrotliStream(ms, (CompressionLevel)Math.Min(3, q), leaveOpen: true))
                bs.Write(raw);
            return ms.ToArray();
        }
        if (c == "LZ4")
        {
            var lzLvl = level >= 9 ? LZ4Level.L09_HC : LZ4Level.L00_FAST;
            using var ms = new MemoryStream();
            using (var lzs = LZ4Stream.Encode(ms, lzLvl, leaveOpen: true))
                lzs.Write(raw);
            return ms.ToArray();
        }
        if (c == "LZMA2")
        {
            using var lzBody = new MemoryStream();
            byte[] propBytes;
            var props = new LzmaEncoderProperties(eos: false, dictionary: 1 << Math.Clamp(18 + (level / 2), 18, 23));
            using (var lzma = LzmaStream.Create(props, isLzma2: false, presetDictionary: null, outputStream: lzBody))
            {
                propBytes = lzma.Properties;
                lzma.Write(raw, 0, raw.Length);
            }
            byte[] compBody = lzBody.ToArray();
            using var ms = new MemoryStream(13 + propBytes.Length + compBody.Length);
            ms.Write("LZ2F"u8);
            Span<byte> len8 = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(len8, raw.Length);
            ms.Write(len8);
            ms.WriteByte((byte)propBytes.Length);
            ms.Write(propBytes);
            ms.Write(compBody);
            return ms.ToArray();
        }
        throw new ArgumentException($"Unsupported compression codec: {codec}");
    }

    public static byte[] DecompressBytes(string codec, byte[] compressed, long maxOutputBytes = MaxTotalExtractBytes)
    {
        ArgumentNullException.ThrowIfNull(compressed);
        long cap = Math.Max(1024L, maxOutputBytes);
        string c = (codec ?? "ZSTD").ToUpperInvariant();
        if (c == "DEFLATE")
        {
            using var src = new MemoryStream(compressed, writable: false);
            using var ds = new DeflateStream(src, CompressionMode.Decompress);
            return ReadBoundedStream(ds, cap, "DEFLATE");
        }
        if (c is "LZMA" or "PPMD" or "BZIP2")
            c = "LZMA2";

        if (c == "STORE")
        {
            if (compressed.Length > cap)
                throw new InvalidDataException($"STORE payload exceeds {cap}-byte safety cap.");
            return compressed.ToArray();
        }
        if (c == "ZSTD")
        {
            using var src = new MemoryStream(compressed, writable: false);
            using var dec = new DecompressionStream(src);
            return ReadBoundedStream(dec, cap, "ZSTD");
        }
        if (c == "BROTLI")
        {
            using var src = new MemoryStream(compressed, writable: false);
            using var bs = new BrotliStream(src, CompressionMode.Decompress);
            return ReadBoundedStream(bs, cap, "BROTLI");
        }
        if (c == "LZ4")
        {
            using var src = new MemoryStream(compressed, writable: false);
            using var lzs = LZ4Stream.Decode(src);
            return ReadBoundedStream(lzs, cap, "LZ4");
        }
        if (c == "LZMA2")
        {
            if (compressed.Length >= 13 && compressed.AsSpan(0, 4).SequenceEqual("LZ2F"u8))
            {
                long plainLen = BinaryPrimitives.ReadInt64BigEndian(compressed.AsSpan(4, 8));
                if (plainLen < 0 || plainLen > cap)
                    throw new InvalidDataException($"LZMA2 stream exceeds {cap}-byte safety cap.");
                int pLen = compressed[12];
                if (13 + pLen > compressed.Length)
                    throw new InvalidDataException("Malformed LZMA2 property header.");
                byte[] props = compressed.AsSpan(13, pLen).ToArray();
                int bodyLen = compressed.Length - (13 + pLen);
                using var src = new MemoryStream(compressed, 13 + pLen, bodyLen, writable: false);
                using var lzma = LzmaStream.Create(props, src, bodyLen, plainLen);
                byte[] res = ReadBoundedStream(lzma, cap, "LZMA2");
                if (res.Length != plainLen)
                    throw new InvalidDataException("Truncated LZMA2 compressed stream.");
                return res;
            }
            // Also support standard XZ-wrapped LZMA2 streams created by Python lzma (0xFD + "7zXZ\0")!
            if (compressed.Length >= 6 && compressed[0] == 0xFD && compressed.AsSpan(1, 4).SequenceEqual("7zXZ"u8))
            {
                using var src = new MemoryStream(compressed, writable: false);
                using var xz = new SharpCompress.Compressors.Xz.XZStream(src);
                return ReadBoundedStream(xz, cap, "XZ-LZMA2");
            }
            throw new InvalidDataException("Unrecognized LZMA2 stream framing.");
        }
        throw new ArgumentException($"Unsupported compression codec: {codec}");
    }

    private static byte[] ReadBoundedStream(Stream stream, long cap, string label)
    {
        using var outMs = new MemoryStream();
        byte[] buf = new byte[64 * 1024];
        long total = 0;
        int read;
        while ((read = stream.Read(buf, 0, buf.Length)) > 0)
        {
            total += read;
            if (total > cap)
                throw new InvalidDataException($"{label} stream exceeds {cap}-byte decompression bomb safety cap.");
            outMs.Write(buf, 0, read);
        }
        return outMs.ToArray();
    }

    // -------------------------------------------------------------------------
    // Safe Input Packing (Refuses Symlinks & Duplicate Relative Paths)
    // -------------------------------------------------------------------------

    public static (JsonArray Entries, byte[] Blob) PackInputsToBlob(IReadOnlyList<string> inputPaths)
    {
        var entries = new JsonArray();
        var seenRelpaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var blob = new MemoryStream();

        void RecordEntry(string rel, FileInfo fi)
        {
            string normRel = rel.Replace('\\', '/');
            if (!seenRelpaths.Add(normRel))
                throw new ArgumentException($"Duplicate relative path '{normRel}' in input selection — place identically named files inside distinct parent folders.");
            byte[] data = File.ReadAllBytes(fi.FullName);
            var dig = CryptoEngine.ComputeDualDigest(data);
            long offset = blob.Length;
            blob.Write(data);
            entries.Add(new JsonObject
            {
                ["relpath"] = normRel,
                ["size"] = (long)data.Length,
                ["offset"] = offset,
                ["mtime_utc"] = fi.LastWriteTimeUtc.ToString("O"),
                ["sha384"] = dig.Sha384,
                ["blake3"] = dig.Blake3,
            });
        }

        foreach (string rawIn in inputPaths)
        {
            string full = Path.GetFullPath(rawIn);
            if (File.Exists(full))
            {
                var fi = new FileInfo(full);
                if (fi.LinkTarget is not null)
                    throw new ArgumentException($"Refusing symlink input for safety: {full}");
                RecordEntry(fi.Name, fi);
            }
            else if (Directory.Exists(full))
            {
                var di = new DirectoryInfo(full);
                if (di.LinkTarget is not null)
                    throw new ArgumentException($"Refusing symlink directory input: {full}");
                string baseParent = di.Parent?.FullName ?? di.FullName;
                foreach (string childPath in Directory.EnumerateFiles(full, "*", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.Ordinal))
                {
                    var cfi = new FileInfo(childPath);
                    if (cfi.LinkTarget is not null)
                        continue;
                    string rel = Path.GetRelativePath(baseParent, cfi.FullName).Replace('\\', '/');
                    RecordEntry(rel, cfi);
                }
            }
            else
            {
                throw new FileNotFoundException($"Input path not found: {rawIn}");
            }
        }

        if (entries.Count == 0)
            throw new ArgumentException("No regular files found in the selected input path(s).");
        return (entries, blob.ToArray());
    }

    // -------------------------------------------------------------------------
    // Pure Cross-Platform GF(2^8) Reed-Solomon Recovery Parity (.par)
    // -------------------------------------------------------------------------

    public static void GenerateParityFile(byte[] containerBytes, string parityPath, int nsym = 32)
    {
        if (containerBytes.Length > MaxParityArchiveBytes)
            throw new ArgumentException($"Parity encoding capped at {MaxParityArchiveBytes} bytes.");
        if (nsym < 8 || nsym > 64 || (nsym % 2) != 0)
            throw new ArgumentException("Reed-Solomon nsym must be an even integer in 8..64.");

        byte[] encoded = ReedSolomonGf256.EncodeBlocks(containerBytes, nsym);
        var dig = CryptoEngine.ComputeDualDigest(containerBytes);
        var meta = new JsonObject
        {
            ["v"] = 1,
            ["engine"] = "PQC7Z-RS256-CS",
            ["orig_len"] = containerBytes.Length,
            ["nsym"] = nsym,
            ["orig_digests"] = new JsonObject { ["sha384"] = dig.Sha384, ["blake3"] = dig.Blake3 },
        };
        byte[] hdr = CryptoEngine.CanonicalJsonBytes(meta);
        using var ms = new MemoryStream();
        ms.Write("PQCPAR1\x00"u8);
        Span<byte> u32 = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)hdr.Length);
        ms.Write(u32);
        ms.Write(hdr);
        ms.Write(encoded);
        AtomicWrite(parityPath, ms.ToArray());
    }

    public static byte[] RepairWithParityFile(byte[] corruptedBytes, string parityPath)
    {
        byte[] raw = File.ReadAllBytes(parityPath);
        if (raw.Length < 16 || !raw.AsSpan(0, 8).SequenceEqual("PQCPAR1\x00"u8))
            throw new InvalidDataException("Invalid PQC-7Zip parity file.");
        uint hlen = BinaryPrimitives.ReadUInt32BigEndian(raw.AsSpan(8, 4));
        if (hlen == 0 || hlen > 65536 || 12 + (int)hlen > raw.Length)
            throw new InvalidDataException("Malformed parity header length.");
        var meta = JsonNode.Parse(Encoding.UTF8.GetString(raw, 12, (int)hlen))?.AsObject()
            ?? throw new InvalidDataException("Malformed QZip parity metadata JSON.");
        int nsym = meta["nsym"]?.GetValue<int>() ?? -1;
        int origLen = meta["orig_len"]?.GetValue<int>() ?? -1;
        if (nsym < 8 || nsym > 64)
            throw new InvalidDataException($"Invalid Reed-Solomon nsym ({nsym}); must be in 8..64.");
        if (origLen < 0 || origLen > MaxParityArchiveBytes)
            throw new InvalidDataException($"Invalid parity orig_len ({origLen}).");

        int dataPerBlock = 255 - nsym;
        int expectedBlocks = origLen > 0 ? (int)Math.Ceiling((double)origLen / dataPerBlock) : 0;
        int expectedEncLen = origLen + (expectedBlocks * nsym);
        byte[] encodedRef = raw.AsSpan(12 + (int)hlen).ToArray();
        if (encodedRef.Length != expectedEncLen)
            throw new InvalidDataException("Parity codeword stream length mismatch.");

        if (corruptedBytes.Length == origLen && origLen > 0)
        {
            int inOff = 0, codeOff = 0;
            while (inOff < origLen)
            {
                int take = Math.Min(dataPerBlock, origLen - inOff);
                Buffer.BlockCopy(corruptedBytes, inOff, encodedRef, codeOff, take);
                inOff += take;
                codeOff += take + nsym;
            }
        }

        byte[] repaired = ReedSolomonGf256.DecodeBlocks(encodedRef, origLen, nsym);
        var dig = CryptoEngine.ComputeDualDigest(repaired);
        var origDig = meta["orig_digests"]?.AsObject();
        if (dig.Sha384 != origDig?["sha384"]?.GetValue<string>() || dig.Blake3 != origDig?["blake3"]?.GetValue<string>())
            throw new InvalidDataException("Corruption exceeded Reed-Solomon parity recovery capacity.");
        return repaired;
    }

    // -------------------------------------------------------------------------
    // Split Multi-Volume Archive Create & Extract + Cross-Platform Legacy 7z/Zip
    // -------------------------------------------------------------------------

    public static ArchiveCreateResult CreatePqc7zArchive(
        IReadOnlyList<string> inputPaths,
        string outputArchive,
        string codec,
        int level,
        ArchiveSecurityOptions secOpts,
        long splitSizeBytes = 0,
        bool createParity = false)
    {
        var (entries, rawBlob) = PackInputsToBlob(inputPaths);
        string effectiveCodec = level <= 0 ? "STORE" : codec.ToUpperInvariant();
        byte[] compressed = CompressBytes(effectiveCodec, rawBlob, level);
        var blobDig = CryptoEngine.ComputeDualDigest(rawBlob);
        var manifest = new JsonObject
        {
            ["v"] = 1,
            ["created_at_utc"] = DateTime.UtcNow.ToString("O"),
            ["codec"] = effectiveCodec,
            ["compression_level"] = level,
            ["uncompressed_total_bytes"] = rawBlob.Length,
            ["compressed_total_bytes"] = compressed.Length,
            ["blob_digests"] = new JsonObject { ["sha384"] = blobDig.Sha384, ["blake3"] = blobDig.Blake3 },
            ["files"] = entries,
        };

        byte[] sealedBytes = CryptoEngine.SealPqc7zContainer(manifest, compressed, secOpts);
        string outFull = Path.GetFullPath(outputArchive);
        var parts = new List<string>();

        if (splitSizeBytes > 0 && sealedBytes.Length > splitSizeBytes)
        {
            long numParts = (long)Math.Ceiling((double)sealedBytes.Length / splitSizeBytes);
            if (numParts > MaxSplitParts)
                throw new ArgumentException($"Split archive would exceed {MaxSplitParts}-volume safety limit.");
            int idx = 1;
            for (int off = 0; off < sealedBytes.Length; off += (int)splitSizeBytes)
            {
                int take = (int)Math.Min(splitSizeBytes, sealedBytes.Length - off);
                string partPath = $"{outFull}.part{idx:D3}";
                AtomicWrite(partPath, sealedBytes.AsSpan(off, take));
                parts.Add(partPath);
                idx++;
            }
        }
        else
        {
            AtomicWrite(outFull, sealedBytes);
            parts.Add(outFull);
        }

        string? parityFile = null;
        if (createParity)
        {
            parityFile = $"{outFull}.par";
            GenerateParityFile(sealedBytes, parityFile);
        }

        return new ArchiveCreateResult(
            parts,
            sealedBytes.Length,
            entries.Count,
            rawBlob.Length,
            compressed.Length,
            effectiveCodec,
            CryptoEngine.ComputeDualDigest(sealedBytes),
            parityFile);
    }

    public static byte[] LoadContainerAssemblingSplits(string archiveOrFirstPart)
    {
        string full = Path.GetFullPath(archiveOrFirstPart);
        string name = Path.GetFileName(full);
        if (Regex.IsMatch(name, @"\.part\d{3}$", RegexOptions.IgnoreCase))
        {
            string baseName = name[..^8];
            string dir = Path.GetDirectoryName(full) ?? ".";
            using var ms = new MemoryStream();
            for (int idx = 1; idx <= MaxSplitParts; idx++)
            {
                string cand = Path.Combine(dir, $"{baseName}.part{idx:D3}");
                if (!File.Exists(cand))
                    break;
                byte[] chunk = File.ReadAllBytes(cand);
                if (ms.Length + chunk.Length > MaxTotalExtractBytes)
                    throw new InvalidDataException("Assembled split volumes exceed maximum container size cap.");
                ms.Write(chunk);
            }
            if (ms.Length == 0)
                throw new FileNotFoundException($"Split archive parts not found for {full}");
            return ms.ToArray();
        }

        if (File.Exists(full))
        {
            var fi = new FileInfo(full);
            if (fi.Length > MaxTotalExtractBytes)
                throw new InvalidDataException("Archive file exceeds maximum container size cap.");
            return File.ReadAllBytes(full);
        }

        string part1 = $"{full}.part001";
        if (File.Exists(part1))
            return LoadContainerAssemblingSplits(part1);
        throw new FileNotFoundException($"Archive not found: {archiveOrFirstPart}");
    }

    public static ArchiveExtractResult ExtractPqc7zArchive(
        string archivePath,
        string outputDir,
        string? passphrase = null,
        JsonObject? recipientKemPriv = null,
        JsonObject? hardwareKemPriv = null,
        byte[]? extraFactorSecret = null,
        JsonObject? trustedSignerPub = null,
        bool requireSignature = false,
        bool listOnly = false)
    {
        byte[] container = LoadContainerAssemblingSplits(archivePath);
        var (manifest, compressed, audit) = CryptoEngine.UnsealPqc7zContainer(
            container, passphrase, recipientKemPriv, hardwareKemPriv, extraFactorSecret, trustedSignerPub, requireSignature);

        if (listOnly)
            return new ArchiveExtractResult(manifest, audit, []);

        string codec = manifest["codec"]?.GetValue<string>() ?? "ZSTD";
        byte[] rawBlob = DecompressBytes(codec, compressed);
        var blobDig = CryptoEngine.ComputeDualDigest(rawBlob);
        var expDig = manifest["blob_digests"]?.AsObject();
        if (blobDig.Sha384 != expDig?["sha384"]?.GetValue<string>() || blobDig.Blake3 != expDig?["blake3"]?.GetValue<string>())
            throw new InvalidDataException("Inner uncompressed payload SHA-384/BLAKE3 digest mismatch!");

        string destRoot = Path.GetFullPath(outputDir);
        Directory.CreateDirectory(destRoot);
        var extracted = new List<string>();
        var filesArr = manifest["files"]?.AsArray() ?? [];

        foreach (var node in filesArr)
        {
            var f = node!.AsObject();
            string rel = f["relpath"]!.GetValue<string>();
            string target = SanitizeAndResolveExtractPath(destRoot, rel);
            long off = JsonInt64(f["offset"]);
            long sz = JsonInt64(f["size"]);
            if (off < 0 || sz < 0 || off + sz > rawBlob.Length)
                throw new InvalidDataException($"Out-of-bounds file slice in manifest: {rel}");
            ReadOnlySpan<byte> slice = rawBlob.AsSpan((int)off, (int)sz);
            var fDig = CryptoEngine.ComputeDualDigest(slice);
            if (fDig.Sha384 != f["sha384"]?.GetValue<string>() || fDig.Blake3 != f["blake3"]?.GetValue<string>())
                throw new InvalidDataException($"Per-file SHA-384/BLAKE3 integrity failure on {rel}");
            AtomicWrite(target, slice);
            RestoreSavedMtimeUtc(target, f["mtime_utc"]?.GetValue<string>());
            extracted.Add(target);
        }

        return new ArchiveExtractResult(manifest, audit, extracted);
    }

    private static long JsonInt64(JsonNode? node) =>
        node is null ? 0L : (node.AsValue().TryGetValue<long>(out long lv) ? lv : node.GetValue<int>());

    private static void RestoreSavedMtimeUtc(string path, string? isoUtc)
    {
        if (!string.IsNullOrWhiteSpace(isoUtc) &&
            DateTime.TryParse(isoUtc, null, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime dt))
        {
            try { File.SetLastWriteTimeUtc(path, dt.ToUniversalTime()); } catch { /* best-effort FS timestamp */ }
        }
    }

    public static IReadOnlyList<string> ExtractLegacyArchiveCrossPlatform(string archivePath, string outputDir)
    {
        string src = Path.GetFullPath(archivePath);
        string dest = Path.GetFullPath(outputDir);
        Directory.CreateDirectory(dest);
        var extracted = new List<string>();
        long totalWritten = 0;

        if (src.EndsWith(".tar.zst", StringComparison.OrdinalIgnoreCase))
        {
            byte[] tarRaw = DecompressBytes("ZSTD", File.ReadAllBytes(src));
            using var ms = new MemoryStream(tarRaw, writable: false);
            using var tr = new TarReader(ms);
            while (tr.GetNextEntry() is { } te)
            {
                if (te.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                    continue;
                string safeDest = SanitizeAndResolveExtractPath(dest, te.Name);
                byte[] data = te.DataStream is not null
                    ? ReadBoundedStream(te.DataStream, MaxTotalExtractBytes - totalWritten, "TAR-ZST")
                    : [];
                totalWritten += data.Length;
                AtomicWrite(safeDest, data);
                extracted.Add(safeDest);
            }
            return extracted;
        }

        using var archive = ArchiveFactory.OpenArchive(src);
        foreach (var entry in archive.Entries.Where(e => !e.IsDirectory))
        {
            string key = entry.Key ?? throw new InvalidDataException("Empty legacy archive entry name.");
            string safeDest = SanitizeAndResolveExtractPath(dest, key);
            using var entryStream = entry.OpenEntryStream();
            byte[] data = ReadBoundedStream(entryStream, MaxTotalExtractBytes - totalWritten, "LEGACY-ARCHIVE");
            totalWritten += data.Length;
            AtomicWrite(safeDest, data);
            extracted.Add(safeDest);
        }
        return extracted;
    }

    public static bool IsQZipContainerPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string low = path.Trim().ToLowerInvariant();
        return low.EndsWith(".qz") ||
               low.EndsWith(".pqc7z") ||
               Regex.IsMatch(low, @"\.(qz|pqc7z)\.part\d{3}$");
    }

    public static string? FindNative7zBinaryPath()
    {
        string[] candidates = OperatingSystem.IsWindows()
            ? [@"C:\Program Files\7-Zip-Zstandard\7z.exe", @"C:\Program Files\7-Zip\7z.exe"]
            : ["/usr/bin/7zz", "/usr/local/bin/7zz", "/opt/homebrew/bin/7zz", "/usr/bin/7z", "/usr/bin/7za", "/snap/bin/7z"];
        string? fixedMatch = candidates.FirstOrDefault(File.Exists);
        if (fixedMatch is not null) return fixedMatch;

        string[] names = OperatingSystem.IsWindows() ? ["7z.exe", "7zz.exe", "7za.exe"] : ["7zz", "7z", "7za"];
        string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (string dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            foreach (string nm in names)
            {
                try
                {
                    string cand = Path.Combine(dir, nm);
                    if (File.Exists(cand)) return cand;
                }
                catch { /* ignore malformed PATH entry */ }
            }
        }
        return null;
    }

    public static string FindInstalled7ZipInfo() =>
        FindNative7zBinaryPath() ?? "Managed C# QZip Engine (SharpCompress + ZstdSharp + BouncyCastle PQC)";

    // -------------------------------------------------------------------------
    // Classic 7-Zip Multi-Format Creation, Update Modes, Extract Modes, Test, CRC & Benchmark
    // -------------------------------------------------------------------------

    public static ArchiveCreateResult CreateArchiveWith7ZipOptions(
        IReadOnlyList<string> inputPaths,
        string outputArchive,
        string codec,
        int level,
        ArchiveSecurityOptions secOpts,
        Classic7ZipOptions? classicOpts = null,
        long splitSizeBytes = 0,
        bool createParity = false)
    {
        var opts7z = classicOpts ?? new Classic7ZipOptions();
        string fmt = (opts7z.ArchiveFormat ?? "qz").Trim().TrimStart('.').ToLowerInvariant();
        string outFull = Path.GetFullPath(outputArchive);

        ArchiveCreateResult result;
        if (fmt is "qz" or "pqc7z")
        {
            IReadOnlyList<string> effectiveInputs = ApplyPqcUpdateModeIfExisting(
                inputPaths, outFull, secOpts, opts7z.UpdateMode, out string? tempMergeDir, out ArchiveSecurityOptions mergedSecOpts);
            try
            {
                result = CreatePqc7zArchive(effectiveInputs, outFull, codec, level, mergedSecOpts, splitSizeBytes, createParity);
                if (opts7z.VerifyAfterCreation && mergedSecOpts.RecipientKemPub is null && (!string.IsNullOrEmpty(mergedSecOpts.Passphrase) || mergedSecOpts.HardwareKemPub is not null))
                {
                    _ = TestArchiveIntegrity(outFull, mergedSecOpts.Passphrase, recipientKemPriv: null);
                }
            }
            finally
            {
                if (tempMergeDir is not null && Directory.Exists(tempMergeDir))
                    try { Directory.Delete(tempMergeDir, recursive: true); } catch { /* ignore */ }
            }
        }
        else if (fmt == "zip")
        {
            var (entries, blob) = PackInputsToBlob(inputPaths);
            string tmpZip = outFull + $".{Guid.NewGuid():N}.tmp";
            try
            {
                using (var fs = new FileStream(tmpZip, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var za = new ZipArchive(fs, ZipArchiveMode.Create, leaveOpen: false))
                {
                    var compLvl = level <= 0 ? CompressionLevel.NoCompression : (level >= 7 ? CompressionLevel.SmallestSize : CompressionLevel.Optimal);
                    foreach (var n in entries)
                    {
                        var fo = n!.AsObject();
                        string rel = fo["relpath"]!.GetValue<string>();
                        int off = (int)JsonInt64(fo["offset"]);
                        int sz = (int)JsonInt64(fo["size"]);
                        var ze = za.CreateEntry(rel, compLvl);
                        using var es = ze.Open();
                        es.Write(blob, off, sz);
                    }
                }
                File.Move(tmpZip, outFull, overwrite: true);
            }
            catch
            {
                if (File.Exists(tmpZip)) File.Delete(tmpZip);
                throw;
            }
            byte[] finalBytes = File.ReadAllBytes(outFull);
            string? par = null;
            if (createParity && finalBytes.Length <= MaxParityArchiveBytes)
            {
                par = outFull + ".par";
                GenerateParityFile(finalBytes, par);
            }
            result = new ArchiveCreateResult([outFull], finalBytes.Length, entries.Count, blob.Length, finalBytes.Length, "ZIP-DEFLATE", CryptoEngine.ComputeDualDigest(finalBytes), par);
        }
        else if (fmt is "tar" or "tar.zst")
        {
            var (entries, blob) = PackInputsToBlob(inputPaths);
            using var tarMs = new MemoryStream();
            using (var tw = new TarWriter(tarMs, TarEntryFormat.Pax, leaveOpen: true))
            {
                foreach (var n in entries)
                {
                    var fo = n!.AsObject();
                    string rel = fo["relpath"]!.GetValue<string>();
                    int off = (int)JsonInt64(fo["offset"]);
                    int sz = (int)JsonInt64(fo["size"]);
                    var te = new PaxTarEntry(TarEntryType.RegularFile, rel)
                    {
                        DataStream = new MemoryStream(blob, off, sz, writable: false),
                    };
                    tw.WriteEntry(te);
                }
            }
            byte[] tarBytes = tarMs.ToArray();
            byte[] outBytes = fmt == "tar.zst" ? CompressBytes("ZSTD", tarBytes, Math.Max(1, level)) : tarBytes;
            AtomicWrite(outFull, outBytes);
            result = new ArchiveCreateResult([outFull], outBytes.Length, entries.Count, blob.Length, outBytes.Length, fmt.ToUpperInvariant(), CryptoEngine.ComputeDualDigest(outBytes), null);
        }
        else if (fmt == "7z")
        {
            string? szBin = FindNative7zBinaryPath();
            if (szBin is null)
                throw new FileNotFoundException("Native 7z/7zz binary is required to write legacy .7z format (use default .pqc7z, .zip, or .tar.zst on systems without 7z installed).");

            string cmdVerb = opts7z.UpdateMode switch
            {
                ArchiveUpdateMode.UpdateNewer => "u",
                _ => "a",
            };
            var psi = new ProcessStartInfo(szBin)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.ArgumentList.Add(cmdVerb);
            psi.ArgumentList.Add("-t7z");
            psi.ArgumentList.Add("-y");
            psi.ArgumentList.Add($"-mx={Math.Clamp(level, 0, 9)}");
            string m0 = codec.ToUpperInvariant() switch
            {
                "LZMA" => "LZMA",
                "PPMD" => "PPMd",
                "BZIP2" => "BZip2",
                "ZSTD" when szBin.Contains("Zstandard", StringComparison.OrdinalIgnoreCase) => "ZSTD",
                _ => "LZMA2",
            };
            if (level > 0)
            {
                psi.ArgumentList.Add($"-m0={m0}");
                if (m0 is "LZMA2" or "LZMA")
                {
                    psi.ArgumentList.Add($"-md={Math.Clamp(opts7z.DictionarySizeMb, 1, 512)}m");
                    psi.ArgumentList.Add($"-mfb={Math.Clamp(opts7z.WordSize, 8, 273)}");
                }
            }
            psi.ArgumentList.Add(opts7z.SolidBlockMode == "off" ? "-ms=off" : $"-ms={opts7z.SolidBlockMode}");
            if (opts7z.CpuThreads > 0)
                psi.ArgumentList.Add($"-mmt={opts7z.CpuThreads}");
            else
                psi.ArgumentList.Add("-mmt=on");
            if (opts7z.CreateSfx)
                psi.ArgumentList.Add("-sfx");
            if (splitSizeBytes >= 1024 * 1024)
                psi.ArgumentList.Add($"-v{splitSizeBytes / (1024 * 1024)}m");
            if (!string.IsNullOrEmpty(secOpts.Passphrase))
            {
                psi.ArgumentList.Add($"-p{secOpts.Passphrase}");
                if (opts7z.EncryptFileNames)
                    psi.ArgumentList.Add("-mhe=on");
            }
            psi.ArgumentList.Add("--");
            psi.ArgumentList.Add(outFull);
            foreach (string inp in inputPaths)
                psi.ArgumentList.Add(Path.GetFullPath(inp));

            using var proc = Process.Start(psi)!;
            proc.StandardInput.Close();
            string err = proc.StandardError.ReadToEnd();
            string std = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(300_000);
            if (proc.ExitCode != 0)
                throw new InvalidOperationException($"7-Zip engine error (code {proc.ExitCode}): {(string.IsNullOrWhiteSpace(err) ? std : err)}");

            long len = File.Exists(outFull) ? new FileInfo(outFull).Length : 0L;
            var dig = File.Exists(outFull) && len <= 128 * 1024 * 1024
                ? CryptoEngine.ComputeDualDigest(File.ReadAllBytes(outFull))
                : new DualDigest("streamed-7z", "streamed-7z");
            result = new ArchiveCreateResult([outFull], len, inputPaths.Count, len, len, $"7Z-{m0}", dig, null);
        }
        else
        {
            throw new ArgumentException($"Unsupported archive format: {fmt}");
        }

        // Classic 7-Zip -sdel option: delete input files ONLY after archive creation & verification succeeded
        if (opts7z.DeleteSourceAfterArchiving)
        {
            foreach (string inp in inputPaths)
            {
                string fullIn = Path.GetFullPath(inp);
                if (string.Equals(fullIn, outFull, StringComparison.OrdinalIgnoreCase)) continue;
                if (File.Exists(fullIn)) File.Delete(fullIn);
                else if (Directory.Exists(fullIn)) Directory.Delete(fullIn, recursive: true);
            }
        }

        return result;
    }

    private static IReadOnlyList<string> ApplyPqcUpdateModeIfExisting(
        IReadOnlyList<string> inputPaths,
        string outputArchive,
        ArchiveSecurityOptions secOpts,
        ArchiveUpdateMode mode,
        out string? tempMergeDir,
        out ArchiveSecurityOptions effectiveSecOpts)
    {
        tempMergeDir = null;
        effectiveSecOpts = secOpts;
        if (mode == ArchiveUpdateMode.AddAndReplace || !File.Exists(outputArchive))
            return inputPaths;

        // Extract existing .qz / .pqc7z into isolated temp staging directory and merge according to 7-Zip Update Mode
        string stage = Directory.CreateTempSubdirectory("pqc7z_upd_").FullName;
        tempMergeDir = stage;
        JsonObject? hwPriv = null;
        try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }
        var oldExt = ExtractPqc7zArchive(outputArchive, stage, secOpts.Passphrase, hardwareKemPriv: hwPriv);
        effectiveSecOpts = PreserveExistingHardwareSlotIfPresent(secOpts, oldExt.SecurityAudit);

        var (newEntries, newBlob) = PackInputsToBlob(inputPaths);
        var incomingSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var n in newEntries)
        {
            var fo = n!.AsObject();
            string rel = fo["relpath"]!.GetValue<string>();
            incomingSet.Add(rel);
            string stagedTarget = SanitizeAndResolveExtractPath(stage, rel);
            bool existsInOld = File.Exists(stagedTarget);
            DateTime newMtime = DateTime.Parse(fo["mtime_utc"]!.GetValue<string>()).ToUniversalTime();

            bool shouldWrite = mode switch
            {
                ArchiveUpdateMode.UpdateNewer => !existsInOld || newMtime > File.GetLastWriteTimeUtc(stagedTarget),
                ArchiveUpdateMode.FreshenExisting => existsInOld && newMtime > File.GetLastWriteTimeUtc(stagedTarget),
                ArchiveUpdateMode.Synchronize => !existsInOld || newMtime >= File.GetLastWriteTimeUtc(stagedTarget),
                _ => true,
            };

            if (shouldWrite)
            {
                int off = (int)JsonInt64(fo["offset"]);
                int sz = (int)JsonInt64(fo["size"]);
                AtomicWrite(stagedTarget, newBlob.AsSpan(off, sz));
                try { File.SetLastWriteTimeUtc(stagedTarget, newMtime); } catch { /* ignore */ }
            }
        }

        if (mode == ArchiveUpdateMode.Synchronize)
        {
            foreach (string oldFile in Directory.EnumerateFiles(stage, "*", SearchOption.AllDirectories).ToList())
            {
                string rel = Path.GetRelativePath(stage, oldFile).Replace('\\', '/');
                if (!incomingSet.Contains(rel))
                    File.Delete(oldFile);
            }
        }

        return Directory.EnumerateFileSystemEntries(stage).ToList();
    }

    public static ArchiveExtractResult ExtractArchiveWith7ZipOptions(
        string archivePath,
        string outputDir,
        string? passphrase = null,
        JsonObject? recipientKemPriv = null,
        JsonObject? hardwareKemPriv = null,
        ExtractPathMode pathMode = ExtractPathMode.FullPathnames,
        ExtractOverwriteMode overwriteMode = ExtractOverwriteMode.OverwriteExisting,
        JsonObject? trustedSignerPub = null,
        bool requireSignature = false)
    {
        byte[] container = LoadContainerAssemblingSplits(archivePath);
        var (manifest, compressed, audit) = CryptoEngine.UnsealPqc7zContainer(
            container, passphrase, recipientKemPriv, hardwareKemPriv,
            trustedSignerPub: trustedSignerPub,
            requireSignature: requireSignature || trustedSignerPub is not null);

        string codec = manifest["codec"]?.GetValue<string>() ?? "ZSTD";
        byte[] rawBlob = DecompressBytes(codec, compressed);
        var blobDig = CryptoEngine.ComputeDualDigest(rawBlob);
        var expDig = manifest["blob_digests"]?.AsObject();
        if (blobDig.Sha384 != expDig?["sha384"]?.GetValue<string>() || blobDig.Blake3 != expDig?["blake3"]?.GetValue<string>())
            throw new InvalidDataException("Inner uncompressed payload SHA-384/BLAKE3 digest mismatch!");

        string destRoot = Path.GetFullPath(outputDir);
        Directory.CreateDirectory(destRoot);
        var extracted = new List<string>();

        foreach (var node in manifest["files"]?.AsArray() ?? [])
        {
            var f = node!.AsObject();
            string rel = f["relpath"]!.GetValue<string>();
            if (pathMode == ExtractPathMode.FlatNoPathnames)
                rel = Path.GetFileName(rel);
            else if (pathMode == ExtractPathMode.CurrentPathnames)
            {
                int slash = rel.IndexOf('/');
                if (slash > 0 && slash + 1 < rel.Length) rel = rel[(slash + 1)..];
            }

            string target = SanitizeAndResolveExtractPath(destRoot, rel);
            if (File.Exists(target))
            {
                if (overwriteMode == ExtractOverwriteMode.SkipExisting)
                    continue;
                if (overwriteMode == ExtractOverwriteMode.AutoRename)
                {
                    string dir = Path.GetDirectoryName(target)!;
                    string stem = Path.GetFileNameWithoutExtension(target);
                    string ext = Path.GetExtension(target);
                    int n = 1;
                    while (File.Exists(target))
                        target = Path.Combine(dir, $"{stem}_{n++}{ext}");
                }
            }

            long off = JsonInt64(f["offset"]);
            long sz = JsonInt64(f["size"]);
            if (off < 0 || sz < 0 || off + sz > rawBlob.Length)
                throw new InvalidDataException($"Out-of-bounds file slice in manifest: {rel}");
            ReadOnlySpan<byte> slice = rawBlob.AsSpan((int)off, (int)sz);
            var fDig = CryptoEngine.ComputeDualDigest(slice);
            if (fDig.Sha384 != f["sha384"]?.GetValue<string>() || fDig.Blake3 != f["blake3"]?.GetValue<string>())
                throw new InvalidDataException($"Per-file SHA-384/BLAKE3 integrity failure on {rel}");
            AtomicWrite(target, slice);
            RestoreSavedMtimeUtc(target, f["mtime_utc"]?.GetValue<string>());
            extracted.Add(target);
        }

        return new ArchiveExtractResult(manifest, audit, extracted);
    }

    public static (int VerifiedFiles, long VerifiedBytes, string Summary) TestArchiveIntegrity(
        string archivePath,
        string? passphrase = null,
        JsonObject? recipientKemPriv = null,
        JsonObject? trustedSignerPub = null,
        bool requireSignature = false)
    {
        if (archivePath.EndsWith(".tar.zst", StringComparison.OrdinalIgnoreCase))
        {
            byte[] tarRaw = DecompressBytes("ZSTD", File.ReadAllBytes(Path.GetFullPath(archivePath)));
            using var ms = new MemoryStream(tarRaw, writable: false);
            using var tr = new TarReader(ms);
            int cnt = 0; long total = 0;
            while (tr.GetNextEntry() is { } te)
            {
                if (te.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile)
                {
                    total += te.Length;
                    cnt++;
                }
            }
            return (cnt, total, $"Everything is Ok — Verified {cnt} .tar.zst entry stream(s) ({total:N0} B).");
        }

        string extLow = Path.GetExtension(archivePath).ToLowerInvariant();
        if (extLow is ".7z" or ".zip" or ".rar" or ".tar" && !IsQZipContainerPath(archivePath))
        {
            using var archive = ArchiveFactory.OpenArchive(Path.GetFullPath(archivePath));
            int cnt = 0; long total = 0;
            foreach (var e in archive.Entries.Where(x => !x.IsDirectory))
            {
                using var s = e.OpenEntryStream();
                byte[] b = ReadBoundedStream(s, MaxTotalExtractBytes - total, "TEST-ARCHIVE");
                total += b.Length;
                cnt++;
            }
            return (cnt, total, $"Everything is Ok — Verified {cnt} archive entry stream(s) ({total:N0} B).");
        }

        JsonObject? hwPriv = null;
        try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }
        byte[] container = LoadContainerAssemblingSplits(archivePath);
        var (manifest, compressed, audit) = CryptoEngine.UnsealPqc7zContainer(
            container, passphrase, recipientKemPriv, hwPriv,
            trustedSignerPub: trustedSignerPub,
            requireSignature: requireSignature || trustedSignerPub is not null);
        byte[] rawBlob = DecompressBytes(manifest["codec"]?.GetValue<string>() ?? "ZSTD", compressed);
        var blobDig = CryptoEngine.ComputeDualDigest(rawBlob);
        var expDig = manifest["blob_digests"]?.AsObject();
        if (blobDig.Sha384 != expDig?["sha384"]?.GetValue<string>() || blobDig.Blake3 != expDig?["blake3"]?.GetValue<string>())
            throw new InvalidDataException("Payload SHA-384/BLAKE3 digest mismatch!");

        int filesCount = 0;
        foreach (var node in manifest["files"]?.AsArray() ?? [])
        {
            var f = node!.AsObject();
            long off = JsonInt64(f["offset"]);
            long sz = JsonInt64(f["size"]);
            if (off < 0 || sz < 0 || off + sz > rawBlob.Length)
                throw new InvalidDataException($"Out-of-bounds file slice in manifest: {f["relpath"]}");
            var fDig = CryptoEngine.ComputeDualDigest(rawBlob.AsSpan((int)off, (int)sz));
            if (fDig.Sha384 != f["sha384"]?.GetValue<string>() || fDig.Blake3 != f["blake3"]?.GetValue<string>())
                throw new InvalidDataException($"File hash mismatch: {f["relpath"]}");
            filesCount++;
        }
        bool sigOk = audit["signature_verified"]?.GetValue<bool>() == true;
        return (filesCount, rawBlob.Length, $"Everything is Ok — {filesCount} file(s) ({rawBlob.Length:N0} B) verified via QZip AEAD + SHA-384 + BLAKE3{(sigOk ? " + PQC Signature" : "")}.");
    }

    public static IReadOnlyList<ArchiveListingItem> ListArchiveEntriesUniversal(
        string archivePath,
        string? passphrase = null,
        JsonObject? recipientKemPriv = null,
        JsonObject? trustedSignerPub = null)
    {
        string full = Path.GetFullPath(archivePath);
        if (full.EndsWith(".tar.zst", StringComparison.OrdinalIgnoreCase))
        {
            byte[] tarRaw = DecompressBytes("ZSTD", File.ReadAllBytes(full));
            using var ms = new MemoryStream(tarRaw, writable: false);
            using var tr = new TarReader(ms);
            var list = new List<ArchiveListingItem>();
            while (tr.GetNextEntry() is { } te)
            {
                if (te.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile)
                {
                    list.Add(new ArchiveListingItem(
                        te.Name,
                        te.Length,
                        te.ModificationTime.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss"),
                        "TAR-ZST",
                        false));
                }
            }
            return list;
        }

        string extLow = Path.GetExtension(full).ToLowerInvariant();
        if (extLow is ".7z" or ".zip" or ".rar" or ".tar" && !IsQZipContainerPath(full))
        {
            using var archive = ArchiveFactory.OpenArchive(full);
            return archive.Entries
                .Where(e => !e.IsDirectory)
                .Select(e => new ArchiveListingItem(
                    e.Key ?? "",
                    e.Size,
                    (e.LastModifiedTime ?? DateTime.UtcNow).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                    e.Crc.ToString("X8"),
                    e.IsEncrypted))
                .ToList();
        }

        JsonObject? hwPriv = null;
        try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }
        var res = ExtractPqc7zArchive(
            full, ".", passphrase, recipientKemPriv, hwPriv,
            trustedSignerPub: trustedSignerPub,
            requireSignature: trustedSignerPub is not null,
            listOnly: true);
        var items = new List<ArchiveListingItem>();
        foreach (var node in res.Manifest["files"]?.AsArray() ?? [])
        {
            var fo = node!.AsObject();
            string mt = fo["mtime_utc"]?.GetValue<string>() ?? "";
            if (DateTime.TryParse(mt, null, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime dt))
                mt = dt.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss");
            string b3 = fo["blake3"]?.GetValue<string>() ?? "";
            items.Add(new ArchiveListingItem(
                fo["relpath"]!.GetValue<string>(),
                JsonInt64(fo["size"]),
                mt,
                b3.Length >= 16 ? b3[..16] : b3,
                true));
        }
        return items;
    }

    public static int DeleteEntriesFromArchive(
        string archivePath,
        IReadOnlyList<string> targetRelPaths,
        ArchiveSecurityOptions secOpts,
        JsonObject? recipientKemPriv = null)
    {
        if (targetRelPaths is null || targetRelPaths.Count == 0)
            throw new ArgumentException("Specify at least one entry path inside the archive to delete.");

        string full = Path.GetFullPath(archivePath);
        var removeSet = new HashSet<string>(
            targetRelPaths.Select(p => p.Trim().Replace('\\', '/').TrimStart('/')),
            StringComparer.OrdinalIgnoreCase);

        if (full.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            int removed = 0;
            using var fs = new FileStream(full, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            using var za = new ZipArchive(fs, ZipArchiveMode.Update);
            foreach (var entry in za.Entries.ToList())
            {
                string norm = entry.FullName.Replace('\\', '/').TrimEnd('/');
                if (removeSet.Contains(norm) || removeSet.Contains(Path.GetFileName(norm)))
                {
                    entry.Delete();
                    removed++;
                }
            }
            return removed;
        }

        if (full.EndsWith(".7z", StringComparison.OrdinalIgnoreCase) && !IsQZipContainerPath(full))
        {
            string szBin = FindNative7zBinaryPath()
                ?? throw new FileNotFoundException("Native 7z/7zz binary required to modify legacy .7z archives.");
            var psi = new ProcessStartInfo(szBin) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            psi.ArgumentList.Add("d");
            psi.ArgumentList.Add("-y");
            if (!string.IsNullOrEmpty(secOpts.Passphrase)) psi.ArgumentList.Add($"-p{secOpts.Passphrase}");
            psi.ArgumentList.Add("--");
            psi.ArgumentList.Add(full);
            foreach (string t in targetRelPaths) psi.ArgumentList.Add(t);
            using var proc = Process.Start(psi)!;
            string err = proc.StandardError.ReadToEnd();
            proc.WaitForExit(120_000);
            if (proc.ExitCode != 0) throw new InvalidOperationException($"7z delete error: {err}");
            return targetRelPaths.Count;
        }

        string stage = Directory.CreateTempSubdirectory("qz_del_").FullName;
        try
        {
            JsonObject? hwPriv = null;
            try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }
            var ext = ExtractPqc7zArchive(full, stage, secOpts.Passphrase, recipientKemPriv, hwPriv);
            string codec = ext.Manifest["codec"]?.GetValue<string>() ?? "ZSTD";
            int lvl = (int)JsonInt64(ext.Manifest["compression_level"]);
            if (lvl <= 0 && codec != "STORE") lvl = 5;

            int removed = 0;
            foreach (string f in Directory.EnumerateFiles(stage, "*", SearchOption.AllDirectories).ToList())
            {
                string rel = Path.GetRelativePath(stage, f).Replace('\\', '/');
                if (removeSet.Contains(rel) || removeSet.Contains(Path.GetFileName(rel)))
                {
                    File.Delete(f);
                    removed++;
                }
            }
            if (removed == 0)
                throw new FileNotFoundException($"No matching archive entry found for: {string.Join(", ", targetRelPaths)}");

            var remaining = Directory.EnumerateFileSystemEntries(stage).ToList();
            if (!Directory.EnumerateFiles(stage, "*", SearchOption.AllDirectories).Any())
                throw new InvalidOperationException("Refusing to delete all entries from archive; delete the archive file itself if empty.");

            var effectiveSec = PreserveExistingHardwareSlotIfPresent(secOpts, ext.SecurityAudit);
            CreatePqc7zArchive(remaining, full, codec, lvl, effectiveSec);
            return removed;
        }
        finally
        {
            try { Directory.Delete(stage, recursive: true); } catch { /* ignore */ }
        }
    }

    public static int RenameEntriesInArchive(
        string archivePath,
        IReadOnlyList<(string OldName, string NewName)> renames,
        ArchiveSecurityOptions secOpts,
        JsonObject? recipientKemPriv = null)
    {
        if (renames is null || renames.Count == 0)
            throw new ArgumentException("Specify at least one <old_name> <new_name> pair.");

        string full = Path.GetFullPath(archivePath);
        if (full.EndsWith(".7z", StringComparison.OrdinalIgnoreCase) && !IsQZipContainerPath(full))
        {
            string szBin = FindNative7zBinaryPath()
                ?? throw new FileNotFoundException("Native 7z/7zz binary required to rename entries in legacy .7z archives.");
            var psi = new ProcessStartInfo(szBin) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            psi.ArgumentList.Add("rn");
            psi.ArgumentList.Add("-y");
            if (!string.IsNullOrEmpty(secOpts.Passphrase)) psi.ArgumentList.Add($"-p{secOpts.Passphrase}");
            psi.ArgumentList.Add("--");
            psi.ArgumentList.Add(full);
            foreach (var (o, n) in renames) { psi.ArgumentList.Add(o); psi.ArgumentList.Add(n); }
            using var proc = Process.Start(psi)!;
            string err = proc.StandardError.ReadToEnd();
            proc.WaitForExit(120_000);
            if (proc.ExitCode != 0) throw new InvalidOperationException($"7z rename error: {err}");
            return renames.Count;
        }

        string stage = Directory.CreateTempSubdirectory("qz_rn_").FullName;
        try
        {
            JsonObject? hwPriv = null;
            try { (_, hwPriv) = CrossPlatformAuth.LoadThisDeviceUnsealedKemPrivate(); } catch { /* optional */ }
            var ext = ExtractPqc7zArchive(full, stage, secOpts.Passphrase, recipientKemPriv, hwPriv);
            string codec = ext.Manifest["codec"]?.GetValue<string>() ?? "ZSTD";
            int lvl = (int)JsonInt64(ext.Manifest["compression_level"]);
            if (lvl <= 0 && codec != "STORE") lvl = 5;

            int count = 0;
            foreach (var (oldRel, newRel) in renames)
            {
                string srcPath = SanitizeAndResolveExtractPath(stage, oldRel.Replace('\\', '/'));
                string dstPath = SanitizeAndResolveExtractPath(stage, newRel.Replace('\\', '/'));
                if (!File.Exists(srcPath))
                    throw new FileNotFoundException($"Archive entry not found: {oldRel}");
                Directory.CreateDirectory(Path.GetDirectoryName(dstPath)!);
                File.Move(srcPath, dstPath, overwrite: true);
                count++;
            }

            var remaining = Directory.EnumerateFileSystemEntries(stage).ToList();
            var effectiveSec = PreserveExistingHardwareSlotIfPresent(secOpts, ext.SecurityAudit);
            CreatePqc7zArchive(remaining, full, codec, lvl, effectiveSec);
            return count;
        }
        finally
        {
            try { Directory.Delete(stage, recursive: true); } catch { /* ignore */ }
        }
    }

    private static ArchiveSecurityOptions PreserveExistingHardwareSlotIfPresent(ArchiveSecurityOptions secOpts, JsonObject audit)
    {
        if (secOpts.HardwareKemPub is not null)
            return secOpts;
        bool hadHwSlot = audit["slots_used"]?.AsArray()
            .Any(n => string.Equals(n?.GetValue<string>(), "hardware_device_pqc_kem", StringComparison.Ordinal)) == true;
        if (!hadHwSlot)
            return secOpts;
        var hwPub = CrossPlatformAuth.GetOrEnrollThisDevicePqcIdentity()["certificate"]!["kem_public"]!.AsObject();
        return secOpts with { HardwareKemPub = hwPub };
    }

    private static readonly uint[] Crc32Lookup = BuildCrc32Table();

    private static uint[] BuildCrc32Table()
    {
        var tbl = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++)
                c = (c & 1) != 0 ? (c >> 1) ^ 0xEDB88320u : (c >> 1);
            tbl[i] = c;
        }
        return tbl;
    }

    public static FileChecksumReport ComputeFileChecksums(string filePath)
    {
        string full = Path.GetFullPath(filePath);
        using var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan);
        using var h256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var h384 = IncrementalHash.CreateHash(HashAlgorithmName.SHA384);
        using var h512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        var hb3 = new Org.BouncyCastle.Crypto.Digests.Blake3Digest(256);

        uint crc = 0xFFFFFFFFu;
        long totalBytes = 0;
        byte[] buf = new byte[65536];
        int read;
        while ((read = fs.Read(buf, 0, buf.Length)) > 0)
        {
            totalBytes += read;
            ReadOnlySpan<byte> span = buf.AsSpan(0, read);
            h256.AppendData(span);
            h384.AppendData(span);
            h512.AppendData(span);
            hb3.BlockUpdate(buf, 0, read);
            foreach (byte b in span)
                crc = (crc >> 8) ^ Crc32Lookup[(crc ^ b) & 0xFF];
        }
        crc = ~crc;
        byte[] b3Out = new byte[32];
        hb3.DoFinal(b3Out, 0);

        return new FileChecksumReport(
            full,
            totalBytes,
            crc.ToString("X8"),
            Convert.ToHexStringLower(h256.GetHashAndReset()),
            Convert.ToHexStringLower(h384.GetHashAndReset()),
            Convert.ToHexStringLower(h512.GetHashAndReset()),
            Convert.ToHexStringLower(b3Out));
    }

    public static BenchmarkReport RunRealSystemBenchmark()
    {
        // Real measured throughput on 4 MiB structured + pseudo-random buffer
        byte[] sample = new byte[4 * 1024 * 1024];
        RandomNumberGenerator.Fill(sample.AsSpan(0, 1024 * 1024));
        byte[] pattern = "CROW Innovations PQC-7Zip Real Throughput Benchmark Block 0123456789ABCDEF\n"u8.ToArray();
        for (int off = 1024 * 1024; off < sample.Length; off += pattern.Length)
        {
            int take = Math.Min(pattern.Length, sample.Length - off);
            Buffer.BlockCopy(pattern, 0, sample, off, take);
        }

        var sw = Stopwatch.StartNew();
        byte[] comp = CompressBytes("ZSTD", sample, 5);
        sw.Stop();
        double zstdCompMbps = 4.0 / Math.Max(0.0005, sw.Elapsed.TotalSeconds);

        sw.Restart();
        _ = DecompressBytes("ZSTD", comp);
        sw.Stop();
        double zstdDecMbps = 4.0 / Math.Max(0.0005, sw.Elapsed.TotalSeconds);

        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        sw.Restart();
        byte[] ct = CryptoEngine.AeadEncrypt("CASCADE-AES256GCM-CHACHA20", key, nonce, sample, "BENCH"u8.ToArray());
        _ = CryptoEngine.AeadDecrypt("CASCADE-AES256GCM-CHACHA20", key, nonce, ct, "BENCH"u8.ToArray());
        sw.Stop();
        double aeadMbps = 8.0 / Math.Max(0.0005, sw.Elapsed.TotalSeconds);

        var (kemPub, kemPriv) = CryptoEngine.GenerateHybridKemKeypair("P384-MLKEM1024");
        const int kemIters = 12;
        sw.Restart();
        for (int i = 0; i < kemIters; i++)
        {
            var (cap, _) = CryptoEngine.HybridKemEncapsulate(kemPub);
            _ = CryptoEngine.HybridKemDecapsulate(cap, kemPriv);
        }
        sw.Stop();
        double kemOps = (kemIters * 2.0) / Math.Max(0.0005, sw.Elapsed.TotalSeconds);

        var (sigPub, sigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA87-ECDSAP384");
        byte[] msg = "Benchmark Signature Payload"u8.ToArray();
        const int sigIters = 8;
        sw.Restart();
        for (int i = 0; i < sigIters; i++)
        {
            var sig = CryptoEngine.SignComposite(msg, sigPriv);
            _ = CryptoEngine.VerifyComposite(msg, sig, sigPub);
        }
        sw.Stop();
        double sigOps = (sigIters * 2.0) / Math.Max(0.0005, sw.Elapsed.TotalSeconds);

        return new BenchmarkReport(
            Math.Round(zstdCompMbps, 1),
            Math.Round(zstdDecMbps, 1),
            Math.Round(aeadMbps, 1),
            Math.Round(kemOps, 1),
            Math.Round(sigOps, 1),
            Environment.ProcessorCount);
    }
}

/// <summary>
/// Pure Managed Cross-Platform GF(2^8) Reed-Solomon Block Encoder & Error-Correcting Decoder (primitive poly 0x11D).
/// </summary>
internal static class ReedSolomonGf256
{
    private static readonly byte[] Exp = new byte[512];
    private static readonly byte[] Log = new byte[256];

    static ReedSolomonGf256()
    {
        int x = 1;
        for (int i = 0; i < 255; i++)
        {
            Exp[i] = (byte)x;
            Log[x] = (byte)i;
            x <<= 1;
            if ((x & 0x100) != 0)
                x ^= 0x11D;
        }
        for (int i = 255; i < 512; i++)
            Exp[i] = Exp[i - 255];
    }

    private static byte Mul(byte a, byte b) => (a == 0 || b == 0) ? (byte)0 : Exp[Log[a] + Log[b]];
    private static byte Div(byte a, byte b)
    {
        if (b == 0) throw new DivideByZeroException();
        return a == 0 ? (byte)0 : Exp[(Log[a] + 255 - Log[b]) % 255];
    }

    private static byte[] PolyMul(byte[] p, byte[] q)
    {
        byte[] r = new byte[p.Length + q.Length - 1];
        for (int j = 0; j < q.Length; j++)
            for (int i = 0; i < p.Length; i++)
                r[i + j] ^= Mul(p[i], q[j]);
        return r;
    }

    private static byte PolyEval(byte[] p, byte x)
    {
        byte y = p[0];
        for (int i = 1; i < p.Length; i++)
            y = (byte)(Mul(y, x) ^ p[i]);
        return y;
    }

    private static byte[] GeneratorPoly(int nsym)
    {
        byte[] g = [1];
        for (int i = 0; i < nsym; i++)
            g = PolyMul(g, [1, Exp[i]]);
        return g;
    }

    public static byte[] EncodeBlocks(byte[] data, int nsym)
    {
        int k = 255 - nsym;
        byte[] gen = GeneratorPoly(nsym);
        using var ms = new MemoryStream();
        for (int off = 0; off < data.Length; off += k)
        {
            int take = Math.Min(k, data.Length - off);
            byte[] buf = new byte[take + nsym];
            Buffer.BlockCopy(data, off, buf, 0, take);
            for (int i = 0; i < take; i++)
            {
                byte coef = buf[i];
                if (coef != 0)
                    for (int j = 1; j < gen.Length; j++)
                        buf[i + j] ^= Mul(gen[j], coef);
            }
            Buffer.BlockCopy(data, off, buf, 0, take);
            ms.Write(buf);
        }
        return ms.ToArray();
    }

    public static byte[] DecodeBlocks(byte[] encoded, int origLen, int nsym)
    {
        int k = 255 - nsym;
        using var outMs = new MemoryStream(origLen);
        int codeOff = 0, remOrig = origLen;
        while (remOrig > 0)
        {
            int take = Math.Min(k, remOrig);
            int cLen = take + nsym;
            byte[] cw = encoded.AsSpan(codeOff, cLen).ToArray();
            CorrectBlockInPlace(cw, nsym);
            outMs.Write(cw, 0, take);
            codeOff += cLen;
            remOrig -= take;
        }
        return outMs.ToArray();
    }

    private static void CorrectBlockInPlace(byte[] msg, int nsym)
    {
        byte[] synd = new byte[nsym];
        bool hasErr = false;
        for (int i = 0; i < nsym; i++)
        {
            synd[i] = PolyEval(msg, Exp[i]);
            if (synd[i] != 0) hasErr = true;
        }
        if (!hasErr) return;

        // Massey (1969) Berlekamp-Massey LFSR synthesis in ascending degree: C(z) = 1 + C_1 z + ... + C_L z^L
        byte[] cPoly = new byte[nsym + 1]; cPoly[0] = 1;
        byte[] bPoly = new byte[nsym + 1]; bPoly[0] = 1;
        int lfsrLen = 0, shiftM = 1;
        byte prevDisc = 1;
        for (int n = 0; n < nsym; n++)
        {
            byte disc = synd[n];
            for (int i = 1; i <= lfsrLen; i++)
                disc ^= Mul(cPoly[i], synd[n - i]);

            if (disc == 0)
            {
                shiftM++;
            }
            else if (2 * lfsrLen <= n)
            {
                byte[] temp = (byte[])cPoly.Clone();
                byte coef = Div(disc, prevDisc);
                for (int i = 0; i + shiftM <= nsym; i++)
                    cPoly[i + shiftM] ^= Mul(coef, bPoly[i]);
                lfsrLen = n + 1 - lfsrLen;
                bPoly = temp;
                prevDisc = disc;
                shiftM = 1;
            }
            else
            {
                byte coef = Div(disc, prevDisc);
                for (int i = 0; i + shiftM <= nsym; i++)
                    cPoly[i + shiftM] ^= Mul(coef, bPoly[i]);
                shiftM++;
            }
        }

        var errLoc = cPoly.Take(lfsrLen + 1).ToList();
        int errs = lfsrLen;
        if (errs * 2 > nsym)
            throw new InvalidDataException("Too many byte errors in Reed-Solomon block.");

        // Chien search for error positions: root of Lambda(z) is z = X_k^{-1} = alpha^{-p} where p = msg.Length - 1 - pos
        byte[] errLocRev = errLoc.AsEnumerable().Reverse().ToArray();
        var errPos = new List<int>();
        for (int p = 0; p < msg.Length; p++)
        {
            byte xInv = Exp[(255 - p) % 255];
            if (PolyEval(errLocRev, xInv) == 0)
            {
                int pos = msg.Length - 1 - p;
                errPos.Add(pos);
            }
        }
        if (errPos.Count != errs)
            throw new InvalidDataException("Unable to locate all Reed-Solomon symbol errors.");

        // Forney algorithm for error magnitudes (Omega(x) = S(x) * Lambda(x) mod x^nsym)
        byte[] omegaAsc = new byte[nsym];
        for (int i = 0; i < nsym; i++)
            for (int j = 0; j <= i && j < errLoc.Count; j++)
                omegaAsc[i] ^= Mul(synd[i - j], errLoc[j]);

        foreach (int pos in errPos)
        {
            int p = msg.Length - 1 - pos;
            byte xInv = Exp[(255 - p) % 255];

            byte omegaVal = 0;
            byte xPow = 1;
            for (int i = 0; i < omegaAsc.Length; i++)
            {
                omegaVal ^= Mul(omegaAsc[i], xPow);
                xPow = Mul(xPow, xInv);
            }

            byte deriv = 0;
            byte xPow2 = 1;
            for (int i = 1; i < errLoc.Count; i += 2)
            {
                deriv ^= Mul(errLoc[i], xPow2);
                xPow2 = Mul(Mul(xPow2, xInv), xInv);
            }
            if (deriv == 0)
                throw new InvalidDataException("Reed-Solomon formal derivative zero.");

            byte errMag = Mul(Exp[p], Div(omegaVal, deriv));
            msg[pos] ^= errMag;
        }

        for (int i = 0; i < nsym; i++)
            if (PolyEval(msg, Exp[i]) != 0)
                throw new InvalidDataException("Residual syndrome non-zero after Reed-Solomon decode.");
    }
}
