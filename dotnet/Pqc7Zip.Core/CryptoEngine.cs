using System.Buffers.Binary;
using System.Diagnostics;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Pqc7Zip.Core;

/// <summary>
/// Thread/Async-flow scoped real-time progress reporter (0..100% + active stage description)
/// allowing streaming archive, checksum, parity, and Multi-USB RAID-0 engines to report
/// real measured progress to GUI modals without breaking existing API signatures.
/// </summary>
public static class OperationProgressContext
{
    private static readonly AsyncLocal<Action<int, string>?> CurrentSink = new();
    private static readonly AsyncLocal<CancellationToken> CurrentToken = new();

    public static CancellationToken CancellationToken => CurrentToken.Value;
    public static bool IsCancellationRequested => CurrentToken.Value.IsCancellationRequested;

    public static void ThrowIfCancellationRequested() =>
        CurrentToken.Value.ThrowIfCancellationRequested();

    public static IDisposable PushSink(Action<int, string>? sink) =>
        PushScope(sink, CurrentToken.Value);

    /// <summary>
    /// Maps a child operation's 0..100% reports smoothly into slice [itemIndex / totalItems] of an outer batch
    /// progress bar (monotonically 1..99%) while preserving the active cooperative CancellationToken.
    /// </summary>
    public static IDisposable PushScaledSubRange(int itemIndex, int totalItems, string itemLabel)
    {
        var outerSink = CurrentSink.Value;
        var token = CurrentToken.Value;
        int safeTotal = Math.Max(1, totalItems);
        int safeIdx = Math.Clamp(itemIndex, 0, safeTotal - 1);
        if (outerSink is null)
            return PushScope(null, token);

        int highWater = Math.Max(1, (safeIdx * 100) / safeTotal);
        return PushScope((subPct, subMsg) =>
        {
            int clampedSub = Math.Clamp(subPct, 0, 100);
            int candidate = Math.Clamp(((safeIdx * 100) + clampedSub) / safeTotal, 1, 99);
            int mono;
            while (true)
            {
                int prev = Volatile.Read(ref highWater);
                mono = Math.Max(prev, candidate);
                if (mono == prev || Interlocked.CompareExchange(ref highWater, mono, prev) == prev)
                    break;
            }
            string msg = string.IsNullOrWhiteSpace(subMsg)
                ? $"[{safeIdx + 1}/{safeTotal}] {itemLabel}"
                : $"[{safeIdx + 1}/{safeTotal}] {itemLabel} — {subMsg}";
            try { outerSink(mono, msg); } catch { }
        }, token);
    }

    /// <summary>
    /// Maps a child operation's 0..100% reports smoothly into an arbitrary monotonic [minPct .. maxPct] sub-range
    /// while preserving the active cooperative CancellationToken.
    /// </summary>
    public static IDisposable PushSubRange(int minPct, int maxPct, string? prefix = null)
    {
        var outerSink = CurrentSink.Value;
        var token = CurrentToken.Value;
        int lo = Math.Clamp(minPct, 1, 99);
        int hi = Math.Clamp(Math.Max(lo, maxPct), 1, 99);
        if (outerSink is null)
            return PushScope(null, token);

        int highWater = lo;
        return PushScope((subPct, subMsg) =>
        {
            int clamped = Math.Clamp(subPct, 0, 100);
            int candidate = lo + ((hi - lo) * clamped) / 100;
            int mono;
            while (true)
            {
                int prev = Volatile.Read(ref highWater);
                mono = Math.Max(prev, candidate);
                if (mono == prev || Interlocked.CompareExchange(ref highWater, mono, prev) == prev)
                    break;
            }
            string msg = string.IsNullOrWhiteSpace(prefix)
                ? subMsg
                : (string.IsNullOrWhiteSpace(subMsg) ? prefix : $"{prefix} — {subMsg}");
            try { outerSink(mono, msg); } catch { }
        }, token);
    }

    public static IDisposable PushScope(Action<int, string>? sink, CancellationToken cancellationToken)
    {
        var prevSink = CurrentSink.Value;
        var prevToken = CurrentToken.Value;
        CurrentSink.Value = sink;
        CurrentToken.Value = cancellationToken;
        return new ScopeReset(prevSink, prevToken);
    }

    public static void Report(int percent, string stage)
    {
        var sink = CurrentSink.Value;
        if (sink is null) return;
        try
        {
            sink(Math.Clamp(percent, 0, 100), stage);
        }
        catch { /* never allow UI listener exceptions to disrupt crypto/file streams */ }
    }

    private sealed class ScopeReset(Action<int, string>? previousSink, CancellationToken previousToken) : IDisposable
    {
        public void Dispose()
        {
            CurrentSink.Value = previousSink;
            CurrentToken.Value = previousToken;
        }
    }
}

public sealed record DualDigest(string Sha384, string Blake3);

public sealed record ArchiveSecurityOptions
{
    public string AeadProfile { get; init; } = "CASCADE-AES256GCM-CHACHA20";
    public string? Passphrase { get; init; }
    public int Argon2MemoryKiB { get; init; } = 65536;
    public int Argon2TimeCost { get; init; } = 3;
    public JsonObject? RecipientKemPub { get; init; }
    public JsonObject? HardwareKemPub { get; init; }
    public byte[]? ExtraFactorSecret { get; init; }
    public JsonObject? SignerPriv { get; init; }
}

public static class CryptoEngine
{
    public static readonly byte[] MagicPqc7z = "PQC7Z\x00\x01\x00"u8.ToArray();
    public const int DefaultChunkSize = 256 * 1024;
    public const int MaxPassphraseBytes = 4096;
    public const int MinArgon2MemKiB = 65536;
    public const int MaxArgon2MemKiB = 1048576;
    public const int MinArgon2Time = 3;
    public const int MaxArgon2Time = 32;
    public const int MaxArgon2Parallelism = 16;
    public const int P384UncompressedPointSize = 97;

    public static readonly string[] KemProfiles = ["P384-MLKEM1024", "X25519-MLKEM768"];
    public static readonly string[] SigProfiles = ["MLDSA87-ECDSAP384", "MLDSA65-ECDSAP384", "SLHDSA-SHA2-128S", "MLDSA65-ED25519"];
    public static readonly string[] AeadProfiles = ["AES-256-GCM", "CHACHA20-POLY1305", "CASCADE-AES256GCM-CHACHA20"];

    private static readonly object EntropyPoolLock = new();
    private static readonly byte[] SupplementalQrngPool64 = new byte[64];
    private static readonly byte[] LastRawSample32 = new byte[32];
    private static bool _hasLastRawSample;
    private static long _monotonicSeedCounter;
    private static long _externalQrngMixEvents;

    public static void MixExternalHardwareOrQrngEntropy(ReadOnlySpan<byte> rawQrngOrHwEntropy)
    {
        if (rawQrngOrHwEntropy.IsEmpty)
            throw new ArgumentException("External QRNG / Hardware RNG entropy buffer cannot be empty.");

        byte[] osSalt = new byte[32];
        RandomNumberGenerator.Fill(osSalt);
        try
        {
            lock (EntropyPoolLock)
            {
                byte[] combined = new byte[SupplementalQrngPool64.Length + rawQrngOrHwEntropy.Length];
                try
                {
                    Buffer.BlockCopy(SupplementalQrngPool64, 0, combined, 0, SupplementalQrngPool64.Length);
                    rawQrngOrHwEntropy.CopyTo(combined.AsSpan(SupplementalQrngPool64.Length));
                    byte[] extracted = HKDF.DeriveKey(
                        HashAlgorithmName.SHA512,
                        combined,
                        64,
                        osSalt,
                        "PQC7Z-QRNG-HWRNG-EXTRACTOR-V1"u8.ToArray());
                    Buffer.BlockCopy(extracted, 0, SupplementalQrngPool64, 0, 64);
                    Zeroize(extracted);
                    _externalQrngMixEvents++;
                }
                finally
                {
                    Zeroize(combined);
                }
            }
        }
        finally
        {
            Zeroize(osSalt);
        }
    }

    internal static byte[] HarvestConditionedEntropyBlock(int byteLength, string purposeDomain)
    {
        if (byteLength is < 12 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(byteLength), "Conditioned entropy block must be 12..4096 bytes.");

        int primaryLen = Math.Max(64, byteLength + 32);
        byte[] osPrimary = new byte[primaryLen];
        byte[] extractorSalt = new byte[32];
        byte[] hwrngSample = new byte[32];
        byte[] qrngSnapshot = new byte[64];
        byte[] jitterBlock = new byte[32];

        try
        {
            RandomNumberGenerator.Fill(osPrimary);
            RandomNumberGenerator.Fill(extractorSalt);

            if (CryptographicOperations.FixedTimeEquals(osPrimary.AsSpan(0, 32), osPrimary.AsSpan(32, 32)))
                throw new CryptographicException("FIPS 140-3 RNG health check failed: identical consecutive 256-bit blocks.");

            lock (EntropyPoolLock)
            {
                if (_hasLastRawSample && CryptographicOperations.FixedTimeEquals(LastRawSample32, osPrimary.AsSpan(0, 32)))
                    throw new CryptographicException("FIPS 140-3 RNG health check failed: stuck entropy source detected.");
                Buffer.BlockCopy(osPrimary, 0, LastRawSample32, 0, 32);
                _hasLastRawSample = true;
                Buffer.BlockCopy(SupplementalQrngPool64, 0, qrngSnapshot, 0, 64);
            }

            if (OperatingSystem.IsLinux())
            {
                try
                {
                    if (File.Exists("/dev/hwrng"))
                    {
                        using var hwFs = new FileStream("/dev/hwrng", FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                        _ = hwFs.Read(hwrngSample, 0, hwrngSample.Length);
                    }
                }
                catch { /* non-root or busy /dev/hwrng — OS getrandom(2) remains authoritative */ }
            }

            long seq = Interlocked.Increment(ref _monotonicSeedCounter);
            BinaryPrimitives.WriteInt64BigEndian(jitterBlock.AsSpan(0, 8), seq);
            BinaryPrimitives.WriteInt64BigEndian(jitterBlock.AsSpan(8, 8), Stopwatch.GetTimestamp());
            BinaryPrimitives.WriteInt64BigEndian(jitterBlock.AsSpan(16, 8), Environment.TickCount64);
            BinaryPrimitives.WriteInt32BigEndian(jitterBlock.AsSpan(24, 4), Environment.ProcessId);
            BinaryPrimitives.WriteInt32BigEndian(jitterBlock.AsSpan(28, 4), Environment.CurrentManagedThreadId);

            byte[] rawIkm = CombineBytes(osPrimary, hwrngSample, qrngSnapshot, jitterBlock);
            try
            {
                byte[] info = Encoding.UTF8.GetBytes($"PQC7Z-HKDF-EXTRACTOR-V1|{purposeDomain}|{byteLength}");
                return HKDF.DeriveKey(HashAlgorithmName.SHA512, rawIkm, byteLength, extractorSalt, info);
            }
            finally
            {
                Zeroize(rawIkm);
            }
        }
        finally
        {
            Zeroize(osPrimary);
            Zeroize(extractorSalt);
            Zeroize(hwrngSample);
            Zeroize(qrngSnapshot);
            Zeroize(jitterBlock);
        }
    }

    private sealed class ConditionedEntropySource(int bitsRequired, string domain) : IEntropySource
    {
        private readonly int _byteLen = Math.Max(32, (bitsRequired + 7) / 8);
        public bool IsPredictionResistant => true;
        public int EntropySize => _byteLen * 8;
        public byte[] GetEntropy() => HarvestConditionedEntropyBlock(_byteLen, "SP800-90A-ENTROPY|" + domain);
        public int GetEntropy(Span<byte> output)
        {
            int want = Math.Max(12, Math.Min(_byteLen, output.Length));
            byte[] block = HarvestConditionedEntropyBlock(want, "SP800-90A-ENTROPY-SPAN|" + domain);
            try
            {
                block.AsSpan(0, want).CopyTo(output);
                return want;
            }
            finally
            {
                Zeroize(block);
            }
        }
    }

    private sealed class ConditionedEntropySourceProvider(string domain) : IEntropySourceProvider
    {
        public IEntropySource Get(int bitsRequired) => new ConditionedEntropySource(bitsRequired, domain);
    }

    public static SecureRandom CreateConditionedDrbg(string purposeDomain)
    {
        byte[] nonce = HarvestConditionedEntropyBlock(32, "SP800-90A-NONCE|" + purposeDomain);
        try
        {
            var builder = new SP800SecureRandomBuilder(new ConditionedEntropySourceProvider(purposeDomain))
                .SetPersonalizationString(Encoding.UTF8.GetBytes("QUBIT-VAULT-PQC-DRBG-V1|" + purposeDomain));
            return builder.BuildHMac(new Org.BouncyCastle.Crypto.Macs.HMac(new Sha512Digest()), nonce, predictionResistant: true);
        }
        finally
        {
            Zeroize(nonce);
        }
    }

    public static byte[] GenerateConditionedSeed(int byteLength, string purposeDomain)
    {
        if (byteLength is < 12 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(byteLength), "Seed length must be within 12..4096 bytes.");
        if (string.IsNullOrWhiteSpace(purposeDomain))
            throw new ArgumentException("Seed purpose domain label is required.");

        var drbg = CreateConditionedDrbg(purposeDomain);
        byte[] drbgBytes = new byte[byteLength];
        drbg.NextBytes(drbgBytes);

        byte[] extracted64 = HarvestConditionedEntropyBlock(64, "FINAL-MIX-IKM|" + purposeDomain);
        byte[] mixSalt32 = HarvestConditionedEntropyBlock(32, "FINAL-MIX-SALT|" + purposeDomain);
        byte[] combined = CombineBytes(drbgBytes, extracted64);
        try
        {
            byte[] outSeed = HKDF.DeriveKey(
                HashAlgorithmName.SHA512,
                combined,
                byteLength,
                mixSalt32,
                Encoding.UTF8.GetBytes($"PQC7Z-FINAL-SEED-V1|{purposeDomain}|{byteLength}"));

            bool hasVariation = false;
            for (int i = 1; i < outSeed.Length; i++)
            {
                if (outSeed[i] != outSeed[0]) { hasVariation = true; break; }
            }
            if (!hasVariation)
                throw new CryptographicException("Conditioned seed failed non-degeneracy verification.");

            return outSeed;
        }
        finally
        {
            Zeroize(drbgBytes);
            Zeroize(extracted64);
            Zeroize(mixSalt32);
            Zeroize(combined);
        }
    }

    public static JsonObject AuditPqcSeedAndDrbgHealth()
    {
        byte[] s1 = GenerateConditionedSeed(32, "AUDIT-256B-A");
        byte[] s2 = GenerateConditionedSeed(32, "AUDIT-256B-B");
        if (CryptographicOperations.FixedTimeEquals(s1, s2))
            throw new CryptographicException("Seed uniqueness self-test failed.");

        byte[] sample = GenerateConditionedSeed(4096, "AUDIT-SHANNON-4096B");
        int[] counts = new int[256];
        foreach (byte b in sample) counts[b]++;
        double entropyBitsPerByte = 0.0;
        foreach (int c in counts)
        {
            if (c <= 0) continue;
            double p = c / (double)sample.Length;
            entropyBitsPerByte -= p * Math.Log2(p);
        }
        Zeroize(s1); Zeroize(s2); Zeroize(sample);
        if (entropyBitsPerByte < 7.5)
            throw new CryptographicException($"Conditioned DRBG Shannon entropy too low ({entropyBitsPerByte:F3} bits/byte).");

        byte[] kemSeed64 = GenerateConditionedSeed(64, "AUDIT-FIPS203-DZ-64B");
        var kA = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, kemSeed64);
        var kB = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, kemSeed64);
        bool fips203SeedOk = kA.GetPublicKeyEncoded().AsSpan().SequenceEqual(kB.GetPublicKeyEncoded());
        Zeroize(kemSeed64);

        byte[] dsaSeed32 = GenerateConditionedSeed(32, "AUDIT-FIPS204-XI-32B");
        var dA = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, dsaSeed32);
        var dB = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, dsaSeed32);
        bool fips204SeedOk = dA.GetPublicKeyEncoded().AsSpan().SequenceEqual(dB.GetPublicKeyEncoded());
        Zeroize(dsaSeed32);

        if (!fips203SeedOk || !fips204SeedOk)
            throw new CryptographicException("FIPS 203/204 seed expansion determinism check failed.");

        string osRng = OperatingSystem.IsWindows()
            ? "Windows CNG BCryptGenRandom (SP 800-90A AES-256-CTR_DRBG + TPM/CPU RDSEED)"
            : "OS Kernel CSPRNG getrandom(2) + /dev/hwrng Hardware TRNG Probe";

        return new JsonObject
        {
            ["status"] = "PASS",
            ["primary_entropy_source"] = osRng,
            ["cryptographic_extractor"] = "HKDF-SHA-512 (RFC 5869 / NIST SP 800-56C)",
            ["drbg"] = "NIST SP 800-90A Rev.1 HMAC_DRBG(SHA-512)",
            ["prediction_resistant"] = true,
            ["security_strength_bits"] = 256,
            ["continuous_rng_health_test"] = "FIPS 140-3 / SP 800-90B Repetition Count",
            ["measured_shannon_bits_per_byte"] = Math.Round(entropyBitsPerByte, 4),
            ["external_qrng_mix_events"] = Interlocked.Read(ref _externalQrngMixEvents),
            ["target_seed_formats"] = new JsonObject
            {
                ["FIPS_203_ML_KEM_KeyGen"] = "512-bit (64-byte d || z) -> MLKemPrivateKeyParameters.FromSeed",
                ["FIPS_203_ML_KEM_Encaps"] = "256-bit (32-byte m) -> ParametersWithRandom(SP800-90A HMAC_DRBG-SHA512)",
                ["FIPS_204_ML_DSA_KeyGen"] = "256-bit (32-byte xi) -> MLDsaPrivateKeyParameters.FromSeed",
                ["FIPS_204_ML_DSA_Sign"]   = "256-bit (32-byte hedged rnd) -> ParametersWithRandom(SP800-90A HMAC_DRBG-SHA512)",
                ["FIPS_205_SLH_DSA_128s"]  = "384-bit (48-byte SK.seed||SK.prf||PK.seed) -> SP800-90A HMAC_DRBG-SHA512",
                ["Archive_DEK_And_RAID0"]  = "256-bit (32-byte) conditioned seed via HKDF-SHA-512 + HMAC_DRBG-SHA512",
            },
        };
    }

    public static void Zeroize(byte[]? buffer)
    {
        if (buffer is { Length: > 0 })
            CryptographicOperations.ZeroMemory(buffer);
    }

    public static string B64E(ReadOnlySpan<byte> data) => Convert.ToBase64String(data);

    public static byte[] B64D(string? txt, int maxDecodedBytes = 16 * 1024 * 1024)
    {
        if (string.IsNullOrWhiteSpace(txt))
            throw new ArgumentException("Base64 field is empty.");
        if (txt.Length > (maxDecodedBytes * 4 / 3) + 24)
            throw new ArgumentException("Base64 input exceeds maximum allowed length.");
        byte[] raw = Convert.FromBase64String(txt);
        if (raw.Length > maxDecodedBytes)
            throw new ArgumentException("Decoded Base64 exceeds maximum byte bound.");
        return raw;
    }

    public static DualDigest ComputeDualDigest(ReadOnlySpan<byte> data)
    {
        byte[] sha = SHA384.HashData(data);
        var b3 = new Blake3Digest(256);
        byte[] arr = data.ToArray();
        b3.BlockUpdate(arr, 0, arr.Length);
        byte[] b3Out = new byte[32];
        b3.DoFinal(b3Out, 0);
        return new DualDigest(Convert.ToHexStringLower(sha), Convert.ToHexStringLower(b3Out));
    }

    public static DualDigest ComputeDualDigestStream(Stream stream)
    {
        // 4 MiB double-buffered parallel SHA-384 + BLAKE3 streaming digest: overlaps NVMe I/O with 2-core hashing!
        const int HashBufSize = 4 * 1024 * 1024;
        using var h384 = IncrementalHash.CreateHash(HashAlgorithmName.SHA384);
        var hb3 = new Blake3Digest(256);
        byte[] bufA = new byte[HashBufSize];
        byte[] bufB = new byte[HashBufSize];

        int lenCur = ReadUpToChunk(stream, bufA);
        while (lenCur > 0)
        {
            OperationProgressContext.ThrowIfCancellationRequested();
            byte[] cur = bufA;
            byte[] next = bufB;
            int count = lenCur;
            int lenNext = 0;

            Parallel.Invoke(
                () => lenNext = ReadUpToChunk(stream, next),
                () => h384.AppendData(cur.AsSpan(0, count)),
                () => hb3.BlockUpdate(cur, 0, count));

            (bufA, bufB) = (bufB, bufA);
            lenCur = lenNext;
        }

        byte[] b3Out = new byte[32];
        hb3.DoFinal(b3Out, 0);
        return new DualDigest(
            Convert.ToHexStringLower(h384.GetHashAndReset()),
            Convert.ToHexStringLower(b3Out));
    }

    public static byte[] ComputeSha512Range(Stream stream, long startOffset, long byteCount)
    {
        if (!stream.CanSeek)
            throw new ArgumentException("Stream must be seekable for range hashing.");
        long savedPos = stream.Position;
        try
        {
            stream.Seek(startOffset, SeekOrigin.Begin);
            using var h512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            byte[] buf = new byte[DefaultChunkSize];
            long rem = byteCount;
            while (rem > 0)
            {
                int want = (int)Math.Min(buf.Length, rem);
                int got = stream.Read(buf, 0, want);
                if (got <= 0)
                    throw new EndOfStreamException("Unexpected end of stream during SHA-512 verification.");
                h512.AppendData(buf.AsSpan(0, got));
                rem -= got;
            }
            return h512.GetHashAndReset();
        }
        finally
        {
            stream.Seek(savedPos, SeekOrigin.Begin);
        }
    }

    internal static void ReadExact(Stream s, Span<byte> dst)
    {
        int total = 0;
        while (total < dst.Length)
        {
            int n = s.Read(dst[total..]);
            if (n <= 0)
                throw new InvalidDataException("Unexpected end of PQC7Z container stream.");
            total += n;
        }
    }

    public static byte[] PackLengthPrefixedFactors(IReadOnlyList<(string Label, byte[] Secret)> factors)
    {
        if (factors is null || factors.Count == 0)
            throw new ArgumentException("At least one cryptographic factor is required.");
        using var ms = new MemoryStream();
        Span<byte> u32 = stackalloc byte[4];
        Span<byte> u16 = stackalloc byte[2];
        BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)factors.Count);
        ms.Write(u32);
        foreach (var (label, secret) in factors)
        {
            byte[] lbl = Encoding.ASCII.GetBytes(label);
            BinaryPrimitives.WriteUInt16BigEndian(u16, (ushort)lbl.Length);
            ms.Write(u16);
            ms.Write(lbl);
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)secret.Length);
            ms.Write(u32);
            ms.Write(secret);
        }
        return ms.ToArray();
    }

    public static byte[] DeriveArgon2idKey(
        string passphrase,
        byte[] salt,
        int memoryKiB = 65536,
        int timeCost = 3,
        int parallelism = 4)
    {
        if (salt is null || salt.Length < 16 || salt.Length > 64)
            throw new ArgumentException("Argon2id salt must be 16..64 bytes.");
        if (memoryKiB < MinArgon2MemKiB || memoryKiB > MaxArgon2MemKiB)
            throw new ArgumentException($"Argon2id memory_kib ({memoryKiB}) outside safe bounds [{MinArgon2MemKiB}, {MaxArgon2MemKiB}].");
        if (timeCost < MinArgon2Time || timeCost > MaxArgon2Time)
            throw new ArgumentException($"Argon2id time_cost ({timeCost}) outside safe bounds [{MinArgon2Time}, {MaxArgon2Time}].");
        if (parallelism < 1 || parallelism > MaxArgon2Parallelism)
            throw new ArgumentException($"Argon2id parallelism ({parallelism}) outside safe bounds [1, {MaxArgon2Parallelism}].");

        byte[] pwBytes = Encoding.UTF8.GetBytes(passphrase ?? string.Empty);
        if (pwBytes.Length == 0 || pwBytes.Length > MaxPassphraseBytes)
        {
            Zeroize(pwBytes);
            throw new ArgumentException($"Passphrase byte length must be within 1..{MaxPassphraseBytes}.");
        }

        try
        {
            var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13)
                .WithSalt(salt)
                .WithMemoryAsKB(memoryKiB)
                .WithIterations(timeCost)
                .WithParallelism(parallelism)
                .Build();
            var gen = new Argon2BytesGenerator();
            gen.Init(parameters);
            byte[] outKey = new byte[32];
            gen.GenerateBytes(pwBytes, outKey, 0, outKey.Length);
            return outKey;
        }
        finally
        {
            Zeroize(pwBytes);
        }
    }

    public static byte[] HkdfDerive(byte[] ikm, byte[] salt, byte[] info, int length = 32, bool useSha512 = false)
    {
        return useSha512
            ? HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm, length, salt, info)
            : HKDF.DeriveKey(HashAlgorithmName.SHA384, ikm, length, salt, info);
    }

    // -------------------------------------------------------------------------
    // NIST FIPS 203 Hybrid KEM (X25519-MLKEM768 & P384-MLKEM1024) with PFS
    // -------------------------------------------------------------------------

    public static (JsonObject PublicBundle, JsonObject PrivateBundle) GenerateHybridKemKeypair(
        string profile = "P384-MLKEM1024",
        string keyId = "")
    {
        if (!KemProfiles.Contains(profile))
            throw new ArgumentException($"Unsupported KEM profile: {profile}");
        string kid = string.IsNullOrWhiteSpace(keyId)
            ? Convert.ToHexStringLower(SHA384.HashData(GenerateConditionedSeed(32, "KEM-KEYID-256B")))[..16]
            : keyId;

        byte[] cPk, cSk, pqPk, pqSk;
        if (profile == "X25519-MLKEM768")
        {
            var xSk = new X25519PrivateKeyParameters(CreateConditionedDrbg("X25519-KEYGEN-256B"));
            cPk = xSk.GeneratePublicKey().GetEncoded();
            cSk = xSk.GetEncoded();

            byte[] kemSeed64 = GenerateConditionedSeed(64, "FIPS203-MLKEM768-KEYGEN-DZ-64B");
            try
            {
                var pqPriv = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, kemSeed64);
                pqPk = pqPriv.GetPublicKeyEncoded();
                pqSk = pqPriv.WithPreferredFormat(MLKemPrivateKeyParameters.Format.EncodingOnly).GetEncoded();
            }
            finally
            {
                Zeroize(kemSeed64);
            }
        }
        else
        {
            using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
            var p = ecdh.ExportParameters(includePrivateParameters: true);
            cPk = EncodeUncompressedP384Point(p.Q);
            cSk = ecdh.ExportPkcs8PrivateKey();

            byte[] kemSeed64 = GenerateConditionedSeed(64, "FIPS203-MLKEM1024-KEYGEN-DZ-64B");
            try
            {
                var pqPriv = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, kemSeed64);
                pqPk = pqPriv.GetPublicKeyEncoded();
                pqSk = pqPriv.WithPreferredFormat(MLKemPrivateKeyParameters.Format.EncodingOnly).GetEncoded();
            }
            finally
            {
                Zeroize(kemSeed64);
            }
        }

        var pub = new JsonObject
        {
            ["v"] = 1,
            ["type"] = "HYBRID_KEM_PUBLIC",
            ["profile"] = profile,
            ["key_id"] = kid,
            ["classical_pk"] = B64E(cPk),
            ["pq_pk"] = B64E(pqPk),
        };
        var priv = new JsonObject
        {
            ["v"] = 1,
            ["type"] = "HYBRID_KEM_PRIVATE",
            ["profile"] = profile,
            ["key_id"] = kid,
            ["classical_pk"] = B64E(cPk),
            ["classical_sk"] = B64E(cSk),
            ["pq_pk"] = B64E(pqPk),
            ["pq_sk"] = B64E(pqSk),
        };
        return (pub, priv);
    }

    public static (JsonObject Capsule, byte[] Kek) HybridKemEncapsulate(JsonObject recipientPub)
    {
        ArgumentNullException.ThrowIfNull(recipientPub);
        string profile = recipientPub["profile"]?.GetValue<string>() ?? "";
        string kidStr = recipientPub["key_id"]?.GetValue<string>() ?? "";
        byte[] kidBytes = Encoding.UTF8.GetBytes(kidStr.Length > 128 ? kidStr[..128] : kidStr);
        byte[] recCPk = B64D(recipientPub["classical_pk"]?.GetValue<string>(), 512);
        byte[] recPqPk = B64D(recipientPub["pq_pk"]?.GetValue<string>(), 8192);
        byte[] hkdfSalt = GenerateConditionedSeed(32, "FIPS203-HYBRID-HKDF-SALT-256B");

        byte[] ephPk, ssC, ctPq, ssPq, domain;
        bool use512;

        if (profile == "X25519-MLKEM768")
        {
            if (recCPk.Length != 32 || recPqPk.Length != 1184)
                throw new ArgumentException("Invalid X25519 or ML-KEM-768 public key size.");

            var ephSk = new X25519PrivateKeyParameters(CreateConditionedDrbg("X25519-EPHEMERAL-256B"));
            ephPk = ephSk.GeneratePublicKey().GetEncoded();
            var peerPk = new X25519PublicKeyParameters(recCPk);
            ssC = new byte[32];
            ephSk.GenerateSecret(peerPk, ssC, 0);

            var pqPubParam = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, recPqPk);
            var encaps = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
            encaps.Init(new ParametersWithRandom(pqPubParam, CreateConditionedDrbg("FIPS203-MLKEM768-ENCAPS-M-32B")));
            ctPq = new byte[encaps.EncapsulationLength];
            ssPq = new byte[encaps.SecretLength];
            encaps.Encapsulate(ctPq, 0, ctPq.Length, ssPq, 0, ssPq.Length);

            use512 = false;
            domain = "pqc7z-hybrid-v1-x25519-mlkem768|"u8.ToArray();
        }
        else if (profile == "P384-MLKEM1024")
        {
            if (recCPk.Length != P384UncompressedPointSize || recPqPk.Length != 1568)
                throw new ArgumentException("Invalid P-384 or ML-KEM-1024 public key size.");

            using var ephEc = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
            ephPk = EncodeUncompressedP384Point(ephEc.ExportParameters(false).Q);
            using var peerEc = ImportUncompressedP384Public(recCPk);
            ssC = EcdhP384RawSharedSecret(ephEc, peerEc);

            var pqPubParam = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, recPqPk);
            var encaps = new MLKemEncapsulator(MLKemParameters.ml_kem_1024);
            encaps.Init(new ParametersWithRandom(pqPubParam, CreateConditionedDrbg("FIPS203-MLKEM1024-ENCAPS-M-32B")));
            ctPq = new byte[encaps.EncapsulationLength];
            ssPq = new byte[encaps.SecretLength];
            encaps.Encapsulate(ctPq, 0, ctPq.Length, ssPq, 0, ssPq.Length);

            use512 = true;
            domain = "pqc7z-hybrid-v1-p384-mlkem1024|"u8.ToArray();
        }
        else
        {
            throw new ArgumentException($"Unsupported KEM profile: {profile}");
        }

        byte[] ikm = CombineBytes(ssC, ssPq);
        try
        {
            byte[] info = CombineBytes(domain, ephPk, ctPq, kidBytes);
            byte[] kek = HkdfDerive(ikm, hkdfSalt, info, 32, use512);
            var capsule = new JsonObject
            {
                ["profile"] = profile,
                ["key_id"] = kidStr,
                ["ephemeral_classical_pk"] = B64E(ephPk),
                ["ct_pq"] = B64E(ctPq),
                ["hkdf_salt"] = B64E(hkdfSalt),
            };
            return (capsule, kek);
        }
        finally
        {
            Zeroize(ssC);
            Zeroize(ssPq);
            Zeroize(ikm);
        }
    }

    public static byte[] HybridKemDecapsulate(JsonObject capsule, JsonObject recipientPriv)
    {
        ArgumentNullException.ThrowIfNull(capsule);
        ArgumentNullException.ThrowIfNull(recipientPriv);
        string profile = capsule["profile"]?.GetValue<string>() ?? "";
        if (profile != (recipientPriv["profile"]?.GetValue<string>() ?? ""))
            throw new ArgumentException("KEM profile mismatch during decapsulation.");

        string kidStr = capsule["key_id"]?.GetValue<string>() ?? "";
        byte[] kidBytes = Encoding.UTF8.GetBytes(kidStr.Length > 128 ? kidStr[..128] : kidStr);
        byte[] ephPk = B64D(capsule["ephemeral_classical_pk"]?.GetValue<string>(), 512);
        byte[] ctPq = B64D(capsule["ct_pq"]?.GetValue<string>(), 8192);
        byte[] hkdfSalt = B64D(capsule["hkdf_salt"]?.GetValue<string>(), 64);
        if (hkdfSalt.Length != 32)
            throw new ArgumentException("Invalid HKDF salt size in KEM capsule.");

        byte[] cSk = B64D(recipientPriv["classical_sk"]?.GetValue<string>(), 1024);
        byte[] pqSk = B64D(recipientPriv["pq_sk"]?.GetValue<string>(), 8192);

        byte[] ssC, ssPq, domain;
        bool use512;

        if (profile == "X25519-MLKEM768")
        {
            if (ephPk.Length != 32 || cSk.Length != 32 || ctPq.Length != 1088)
                throw new ArgumentException("Invalid X25519-MLKEM768 dimensions.");

            var xSk = new X25519PrivateKeyParameters(cSk);
            var peerEph = new X25519PublicKeyParameters(ephPk);
            ssC = new byte[32];
            xSk.GenerateSecret(peerEph, ssC, 0);

            var pqPrivParam = pqSk.Length == 64
                ? MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, pqSk)
                : MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, pqSk);
            var decaps = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
            decaps.Init(pqPrivParam);
            ssPq = new byte[decaps.SecretLength];
            decaps.Decapsulate(ctPq, 0, ctPq.Length, ssPq, 0, ssPq.Length);

            use512 = false;
            domain = "pqc7z-hybrid-v1-x25519-mlkem768|"u8.ToArray();
        }
        else if (profile == "P384-MLKEM1024")
        {
            if (ephPk.Length != P384UncompressedPointSize || ctPq.Length != 1568)
                throw new ArgumentException("Invalid P384-MLKEM1024 dimensions.");

            using var ecSk = ECDiffieHellman.Create();
            ecSk.ImportPkcs8PrivateKey(cSk, out _);
            using var peerEc = ImportUncompressedP384Public(ephPk);
            ssC = EcdhP384RawSharedSecret(ecSk, peerEc);

            var pqPrivParam = pqSk.Length == 64
                ? MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, pqSk)
                : MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, pqSk);
            var decaps = new MLKemDecapsulator(MLKemParameters.ml_kem_1024);
            decaps.Init(pqPrivParam);
            ssPq = new byte[decaps.SecretLength];
            decaps.Decapsulate(ctPq, 0, ctPq.Length, ssPq, 0, ssPq.Length);

            use512 = true;
            domain = "pqc7z-hybrid-v1-p384-mlkem1024|"u8.ToArray();
        }
        else
        {
            throw new ArgumentException($"Unsupported KEM profile: {profile}");
        }

        byte[] ikm = CombineBytes(ssC, ssPq);
        try
        {
            byte[] info = CombineBytes(domain, ephPk, ctPq, kidBytes);
            return HkdfDerive(ikm, hkdfSalt, info, 32, use512);
        }
        finally
        {
            Zeroize(ssC);
            Zeroize(ssPq);
            Zeroize(ikm);
            Zeroize(cSk);
            Zeroize(pqSk);
        }
    }

    // -------------------------------------------------------------------------
    // NIST FIPS 204 ML-DSA & FIPS 205 SLH-DSA Composite Signatures
    // -------------------------------------------------------------------------

    public static (JsonObject PublicBundle, JsonObject PrivateBundle) GenerateSignatureKeypair(
        string profile = "MLDSA87-ECDSAP384",
        string keyId = "")
    {
        if (!SigProfiles.Contains(profile))
            throw new ArgumentException($"Unsupported signature profile: {profile}");
        string kid = string.IsNullOrWhiteSpace(keyId)
            ? Convert.ToHexStringLower(SHA384.HashData(GenerateConditionedSeed(32, "SIG-KEYID-256B")))[..16]
            : keyId;

        byte[] cPk = [], cSk = [], pqPk, pqSk;
        if (profile == "MLDSA65-ED25519")
        {
            var edSk = new Ed25519PrivateKeyParameters(CreateConditionedDrbg("ED25519-KEYGEN-256B"));
            cPk = edSk.GeneratePublicKey().GetEncoded();
            cSk = edSk.GetEncoded();

            byte[] dsaSeed32 = GenerateConditionedSeed(32, "FIPS204-MLDSA65-KEYGEN-XI-32B");
            try
            {
                var pqPriv = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, dsaSeed32);
                pqPk = pqPriv.GetPublicKeyEncoded();
                pqSk = pqPriv.WithPreferredFormat(MLDsaPrivateKeyParameters.Format.EncodingOnly).GetEncoded();
            }
            finally
            {
                Zeroize(dsaSeed32);
            }
        }
        else if (profile is "MLDSA87-ECDSAP384" or "MLDSA65-ECDSAP384")
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            cPk = EncodeUncompressedP384Point(ecdsa.ExportParameters(false).Q);
            cSk = ecdsa.ExportPkcs8PrivateKey();

            var mlParams = profile == "MLDSA87-ECDSAP384" ? MLDsaParameters.ml_dsa_87 : MLDsaParameters.ml_dsa_65;
            string seedDom = profile == "MLDSA87-ECDSAP384"
                ? "FIPS204-MLDSA87-KEYGEN-XI-32B"
                : "FIPS204-MLDSA65-P384-KEYGEN-XI-32B";
            byte[] dsaSeed32 = GenerateConditionedSeed(32, seedDom);
            try
            {
                var pqPriv = MLDsaPrivateKeyParameters.FromSeed(mlParams, dsaSeed32);
                pqPk = pqPriv.GetPublicKeyEncoded();
                pqSk = pqPriv.WithPreferredFormat(MLDsaPrivateKeyParameters.Format.EncodingOnly).GetEncoded();
            }
            finally
            {
                Zeroize(dsaSeed32);
            }
        }
        else
        {
            var gen = new SlhDsaKeyPairGenerator();
            gen.Init(new SlhDsaKeyGenerationParameters(CreateConditionedDrbg("FIPS205-SLHDSA128S-KEYGEN-48B"), SlhDsaParameters.slh_dsa_sha2_128s));
            var kp = gen.GenerateKeyPair();
            pqPk = ((SlhDsaPublicKeyParameters)kp.Public).GetEncoded();
            pqSk = ((SlhDsaPrivateKeyParameters)kp.Private).GetEncoded();
        }

        var pub = new JsonObject
        {
            ["v"] = 1,
            ["type"] = "PQC_SIG_PUBLIC",
            ["profile"] = profile,
            ["key_id"] = kid,
            ["classical_pk"] = cPk.Length > 0 ? B64E(cPk) : "",
            ["pq_pk"] = B64E(pqPk),
        };
        var priv = new JsonObject
        {
            ["v"] = 1,
            ["type"] = "PQC_SIG_PRIVATE",
            ["profile"] = profile,
            ["key_id"] = kid,
            ["classical_pk"] = cPk.Length > 0 ? B64E(cPk) : "",
            ["classical_sk"] = cSk.Length > 0 ? B64E(cSk) : "",
            ["pq_pk"] = B64E(pqPk),
            ["pq_sk"] = B64E(pqSk),
        };
        return (pub, priv);
    }

    public static JsonObject SignComposite(ReadOnlySpan<byte> message, JsonObject signerPriv) =>
        SignCompositePrehashed(SHA512.HashData(message), signerPriv);

    public static JsonObject SignCompositePrehashed(ReadOnlySpan<byte> messageSha512, JsonObject signerPriv)
    {
        if (messageSha512.Length != 64)
            throw new ArgumentException("Composite signature pre-hash must be a 64-byte SHA-512 digest.");
        string profile = signerPriv["profile"]?.GetValue<string>() ?? "";
        byte[] domainMsg = CombineBytes(
            Encoding.ASCII.GetBytes($"PQC7Z-SIG-V1|{profile}|"),
            messageSha512.ToArray());
        byte[] pqSk = B64D(signerPriv["pq_sk"]?.GetValue<string>(), 16384);
        byte[] cSig = [], pqSig;

        try
        {
            if (profile == "MLDSA65-ED25519")
            {
                byte[] cSk = B64D(signerPriv["classical_sk"]?.GetValue<string>(), 256);
                var edSigner = new Ed25519Signer();
                edSigner.Init(true, new Ed25519PrivateKeyParameters(cSk));
                edSigner.BlockUpdate(domainMsg, 0, domainMsg.Length);
                cSig = edSigner.GenerateSignature();
                Zeroize(cSk);

                var pqParam = pqSk.Length == 32
                    ? MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, pqSk)
                    : MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, pqSk);
                var mlSigner = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
                mlSigner.Init(true, new ParametersWithRandom(pqParam, CreateConditionedDrbg("FIPS204-MLDSA65-SIGN-RND-32B")));
                mlSigner.BlockUpdate(domainMsg, 0, domainMsg.Length);
                pqSig = mlSigner.GenerateSignature();
            }
            else if (profile is "MLDSA87-ECDSAP384" or "MLDSA65-ECDSAP384")
            {
                byte[] cSk = B64D(signerPriv["classical_sk"]?.GetValue<string>(), 1024);
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(cSk, out _);
                cSig = ecdsa.SignData(domainMsg, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence);
                Zeroize(cSk);

                var mlParams = profile == "MLDSA87-ECDSAP384" ? MLDsaParameters.ml_dsa_87 : MLDsaParameters.ml_dsa_65;
                string signDom = profile == "MLDSA87-ECDSAP384"
                    ? "FIPS204-MLDSA87-SIGN-RND-32B"
                    : "FIPS204-MLDSA65-P384-SIGN-RND-32B";
                var pqParam = pqSk.Length == 32
                    ? MLDsaPrivateKeyParameters.FromSeed(mlParams, pqSk)
                    : MLDsaPrivateKeyParameters.FromEncoding(mlParams, pqSk);
                var mlSigner = new MLDsaSigner(mlParams, deterministic: false);
                mlSigner.Init(true, new ParametersWithRandom(pqParam, CreateConditionedDrbg(signDom)));
                mlSigner.BlockUpdate(domainMsg, 0, domainMsg.Length);
                pqSig = mlSigner.GenerateSignature();
            }
            else if (profile == "SLHDSA-SHA2-128S")
            {
                var pqParam = SlhDsaPrivateKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, pqSk);
                var slhSigner = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, deterministic: false);
                slhSigner.Init(true, new ParametersWithRandom(pqParam, CreateConditionedDrbg("FIPS205-SLHDSA128S-SIGN-RND")));
                slhSigner.BlockUpdate(domainMsg, 0, domainMsg.Length);
                pqSig = slhSigner.GenerateSignature();
            }
            else
            {
                throw new ArgumentException($"Unsupported signature profile: {profile}");
            }
        }
        finally
        {
            Zeroize(pqSk);
        }

        return new JsonObject
        {
            ["profile"] = profile,
            ["key_id"] = signerPriv["key_id"]?.GetValue<string>() ?? "",
            ["classical_sig"] = cSig.Length > 0 ? B64E(cSig) : "",
            ["pq_sig"] = B64E(pqSig),
            ["signer_classical_pk"] = signerPriv["classical_pk"]?.GetValue<string>() ?? "",
            ["signer_pq_pk"] = signerPriv["pq_pk"]?.GetValue<string>() ?? "",
        };
    }

    public static bool VerifyComposite(ReadOnlySpan<byte> message, JsonObject sigBundle, JsonObject? trustedPub = null) =>
        VerifyCompositePrehashed(SHA512.HashData(message), sigBundle, trustedPub);

    public static bool VerifyCompositePrehashed(ReadOnlySpan<byte> messageSha512, JsonObject sigBundle, JsonObject? trustedPub = null)
    {
        try
        {
            if (messageSha512.Length != 64)
                return false;
            string profile = sigBundle["profile"]?.GetValue<string>() ?? "";
            if (trustedPub is not null && (trustedPub["profile"]?.GetValue<string>() ?? "") != profile)
                return false;

            string cPkB64 = trustedPub is not null
                ? (trustedPub["classical_pk"]?.GetValue<string>() ?? "")
                : (sigBundle["signer_classical_pk"]?.GetValue<string>() ?? "");
            string pqPkB64 = trustedPub is not null
                ? (trustedPub["pq_pk"]?.GetValue<string>() ?? "")
                : (sigBundle["signer_pq_pk"]?.GetValue<string>() ?? "");

            byte[] domainMsg = CombineBytes(
                Encoding.ASCII.GetBytes($"PQC7Z-SIG-V1|{profile}|"),
                messageSha512.ToArray());
            byte[] pqPk = B64D(pqPkB64, 16384);
            byte[] pqSig = B64D(sigBundle["pq_sig"]?.GetValue<string>(), 16384);

            if (profile == "MLDSA65-ED25519")
            {
                byte[] cPk = B64D(cPkB64, 128);
                byte[] cSig = B64D(sigBundle["classical_sig"]?.GetValue<string>(), 256);
                if (cPk.Length != 32 || cSig.Length != 64 || pqPk.Length != 1952 || pqSig.Length != 3309)
                    return false;

                var edVerifier = new Ed25519Signer();
                edVerifier.Init(false, new Ed25519PublicKeyParameters(cPk));
                edVerifier.BlockUpdate(domainMsg, 0, domainMsg.Length);
                if (!edVerifier.VerifySignature(cSig))
                    return false;

                var mlVerifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
                mlVerifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, pqPk));
                mlVerifier.BlockUpdate(domainMsg, 0, domainMsg.Length);
                return mlVerifier.VerifySignature(pqSig);
            }
            if (profile is "MLDSA87-ECDSAP384" or "MLDSA65-ECDSAP384")
            {
                byte[] cPk = B64D(cPkB64, 256);
                byte[] cSig = B64D(sigBundle["classical_sig"]?.GetValue<string>(), 256);
                int expPqPk = profile == "MLDSA87-ECDSAP384" ? 2592 : 1952;
                int expPqSig = profile == "MLDSA87-ECDSAP384" ? 4627 : 3309;
                if (cPk.Length != P384UncompressedPointSize || pqPk.Length != expPqPk || pqSig.Length != expPqSig)
                    return false;

                using var ecdsa = ImportUncompressedP384Ecdsa(cPk);
                if (!ecdsa.VerifyData(domainMsg, cSig, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence))
                    return false;

                var mlParams = profile == "MLDSA87-ECDSAP384" ? MLDsaParameters.ml_dsa_87 : MLDsaParameters.ml_dsa_65;
                var mlVerifier = new MLDsaSigner(mlParams, deterministic: true);
                mlVerifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(mlParams, pqPk));
                mlVerifier.BlockUpdate(domainMsg, 0, domainMsg.Length);
                return mlVerifier.VerifySignature(pqSig);
            }
            if (profile == "SLHDSA-SHA2-128S")
            {
                if (pqPk.Length != 32 || pqSig.Length != 7856)
                    return false;
                var slhVerifier = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, deterministic: true);
                slhVerifier.Init(false, SlhDsaPublicKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, pqPk));
                slhVerifier.BlockUpdate(domainMsg, 0, domainMsg.Length);
                return slhVerifier.VerifySignature(pqSig);
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    // -------------------------------------------------------------------------
    // AEAD Primitives (AES-256-GCM, ChaCha20-Poly1305, Dual-Key Cascade)
    // -------------------------------------------------------------------------

    public static byte[] AeadEncrypt(string aeadProfile, byte[] key32, byte[] nonce12, byte[] plaintext, byte[] aad) =>
        AeadEncryptSpan(aeadProfile, key32, nonce12, plaintext, aad);

    public static byte[] AeadEncryptSpan(string aeadProfile, byte[] key32, byte[] nonce12, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        if (key32.Length != 32 || nonce12.Length != 12)
            throw new ArgumentException("AEAD requires 32-byte key and 12-byte nonce.");

        if (aeadProfile == "AES-256-GCM")
        {
            byte[] outBuf = new byte[plaintext.Length + 16];
            using var aes = new AesGcm(key32, 16);
            aes.Encrypt(nonce12, plaintext, outBuf.AsSpan(0, plaintext.Length), outBuf.AsSpan(plaintext.Length, 16), aad);
            return outBuf;
        }
        if (aeadProfile == "CHACHA20-POLY1305")
        {
            return FastChaCha20Poly1305Encrypt(key32, nonce12, plaintext, aad);
        }
        if (aeadProfile == "CASCADE-AES256GCM-CHACHA20")
        {
            byte[] sub = HkdfDerive(key32, nonce12, "pqc7z-cascade-v1"u8.ToArray(), 64, useSha512: true);
            byte[] k1 = sub[..32];
            byte[] k2 = sub[32..64];
            try
            {
                Span<byte> n2In = stackalloc byte[19];
                nonce12.CopyTo(n2In);
                "|layer2"u8.CopyTo(n2In[12..]);
                Span<byte> n2Hash = stackalloc byte[48];
                SHA384.HashData(n2In, n2Hash);
                byte[] n2 = n2Hash[..12].ToArray();

                byte[] inner = new byte[plaintext.Length + 16];
                using (var aes = new AesGcm(k1, 16))
                {
                    aes.Encrypt(nonce12, plaintext, inner.AsSpan(0, plaintext.Length), inner.AsSpan(plaintext.Length, 16), aad);
                }
                return FastChaCha20Poly1305Encrypt(k2, n2, inner, aad);
            }
            finally
            {
                Zeroize(sub);
                Zeroize(k1);
                Zeroize(k2);
            }
        }
        throw new ArgumentException($"Unsupported AEAD profile: {aeadProfile}");
    }

    public static byte[] AeadDecrypt(string aeadProfile, byte[] key32, byte[] nonce12, byte[] ciphertext, byte[] aad) =>
        AeadDecryptSpan(aeadProfile, key32, nonce12, ciphertext, aad);

    public static byte[] AeadDecryptSpan(string aeadProfile, byte[] key32, byte[] nonce12, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> aad)
    {
        if (key32.Length != 32 || nonce12.Length != 12)
            throw new ArgumentException("AEAD requires 32-byte key and 12-byte nonce.");
        if (ciphertext.Length < 16)
            throw new CryptographicException("Truncated AEAD ciphertext.");

        if (aeadProfile == "AES-256-GCM")
        {
            int ptLen = ciphertext.Length - 16;
            byte[] pt = new byte[ptLen];
            using var aes = new AesGcm(key32, 16);
            aes.Decrypt(nonce12, ciphertext[..ptLen], ciphertext.Slice(ptLen, 16), pt, aad);
            return pt;
        }
        if (aeadProfile == "CHACHA20-POLY1305")
        {
            return FastChaCha20Poly1305Decrypt(key32, nonce12, ciphertext, aad);
        }
        if (aeadProfile == "CASCADE-AES256GCM-CHACHA20")
        {
            byte[] sub = HkdfDerive(key32, nonce12, "pqc7z-cascade-v1"u8.ToArray(), 64, useSha512: true);
            byte[] k1 = sub[..32];
            byte[] k2 = sub[32..64];
            try
            {
                Span<byte> n2In = stackalloc byte[19];
                nonce12.CopyTo(n2In);
                "|layer2"u8.CopyTo(n2In[12..]);
                Span<byte> n2Hash = stackalloc byte[48];
                SHA384.HashData(n2In, n2Hash);
                byte[] n2 = n2Hash[..12].ToArray();

                byte[] inner = FastChaCha20Poly1305Decrypt(k2, n2, ciphertext, aad);
                int ptLen = inner.Length - 16;
                if (ptLen < 0)
                    throw new CryptographicException("Truncated inner AEAD ciphertext.");
                byte[] pt = new byte[ptLen];
                using var aes = new AesGcm(k1, 16);
                aes.Decrypt(nonce12, inner.AsSpan(0, ptLen), inner.AsSpan(ptLen, 16), pt, aad);
                return pt;
            }
            finally
            {
                Zeroize(sub);
                Zeroize(k1);
                Zeroize(k2);
            }
        }
        throw new ArgumentException($"Unsupported AEAD profile: {aeadProfile}");
    }

    private static byte[] FastChaCha20Poly1305Encrypt(byte[] key32, byte[] nonce12, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        if (System.Security.Cryptography.ChaCha20Poly1305.IsSupported)
        {
            byte[] outBuf = new byte[plaintext.Length + 16];
            using var chacha = new System.Security.Cryptography.ChaCha20Poly1305(key32);
            chacha.Encrypt(nonce12, plaintext, outBuf.AsSpan(0, plaintext.Length), outBuf.AsSpan(plaintext.Length, 16), aad);
            return outBuf;
        }
        return BcChaCha20Poly1305(encrypt: true, key32, nonce12, plaintext.ToArray(), aad.ToArray());
    }

    private static byte[] FastChaCha20Poly1305Decrypt(byte[] key32, byte[] nonce12, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> aad)
    {
        if (System.Security.Cryptography.ChaCha20Poly1305.IsSupported)
        {
            int ptLen = ciphertext.Length - 16;
            byte[] pt = new byte[ptLen];
            using var chacha = new System.Security.Cryptography.ChaCha20Poly1305(key32);
            chacha.Decrypt(nonce12, ciphertext[..ptLen], ciphertext.Slice(ptLen, 16), pt, aad);
            return pt;
        }
        return BcChaCha20Poly1305(encrypt: false, key32, nonce12, ciphertext.ToArray(), aad.ToArray());
    }

    private static byte[] BcChaCha20Poly1305(bool encrypt, byte[] key32, byte[] nonce12, byte[] input, byte[] aad)
    {
        var cipher = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
        cipher.Init(encrypt, new AeadParameters(new KeyParameter(key32), 128, nonce12, aad));
        byte[] output = new byte[cipher.GetOutputSize(input.Length)];
        int len = cipher.ProcessBytes(input, 0, input.Length, output, 0);
        len += cipher.DoFinal(output, len);
        return len == output.Length ? output : output[..len];
    }

    // -------------------------------------------------------------------------
    // PQC7Z v1 Binary Container Sealing & Unsealing (100% Python-Compatible)
    // -------------------------------------------------------------------------

    public static byte[] CanonicalJsonBytes(JsonNode node)
    {
        var sorted = SortJsonNode(node);
        var opts = new JsonSerializerOptions
        {
            WriteIndented = false,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        };
        return Encoding.UTF8.GetBytes(sorted!.ToJsonString(opts));
    }

    private static JsonNode? SortJsonNode(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            var sortedObj = new JsonObject();
            foreach (var kv in obj.OrderBy(k => k.Key, StringComparer.Ordinal))
                sortedObj[kv.Key] = SortJsonNode(kv.Value?.DeepClone());
            return sortedObj;
        }
        if (node is JsonArray arr)
        {
            var newArr = new JsonArray();
            foreach (var item in arr)
                newArr.Add(SortJsonNode(item?.DeepClone()));
            return newArr;
        }
        return node?.DeepClone();
    }

    private static byte[] ChunkNonce(byte[] baseNonce12, ulong chunkIdx)
    {
        byte[] outN = new byte[12];
        Buffer.BlockCopy(baseNonce12, 0, outN, 0, 4);
        ulong tail = BinaryPrimitives.ReadUInt64BigEndian(baseNonce12.AsSpan(4, 8)) ^ chunkIdx;
        BinaryPrimitives.WriteUInt64BigEndian(outN.AsSpan(4, 8), tail);
        return outN;
    }

    public static JsonObject InspectPqc7zPublicHeader(Stream containerStream)
    {
        Span<byte> magicAndLen = stackalloc byte[12];
        ReadExact(containerStream, magicAndLen);
        if (!magicAndLen[..8].SequenceEqual(MagicPqc7z))
            throw new InvalidDataException("Not a valid PQC7Z v1 container.");
        uint hdrLen = BinaryPrimitives.ReadUInt32BigEndian(magicAndLen[8..12]);
        if (hdrLen == 0 || hdrLen > 4 * 1024 * 1024)
            throw new InvalidDataException("Malformed PQC7Z header bounds.");
        byte[] hdrBytes = new byte[hdrLen];
        ReadExact(containerStream, hdrBytes);
        return JsonNode.Parse(Encoding.UTF8.GetString(hdrBytes))?.AsObject()
            ?? throw new InvalidDataException("Invalid PQC7Z header JSON.");
    }

    public static byte[] SealPqc7zContainer(
        JsonObject encryptedManifestObj,
        byte[] compressedPayload,
        ArchiveSecurityOptions opts,
        JsonObject? publicAuthHints = null)
    {
        using var inMs = new MemoryStream(compressedPayload, writable: false);
        using var outMs = new MemoryStream();
        SealPqc7zContainerStream(encryptedManifestObj, inMs, outMs, opts, publicAuthHints);
        return outMs.ToArray();
    }

    public static void SealPqc7zContainerStream(
        JsonObject encryptedManifestObj,
        Stream compressedPayload,
        Stream outContainer,
        ArchiveSecurityOptions opts,
        JsonObject? publicAuthHints = null)
    {
        if (!outContainer.CanSeek || !outContainer.CanWrite)
            throw new ArgumentException("Output container stream must be writable and seekable.");
        if (!AeadProfiles.Contains(opts.AeadProfile))
            throw new ArgumentException($"Unsupported AEAD profile: {opts.AeadProfile}");

        bool isUnencryptedCompressOnly =
            string.IsNullOrEmpty(opts.Passphrase) &&
            opts.RecipientKemPub is null &&
            opts.HardwareKemPub is null &&
            (opts.ExtraFactorSecret is null || opts.ExtraFactorSecret.Length == 0);

        byte[] dek = GenerateConditionedSeed(32, "QUBITVAULT-ARCHIVE-DEK-256B");
        var wrapFactors = new List<(string Label, byte[] Secret)>();
        var headerSlots = new JsonObject();

        try
        {
            if (isUnencryptedCompressOnly)
            {
                wrapFactors.Add(("unencrypted_compress_only", "pqc7z-open-compress-only-v1"u8.ToArray()));
                headerSlots["unencrypted_compress_only"] = new JsonObject { ["mode"] = "compress_only_no_password" };
            }
            if (!string.IsNullOrEmpty(opts.Passphrase))
            {
                byte[] pwSalt = GenerateConditionedSeed(32, "QUBITVAULT-ARGON2ID-SALT-256B");
                byte[] kPw = DeriveArgon2idKey(opts.Passphrase, pwSalt, opts.Argon2MemoryKiB, opts.Argon2TimeCost);
                wrapFactors.Add(("argon2id", kPw));
                headerSlots["argon2id"] = new JsonObject
                {
                    ["salt"] = B64E(pwSalt),
                    ["memory_kib"] = opts.Argon2MemoryKiB,
                    ["time_cost"] = opts.Argon2TimeCost,
                    ["parallelism"] = 4,
                };
            }
            if (opts.RecipientKemPub is not null)
            {
                var (capRec, kRec) = HybridKemEncapsulate(opts.RecipientKemPub);
                wrapFactors.Add(("recipient_pqc_kem", kRec));
                headerSlots["recipient_pqc_kem"] = capRec;
            }
            if (opts.HardwareKemPub is not null)
            {
                var (capHw, kHw) = HybridKemEncapsulate(opts.HardwareKemPub);
                wrapFactors.Add(("hardware_device_pqc_kem", kHw));
                headerSlots["hardware_device_pqc_kem"] = capHw;
            }
            if (opts.ExtraFactorSecret is { Length: > 0 })
            {
                if (opts.ExtraFactorSecret.Length > 4096)
                    throw new ArgumentException("ExtraFactorSecret exceeds 4096-byte cap.");
                wrapFactors.Add(("multi_factor_bound", opts.ExtraFactorSecret.ToArray()));
                headerSlots["multi_factor_bound"] = true;
            }

            byte[] combSalt = GenerateConditionedSeed(32, "QUBITVAULT-MASTER-KEK-SALT-256B");
            byte[] combinedIkm = PackLengthPrefixedFactors(wrapFactors);
            byte[] masterKek = HkdfDerive(combinedIkm, combSalt, "pqc7z-master-kek-v1"u8.ToArray(), 32, useSha512: true);
            Zeroize(combinedIkm);
            foreach (var (_, s) in wrapFactors) Zeroize(s);

            byte[] wrapNonce = GenerateConditionedSeed(12, "QUBITVAULT-WRAP-NONCE-96B");
            byte[] manifestBaseNonce = GenerateConditionedSeed(12, "QUBITVAULT-MANIFEST-NONCE-96B");
            byte[] payloadBaseNonce = GenerateConditionedSeed(12, "QUBITVAULT-PAYLOAD-NONCE-96B");

            var publicHeader = new JsonObject
            {
                ["v"] = 1,
                ["alg_aead"] = opts.AeadProfile,
                ["chunk_size"] = DefaultChunkSize,
                ["comb_salt"] = B64E(combSalt),
                ["wrap_nonce"] = B64E(wrapNonce),
                ["manifest_nonce"] = B64E(manifestBaseNonce),
                ["payload_nonce"] = B64E(payloadBaseNonce),
                ["slots"] = headerSlots,
                ["auth_hints"] = publicAuthHints?.DeepClone() ?? new JsonObject(),
            };
            byte[] aadHdr = CanonicalJsonBytes(publicHeader);
            byte[] wrappedDek = AeadEncrypt(opts.AeadProfile, masterKek, wrapNonce, dek, aadHdr);
            Zeroize(masterKek);
            publicHeader["wrapped_dek"] = B64E(wrappedDek);

            byte[] hdrBytes = CanonicalJsonBytes(publicHeader);
            byte[] hdrDigest = SHA384.HashData(hdrBytes);

            byte[] manifestPlain = CanonicalJsonBytes(encryptedManifestObj);
            byte[] encManifest = AeadEncrypt(
                opts.AeadProfile,
                dek,
                manifestBaseNonce,
                manifestPlain,
                CombineBytes("PQC7Z-MANIFEST|"u8.ToArray(), hdrDigest));

            long containerStartPos = outContainer.Position;
            Span<byte> u32 = stackalloc byte[4];
            outContainer.Write(MagicPqc7z);
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)hdrBytes.Length);
            outContainer.Write(u32);
            outContainer.Write(hdrBytes);
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)encManifest.Length);
            outContainer.Write(u32);
            outContainer.Write(encManifest);

            long chunkCountPos = outContainer.Position;
            BinaryPrimitives.WriteUInt32BigEndian(u32, 0);
            outContainer.Write(u32);

            // Multi-Core Parallel 256 KiB AEAD Chunk Engine (64 chunks = 16 MiB per wave across all CPU cores,
            // 100% bit-identical PQC7Z v1 wire format, native SIMD AES-GCM + native SIMD ChaCha20-Poly1305!)
            const int WaveChunks = 64;
            byte[][] plainWave = new byte[WaveChunks][];
            for (int s = 0; s < WaveChunks; s++) plainWave[s] = new byte[DefaultChunkSize];
            int[] plainLens = new int[WaveChunks];
            byte[][] ctWave = new byte[WaveChunks][];
            byte[] lookaheadBuf = new byte[DefaultChunkSize];

            int firstLen = ReadUpToChunk(compressedPayload, lookaheadBuf);
            long totalCompLen = compressedPayload.CanSeek ? Math.Max(1L, compressedPayload.Length - compressedPayload.Position + firstLen) : 0L;
            long processedCompBytes = 0;
            ulong chunkIdx = 0;
            var sealSw = Stopwatch.StartNew();
            Span<byte> frameHdr = stackalloc byte[5];

            while (true)
            {
                OperationProgressContext.ThrowIfCancellationRequested();

                int waveCount = 0;
                // Swap pre-read lookahead chunk into slot 0
                (plainWave[0], lookaheadBuf) = (lookaheadBuf, plainWave[0]);
                plainLens[0] = firstLen;
                waveCount = 1;

                if (firstLen == DefaultChunkSize)
                {
                    while (waveCount < WaveChunks)
                    {
                        int got = ReadUpToChunk(compressedPayload, plainWave[waveCount]);
                        if (got == 0)
                            break;
                        plainLens[waveCount] = got;
                        waveCount++;
                        if (got < DefaultChunkSize)
                            break;
                    }
                }

                int nextWaveFirstLen = (plainLens[waveCount - 1] == DefaultChunkSize)
                    ? ReadUpToChunk(compressedPayload, lookaheadBuf)
                    : 0;
                bool waveEndsStream = nextWaveFirstLen == 0;

                if (chunkIdx + (ulong)waveCount >= uint.MaxValue)
                    throw new InvalidOperationException("Archive exceeds 1-petabyte PQC7Z v1 chunk index space.");

                ulong waveBaseIdx = chunkIdx;
                Parallel.For(0, waveCount, w =>
                {
                    ulong myIdx = waveBaseIdx + (ulong)w;
                    byte isFinal = (w == waveCount - 1 && waveEndsStream) ? (byte)1 : (byte)0;
                    byte[] cNonce = ChunkNonce(payloadBaseNonce, myIdx);
                    byte[] cAad = new byte[12 + hdrDigest.Length + 9];
                    "PQC7Z-CHUNK|"u8.CopyTo(cAad);
                    Buffer.BlockCopy(hdrDigest, 0, cAad, 12, hdrDigest.Length);
                    BinaryPrimitives.WriteUInt64BigEndian(cAad.AsSpan(12 + hdrDigest.Length, 8), myIdx);
                    cAad[^1] = isFinal;
                    ctWave[w] = AeadEncryptSpan(opts.AeadProfile, dek, cNonce, plainWave[w].AsSpan(0, plainLens[w]), cAad);
                });

                for (int w = 0; w < waveCount; w++)
                {
                    byte isFinal = (w == waveCount - 1 && waveEndsStream) ? (byte)1 : (byte)0;
                    byte[] ctChunk = ctWave[w];
                    ctWave[w] = null!;
                    BinaryPrimitives.WriteUInt32BigEndian(frameHdr[..4], (uint)ctChunk.Length);
                    frameHdr[4] = isFinal;
                    outContainer.Write(frameHdr);
                    outContainer.Write(ctChunk);
                    processedCompBytes += plainLens[w];
                }

                chunkIdx += (ulong)waveCount;

                if (totalCompLen > 0)
                {
                    int pct = 56 + (int)Math.Min(32L, (processedCompBytes * 32L) / totalCompLen);
                    string spd = CounterForensicCleaner.FormatThroughputAndEta(processedCompBytes, totalCompLen, sealSw.Elapsed.TotalSeconds);
                    OperationProgressContext.Report(
                        pct,
                        $"PQC-encrypting ({Environment.ProcessorCount} threads · {opts.AeadProfile}) · {processedCompBytes / (1024 * 1024):N0} / {totalCompLen / (1024 * 1024):N0} MB{(string.IsNullOrEmpty(spd) ? "" : " · " + spd)}");
                }

                if (waveEndsStream)
                    break;

                firstLen = nextWaveFirstLen;
            }

            long signedEndPos = outContainer.Position;
            outContainer.Seek(chunkCountPos, SeekOrigin.Begin);
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)chunkIdx);
            outContainer.Write(u32);
            outContainer.Seek(signedEndPos, SeekOrigin.Begin);

            if (opts.SignerPriv is not null)
            {
                if (!outContainer.CanRead)
                    throw new ArgumentException("Output container stream must be readable when signing.");
                outContainer.Flush();
                byte[] bodySha512 = ComputeSha512Range(outContainer, containerStartPos, signedEndPos - containerStartPos);
                var sigObj = SignCompositePrehashed(bodySha512, opts.SignerPriv);
                byte[] sigBytes = CanonicalJsonBytes(sigObj);
                outContainer.Write("SIG1"u8);
                BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)sigBytes.Length);
                outContainer.Write(u32);
                outContainer.Write(sigBytes);
            }
            else
            {
                outContainer.Write("NOSG\x00\x00\x00\x00"u8);
            }
            outContainer.Flush();
        }
        finally
        {
            Zeroize(dek);
        }
    }

    private static int ReadUpToChunk(Stream s, byte[] buf)
    {
        int total = 0;
        while (total < buf.Length)
        {
            int n = s.Read(buf, total, buf.Length - total);
            if (n <= 0) break;
            total += n;
        }
        return total;
    }

    public static (JsonObject Manifest, byte[] CompressedPayload, JsonObject SecurityAudit) UnsealPqc7zContainer(
        byte[] containerBytes,
        string? passphrase = null,
        JsonObject? recipientKemPriv = null,
        JsonObject? hardwareKemPriv = null,
        byte[]? extraFactorSecret = null,
        JsonObject? trustedSignerPub = null,
        bool requireSignature = false)
    {
        if (containerBytes is null || containerBytes.Length < 24)
            throw new InvalidDataException("Not a valid PQC7Z v1 container.");
        using var inMs = new MemoryStream(containerBytes, writable: false);
        using var outMs = new MemoryStream();
        var (manifest, audit) = UnsealPqc7zContainerStream(
            inMs, outMs, passphrase, recipientKemPriv, hardwareKemPriv, extraFactorSecret, trustedSignerPub, requireSignature);
        return (manifest, outMs.ToArray(), audit);
    }

    public static (JsonObject Manifest, JsonObject SecurityAudit) UnsealPqc7zContainerStream(
        Stream containerStream,
        Stream? outCompressedPayload,
        string? passphrase = null,
        JsonObject? recipientKemPriv = null,
        JsonObject? hardwareKemPriv = null,
        byte[]? extraFactorSecret = null,
        JsonObject? trustedSignerPub = null,
        bool requireSignature = false,
        Func<JsonObject, (Stream Sink, bool SinglePassDirectExtract)>? createPayloadSinkFromManifest = null)
    {
        if (containerStream is null || !containerStream.CanRead || !containerStream.CanSeek)
            throw new ArgumentException("Container input stream must be readable and seekable.");

        long startPos = containerStream.Position;
        long totalLen = containerStream.Length - startPos;
        if (totalLen < 24)
            throw new InvalidDataException("Not a valid PQC7Z v1 container.");

        Span<byte> u32 = stackalloc byte[4];
        Span<byte> magic8 = stackalloc byte[8];
        ReadExact(containerStream, magic8);
        if (!magic8.SequenceEqual(MagicPqc7z))
            throw new InvalidDataException("Not a valid PQC7Z v1 container.");

        ReadExact(containerStream, u32);
        uint hdrLen = BinaryPrimitives.ReadUInt32BigEndian(u32);
        if (hdrLen == 0 || hdrLen > 4 * 1024 * 1024 || containerStream.Position + hdrLen > containerStream.Length)
            throw new InvalidDataException("Malformed PQC7Z header bounds.");
        byte[] hdrBytes = new byte[hdrLen];
        ReadExact(containerStream, hdrBytes);
        var publicHeader = JsonNode.Parse(Encoding.UTF8.GetString(hdrBytes))?.AsObject()
            ?? throw new InvalidDataException("Invalid header JSON.");

        ReadExact(containerStream, u32);
        uint mLen = BinaryPrimitives.ReadUInt32BigEndian(u32);
        if (mLen == 0 || mLen > 64 * 1024 * 1024 || containerStream.Position + mLen > containerStream.Length)
            throw new InvalidDataException("Malformed encrypted manifest bounds.");
        byte[] encManifest = new byte[mLen];
        ReadExact(containerStream, encManifest);

        ReadExact(containerStream, u32);
        uint chunkCount = BinaryPrimitives.ReadUInt32BigEndian(u32);
        if (chunkCount < 1)
            throw new InvalidDataException("Invalid chunk count in PQC7Z container.");

        int headerChunkSize = Math.Clamp(publicHeader["chunk_size"]?.GetValue<int>() ?? DefaultChunkSize, 4096, 16 * 1024 * 1024);
        uint maxCtPerChunk = (uint)headerChunkSize + 1024u;

        // First pass over chunk headers ONLY (O(chunkCount) seeks, ZERO payload RAM allocation!)
        // to locate and verify the PQC signature trailer BEFORE unsealing or writing any output.
        long chunksStartPos = containerStream.Position;
        Span<byte> frameHdr = stackalloc byte[5];
        for (uint i = 0; i < chunkCount; i++)
        {
            if (containerStream.Position + 5 > containerStream.Length)
                throw new InvalidDataException("Truncated PQC7Z chunk header.");
            ReadExact(containerStream, frameHdr);
            uint cLen = BinaryPrimitives.ReadUInt32BigEndian(frameHdr[..4]);
            byte isFinal = frameHdr[4];
            byte expectedFinal = i == chunkCount - 1 ? (byte)1 : (byte)0;
            if (isFinal != expectedFinal)
                throw new InvalidDataException("Chunk boundary / truncation tamper detected.");
            if (cLen > maxCtPerChunk || containerStream.Position + cLen > containerStream.Length)
                throw new InvalidDataException("Invalid or truncated PQC7Z chunk body.");
            containerStream.Seek(cLen, SeekOrigin.Current);
        }

        long trailerPos = containerStream.Position;
        if (trailerPos + 8 > containerStream.Length)
            throw new InvalidDataException("Missing PQC7Z signature trailer.");
        Span<byte> trailerHead = stackalloc byte[8];
        ReadExact(containerStream, trailerHead);
        string trailerTag = Encoding.ASCII.GetString(trailerHead[..4]);
        bool sigVerified = false;
        string? sigProfile = null;

        if (trailerTag == "SIG1")
        {
            uint sLen = BinaryPrimitives.ReadUInt32BigEndian(trailerHead[4..8]);
            if (sLen > 1024 * 1024 || trailerPos + 8 + sLen != containerStream.Length)
                throw new InvalidDataException("Corrupted signature trailer length.");
            byte[] sigRaw = new byte[sLen];
            ReadExact(containerStream, sigRaw);
            var sigObj = JsonNode.Parse(Encoding.UTF8.GetString(sigRaw))?.AsObject()
                ?? throw new InvalidDataException("Invalid signature JSON.");
            sigProfile = sigObj["profile"]?.GetValue<string>();
            byte[] bodySha512 = ComputeSha512Range(containerStream, startPos, trailerPos - startPos);
            if (!VerifyCompositePrehashed(bodySha512, sigObj, trustedSignerPub))
                throw new InvalidDataException("Composite Post-Quantum Signature verification FAILED — archive was tampered!");
            sigVerified = true;
        }
        else if (trailerTag == "NOSG")
        {
            if (trailerPos + 8 != containerStream.Length)
                throw new InvalidDataException("Trailing unexpected bytes after NOSG trailer.");
            if (requireSignature || trustedSignerPub is not null)
                throw new InvalidDataException("Archive is unsigned, but signature verification was required.");
        }
        else
        {
            throw new InvalidDataException("Unknown PQC7Z trailer marker.");
        }

        var slots = publicHeader["slots"]?.AsObject()
            ?? throw new InvalidDataException("Missing key slots in PQC7Z header.");
        if (slots.Count == 0)
            throw new InvalidDataException("Empty key slots in PQC7Z header.");

        var wrapFactors = new List<(string Label, byte[] Secret)>();
        if (slots.ContainsKey("unencrypted_compress_only"))
        {
            if (slots.Count != 1)
                throw new InvalidDataException("Malformed PQC7Z header: unencrypted_compress_only cannot be combined with secret key slots.");
            wrapFactors.Add(("unencrypted_compress_only", "pqc7z-open-compress-only-v1"u8.ToArray()));
        }
        if (slots.ContainsKey("argon2id"))
        {
            if (string.IsNullOrEmpty(passphrase))
                throw new UnauthorizedAccessException("Passphrase required to unlock Argon2id slot.");
            var aCfg = slots["argon2id"]!.AsObject();
            byte[] kPw = DeriveArgon2idKey(
                passphrase,
                B64D(aCfg["salt"]?.GetValue<string>(), 64),
                aCfg["memory_kib"]!.GetValue<int>(),
                aCfg["time_cost"]!.GetValue<int>(),
                aCfg["parallelism"]?.GetValue<int>() ?? 4);
            wrapFactors.Add(("argon2id", kPw));
        }
        if (slots.ContainsKey("recipient_pqc_kem"))
        {
            if (recipientKemPriv is null)
                throw new UnauthorizedAccessException("Recipient Hybrid PQC Private Key required.");
            wrapFactors.Add(("recipient_pqc_kem", HybridKemDecapsulate(slots["recipient_pqc_kem"]!.AsObject(), recipientKemPriv)));
        }
        if (slots.ContainsKey("hardware_device_pqc_kem"))
        {
            if (hardwareKemPriv is null)
                throw new UnauthorizedAccessException("Archive is hardware-locked to a specific enrolled device certificate.");
            wrapFactors.Add(("hardware_device_pqc_kem", HybridKemDecapsulate(slots["hardware_device_pqc_kem"]!.AsObject(), hardwareKemPriv)));
        }
        if (slots["multi_factor_bound"]?.GetValue<bool>() == true)
        {
            if (extraFactorSecret is null || extraFactorSecret.Length == 0)
                throw new UnauthorizedAccessException("2FA / SSO multi-factor token secret required.");
            wrapFactors.Add(("multi_factor_bound", extraFactorSecret.ToArray()));
        }

        string aeadProfile = publicHeader["alg_aead"]?.GetValue<string>() ?? "";
        if (!AeadProfiles.Contains(aeadProfile))
            throw new InvalidDataException($"Unsupported AEAD profile: {aeadProfile}");
        byte[] combSalt = B64D(publicHeader["comb_salt"]?.GetValue<string>(), 64);
        byte[] wrapNonce = B64D(publicHeader["wrap_nonce"]?.GetValue<string>(), 32);
        byte[] manifestNonce = B64D(publicHeader["manifest_nonce"]?.GetValue<string>(), 32);
        byte[] payloadBaseNonce = B64D(publicHeader["payload_nonce"]?.GetValue<string>(), 32);
        byte[] wrappedDek = B64D(publicHeader["wrapped_dek"]?.GetValue<string>(), 256);
        if (combSalt.Length != 32 || wrapNonce.Length != 12 || manifestNonce.Length != 12 || payloadBaseNonce.Length != 12)
            throw new InvalidDataException("Invalid salt or nonce dimensions in PQC7Z header.");

        var hdrForAad = publicHeader.DeepClone().AsObject();
        hdrForAad.Remove("wrapped_dek");
        byte[] aadHdr = CanonicalJsonBytes(hdrForAad);

        byte[] packed = PackLengthPrefixedFactors(wrapFactors);
        byte[] masterKek = HkdfDerive(packed, combSalt, "pqc7z-master-kek-v1"u8.ToArray(), 32, useSha512: true);
        Zeroize(packed);
        foreach (var (_, s) in wrapFactors) Zeroize(s);

        byte[] dek;
        try
        {
            dek = AeadDecrypt(aeadProfile, masterKek, wrapNonce, wrappedDek, aadHdr);
        }
        catch (Exception ex)
        {
            throw new UnauthorizedAccessException("Authentication / Decapsulation FAILED (invalid credentials, wrong device, or tampered header).", ex);
        }
        finally
        {
            Zeroize(masterKek);
        }

        try
        {
            byte[] hdrDigest = SHA384.HashData(hdrBytes);
            byte[] manifestPlain = AeadDecrypt(
                aeadProfile,
                dek,
                manifestNonce,
                encManifest,
                CombineBytes("PQC7Z-MANIFEST|"u8.ToArray(), hdrDigest));
            var manifestObj = JsonNode.Parse(Encoding.UTF8.GetString(manifestPlain))?.AsObject()
                ?? throw new InvalidDataException("Invalid inner manifest JSON.");

            Stream? payloadSink = outCompressedPayload;
            bool singlePassDirect = false;
            if (payloadSink is null && createPayloadSinkFromManifest is not null)
            {
                (payloadSink, singlePassDirect) = createPayloadSinkFromManifest(manifestObj);
            }

            // Fast path for listOnly / Browse: skip decrypting gigabytes of payload chunks!
            if (payloadSink is not null)
            {
                OperationProgressContext.Report(
                    singlePassDirect ? 10 : 18,
                    singlePassDirect
                        ? $"Authenticated header · parallel-unsealing & unpacking {chunkCount:N0} PQC chunk(s) across {Environment.ProcessorCount} threads…"
                        : $"Authenticated header · parallel-decrypting {chunkCount:N0} PQC AEAD chunk(s) across {Environment.ProcessorCount} threads…");
                containerStream.Seek(chunksStartPos, SeekOrigin.Begin);
                const int WaveChunks = 64;
                byte[][] ctWave = new byte[WaveChunks][];
                byte[] finalFlags = new byte[WaveChunks];
                byte[][] ptWave = new byte[WaveChunks][];
                var decSw = Stopwatch.StartNew();

                uint idx = 0;
                while (idx < chunkCount)
                {
                    OperationProgressContext.ThrowIfCancellationRequested();
                    int waveCount = (int)Math.Min((uint)WaveChunks, chunkCount - idx);
                    for (int w = 0; w < waveCount; w++)
                    {
                        ReadExact(containerStream, frameHdr);
                        uint cLen = BinaryPrimitives.ReadUInt32BigEndian(frameHdr[..4]);
                        finalFlags[w] = frameHdr[4];
                        byte[] ctChunk = new byte[cLen];
                        ReadExact(containerStream, ctChunk);
                        ctWave[w] = ctChunk;
                    }

                    uint waveBase = idx;
                    try
                    {
                        Parallel.For(0, waveCount, w =>
                        {
                            uint myIdx = waveBase + (uint)w;
                            byte[] cNonce = ChunkNonce(payloadBaseNonce, myIdx);
                            byte[] cAad = new byte[12 + hdrDigest.Length + 9];
                            "PQC7Z-CHUNK|"u8.CopyTo(cAad);
                            Buffer.BlockCopy(hdrDigest, 0, cAad, 12, hdrDigest.Length);
                            BinaryPrimitives.WriteUInt64BigEndian(cAad.AsSpan(12 + hdrDigest.Length, 8), myIdx);
                            cAad[^1] = finalFlags[w];
                            ptWave[w] = AeadDecryptSpan(aeadProfile, dek, cNonce, ctWave[w], cAad);
                        });
                    }
                    catch (AggregateException aex)
                    {
                        throw aex.Flatten().InnerExceptions[0];
                    }

                    for (int w = 0; w < waveCount; w++)
                    {
                        payloadSink.Write(ptWave[w]);
                        ctWave[w] = null!;
                        ptWave[w] = null!;
                    }

                    idx += (uint)waveCount;
                    int pct = singlePassDirect
                        ? 12 + (int)(((long)idx * 85L) / Math.Max(1u, chunkCount))
                        : 20 + (int)(((long)idx * 42L) / Math.Max(1u, chunkCount));
                    long approxBytes = (long)idx * headerChunkSize;
                    long approxTotal = (long)chunkCount * headerChunkSize;
                    string spd = CounterForensicCleaner.FormatThroughputAndEta(approxBytes, approxTotal, decSw.Elapsed.TotalSeconds);
                    string stagePrefix = singlePassDirect ? "Unsealing & extracting chunk" : "Verifying & decrypting chunk";
                    OperationProgressContext.Report(pct, $"{stagePrefix} #{idx:N0} / {chunkCount:N0}{(string.IsNullOrEmpty(spd) ? "" : " · " + spd)}");
                }
                payloadSink.Flush();
            }

            var audit = new JsonObject
            {
                ["aead_profile"] = aeadProfile,
                ["signature_verified"] = sigVerified,
                ["signature_profile"] = sigProfile,
                ["slots_used"] = new JsonArray(slots.Select(k => (JsonNode)k.Key).OrderBy(n => n.GetValue<string>(), StringComparer.Ordinal).ToArray()),
            };
            return (manifestObj, audit);
        }
        finally
        {
            Zeroize(dek);
        }
    }

    // -------------------------------------------------------------------------
    // Helpers for Uncompressed P-384 Points & Raw ECDH Shared Secret
    // -------------------------------------------------------------------------

    private static byte[] EncodeUncompressedP384Point(ECPoint q)
    {
        if (q.X is null || q.Y is null || q.X.Length != 48 || q.Y.Length != 48)
            throw new ArgumentException("Invalid P-384 point dimensions.");
        byte[] outPt = new byte[97];
        outPt[0] = 0x04;
        Buffer.BlockCopy(q.X, 0, outPt, 1, 48);
        Buffer.BlockCopy(q.Y, 0, outPt, 49, 48);
        return outPt;
    }

    private static ECDiffieHellman ImportUncompressedP384Public(byte[] pt97)
    {
        if (pt97.Length != 97 || pt97[0] != 0x04)
            throw new ArgumentException("Invalid uncompressed P-384 point.");
        var ec = ECDiffieHellman.Create();
        ec.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = pt97[1..49], Y = pt97[49..97] },
        });
        return ec;
    }

    private static ECDsa ImportUncompressedP384Ecdsa(byte[] pt97)
    {
        if (pt97.Length != 97 || pt97[0] != 0x04)
            throw new ArgumentException("Invalid uncompressed P-384 point.");
        var ec = ECDsa.Create();
        ec.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q = new ECPoint { X = pt97[1..49], Y = pt97[49..97] },
        });
        return ec;
    }

    private static byte[] EcdhP384RawSharedSecret(ECDiffieHellman priv, ECDiffieHellman pub)
    {
        // DeriveRawSecretAgreement returns the exact IEEE P1363 raw 48-byte X coordinate matching Python cryptography!
        return priv.DeriveRawSecretAgreement(pub.PublicKey);
    }

    public static byte[] CombineBytes(params byte[][] arrays)
    {
        int total = arrays.Sum(a => a.Length);
        byte[] res = new byte[total];
        int pos = 0;
        foreach (byte[] a in arrays)
        {
            Buffer.BlockCopy(a, 0, res, pos, a.Length);
            pos += a.Length;
        }
        return res;
    }
}
