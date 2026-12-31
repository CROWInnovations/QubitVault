using System.Buffers.Binary;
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
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Pqc7Zip.Core;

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

    public static readonly string[] KemProfiles = ["X25519-MLKEM768", "P384-MLKEM1024"];
    public static readonly string[] SigProfiles = ["MLDSA65-ED25519", "MLDSA87-ECDSAP384", "SLHDSA-SHA2-128S"];
    public static readonly string[] AeadProfiles = ["AES-256-GCM", "CHACHA20-POLY1305", "CASCADE-AES256GCM-CHACHA20"];

    private static readonly SecureRandom BcRng = new();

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
            ? Convert.ToHexStringLower(SHA384.HashData(RandomNumberGenerator.GetBytes(32)))[..16]
            : keyId;

        byte[] cPk, cSk, pqPk, pqSk;
        if (profile == "X25519-MLKEM768")
        {
            var xSk = new X25519PrivateKeyParameters(BcRng);
            cPk = xSk.GeneratePublicKey().GetEncoded();
            cSk = xSk.GetEncoded();

            var kemGen = new MLKemKeyPairGenerator();
            kemGen.Init(new MLKemKeyGenerationParameters(BcRng, MLKemParameters.ml_kem_768));
            var kp = kemGen.GenerateKeyPair();
            pqPk = ((MLKemPublicKeyParameters)kp.Public).GetEncoded();
            pqSk = ((MLKemPrivateKeyParameters)kp.Private)
                .WithPreferredFormat(MLKemPrivateKeyParameters.Format.EncodingOnly)
                .GetEncoded();
        }
        else
        {
            using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
            var p = ecdh.ExportParameters(includePrivateParameters: true);
            cPk = EncodeUncompressedP384Point(p.Q);
            cSk = ecdh.ExportPkcs8PrivateKey();

            var kemGen = new MLKemKeyPairGenerator();
            kemGen.Init(new MLKemKeyGenerationParameters(BcRng, MLKemParameters.ml_kem_1024));
            var kp = kemGen.GenerateKeyPair();
            pqPk = ((MLKemPublicKeyParameters)kp.Public).GetEncoded();
            pqSk = ((MLKemPrivateKeyParameters)kp.Private)
                .WithPreferredFormat(MLKemPrivateKeyParameters.Format.EncodingOnly)
                .GetEncoded();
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
        byte[] hkdfSalt = RandomNumberGenerator.GetBytes(32);

        byte[] ephPk, ssC, ctPq, ssPq, domain;
        bool use512;

        if (profile == "X25519-MLKEM768")
        {
            if (recCPk.Length != 32 || recPqPk.Length != 1184)
                throw new ArgumentException("Invalid X25519 or ML-KEM-768 public key size.");

            var ephSk = new X25519PrivateKeyParameters(BcRng);
            ephPk = ephSk.GeneratePublicKey().GetEncoded();
            var peerPk = new X25519PublicKeyParameters(recCPk);
            ssC = new byte[32];
            ephSk.GenerateSecret(peerPk, ssC, 0);

            var pqPubParam = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, recPqPk);
            var encaps = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
            encaps.Init(pqPubParam);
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
            encaps.Init(pqPubParam);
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
            ? Convert.ToHexStringLower(SHA384.HashData(RandomNumberGenerator.GetBytes(32)))[..16]
            : keyId;

        byte[] cPk = [], cSk = [], pqPk, pqSk;
        if (profile == "MLDSA65-ED25519")
        {
            var edSk = new Ed25519PrivateKeyParameters(BcRng);
            cPk = edSk.GeneratePublicKey().GetEncoded();
            cSk = edSk.GetEncoded();

            var gen = new MLDsaKeyPairGenerator();
            gen.Init(new MLDsaKeyGenerationParameters(BcRng, MLDsaParameters.ml_dsa_65));
            var kp = gen.GenerateKeyPair();
            pqPk = ((MLDsaPublicKeyParameters)kp.Public).GetEncoded();
            pqSk = ((MLDsaPrivateKeyParameters)kp.Private)
                .WithPreferredFormat(MLDsaPrivateKeyParameters.Format.EncodingOnly)
                .GetEncoded();
        }
        else if (profile == "MLDSA87-ECDSAP384")
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            cPk = EncodeUncompressedP384Point(ecdsa.ExportParameters(false).Q);
            cSk = ecdsa.ExportPkcs8PrivateKey();

            var gen = new MLDsaKeyPairGenerator();
            gen.Init(new MLDsaKeyGenerationParameters(BcRng, MLDsaParameters.ml_dsa_87));
            var kp = gen.GenerateKeyPair();
            pqPk = ((MLDsaPublicKeyParameters)kp.Public).GetEncoded();
            pqSk = ((MLDsaPrivateKeyParameters)kp.Private)
                .WithPreferredFormat(MLDsaPrivateKeyParameters.Format.EncodingOnly)
                .GetEncoded();
        }
        else
        {
            var gen = new SlhDsaKeyPairGenerator();
            gen.Init(new SlhDsaKeyGenerationParameters(BcRng, SlhDsaParameters.slh_dsa_sha2_128s));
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

    public static JsonObject SignComposite(ReadOnlySpan<byte> message, JsonObject signerPriv)
    {
        string profile = signerPriv["profile"]?.GetValue<string>() ?? "";
        byte[] domainMsg = CombineBytes(
            Encoding.ASCII.GetBytes($"PQC7Z-SIG-V1|{profile}|"),
            SHA512.HashData(message));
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
                var mlSigner = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
                mlSigner.Init(true, pqParam);
                mlSigner.BlockUpdate(domainMsg, 0, domainMsg.Length);
                pqSig = mlSigner.GenerateSignature();
            }
            else if (profile == "MLDSA87-ECDSAP384")
            {
                byte[] cSk = B64D(signerPriv["classical_sk"]?.GetValue<string>(), 1024);
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(cSk, out _);
                cSig = ecdsa.SignData(domainMsg, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence);
                Zeroize(cSk);

                var pqParam = pqSk.Length == 32
                    ? MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, pqSk)
                    : MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, pqSk);
                var mlSigner = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: true);
                mlSigner.Init(true, pqParam);
                mlSigner.BlockUpdate(domainMsg, 0, domainMsg.Length);
                pqSig = mlSigner.GenerateSignature();
            }
            else if (profile == "SLHDSA-SHA2-128S")
            {
                var pqParam = SlhDsaPrivateKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, pqSk);
                var slhSigner = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, deterministic: true);
                slhSigner.Init(true, pqParam);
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

    public static bool VerifyComposite(ReadOnlySpan<byte> message, JsonObject sigBundle, JsonObject? trustedPub = null)
    {
        try
        {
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
                SHA512.HashData(message));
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
            if (profile == "MLDSA87-ECDSAP384")
            {
                byte[] cPk = B64D(cPkB64, 256);
                byte[] cSig = B64D(sigBundle["classical_sig"]?.GetValue<string>(), 256);
                if (cPk.Length != P384UncompressedPointSize || pqPk.Length != 2592 || pqSig.Length != 4627)
                    return false;

                using var ecdsa = ImportUncompressedP384Ecdsa(cPk);
                if (!ecdsa.VerifyData(domainMsg, cSig, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence))
                    return false;

                var mlVerifier = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: true);
                mlVerifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, pqPk));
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

    public static byte[] AeadEncrypt(string aeadProfile, byte[] key32, byte[] nonce12, byte[] plaintext, byte[] aad)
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
            return BcChaCha20Poly1305(encrypt: true, key32, nonce12, plaintext, aad);
        }
        if (aeadProfile == "CASCADE-AES256GCM-CHACHA20")
        {
            byte[] sub = HkdfDerive(key32, nonce12, "pqc7z-cascade-v1"u8.ToArray(), 64, useSha512: true);
            byte[] k1 = sub[..32];
            byte[] k2 = sub[32..64];
            try
            {
                byte[] n2 = SHA384.HashData(CombineBytes(nonce12, "|layer2"u8.ToArray()))[..12];
                byte[] inner = AeadEncrypt("AES-256-GCM", k1, nonce12, plaintext, aad);
                return BcChaCha20Poly1305(encrypt: true, k2, n2, inner, aad);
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

    public static byte[] AeadDecrypt(string aeadProfile, byte[] key32, byte[] nonce12, byte[] ciphertext, byte[] aad)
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
            aes.Decrypt(nonce12, ciphertext.AsSpan(0, ptLen), ciphertext.AsSpan(ptLen, 16), pt, aad);
            return pt;
        }
        if (aeadProfile == "CHACHA20-POLY1305")
        {
            return BcChaCha20Poly1305(encrypt: false, key32, nonce12, ciphertext, aad);
        }
        if (aeadProfile == "CASCADE-AES256GCM-CHACHA20")
        {
            byte[] sub = HkdfDerive(key32, nonce12, "pqc7z-cascade-v1"u8.ToArray(), 64, useSha512: true);
            byte[] k1 = sub[..32];
            byte[] k2 = sub[32..64];
            try
            {
                byte[] n2 = SHA384.HashData(CombineBytes(nonce12, "|layer2"u8.ToArray()))[..12];
                byte[] inner = BcChaCha20Poly1305(encrypt: false, k2, n2, ciphertext, aad);
                return AeadDecrypt("AES-256-GCM", k1, nonce12, inner, aad);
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

    public static byte[] SealPqc7zContainer(
        JsonObject encryptedManifestObj,
        byte[] compressedPayload,
        ArchiveSecurityOptions opts,
        JsonObject? publicAuthHints = null)
    {
        if (!AeadProfiles.Contains(opts.AeadProfile))
            throw new ArgumentException($"Unsupported AEAD profile: {opts.AeadProfile}");
        if (string.IsNullOrEmpty(opts.Passphrase) && opts.RecipientKemPub is null && opts.HardwareKemPub is null)
            throw new ArgumentException("At least one encryption factor (passphrase, PQC recipient key, or hardware device lock) is required.");

        byte[] dek = RandomNumberGenerator.GetBytes(32);
        var wrapFactors = new List<(string Label, byte[] Secret)>();
        var headerSlots = new JsonObject();

        try
        {
            if (!string.IsNullOrEmpty(opts.Passphrase))
            {
                byte[] pwSalt = RandomNumberGenerator.GetBytes(32);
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

            byte[] combSalt = RandomNumberGenerator.GetBytes(32);
            byte[] combinedIkm = PackLengthPrefixedFactors(wrapFactors);
            byte[] masterKek = HkdfDerive(combinedIkm, combSalt, "pqc7z-master-kek-v1"u8.ToArray(), 32, useSha512: true);
            Zeroize(combinedIkm);
            foreach (var (_, s) in wrapFactors) Zeroize(s);

            byte[] wrapNonce = RandomNumberGenerator.GetBytes(12);
            byte[] manifestBaseNonce = RandomNumberGenerator.GetBytes(12);
            byte[] payloadBaseNonce = RandomNumberGenerator.GetBytes(12);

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

            using var chunksMs = new MemoryStream();
            Span<byte> frameHdr = stackalloc byte[5];
            Span<byte> aadTail = stackalloc byte[9];
            int offset = 0;
            uint chunkIdx = 0;
            while (true)
            {
                int take = Math.Min(DefaultChunkSize, compressedPayload.Length - offset);
                byte[] piece = compressedPayload.AsSpan(offset, take).ToArray();
                offset += take;
                byte isFinal = offset >= compressedPayload.Length ? (byte)1 : (byte)0;
                byte[] cNonce = ChunkNonce(payloadBaseNonce, chunkIdx);
                BinaryPrimitives.WriteUInt64BigEndian(aadTail[..8], chunkIdx);
                aadTail[8] = isFinal;
                byte[] cAad = CombineBytes("PQC7Z-CHUNK|"u8.ToArray(), hdrDigest, aadTail.ToArray());
                byte[] ctChunk = AeadEncrypt(opts.AeadProfile, dek, cNonce, piece, cAad);

                BinaryPrimitives.WriteUInt32BigEndian(frameHdr[..4], (uint)ctChunk.Length);
                frameHdr[4] = isFinal;
                chunksMs.Write(frameHdr);
                chunksMs.Write(ctChunk);
                chunkIdx++;
                if (isFinal == 1)
                    break;
            }

            using var bodyMs = new MemoryStream();
            Span<byte> u32 = stackalloc byte[4];
            bodyMs.Write(MagicPqc7z);
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)hdrBytes.Length);
            bodyMs.Write(u32);
            bodyMs.Write(hdrBytes);
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)encManifest.Length);
            bodyMs.Write(u32);
            bodyMs.Write(encManifest);
            BinaryPrimitives.WriteUInt32BigEndian(u32, chunkIdx);
            bodyMs.Write(u32);
            byte[] chunkBytes = chunksMs.ToArray();
            bodyMs.Write(chunkBytes);

            if (opts.SignerPriv is not null)
            {
                byte[] signedBody = bodyMs.ToArray();
                var sigObj = SignComposite(signedBody, opts.SignerPriv);
                byte[] sigBytes = CanonicalJsonBytes(sigObj);
                bodyMs.Write("SIG1"u8);
                BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)sigBytes.Length);
                bodyMs.Write(u32);
                bodyMs.Write(sigBytes);
            }
            else
            {
                bodyMs.Write("NOSG\x00\x00\x00\x00"u8);
            }
            return bodyMs.ToArray();
        }
        finally
        {
            Zeroize(dek);
        }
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
        if (containerBytes is null || containerBytes.Length < 24 || !containerBytes.AsSpan(0, 8).SequenceEqual(MagicPqc7z))
            throw new InvalidDataException("Not a valid PQC7Z v1 container.");

        int pos = 8;
        uint hdrLen = BinaryPrimitives.ReadUInt32BigEndian(containerBytes.AsSpan(pos, 4));
        pos += 4;
        if (hdrLen > 4 * 1024 * 1024 || pos + (int)hdrLen > containerBytes.Length)
            throw new InvalidDataException("Malformed PQC7Z header bounds.");
        byte[] hdrBytes = containerBytes.AsSpan(pos, (int)hdrLen).ToArray();
        pos += (int)hdrLen;
        var publicHeader = JsonNode.Parse(Encoding.UTF8.GetString(hdrBytes))?.AsObject()
            ?? throw new InvalidDataException("Invalid header JSON.");

        if (pos + 4 > containerBytes.Length)
            throw new InvalidDataException("Truncated manifest length.");
        uint mLen = BinaryPrimitives.ReadUInt32BigEndian(containerBytes.AsSpan(pos, 4));
        pos += 4;
        if (mLen > 64 * 1024 * 1024 || pos + (int)mLen > containerBytes.Length)
            throw new InvalidDataException("Malformed encrypted manifest bounds.");
        byte[] encManifest = containerBytes.AsSpan(pos, (int)mLen).ToArray();
        pos += (int)mLen;

        if (pos + 4 > containerBytes.Length)
            throw new InvalidDataException("Truncated chunk count.");
        uint chunkCount = BinaryPrimitives.ReadUInt32BigEndian(containerBytes.AsSpan(pos, 4));
        pos += 4;
        if (chunkCount < 1 || chunkCount > 10_000_000)
            throw new InvalidDataException("Invalid chunk count in PQC7Z container.");

        var chunkFrames = new List<(byte IsFinal, byte[] Ciphertext)>((int)Math.Min(chunkCount, 4096));
        for (uint i = 0; i < chunkCount; i++)
        {
            if (pos + 5 > containerBytes.Length)
                throw new InvalidDataException("Truncated PQC7Z chunk header.");
            uint cLen = BinaryPrimitives.ReadUInt32BigEndian(containerBytes.AsSpan(pos, 4));
            byte isFinal = containerBytes[pos + 4];
            pos += 5;
            if (cLen > DefaultChunkSize + 1024 || pos + (int)cLen > containerBytes.Length)
                throw new InvalidDataException("Invalid or truncated PQC7Z chunk body.");
            chunkFrames.Add((isFinal, containerBytes.AsSpan(pos, (int)cLen).ToArray()));
            pos += (int)cLen;
        }

        ReadOnlySpan<byte> signedBody = containerBytes.AsSpan(0, pos);
        if (pos + 8 > containerBytes.Length)
            throw new InvalidDataException("Missing PQC7Z signature trailer.");
        string trailerTag = Encoding.ASCII.GetString(containerBytes, pos, 4);
        bool sigVerified = false;
        string? sigProfile = null;
        if (trailerTag == "SIG1")
        {
            uint sLen = BinaryPrimitives.ReadUInt32BigEndian(containerBytes.AsSpan(pos + 4, 4));
            if (pos + 8 + (int)sLen != containerBytes.Length)
                throw new InvalidDataException("Corrupted signature trailer length.");
            var sigObj = JsonNode.Parse(Encoding.UTF8.GetString(containerBytes, pos + 8, (int)sLen))?.AsObject()
                ?? throw new InvalidDataException("Invalid signature JSON.");
            sigProfile = sigObj["profile"]?.GetValue<string>();
            if (!VerifyComposite(signedBody, sigObj, trustedSignerPub))
                throw new InvalidDataException("Composite Post-Quantum Signature verification FAILED — archive was tampered!");
            sigVerified = true;
        }
        else if (trailerTag == "NOSG")
        {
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

            using var outPayload = new MemoryStream();
            Span<byte> aadTail = stackalloc byte[9];
            for (int idx = 0; idx < chunkFrames.Count; idx++)
            {
                var (isFinal, ctChunk) = chunkFrames[idx];
                byte expectedFinal = idx == chunkFrames.Count - 1 ? (byte)1 : (byte)0;
                if (isFinal != expectedFinal)
                    throw new InvalidDataException("Chunk boundary / truncation tamper detected.");
                byte[] cNonce = ChunkNonce(payloadBaseNonce, (ulong)idx);
                BinaryPrimitives.WriteUInt64BigEndian(aadTail[..8], (ulong)idx);
                aadTail[8] = isFinal;
                byte[] cAad = CombineBytes("PQC7Z-CHUNK|"u8.ToArray(), hdrDigest, aadTail.ToArray());
                byte[] ptChunk = AeadDecrypt(aeadProfile, dek, cNonce, ctChunk, cAad);
                outPayload.Write(ptChunk);
            }

            var audit = new JsonObject
            {
                ["aead_profile"] = aeadProfile,
                ["signature_verified"] = sigVerified,
                ["signature_profile"] = sigProfile,
                ["slots_used"] = new JsonArray(slots.Select(k => (JsonNode)k.Key).OrderBy(n => n.GetValue<string>(), StringComparer.Ordinal).ToArray()),
            };
            return (manifestObj, outPayload.ToArray(), audit);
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
