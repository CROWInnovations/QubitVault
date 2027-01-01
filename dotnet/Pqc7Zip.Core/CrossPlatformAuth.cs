using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Pqc7Zip.Core;

public static class CrossPlatformAuth
{
    public static string DefaultUserStateDir
    {
        get
        {
            string baseDir;
            if (OperatingSystem.IsWindows())
            {
                baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (string.IsNullOrWhiteSpace(baseDir))
                    baseDir = Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? "";
                if (string.IsNullOrWhiteSpace(baseDir))
                {
                    string prof = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (!string.IsNullOrWhiteSpace(prof))
                        baseDir = Path.Combine(prof, "AppData", "Local");
                }
                if (string.IsNullOrWhiteSpace(baseDir))
                    baseDir = Path.Combine(Path.GetTempPath(), "QubitVault-LocalState");
            }
            else
            {
                string? xdg = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
                if (!string.IsNullOrWhiteSpace(xdg))
                {
                    baseDir = xdg;
                }
                else
                {
                    string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (string.IsNullOrWhiteSpace(home))
                        home = Environment.GetEnvironmentVariable("HOME") ?? "";
                    baseDir = !string.IsNullOrWhiteSpace(home)
                        ? Path.Combine(home, ".local", "share")
                        : Path.Combine(Path.GetTempPath(), "qubit-vault-state");
                }
            }

            string qvDir = Path.Combine(baseDir, "QubitVault");
            string legacyDir = Path.Combine(baseDir, "PQC-7Zip");
            if (!Directory.Exists(qvDir) && Directory.Exists(legacyDir))
            {
                try { Directory.Move(legacyDir, qvDir); } catch { return legacyDir; }
            }
            return qvDir;
        }
    }

    // -------------------------------------------------------------------------
    // Cross-Platform Hardware Device Fingerprint (Windows / Linux / macOS)
    // -------------------------------------------------------------------------

    public static (string DisplayHardwareId, byte[] Entropy48) ComputeHardwareDeviceId()
    {
        string traitA = "UNAVAILABLE";
        string traitB = "HOST";
        try { traitB = Environment.MachineName.ToUpperInvariant(); } catch { /* minimal container fallback */ }

        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var k = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
                traitA = (k?.GetValue("MachineGuid")?.ToString() ?? "UNAVAILABLE").Trim();
            }
            catch { /* fallback */ }
        }
        else if (OperatingSystem.IsLinux())
        {
            foreach (string p in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
            {
                try
                {
                    if (File.Exists(p))
                    {
                        string id = File.ReadAllText(p).Trim();
                        if (!string.IsNullOrEmpty(id))
                        {
                            traitA = id;
                            break;
                        }
                    }
                }
                catch { /* restricted sandbox fallback */ }
            }
            try
            {
                if (File.Exists("/sys/class/dmi/id/product_uuid"))
                    traitB = File.ReadAllText("/sys/class/dmi/id/product_uuid").Trim();
            }
            catch { /* non-root sysfs fallback */ }
        }
        else if (OperatingSystem.IsMacOS())
        {
            try
            {
                var psi = new ProcessStartInfo("/usr/sbin/ioreg", "-rd1 -c IOPlatformExpertDevice")
                {
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                };
                using var proc = Process.Start(psi);
                string outTxt = proc?.StandardOutput.ReadToEnd() ?? "";
                proc?.WaitForExit(3000);
                var m = Regex.Match(outTxt, "\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"");
                if (m.Success) traitA = m.Groups[1].Value.Trim();
            }
            catch { /* fallback */ }
        }

        byte[] canonical = Encoding.UTF8.GetBytes($"PQC7Z-XPLAT-HWID-V1|{traitA.ToUpperInvariant()}|{traitB.ToUpperInvariant()}");
        byte[] entropy = SHA384.HashData(canonical);
        byte[] dispHash = SHA384.HashData(CryptoEngine.CombineBytes("DISPLAY|"u8.ToArray(), entropy));
        string displayId = "HW-" + Convert.ToHexString(dispHash)[..24];
        return (displayId, entropy);
    }

    // -------------------------------------------------------------------------
    // Cross-Platform OS Keystore Sealing (Windows DPAPI / Unix 0600 AES-256-GCM)
    // -------------------------------------------------------------------------

    public static byte[] OsSealBytes(byte[] plaintext, byte[] hardwareEntropy, string? stateDir = null)
    {
        if (plaintext is null || plaintext.Length == 0 || plaintext.Length > 16 * 1024 * 1024)
            throw new ArgumentException("Keystore plaintext length outside valid bounds.");
        if (hardwareEntropy is null || hardwareEntropy.Length < 16)
            throw new ArgumentException("Hardware entropy must be >= 16 bytes.");

        if (OperatingSystem.IsWindows())
        {
            return ProtectedData.Protect(plaintext, hardwareEntropy, DataProtectionScope.CurrentUser);
        }

        byte[] localUserKey = GetOrCreateUnixUserSealKey(stateDir ?? DefaultUserStateDir);
        byte[] wrapKey = CryptoEngine.HkdfDerive(localUserKey, hardwareEntropy, "pqc7z-unix-hw-seal-v1"u8.ToArray(), 32, useSha512: true);
        CryptoEngine.Zeroize(localUserKey);
        try
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] ct = CryptoEngine.AeadEncrypt("AES-256-GCM", wrapKey, nonce, plaintext, "PQC7Z-UNIX-KEYSTORE"u8.ToArray());
            return CryptoEngine.CombineBytes(nonce, ct);
        }
        finally
        {
            CryptoEngine.Zeroize(wrapKey);
        }
    }

    public static byte[] OsUnsealBytes(byte[] sealedBlob, byte[] hardwareEntropy, string? stateDir = null)
    {
        if (sealedBlob is null || sealedBlob.Length < 16)
            throw new ArgumentException("Invalid sealed keystore blob.");
        if (OperatingSystem.IsWindows())
        {
            try
            {
                return ProtectedData.Unprotect(sealedBlob, hardwareEntropy, DataProtectionScope.CurrentUser);
            }
            catch (Exception ex)
            {
                throw new UnauthorizedAccessException("Hardware DPAPI unseal failed — wrong device or user context.", ex);
            }
        }

        byte[] localUserKey = GetOrCreateUnixUserSealKey(stateDir ?? DefaultUserStateDir);
        byte[] wrapKey = CryptoEngine.HkdfDerive(localUserKey, hardwareEntropy, "pqc7z-unix-hw-seal-v1"u8.ToArray(), 32, useSha512: true);
        CryptoEngine.Zeroize(localUserKey);
        try
        {
            byte[] nonce = sealedBlob[..12];
            byte[] ct = sealedBlob[12..];
            return CryptoEngine.AeadDecrypt("AES-256-GCM", wrapKey, nonce, ct, "PQC7Z-UNIX-KEYSTORE"u8.ToArray());
        }
        catch (Exception ex)
        {
            throw new UnauthorizedAccessException("Unix hardware keystore unseal failed — wrong machine or user.", ex);
        }
        finally
        {
            CryptoEngine.Zeroize(wrapKey);
        }
    }

    private static byte[] GetOrCreateUnixUserSealKey(string stateDir)
    {
        Directory.CreateDirectory(stateDir);
        string keyFile = Path.Combine(stateDir, ".user_hw_seal.bin");
        if (File.Exists(keyFile))
            return File.ReadAllBytes(keyFile);

        byte[] key = CryptoEngine.GenerateConditionedSeed(32, "UNIX-KEYSTORE-SEAL-KEY-256B");
        CodecsAndVolumes.AtomicWrite(keyFile, key);
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(keyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch { /* filesystem without chmod support */ }
        }
        return key;
    }

    private static readonly JsonSerializerOptions IndentedRelaxedJsonOpts = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static byte[] LegacyDefaultEscapedCanonicalJsonBytes(JsonNode? node)
    {
        JsonNode? Sort(JsonNode? n)
        {
            if (n is JsonObject o)
            {
                var so = new JsonObject();
                foreach (var kv in o.OrderBy(k => k.Key, StringComparer.Ordinal))
                    so[kv.Key] = Sort(kv.Value?.DeepClone());
                return so;
            }
            if (n is JsonArray a)
            {
                var na = new JsonArray();
                foreach (var it in a) na.Add(Sort(it?.DeepClone()));
                return na;
            }
            return n?.DeepClone();
        }
        return Encoding.UTF8.GetBytes(Sort(node)!.ToJsonString(new JsonSerializerOptions { WriteIndented = false }));
    }

    public static JsonObject GetOrEnrollThisDevicePqcIdentity(string? stateDir = null)
    {
        string dir = stateDir ?? DefaultUserStateDir;
        Directory.CreateDirectory(dir);
        string certFile = Path.Combine(dir, "device_hardware_identity_cs.json");
        var (hwId, hwEntropy) = ComputeHardwareDeviceId();

        if (File.Exists(certFile))
        {
            var stored = JsonNode.Parse(File.ReadAllText(certFile))?.AsObject();
            if (stored?["hardware_id"]?.GetValue<string>() == hwId)
                return stored;
        }

        var (kemPub, kemPriv) = CryptoEngine.GenerateHybridKemKeypair("P384-MLKEM1024", hwId);
        var (sigPub, sigPriv) = CryptoEngine.GenerateSignatureKeypair("MLDSA87-ECDSAP384", hwId);

        var certPayload = new JsonObject
        {
            ["v"] = 1,
            ["hardware_id"] = hwId,
            ["issued_at_utc"] = DateTime.UtcNow.ToString("O"),
            ["kem_public"] = kemPub,
            ["sig_public"] = sigPub,
        };
        byte[] certBytes = CryptoEngine.CanonicalJsonBytes(certPayload);
        var selfSig = CryptoEngine.SignComposite(certBytes, sigPriv);

        var secretDoc = new JsonObject
        {
            ["kem_private"] = kemPriv,
            ["sig_private"] = sigPriv,
        };
        byte[] sealedBlob = OsSealBytes(CryptoEngine.CanonicalJsonBytes(secretDoc), hwEntropy, dir);

        var record = new JsonObject
        {
            ["v"] = 1,
            ["hardware_id"] = hwId,
            ["certificate"] = certPayload,
            ["certificate_signature"] = selfSig,
            ["os_sealed_private_keys"] = CryptoEngine.B64E(sealedBlob),
        };
        CodecsAndVolumes.AtomicWrite(certFile, Encoding.UTF8.GetBytes(record.ToJsonString(IndentedRelaxedJsonOpts)));
        return record;
    }

    public static (string HardwareId, JsonObject KemPrivate) LoadThisDeviceUnsealedKemPrivate(string? stateDir = null)
    {
        string dir = stateDir ?? DefaultUserStateDir;
        var rec = GetOrEnrollThisDevicePqcIdentity(dir);
        var (hwId, hwEntropy) = ComputeHardwareDeviceId();
        if (rec["hardware_id"]?.GetValue<string>() != hwId)
            throw new UnauthorizedAccessException("Enrolled certificate Hardware ID does not match active machine hardware.");

        var cert = rec["certificate"]!.AsObject();
        var sigObj = rec["certificate_signature"]!.AsObject();
        var sigPub = cert["sig_public"]!.AsObject();
        byte[] certBytes = CryptoEngine.CanonicalJsonBytes(cert);
        bool validCurrent = CryptoEngine.VerifyComposite(certBytes, sigObj, sigPub);
        bool validLegacyEscaped = !validCurrent && CryptoEngine.VerifyComposite(LegacyDefaultEscapedCanonicalJsonBytes(cert), sigObj, sigPub);

        if (!validCurrent && !validLegacyEscaped)
            throw new UnauthorizedAccessException("Device PQC certificate signature failed integrity check.");

        byte[] unsealed = OsUnsealBytes(CryptoEngine.B64D(rec["os_sealed_private_keys"]?.GetValue<string>()), hwEntropy, dir);
        try
        {
            var privObj = JsonNode.Parse(Encoding.UTF8.GetString(unsealed))!.AsObject();
            if (validLegacyEscaped)
            {
                // Losslessly upgrade v1 \u002B-escaped certificate signature to relaxed canonical JSON while preserving the exact KEM/SIG keypair
                rec["certificate_signature"] = CryptoEngine.SignComposite(certBytes, privObj["sig_private"]!.AsObject());
                string certFile = Path.Combine(dir, "device_hardware_identity_cs.json");
                CodecsAndVolumes.AtomicWrite(certFile, Encoding.UTF8.GetBytes(rec.ToJsonString(IndentedRelaxedJsonOpts)));
            }
            return (hwId, privObj["kem_private"]!.AsObject());
        }
        finally
        {
            CryptoEngine.Zeroize(unsealed);
        }
    }

    // -------------------------------------------------------------------------
    // RFC 6238 6-Digit TOTP 2FA (256-Bit Base32 Seed + Replay Counter Block)
    // -------------------------------------------------------------------------

    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static (string SecretBase32, string OtpAuthUri) GenerateTotp2FaSetup(string accountLabel = "USB-Vault", string issuer = "QUBIT-VAULT")
    {
        byte[] seed = CryptoEngine.GenerateConditionedSeed(32, "TOTP-2FA-SECRET-256B");
        string b32 = Base32Encode(seed);
        CryptoEngine.Zeroize(seed);
        string uri = $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(accountLabel)}?secret={b32}&issuer={Uri.EscapeDataString(issuer)}&digits=6&period=30";
        return (b32, uri);
    }

    public static string ComputeTotpAt(string secretBase32, long unixSeconds)
    {
        byte[] key = Base32Decode(secretBase32);
        long counter = unixSeconds / 30;
        Span<byte> ctrBytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(ctrBytes, counter);
        byte[] mac = HMACSHA1.HashData(key, ctrBytes);
        CryptoEngine.Zeroize(key);
        int offset = mac[^1] & 0x0F;
        int binary = ((mac[offset] & 0x7F) << 24)
                   | ((mac[offset + 1] & 0xFF) << 16)
                   | ((mac[offset + 2] & 0xFF) << 8)
                   | (mac[offset + 3] & 0xFF);
        int otp = binary % 1_000_000;
        return otp.ToString("D6");
    }

    public static (bool Verified, long UsedCounter) VerifyTotpCode(
        string secretBase32,
        string code,
        long? lastUsedCounter = null,
        long? nowEpochSeconds = null)
    {
        if (string.IsNullOrWhiteSpace(code) || code.Length > 32 || string.IsNullOrWhiteSpace(secretBase32))
            return (false, lastUsedCounter ?? -1);
        string trimmed = code.Trim().Replace(" ", "").Replace("-", "");
        if (trimmed.Length != 6 || !trimmed.All(char.IsAsciiDigit))
            return (false, lastUsedCounter ?? -1);
        if (!Regex.IsMatch(secretBase32.Trim(), "^[A-Za-z2-7]{16,256}=*$"))
            return (false, lastUsedCounter ?? -1);

        long ts = nowEpochSeconds ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long baseCounter = ts / 30;
        byte[] cleanBytes = Encoding.ASCII.GetBytes(trimmed);

        foreach (int delta in new[] { 0, -1, 1 })
        {
            long cand = baseCounter + delta;
            if (lastUsedCounter.HasValue && cand <= lastUsedCounter.Value)
                continue;
            byte[] expBytes = Encoding.ASCII.GetBytes(ComputeTotpAt(secretBase32, cand * 30));
            if (CryptographicOperations.FixedTimeEquals(expBytes, cleanBytes))
                return (true, cand);
        }
        return (false, lastUsedCounter ?? -1);
    }

    // -------------------------------------------------------------------------
    // OAuth2 / OIDC PKCE (RFC 7636 S256) & SSRF-Hardened URL Validator
    // -------------------------------------------------------------------------

    public static (string CodeVerifier, string CodeChallenge, string State) CreatePkceChallenge()
    {
        string verifier = Base64Url(RandomNumberGenerator.GetBytes(36));
        string challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        string state = Base64Url(RandomNumberGenerator.GetBytes(24));
        return (verifier, challenge, state);
    }

    public static string BuildOidcAuthorizeUrl(string authorizationEndpoint, string clientId, string redirectUri, string codeChallenge, string state)
    {
        if (string.IsNullOrWhiteSpace(authorizationEndpoint) || authorizationEndpoint.Length < 8 || authorizationEndpoint.Length > 1024)
            throw new ArgumentException("Invalid OIDC authorization_endpoint length.");
        if (authorizationEndpoint.Any(c => c < 32) || clientId.Any(c => c < 32))
            throw new ArgumentException("Control characters forbidden in OIDC parameters.");
        if (!Uri.TryCreate(authorizationEndpoint, UriKind.Absolute, out var uri))
            throw new ArgumentException("Malformed OIDC authorization_endpoint URI.");
        if (uri.Scheme is not ("https" or "http") || string.IsNullOrEmpty(uri.Host))
            throw new ArgumentException("OIDC authorization_endpoint must use https:// (or localhost http://).");
        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new ArgumentException("Embedded credentials forbidden in OIDC authorization_endpoint.");

        string hostLow = uri.Host.ToLowerInvariant();
        if (uri.Scheme == "http" && hostLow is not ("127.0.0.1" or "localhost"))
            throw new ArgumentException("Plain HTTP OIDC endpoint is permitted only on 127.0.0.1/localhost.");
        if (hostLow.StartsWith("169.254.") || hostLow is "metadata.google.internal" or "100.100.100.200")
            throw new ArgumentException("Blocked cloud metadata SSRF endpoint in OIDC configuration.");

        string qs = $"response_type=code&client_id={Uri.EscapeDataString(clientId.Trim())}" +
                    $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
                    $"&scope={Uri.EscapeDataString("openid profile email")}" +
                    $"&state={Uri.EscapeDataString(state)}" +
                    $"&code_challenge={Uri.EscapeDataString(codeChallenge)}&code_challenge_method=S256";
        return $"{authorizationEndpoint}?{qs}";
    }

    public static byte[] DeriveSsoIdentityKeyShare(string issuer, string subject, byte[] vaultSsoSalt, byte[] idpBindingSecret)
    {
        string iss = (issuer ?? "").Trim();
        string sub = (subject ?? "").Trim();
        if (iss.Length is < 1 or > 512 || iss.Any(c => c < 32))
            throw new ArgumentException("Invalid OIDC issuer claim.");
        if (sub.Length is < 1 or > 256 || sub.Any(c => c < 32))
            throw new ArgumentException("Invalid OIDC subject claim.");
        if (vaultSsoSalt.Length != 32 || idpBindingSecret.Length != 32)
            throw new ArgumentException("SSO salt and IdP binding secret must be 32 bytes.");

        byte[] issB = Encoding.UTF8.GetBytes(iss);
        byte[] subB = Encoding.UTF8.GetBytes(sub);
        using var ms = new MemoryStream();
        Span<byte> u32 = stackalloc byte[4];
        foreach (byte[] part in new[] { idpBindingSecret, issB, subB })
        {
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)part.Length);
            ms.Write(u32);
            ms.Write(part);
        }
        return CryptoEngine.HkdfDerive(ms.ToArray(), vaultSsoSalt, "pqc7z-oidc-sso-share-v1"u8.ToArray(), 32, useSha512: true);
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string Base32Encode(byte[] data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = data[0], next = 1, bitsLeft = 8;
        while (bitsLeft > 0 || next < data.Length)
        {
            if (bitsLeft < 5)
            {
                if (next < data.Length)
                {
                    buffer <<= 8;
                    buffer |= data[next++] & 0xFF;
                    bitsLeft += 8;
                }
                else
                {
                    int pad = 5 - bitsLeft;
                    buffer <<= pad;
                    bitsLeft += pad;
                }
            }
            int index = 0x1F & (buffer >> (bitsLeft - 5));
            bitsLeft -= 5;
            sb.Append(Base32Alphabet[index]);
        }
        return sb.ToString();
    }

    private static byte[] Base32Decode(string input)
    {
        string clean = input.Trim().TrimEnd('=').ToUpperInvariant();
        var outBytes = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bitsLeft = 0;
        foreach (char c in clean)
        {
            int val = Base32Alphabet.IndexOf(c);
            if (val < 0) throw new ArgumentException("Invalid Base32 character.");
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                outBytes.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }
        return outBytes.ToArray();
    }
}
