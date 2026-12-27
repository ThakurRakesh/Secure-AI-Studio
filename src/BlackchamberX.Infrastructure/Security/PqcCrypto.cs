using BlackchamberX.Application.Abstractions;
using System.Security.Cryptography;
using System.Text;

namespace BlackchamberX.Infrastructure.Security;

/// <summary>How strictly post-quantum cryptography is used.</summary>
public enum PqcPolicy
{
    /// <summary>Use ML-KEM / ML-DSA when the host supports them; otherwise fall back to AES-256-GCM and HMAC.</summary>
    Prefer,
    /// <summary>Refuse to start when the host cannot run ML-KEM and ML-DSA (needs OpenSSL 3.5+ on Linux, Windows 11 24H2+ CNG).</summary>
    Require,
    /// <summary>Do not use post-quantum algorithms.</summary>
    Off
}

/// <summary>Options bound from <c>Studio:Pqc</c>.</summary>
public sealed class PqcOptions
{
    /// <summary>Prefer (default), Require or Off.</summary>
    public PqcPolicy Policy { get; set; } = PqcPolicy.Prefer;
}

/// <summary>What the post-quantum layer is doing on this host.</summary>
public sealed record PqcStatus(
    bool KemSupported, bool DsaSupported, bool KemActive, bool DsaActive, string Policy,
    string Kem, string Signature, string? KemKeyFingerprint, string? DsaKeyFingerprint, string Note);

/// <summary>
/// The studio's own post-quantum key pair: ML-KEM-1024 (FIPS 203) for key encapsulation and ML-DSA-87 (FIPS 204)
/// for signatures, both from native .NET 10 (no third-party crypto). The private seeds are kept on disk sealed with
/// an AES-256-GCM key derived from the master key, so they are never stored in plain.
/// </summary>
public sealed class PqcKeyStore : IDisposable
{
    /// <summary>Key-encapsulation algorithm name.</summary>
    public const string KemName = "ML-KEM-1024";
    /// <summary>Signature algorithm name.</summary>
    public const string DsaName = "ML-DSA-87";
    private const int KemSeedLength = 64, DsaSeedLength = 32;
    private static ReadOnlySpan<byte> Magic => "BXPQ"u8;

    private readonly MLKem? _kem;
    private readonly MLDsa? _dsa;
    private readonly byte[]? _encapsulationKey;
    private readonly byte[]? _dsaPublicKey;
    private readonly PqcPolicy _policy;
    private readonly object _gate = new();

    /// <summary>Loads the studio's post-quantum keys, creating them on first run.</summary>
    /// <remarks>How it works: Reads the sealed seed file (AES-256-GCM, key derived from the master key) or generates new ML-KEM-1024 and ML-DSA-87 seeds and seals them; with policy Require it throws when the host lacks ML-KEM or ML-DSA. Purpose: One quantum-safe identity per studio, never stored in plain.</remarks>
    public PqcKeyStore(StudioKeyRing keys, string keyFile, PqcOptions? options = null)
    {
        _policy = options?.Policy ?? PqcPolicy.Prefer;
        if (_policy == PqcPolicy.Off) return;
        if (_policy == PqcPolicy.Require && !(MLKem.IsSupported && MLDsa.IsSupported))
            throw new InvalidOperationException(
                "Post-quantum cryptography is required (Studio:Pqc:Policy=Require) but this host has no ML-KEM/ML-DSA. " +
                "Use OpenSSL 3.5+ (for example the Alpine 3.22 .NET images) or Windows 11 24H2+.");
        if (!MLKem.IsSupported && !MLDsa.IsSupported) return;

        var sealKey = keys.DeriveKey("pqc-keystore");
        byte[] kemSeed, dsaSeed;
        if (File.Exists(keyFile))
        {
            var plain = Open(File.ReadAllBytes(keyFile), sealKey);
            if (plain.Length != KemSeedLength + DsaSeedLength) throw new CryptographicException("post-quantum key file is damaged");
            kemSeed = plain[..KemSeedLength];
            dsaSeed = plain[KemSeedLength..];
            CryptographicOperations.ZeroMemory(plain);
        }
        else
        {
            kemSeed = RandomNumberGenerator.GetBytes(KemSeedLength);
            dsaSeed = RandomNumberGenerator.GetBytes(DsaSeedLength);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(keyFile))!);
            File.WriteAllBytes(keyFile, Seal([.. kemSeed, .. dsaSeed], sealKey));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(keyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        if (MLKem.IsSupported)
        {
            _kem = MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem1024, kemSeed);
            _encapsulationKey = _kem.ExportEncapsulationKey();
        }
        if (MLDsa.IsSupported)
        {
            _dsa = MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa87, dsaSeed);
            _dsaPublicKey = _dsa.ExportMLDsaPublicKey();
        }
        CryptographicOperations.ZeroMemory(kemSeed);
        CryptographicOperations.ZeroMemory(dsaSeed);
    }

    /// <summary>True when ML-KEM-1024 is in use.</summary>
    public bool KemActive => _kem is not null;

    /// <summary>True when ML-DSA-87 is in use.</summary>
    public bool DsaActive => _dsa is not null;

    /// <summary>Creates a fresh shared secret for the studio's own key.</summary>
    /// <remarks>How it works: ML-KEM-1024 encapsulation to the studio's encapsulation key; returns the 1568-byte ciphertext and a 32-byte secret. Purpose: Quantum-safe key for each sealed value.</remarks>
    public byte[] Encapsulate(out byte[] sharedSecret)
    {
        if (_kem is null) throw new CryptographicException("ML-KEM is not available on this host");
        lock (_gate) { _kem.Encapsulate(out var ciphertext, out sharedSecret); return ciphertext; }
    }

    /// <summary>Recovers a shared secret from a ciphertext.</summary>
    /// <remarks>How it works: ML-KEM-1024 decapsulation with the studio's private key. Purpose: Opens values sealed by Encapsulate.</remarks>
    public byte[] Decapsulate(byte[] ciphertext)
    {
        if (_kem is null) throw new CryptographicException("this value needs ML-KEM, which is not available on this host");
        lock (_gate) return _kem.Decapsulate(ciphertext);
    }

    /// <summary>Signs data with ML-DSA-87, or returns null when ML-DSA is unavailable.</summary>
    /// <remarks>How it works: ML-DSA-87 with a context string that names what is signed. Purpose: Quantum-safe proof that the studio produced a record or file.</remarks>
    public byte[]? Sign(byte[] data, string context)
    {
        if (_dsa is null) return null;
        lock (_gate) return _dsa.SignData(data, Encoding.UTF8.GetBytes(context));
    }

    /// <summary>Checks an ML-DSA-87 signature made by this studio.</summary>
    /// <remarks>How it works: Verifies with the studio's public key and the same context string. Purpose: Detects edited or forged records.</remarks>
    public bool Verify(byte[] data, byte[] signature, string context)
    {
        if (_dsa is null) return false;
        lock (_gate) return _dsa.VerifyData(data, signature, Encoding.UTF8.GetBytes(context));
    }

    /// <summary>Reports what this host supports and which keys are active.</summary>
    /// <remarks>How it works: Reads the platform flags and fingerprints the public keys with SHA-256. Purpose: Encryption screen and /studio/crypto/pqc.</remarks>
    public PqcStatus Status() => new(
        MLKem.IsSupported, MLDsa.IsSupported, KemActive, DsaActive, _policy.ToString(), KemName, DsaName,
        _encapsulationKey is null ? null : Fingerprint(_encapsulationKey),
        _dsaPublicKey is null ? null : Fingerprint(_dsaPublicKey),
        KemActive && DsaActive
            ? "Secrets are sealed with ML-KEM-1024 + AES-256-GCM, and share records and releases are signed with ML-DSA-87."
            : _policy == PqcPolicy.Off
                ? "Post-quantum cryptography is switched off; AES-256-GCM and HMAC are used."
                : "This host's crypto library has no ML-KEM/ML-DSA (needs OpenSSL 3.5+). AES-256-GCM and HMAC are used until it does.");

    /// <summary>Short fingerprint of a public key.</summary>
    /// <remarks>How it works: First 16 bytes of SHA-256, as hex. Purpose: Lets people compare keys at a glance.</remarks>
    public static string Fingerprint(byte[] publicKey) => Convert.ToHexString(SHA256.HashData(publicKey).AsSpan(0, 16)).ToLowerInvariant();

    /// <summary>Combines a post-quantum and a classical secret into one AES-256 key.</summary>
    /// <remarks>How it works: HKDF-SHA-384 over the ML-KEM secret followed by the AES key, bound to the KEM ciphertext and a purpose label. Purpose: Hybrid security — breaking it needs both ML-KEM and the master key.</remarks>
    public static byte[] Combine(byte[] kemSecret, byte[] classicalKey, byte[] kemCiphertext, string purpose)
        => HKDF.DeriveKey(HashAlgorithmName.SHA384, [.. kemSecret, .. classicalKey], 32,
            salt: SHA384.HashData(kemCiphertext), info: Encoding.UTF8.GetBytes("bcx-pqc-hybrid:" + purpose));

    /// <summary>Seals the seed file.</summary>
    /// <remarks>How it works: "BXPQ" + nonce + tag + AES-256-GCM ciphertext. Purpose: Private seeds never stored in plain.</remarks>
    private static byte[] Seal(byte[] plain, byte[] key)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, plain, cipher, tag, Magic);
        CryptographicOperations.ZeroMemory(plain);
        return [.. Magic, .. nonce, .. tag, .. cipher];
    }

    /// <summary>Opens the seed file.</summary>
    /// <remarks>How it works: Checks the magic, then AES-256-GCM decrypts and authenticates. Purpose: Detects a damaged or swapped key file.</remarks>
    private static byte[] Open(byte[] data, byte[] key)
    {
        if (data.Length < 32 || !data.AsSpan(0, 4).SequenceEqual(Magic)) throw new CryptographicException("post-quantum key file is damaged");
        var plain = new byte[data.Length - 32];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(data.AsSpan(4, 12), data.AsSpan(32), data.AsSpan(16, 16), plain, Magic);
        return plain;
    }

    /// <summary>Releases the native key handles.</summary>
    /// <remarks>How it works: Disposes the ML-KEM and ML-DSA objects. Purpose: Clean shutdown.</remarks>
    public void Dispose()
    {
        _kem?.Dispose();
        _dsa?.Dispose();
    }
}

/// <summary>
/// Seals small secrets (connection strings, share records, settings) with a hybrid of ML-KEM-1024 and AES-256-GCM.
/// Output: <c>pqc1:</c> + base64(kemCiphertext | nonce | tag | ciphertext). Without ML-KEM it writes the classic
/// AES-256-GCM format, and it always reads both, so existing data keeps working.
/// </summary>
public sealed class PqcSecretProtector : ISecretProtector
{
    /// <summary>Prefix of post-quantum sealed values.</summary>
    public const string Prefix = "pqc1:";
    private const int KemCiphertextLength = 1568;
    private static ReadOnlySpan<byte> Aad => "clms-secret-pqc1"u8;
    private readonly PqcKeyStore _pqc;
    private readonly AesGcmSecretProtector _classic;
    private readonly byte[] _classicalKey;

    /// <summary>Creates the hybrid protector.</summary>
    /// <remarks>How it works: Keeps the post-quantum key store and a classic AES-256-GCM protector for old values and fallback. Purpose: Registered as the studio's ISecretProtector.</remarks>
    public PqcSecretProtector(PqcKeyStore pqc, StudioKeyRing keys)
    {
        _pqc = pqc;
        _classic = new AesGcmSecretProtector(keys);
        _classicalKey = keys.DeriveKey("secret-protector-pqc");
    }

    /// <summary>Seals a small secret.</summary>
    /// <remarks>How it works: Encapsulates a fresh ML-KEM-1024 secret, combines it with the master-derived key through HKDF, and encrypts with AES-256-GCM; falls back to the classic format without ML-KEM. Purpose: Secrets stay safe even against a future quantum computer.</remarks>
    public string Protect(string plaintext)
    {
        if (!_pqc.KemActive) return _classic.Protect(plaintext);
        var kemCt = _pqc.Encapsulate(out var secret);
        var key = PqcKeyStore.Combine(secret, _classicalKey, kemCt, "secret");
        CryptographicOperations.ZeroMemory(secret);
        var data = Encoding.UTF8.GetBytes(plaintext);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[data.Length];
        using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, data, cipher, tag, Aad);
        CryptographicOperations.ZeroMemory(key);
        return Prefix + Convert.ToBase64String([.. kemCt, .. nonce, .. tag, .. cipher]);
    }

    /// <summary>Opens a sealed secret in either format.</summary>
    /// <remarks>How it works: pqc1: values are decapsulated and decrypted; anything else goes to the classic AES-256-GCM reader. Purpose: Old data keeps working after the switch to post-quantum.</remarks>
    public string Unprotect(string protectedValue)
    {
        if (!protectedValue.StartsWith(Prefix, StringComparison.Ordinal)) return _classic.Unprotect(protectedValue);
        var raw = Convert.FromBase64String(protectedValue[Prefix.Length..]);
        if (raw.Length < KemCiphertextLength + 28) throw new CryptographicException("protected value too short");
        var kemCt = raw[..KemCiphertextLength];
        var secret = _pqc.Decapsulate(kemCt);
        var key = PqcKeyStore.Combine(secret, _classicalKey, kemCt, "secret");
        CryptographicOperations.ZeroMemory(secret);
        var body = raw.AsSpan(KemCiphertextLength);
        var plain = new byte[body.Length - 28];
        using (var aes = new AesGcm(key, 16)) aes.Decrypt(body[..12], body[28..], body.Slice(12, 16), plain, Aad);
        CryptographicOperations.ZeroMemory(key);
        return Encoding.UTF8.GetString(plain);
    }
}
