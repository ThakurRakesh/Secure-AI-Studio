using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;

namespace BlackchamberX.Infrastructure.Security;

/// <summary>
/// Decrypts configuration values written as <c>enc:&lt;base64(nonce|tag|ciphertext)&gt;</c>
/// (AES-256-GCM). The 32-byte key comes from the CLMS_CONFIG_KEY environment variable (base64)
/// and is never stored in the repository. Plain values still work for development.
/// Create values with: <c>clms protect "value"</c>.
/// </summary>
public static class ConfigProtector
{
    public const string Prefix = "enc:";
    /// <summary>Prefix of post-quantum hybrid values (ML-KEM-1024 + AES-256-GCM).</summary>
    public const string PqcPrefix = "pqc:";
    public const string KeyVariable = "CLMS_CONFIG_KEY";
    /// <summary>Environment variable holding the base64 64-byte ML-KEM-1024 seed for pqc: values.</summary>
    public const string PqcSeedVariable = "CLMS_PQC_SEED";
    private const int KemCiphertextLength = 1568;
    private static ReadOnlySpan<byte> Aad => "clms-config-v1"u8;

    /// <summary>Reads the config key from the environment.</summary>
    /// <remarks>How it works: Base64 CLMS_CONFIG_KEY, 32 bytes. Purpose: Key never stored in the repo.</remarks>
    public static byte[]? KeyFromEnvironment()
    {
        var b64 = Environment.GetEnvironmentVariable(KeyVariable);
        if (string.IsNullOrWhiteSpace(b64)) return null;
        var key = Convert.FromBase64String(b64.Trim());
        if (key.Length != 32) throw new InvalidOperationException($"{KeyVariable} must be a base64 32-byte key");
        return key;
    }

    /// <summary>Encrypts a config value to enc:...</summary>
    /// <remarks>How it works: AES-256-GCM with a random nonce. Purpose: Secrets in appsettings stay encrypted.</remarks>
    public static string Encrypt(string plaintext, byte[] key)
    {
        var data = Encoding.UTF8.GetBytes(plaintext);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[data.Length];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, data, cipher, tag, Aad);
        return Prefix + Convert.ToBase64String(nonce.Concat(tag).Concat(cipher).ToArray());
    }

    /// <summary>Decrypts an enc:... config value.</summary>
    /// <remarks>How it works: Splits nonce, tag and ciphertext and decrypts. Purpose: Startup secret loading.</remarks>
    public static string Decrypt(string value, byte[] key)
    {
        var raw = Convert.FromBase64String(value[Prefix.Length..]);
        if (raw.Length < 28) throw new CryptographicException("encrypted config value is too short");
        var plain = new byte[raw.Length - 28];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(raw.AsSpan(0, 12), raw.AsSpan(28), raw.AsSpan(12, 16), plain, Aad);
        return Encoding.UTF8.GetString(plain);
    }

    /// <summary>Creates a new ML-KEM-1024 seed for pqc: config values.</summary>
    /// <remarks>How it works: 64 random bytes, base64; checks the host can use it. Purpose: `clms key pqc-seed`.</remarks>
    public static string NewPqcSeed()
    {
        if (!MLKem.IsSupported) throw new PlatformNotSupportedException("ML-KEM is not available on this host (needs OpenSSL 3.5+)");
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(64));
    }

    /// <summary>Encrypts a config value to pqc:... (hybrid ML-KEM-1024 + AES-256-GCM).</summary>
    /// <remarks>How it works: Encapsulates to the key from the seed, combines the ML-KEM secret with the AES config key through HKDF-SHA-384, then AES-256-GCM. Purpose: Config secrets that need both keys and survive a future quantum computer.</remarks>
    public static string EncryptPqc(string plaintext, byte[] key, string seedBase64)
    {
        using var kem = MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem1024, Convert.FromBase64String(seedBase64.Trim()));
        kem.Encapsulate(out var kemCt, out var secret);
        var aesKey = PqcKeyStore.Combine(secret, key, kemCt, "config");
        var data = Encoding.UTF8.GetBytes(plaintext);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[data.Length];
        using (var aes = new AesGcm(aesKey, 16)) aes.Encrypt(nonce, data, cipher, tag, Aad);
        return PqcPrefix + Convert.ToBase64String([.. kemCt, .. nonce, .. tag, .. cipher]);
    }

    /// <summary>Decrypts a pqc:... config value.</summary>
    /// <remarks>How it works: Decapsulates with the seed, rebuilds the hybrid key and AES-256-GCM decrypts. Purpose: Startup secret loading.</remarks>
    public static string DecryptPqc(string value, byte[] key, string seedBase64)
    {
        var raw = Convert.FromBase64String(value[PqcPrefix.Length..]);
        if (raw.Length < KemCiphertextLength + 28) throw new CryptographicException("encrypted config value is too short");
        var kemCt = raw[..KemCiphertextLength];
        using var kem = MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem1024, Convert.FromBase64String(seedBase64.Trim()));
        var aesKey = PqcKeyStore.Combine(kem.Decapsulate(kemCt), key, kemCt, "config");
        var body = raw.AsSpan(KemCiphertextLength);
        var plain = new byte[body.Length - 28];
        using var aes = new AesGcm(aesKey, 16);
        aes.Decrypt(body[..12], body[28..], body.Slice(12, 16), plain, Aad);
        return Encoding.UTF8.GetString(plain);
    }

    /// <summary>Replaces every enc: and pqc: value in the configuration with its plaintext (in memory only).</summary>
    /// <remarks>How it works: Finds prefixed values and decrypts each with CLMS_CONFIG_KEY (and CLMS_PQC_SEED for pqc:); a wrong key stops start-up with a clear message. Purpose: Secrets are never plain on disk.</remarks>
    public static void DecryptInPlace(IConfiguration configuration, byte[]? key = null)
    {
        var encrypted = configuration.AsEnumerable()
            .Where(kv => kv.Value is not null && (kv.Value.StartsWith(Prefix, StringComparison.Ordinal) || kv.Value.StartsWith(PqcPrefix, StringComparison.Ordinal)))
            .ToList();
        if (encrypted.Count == 0) return;

        key ??= KeyFromEnvironment()
                ?? throw new InvalidOperationException(
                    $"configuration contains encrypted values but {KeyVariable} is not set");
        foreach (var (k, v) in encrypted)
        {
            if (v!.StartsWith(PqcPrefix, StringComparison.Ordinal))
            {
                var seed = Environment.GetEnvironmentVariable(PqcSeedVariable)
                           ?? throw new InvalidOperationException($"configuration value '{k}' is post-quantum encrypted but {PqcSeedVariable} is not set");
                if (!MLKem.IsSupported) throw new InvalidOperationException($"configuration value '{k}' needs ML-KEM, which this host lacks (needs OpenSSL 3.5+)");
                try { configuration[k] = DecryptPqc(v, key, seed); }
                catch (Exception e) when (e is CryptographicException or FormatException) { throw new InvalidOperationException($"could not decrypt configuration value '{k}' (wrong {KeyVariable} or {PqcSeedVariable}?)"); }
                continue;
            }
            try { configuration[k] = Decrypt(v, key); }
            catch (CryptographicException) { throw new InvalidOperationException($"could not decrypt configuration value '{k}' (wrong {KeyVariable}?)"); }
        }
    }
}
