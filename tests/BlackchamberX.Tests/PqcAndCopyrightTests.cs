using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using BlackchamberX.Domain.Common;
using BlackchamberX.Infrastructure.Security;
using Microsoft.Extensions.Configuration;

namespace BlackchamberX.Tests;

/// <summary>
/// Post-quantum layer (ML-KEM-1024, ML-DSA-87). Tests that need the algorithms run their checks only where the host
/// has them (OpenSSL 3.5+, the Docker image); elsewhere they check the fallback instead, so the suite passes on both.
/// </summary>
public class PqcTests
{
    private static bool Pqc => MLKem.IsSupported && MLDsa.IsSupported;

    /// <summary>Creates a key store in a fresh folder.</summary>
    /// <remarks>How it works: New random master key ring and a temp key-file path. Purpose: Isolated key stores per test.</remarks>
    private static (PqcKeyStore store, StudioKeyRing keys, string file) NewStore(StudioKeyRing? keys = null, string? file = null, PqcPolicy policy = PqcPolicy.Prefer)
    {
        keys ??= new StudioKeyRing(RandomNumberGenerator.GetBytes(32));
        file ??= Path.Combine(Directory.CreateTempSubdirectory("bcx-pqc-").FullName, "pqc.key");
        return (new PqcKeyStore(keys, file, new PqcOptions { Policy = policy }), keys, file);
    }

    /// <summary>Test: Secrets are sealed with ML-KEM when available and old AES values still open.</summary>
    /// <remarks>How it works: Protects a value, checks the pqc1: prefix (or classic format without ML-KEM), reads it back, and reads a value written by the old protector. Purpose: The switch to post-quantum keeps existing data readable.</remarks>
    [Fact]
    public void Secrets_are_sealed_post_quantum_and_old_values_still_open()
    {
        var (store, keys, _) = NewStore();
        var protector = new PqcSecretProtector(store, keys);
        var sealedValue = protector.Protect("Server=db;Password=hunter2");
        Assert.Equal(Pqc, sealedValue.StartsWith(PqcSecretProtector.Prefix, StringComparison.Ordinal));
        Assert.Equal("Server=db;Password=hunter2", protector.Unprotect(sealedValue));
        Assert.DoesNotContain("hunter2", sealedValue);

        var legacy = new AesGcmSecretProtector(keys).Protect("old secret");
        Assert.Equal("old secret", protector.Unprotect(legacy));
    }

    /// <summary>Test: A changed byte in a sealed secret is rejected.</summary>
    /// <remarks>How it works: Flips one ciphertext byte and expects a CryptographicException. Purpose: Tampering never yields wrong plaintext.</remarks>
    [Fact]
    public void Tampered_sealed_secret_is_rejected()
    {
        var (store, keys, _) = NewStore();
        var protector = new PqcSecretProtector(store, keys);
        var sealedValue = protector.Protect("top secret");
        var prefix = sealedValue.StartsWith(PqcSecretProtector.Prefix, StringComparison.Ordinal) ? PqcSecretProtector.Prefix : "";
        var raw = Convert.FromBase64String(sealedValue[prefix.Length..]);
        raw[^1] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect(prefix + Convert.ToBase64String(raw)));
    }

    /// <summary>Test: Keys survive a restart and need the right master key.</summary>
    /// <remarks>How it works: Seals with one store, opens with a second store on the same key file, then tries a different master key. Purpose: Sealed data stays readable after restart and the key file is useless without the master key.</remarks>
    [Fact]
    public void Keys_survive_restart_and_need_the_master_key()
    {
        var (first, keys, file) = NewStore();
        if (!Pqc) { Assert.False(File.Exists(file)); return; }
        var sealedValue = new PqcSecretProtector(first, keys).Protect("persisted");
        var raw = File.ReadAllBytes(file);
        Assert.Equal("BXPQ", Encoding.ASCII.GetString(raw, 0, 4));
        Assert.Equal(-1, raw.AsSpan().IndexOf("persisted"u8));

        var (second, _, _) = NewStore(keys, file);
        Assert.Equal("persisted", new PqcSecretProtector(second, keys).Unprotect(sealedValue));
        Assert.Equal(first.Status().KemKeyFingerprint, second.Status().KemKeyFingerprint);
        Assert.ThrowsAny<CryptographicException>(() => NewStore(new StudioKeyRing(RandomNumberGenerator.GetBytes(32)), file));
    }

    /// <summary>Test: ML-DSA signatures verify and detect changes.</summary>
    /// <remarks>How it works: Signs data, verifies it, then changes the data, the context and the signature. Purpose: Share records and other signed data can't be altered unnoticed.</remarks>
    [Fact]
    public void Signatures_verify_and_detect_changes()
    {
        var (store, _, _) = NewStore();
        var data = "share record"u8.ToArray();
        var sig = store.Sign(data, "ctx");
        if (!Pqc) { Assert.Null(sig); Assert.False(store.Verify(data, new byte[10], "ctx")); return; }
        Assert.Equal(4627, sig!.Length);
        Assert.True(store.Verify(data, sig, "ctx"));
        Assert.False(store.Verify("share recorD"u8.ToArray(), sig, "ctx"));
        Assert.False(store.Verify(data, sig, "other"));
        sig[100] ^= 1;
        Assert.False(store.Verify(data, sig, "ctx"));
    }

    /// <summary>Test: Policy Require refuses hosts without PQC; Off disables it.</summary>
    /// <remarks>How it works: Builds stores with each policy and checks the result against host support. Purpose: A container that must be quantum-safe never silently falls back.</remarks>
    [Fact]
    public void Require_policy_refuses_hosts_without_pqc_and_off_disables_it()
    {
        if (Pqc) Assert.True(NewStore(policy: PqcPolicy.Require).store.Status().KemActive);
        else Assert.Throws<InvalidOperationException>(() => NewStore(policy: PqcPolicy.Require));
        var off = NewStore(policy: PqcPolicy.Off).store;
        Assert.False(off.KemActive);
        Assert.False(off.DsaActive);
        Assert.Contains("switched off", off.Status().Note);
    }

    /// <summary>Test: pqc: config values decrypt at start-up with both keys.</summary>
    /// <remarks>How it works: Encrypts with ConfigProtector.EncryptPqc, decrypts in place through configuration, and checks a wrong seed fails. Purpose: Config secrets can be post-quantum.</remarks>
    [Fact]
    public void Pqc_config_values_need_both_keys()
    {
        if (!MLKem.IsSupported) { Assert.Throws<PlatformNotSupportedException>(ConfigProtector.NewPqcSeed); return; }
        var key = RandomNumberGenerator.GetBytes(32);
        var seed = ConfigProtector.NewPqcSeed();
        var value = ConfigProtector.EncryptPqc("rakesh-db-password", key, seed);
        Assert.StartsWith(ConfigProtector.PqcPrefix, value);
        Assert.Equal("rakesh-db-password", ConfigProtector.DecryptPqc(value, key, seed));
        Assert.ThrowsAny<CryptographicException>(() => ConfigProtector.DecryptPqc(value, key, ConfigProtector.NewPqcSeed()));
        Assert.ThrowsAny<CryptographicException>(() => ConfigProtector.DecryptPqc(value, RandomNumberGenerator.GetBytes(32), seed));

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Db:Password"] = value, ["Plain"] = "x" }).Build();
        var old = Environment.GetEnvironmentVariable(ConfigProtector.PqcSeedVariable);
        Environment.SetEnvironmentVariable(ConfigProtector.PqcSeedVariable, seed);
        try { ConfigProtector.DecryptInPlace(config, key); }
        finally { Environment.SetEnvironmentVariable(ConfigProtector.PqcSeedVariable, old); }
        Assert.Equal("rakesh-db-password", config["Db:Password"]);
        Assert.Equal("x", config["Plain"]);
    }

    /// <summary>Test: Releases are signed with ECDSA and ML-DSA, and either failing stops start-up.</summary>
    /// <remarks>How it works: Signs a fake publish folder with both keys, verifies, then breaks the ML-DSA signature and a binary. Purpose: Quantum-safe DLL locks.</remarks>
    [Fact]
    public void Release_manifest_is_dual_signed_and_checked()
    {
        if (!MLDsa.IsSupported) return;
        var dir = Directory.CreateTempSubdirectory("bcx-rel-").FullName;
        File.WriteAllBytes(Path.Combine(dir, "App.dll"), RandomNumberGenerator.GetBytes(4096));
        var (priv, pub) = IntegrityGuard.CreateKeyPair();
        var (seed, pqcPub) = IntegrityGuard.CreatePqcKeyPair();
        IntegrityGuard.Sign(dir, priv, seed);
        Assert.True(File.Exists(Path.Combine(dir, IntegrityGuard.PqcSignatureName)));
        Assert.True(IntegrityGuard.Verify(dir, pub, pqcPub).Ok);

        var sigPath = Path.Combine(dir, IntegrityGuard.PqcSignatureName);
        var sig = Convert.FromBase64String(File.ReadAllText(sigPath));
        sig[10] ^= 1;
        File.WriteAllText(sigPath, Convert.ToBase64String(sig));
        var bad = IntegrityGuard.Verify(dir, pub, pqcPub);
        Assert.False(bad.Ok);
        Assert.Contains("post-quantum manifest signature invalid", bad.Problems);

        File.Delete(sigPath);
        Assert.Contains("post-quantum manifest signature missing", IntegrityGuard.Verify(dir, pub, pqcPub).Problems);
        Assert.True(IntegrityGuard.Verify(dir, pub).Ok);   // without a PQC key configured only ECDSA is required
    }
}

/// <summary>Copyright page, PQC status and signed share records over the API.</summary>
[Collection("api")]
public class CopyrightAndPqcApiTests(StudioFactory factory)
{
    /// <summary>Creates a signed-in administrator.</summary>
    /// <remarks>How it works: Signs in with the bootstrap admin. Purpose: Admin-only features in tests.</remarks>
    private async Task<HttpClient> Admin()
    {
        var c = factory.CreateClient();
        var r = await c.PostAsJsonAsync("/studio/auth/login", new { email = StudioFactory.AdminEmail, password = StudioFactory.AdminPassword });
        c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (string)(await r.Content.ReadFromJsonAsync<JsonObject>())!["token"]!);
        return c;
    }

    /// <summary>Test: The copyright page is public and written for this product.</summary>
    /// <remarks>How it works: Reads /copyright anonymously and checks owner, version and feature-specific sections; checks the web console wires Accept and Exit. Purpose: The page shows before sign-in on every install.</remarks>
    [Fact]
    public async Task Copyright_page_is_public_and_matches_this_product()
    {
        var anon = factory.CreateClient();
        var c = JsonNode.Parse(await anon.GetStringAsync("/copyright"))!;
        Assert.Equal(CopyrightNotice.Version, (string?)c["version"]);
        Assert.Contains("Rakesh Kumar", (string?)c["owner"]);
        Assert.Contains("rakkarajput@gmail.com", (string?)c["owner"]);
        var headings = c["sections"]!.AsArray().Select(x => (string)x!["heading"]!).ToList();
        Assert.Contains("Security lab: authorised testing only", headings);
        Assert.Contains("Encryption and passwords", headings);
        Assert.DoesNotContain("ZARQEV", c.ToJsonString(), StringComparison.OrdinalIgnoreCase);

        var js = await anon.GetStringAsync("/app.js");
        Assert.Contains("async copyright(", js);
        Assert.Contains("\"Accept\"", js);
        Assert.Contains("\"Exit\"", js);
        Assert.Contains("lnk-copyright", await anon.GetStringAsync("/"));
    }

    /// <summary>Test: PQC status is reported and shares are ML-DSA signed when available.</summary>
    /// <remarks>How it works: Reads /studio/crypto/pqc, creates a protected share, checks its .sig file, then corrupts it and expects the link to stop working. Purpose: Forged or edited share records are refused.</remarks>
    [Fact]
    public async Task Pqc_status_is_reported_and_share_records_are_signed()
    {
        var c = await Admin();
        var q = JsonNode.Parse(await c.GetStringAsync("/studio/crypto/pqc"))!;
        Assert.Equal("ML-KEM-1024", (string?)q["kem"]);
        Assert.Equal("ML-DSA-87", (string?)q["signature"]);
        Assert.Equal(MLKem.IsSupported, (bool)q["kemActive"]!);
        Assert.Equal(MLDsa.IsSupported, (bool)q["dsaActive"]!);
        Assert.NotNull((await c.GetFromJsonAsync<JsonObject>("/studio/crypto/settings"))!["pqc"]);
        Assert.Equal(HttpStatusCode.Unauthorized, (await factory.CreateClient().GetAsync("/studio/crypto/pqc")).StatusCode);

        using var form = new MultipartFormDataContent();
        var file = new ByteArrayContent(Encoding.UTF8.GetBytes("quarterly figures"));
        file.Headers.ContentType = new MediaTypeHeaderValue("image/png");
        form.Add(file, "file", "figures.png");
        form.Add(new StringContent("Figures"), "title");
        var rec = JsonNode.Parse(await (await c.PostAsync("/studio/recordings", form)).Content.ReadAsStringAsync())!;
        var share = JsonNode.Parse(await (await c.PostAsJsonAsync($"/studio/media/{(string)rec["id"]!}/share-protected", new { password = "correct horse battery", hours = 1 })).Content.ReadAsStringAsync())!;
        var url = (string)share["url"]!;
        var anon = factory.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync(url + "/info")).StatusCode);

        var id = url.Split('/')[^1].Split('.')[0];
        var sigFile = Path.Combine(factory.DataDir, "shares", id + ".sig");
        Assert.Equal(MLDsa.IsSupported, File.Exists(sigFile));
        if (!MLDsa.IsSupported) return;
        var sig = File.ReadAllBytes(sigFile);
        sig[200] ^= 1;
        File.WriteAllBytes(sigFile, sig);
        Assert.Equal(HttpStatusCode.NotFound, (await anon.GetAsync(url + "/info")).StatusCode);
    }
}
