using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Sli.Agent.Core;
using Sli.Agent.Tests.Support;
using Xunit;
using static Sli.Agent.Tests.ReleaseFixture;

namespace Sli.Agent.Tests;

public sealed class AgentReleaseVerifierTests : IDisposable
{
    private readonly ReleaseFixture _fixture = new();
    public void Dispose() => _fixture.Dispose();

    [Fact]
    public void ExpiredPrimaryInRotatedRingStillVerifiesAndStreamMustMatchExactly()
    {
        var expired = _fixture.Ring(expired: true);
        var primary = expired.GetPublicKey();
        Assert.True(primary.GetValidSeconds() > 0 && primary.CreationTime.AddSeconds(primary.GetValidSeconds()) < DateTime.UtcNow);
        using var other = new ReleaseFixture();
        var verifier = new AgentReleaseVerifier(new PgpPublicKeyRingBundle([other.Ring(), expired]));
        var data = verifier.Verify(_fixture.Envelope(), _fixture.State());
        Assert.Equal(new VerifiedAgentRelease("1.2.3", 3, Hash("msi"u8), new string('c', 40), 1, _fixture.Id), data);
        using var stream = new MemoryStream("msi"u8.ToArray());
        AgentReleaseVerifier.VerifyInstaller(stream, data);
        Assert.True(stream.CanRead);
        foreach (string bytes in new[] { "ms", "msix", "mSi" })
            Invalid(() => AgentReleaseVerifier.VerifyInstaller(new MemoryStream(Encoding.ASCII.GetBytes(bytes)), data));
    }

    [Fact]
    public void UnknownOrRevokedArchiveKeyIsRefused()
    {
        using var other = new ReleaseFixture();
        var envelope = _fixture.Envelope();
        Invalid(() => other.Verifier.Verify(envelope, other.State()));
        var revoked = new AgentReleaseVerifier(new PgpPublicKeyRingBundle([_fixture.Ring(revoked: true)]));
        Invalid(() => revoked.Verify(envelope, _fixture.State()));
        Invalid(() => _fixture.Check(_fixture.Envelope(cert: _fixture.Sign(_fixture.Body(), HashAlgorithmTag.Sha1))));
    }

    [Fact]
    public void BuildSignatureBindsThePrefixKeyAndExactBytes()
    {
        var signature = _fixture.SignStatement(Statement);
        var changed = Convert.FromBase64String(signature);
        changed[5] ^= 1;
        Invalid(() => _fixture.Check(_fixture.Envelope(signature: Convert.ToBase64String(changed))));
        Invalid(() => _fixture.Check(_fixture.Envelope(statement: Statement.Replace("1.2.3", "1.2.4"), signature: signature)));
        Invalid(() => _fixture.Check(_fixture.Envelope(signature: _fixture.SignStatement(Statement, "SLI-AGENT-MSI-V1"))));
        Invalid(() => _fixture.Check(_fixture.Envelope(signature: _fixture.SignStatement(Statement, "SLI-AGENT-MSI-V2\0"))));
        Invalid(() => _fixture.Check(_fixture.Envelope(signer: NewKey())));
        Invalid(() => _fixture.Check(_fixture.Envelope(keyId: new string('a', 64))));
        Invalid(() => _fixture.Check(_fixture.Envelope(signature: " " + signature)));
        Invalid(() => _fixture.Check(_fixture.Envelope(signature: Convert.ToBase64String(new byte[63]))));
    }

    [Fact]
    public void OnlyOneClearSignedCanonicalCertificateIsAccepted()
    {
        string good = _fixture.BuiltIn;
        foreach (string bad in new[]
        {
            "text\n" + good, good + "text", good + good, good + "\n",
            good.Replace("serial\":1", "serial\":2"), good.Replace("Hash: SHA256", "Hash: SHA512"),
            _fixture.Sign(_fixture.Body(), twice: true),
        })
            Invalid(() => _fixture.Check(_fixture.Envelope(cert: bad)));

        var body = _fixture.Body(2);
        string a = new('a', 64), b = new('b', 64);
        foreach (string bad in new[]
        {
            body.Replace("build-v1", "build-v2"), body.Replace(_fixture.Id, a),
            body.Replace("{", "{ "), body.Replace("{", "{\"extra\":1,"),
            body.Replace("{", "{\"serial\":2,"), body.Replace("\"serial\":2", "\"serial\":\"2\""),
            _fixture.Body(0), _fixture.Body(2, [_fixture.Id]), _fixture.Body(2, [a, a]),
            _fixture.Body(2, [b, a]), _fixture.Body(2, ["short"]),
        })
            Invalid(() => _fixture.Check(_fixture.Envelope(cert: _fixture.Sign(bad))));
    }

    [Fact]
    public void SignedStatementMustHaveExactCanonicalFieldsAndTypes()
    {
        foreach (string bad in new[]
        {
            Statement + "\n", Statement + "{}", Statement.Replace("{", "{ "),
            Statement.Replace("{", "{\"format\":\"msi\","), Statement.Replace("{", "{\"extra\":true,"),
            Statement.Replace("\"format\":\"msi\",", ""), Statement.Replace("msi", "exe"),
            Statement.Replace("sli.agent", "agent"), Statement.Replace("1.2.3", "1.2.3.4"),
            Statement.Replace("1.2.3", "1.a.3"), Statement.Replace("size\":3", "size\":-1"),
            Statement.Replace("size\":3", "size\":\"3\""), Statement.Replace("size\":3", "size\":3.0"),
            Statement.Replace(new string('c', 40), new string('C', 40)), Statement.Replace(Hash("msi"u8), "bad"),
        })
            Invalid(() => _fixture.Check(_fixture.Envelope(statement: bad)));
    }

    [Fact]
    public void EnvelopeBoundAndStrictDecodingApplyBeforeVerification()
    {
        byte[] good = _fixture.Envelope();
        byte[] max = [.. good, .. Enumerable.Repeat((byte)' ', 8192 - good.Length)];
        _fixture.Check(max);
        Invalid(() => _fixture.Check([.. max, (byte)' ']));
        Invalid(() => _fixture.Check([.. good, .. "{}"u8]));
        Invalid(() => _fixture.Check([0xef, 0xbb, 0xbf, .. good]));
        Invalid(() => _fixture.Check([.. good.AsSpan(0, 3), 0xff, .. good.AsSpan(4)]));
        string json = Encoding.UTF8.GetString(good);
        foreach (string bad in new[]
        {
            "{\"key_id\":\"" + _fixture.Id + "\"," + json[1..], "{\"extra\":1," + json[1..],
            json.Replace("\"key_id\":\"" + _fixture.Id + "\",", ""),
            json.Replace("\"statement\":\"", "\"statement\":\"\\n"),
            json.Replace("\"signature\":\"", "\"signature\":\"!"),
        })
            Invalid(() => _fixture.Check(Encoding.UTF8.GetBytes(bad)));
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void GnuPgClearSignInteroperates(string newline)
    {
        // gpg 2.4.9 --digest-algo SHA256 --clearsign on the JSON line without a final newline.
        // Exported public key and signatures only. Both throw-away private keys were discarded.
        const string ring = "mDMEay7+ahYJKwYBBAHaRw8BAQdA/CAI9L6aZSfKlr817VXSR4fBprNg5HYvjTM5+RQftmu0HVRlbXBvcmFyeSA8dGVzdEBleGFtcGxlLnRlc3Q+iJAEExYKADgWIQR/UEk2ToWlDl3BlLPIvZ5ZOz0SjAUCay7+agIbAwULCQgHAgYVCgkICwIEFgIDAQIeAQIXgAAKCRDIvZ5ZOz0SjGjJAP9DOGbluzKz/jRP1dtv5tgudhJc37T2lrkL9csgrqoqEAD/asfrgGhmCB9BJ7h9wAKwAzevychnRAVVvWXGOYq/vAU=";
        const string id = "658c7043f133440ae368aa7a7a2bc1758983d300a217b54f2118eb5a83b29a16";
        const string signature = "sN9yiv91nhaO/VP5/LRF0YUDJZqkOpkNeboartRZfCYcm40tr+dkI0ecclG/vwQSCEoavHyLz1DrPquEi6jDDA==";
        string certificate = """
            -----BEGIN PGP SIGNED MESSAGE-----
            Hash: SHA256

            {"key_id":"658c7043f133440ae368aa7a7a2bc1758983d300a217b54f2118eb5a83b29a16","public_key":"d796xTWlQ9JpmkNFDize+qcEV/TXav5Xa8iiCDz+Ju8=","purpose":"sli-agent-msi-build-v1","revoked_key_ids":[],"serial":1}
            -----BEGIN PGP SIGNATURE-----

            iHUEARYIAB0WIQR/UEk2ToWlDl3BlLPIvZ5ZOz0SjAUCay7+ewAKCRDIvZ5ZOz0S
            jEBUAQC2NX6czeyVkPY4l1T/785NU2lHOh51SMTp1zqVob0GDAD+Kbft3Q2SRHDk
            SHVsLPGRuXLkwMgIufRcIUjjGULWDwQ=
            =/QeZ
            -----END PGP SIGNATURE-----
            """.ReplaceLineEndings(newline) + newline;
        var verifier = new AgentReleaseVerifier(new PgpPublicKeyRingBundle(Convert.FromBase64String(ring)));
        var data = verifier.Verify(_fixture.Envelope(certificate, id, signature: signature), _fixture.State(certificate));
        Assert.Equal(id, data.KeyId);
    }
}

internal sealed class ReleaseFixture : IDisposable
{
    private static readonly JsonSerializerOptions Json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    public static readonly string Statement = JsonSerializer.Serialize(new
    {
        format = "msi", product = "sli.agent", sha256 = Hash("msi"u8), size = 3, source_commit = new string('c', 40), version = "1.2.3"
    }, Json);
    public static string Hash(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    public static Ed25519PrivateKeyParameters NewKey() => new(new SecureRandom());
    public static string KeyId(Ed25519PrivateKeyParameters key) => Hash(key.GeneratePublicKey().GetEncoded());
    public static void Invalid(Action action) => Assert.Equal("agent_update_signature_invalid", Assert.Throws<AgentException>(action).Code);

    private readonly PgpKeyPair _archive;
    private readonly Ed25519PrivateKeyParameters _build = NewKey();
    public string Id => KeyId(_build);
    public string Root { get; } = Helpers.TempDirectory();
    public string BuiltIn { get; }
    public AgentReleaseVerifier Verifier { get; }

    public ReleaseFixture()
    {
        var archive = NewKey();
        _archive = new(PublicKeyAlgorithmTag.EdDsa_Legacy, archive.GeneratePublicKey(), archive, DateTime.UtcNow.AddYears(-2));
        BuiltIn = Sign(Body());
        Verifier = new(new PgpPublicKeyRingBundle([Ring()]));
    }

    public void Dispose() => Directory.Delete(Root, recursive: true);

    public AgentReleaseTrustState State(string? builtIn = null, IDurableFiles? files = null) =>
        new(Root, files ?? new PhysicalDurableFiles(), builtIn ?? BuiltIn);

    public VerifiedAgentRelease Check(byte[] envelope) => Verifier.Verify(envelope, State());

    public PgpPublicKeyRing Ring(bool expired = false, bool revoked = false)
    {
        var key = _archive.PublicKey;
        var generator = new PgpSignatureGenerator(key.Algorithm, HashAlgorithmTag.Sha256);
        if (expired)
        {
            generator.InitSign(PgpSignature.PositiveCertification, _archive.PrivateKey);
            var packets = new PgpSignatureSubpacketGenerator();
            packets.SetKeyExpirationTime(false, 60);
            generator.SetHashedSubpackets(packets.Generate());
            const string user = "test@example.test";
            key = PgpPublicKey.AddCertification(key, user, generator.GenerateCertification(user, key));
        }
        if (revoked)
        {
            generator.InitSign(PgpSignature.KeyRevocation, _archive.PrivateKey);
            key = PgpPublicKey.AddCertification(key, generator.GenerateCertification(key));
        }
        return new PgpPublicKeyRing(key.GetEncoded());
    }

    public string Body(long serial = 1, string[]? revoked = null, Ed25519PrivateKeyParameters? key = null) =>
        JsonSerializer.Serialize(new
        {
            key_id = KeyId(key ?? _build),
            public_key = Convert.ToBase64String((key ?? _build).GeneratePublicKey().GetEncoded()),
            purpose = "sli-agent-msi-build-v1", revoked_key_ids = revoked ?? [], serial,
        }, Json);

    public string Sign(string body, HashAlgorithmTag hash = HashAlgorithmTag.Sha256, bool twice = false)
    {
        var generator = new PgpSignatureGenerator(_archive.PublicKey.Algorithm, hash);
        generator.InitSign(PgpSignature.CanonicalTextDocument, _archive.PrivateKey);
        generator.Update(Encoding.UTF8.GetBytes(body));
        var packet = generator.Generate().GetEncoded();
        using var stream = new MemoryStream();
        using (var armor = new ArmoredOutputStream(stream))
        {
            armor.Write(packet);
            if (twice) armor.Write(packet);
        }
        return $"-----BEGIN PGP SIGNED MESSAGE-----\nHash: {hash.ToString().ToUpperInvariant()}\n\n{body}\n" +
            Encoding.ASCII.GetString(stream.ToArray());
    }

    public string SignStatement(string statement, string prefix = "SLI-AGENT-MSI-V1\0", Ed25519PrivateKeyParameters? signer = null)
    {
        var ed = new Ed25519Signer();
        ed.Init(true, signer ?? _build);
        ed.BlockUpdate(Encoding.UTF8.GetBytes(prefix + statement));
        return Convert.ToBase64String(ed.GenerateSignature());
    }

    public byte[] Envelope(string? cert = null, string? keyId = null, string? statement = null, string? signature = null,
        Ed25519PrivateKeyParameters? signer = null) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            certificate = cert ?? BuiltIn, key_id = keyId ?? Id,
            statement = Convert.ToBase64String(Encoding.UTF8.GetBytes(statement ?? Statement)),
            signature = signature ?? SignStatement(statement ?? Statement, signer: signer),
        }, Json);
}
