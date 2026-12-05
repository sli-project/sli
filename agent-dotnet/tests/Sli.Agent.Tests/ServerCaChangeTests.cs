using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using Sli.Agent.Core;
using Sli.Agent.Service;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class ServerCaChangeTests
{
    private static readonly string Current = new('a', 64);
    private static readonly DateTimeOffset Now = new(2026, 12, 5, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void OnlyAValidOfferOnTheCurrentPinCanStageAReplacement()
    {
        var previous = CreateCa();
        var candidate = CreateCa();
        var identity = Offer(candidate);
        Assert.Null(ServerCaChange.FromIdentity(identity, Current, previous, true, Now));
        Assert.Null(ServerCaChange.FromIdentity(Offer(candidate with { Fingerprint = new string('b', 64) }),
            Current, previous, false, Now));
        Assert.Null(ServerCaChange.FromIdentity(Offer(CreateCa(isCa: false)), Current, previous, false, Now));
        Assert.Null(ServerCaChange.FromIdentity(identity, Current, previous, false, Now.AddDays(2)));
        Assert.Equal(new ServerCaChange(candidate, Promote: false),
            ServerCaChange.FromIdentity(identity, Current, previous, false, Now));
    }

    [Fact]
    public void PromotionRequiresTheExpectedCertificateOnTheNextPin()
    {
        var next = CreateCa();
        var identity = new JsonObject { ["current_ca_sha256"] = next.Fingerprint };
        Assert.Null(ServerCaChange.FromIdentity(identity, Current, next, false, Now));
        Assert.Equal(new ServerCaChange(next, Promote: true), ServerCaChange.FromIdentity(identity, Current, next, true, Now));
        identity["current_ca_sha256"] = Current;
        Assert.Null(ServerCaChange.FromIdentity(identity, Current, next, true, Now));
    }

    [Fact]
    public void RegistryPromotionPreservesTheCurrentPairAndClearsStagedTrust()
    {
        if (OperatingSystem.IsWindows()) TestRegistryPromotion();
    }

    [Fact]
    public void RegistryBundlePinRequiresTheMatchingBundleAndAnEmptyFingerprint()
    {
        if (OperatingSystem.IsWindows()) TestRegistryBundlePin();
    }

    [SupportedOSPlatform("windows")]
    private static void TestRegistryBundlePin()
    {
        string path = @"Software\SLI-AgentTest-" + Guid.NewGuid().ToString("N");
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(path);
            const string bundle = @"C:\synthetic\server-ca.pem";
            var ca = CreateCa();
            key.SetValue("CaBundle", bundle);
            key.SetValue("CaFingerprint", "");

            Assert.False(MsiConfiguration.PinServerCaFromBundle(key, "other.pem", ca));
            Assert.Equal("", key.GetValue("CaFingerprint"));
            Assert.Null(key.GetValue("CaCertificate"));

            Assert.True(MsiConfiguration.PinServerCaFromBundle(key, bundle, ca));
            Assert.False(MsiConfiguration.PinServerCaFromBundle(key, bundle, CreateCa()));
            Assert.Equal(bundle, key.GetValue("CaBundle"));
            Assert.Equal(ca.Fingerprint, key.GetValue("CaFingerprint"));
            Assert.Equal(ca.Certificate, key.GetValue("CaCertificate"));
        }
        finally { Registry.CurrentUser.DeleteSubKey(path, throwOnMissingSubKey: false); }
    }

    [SupportedOSPlatform("windows")]
    private static void TestRegistryPromotion()
    {
        string path = @"Software\SLI-AgentTest-" + Guid.NewGuid().ToString("N");
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(path);
            key.SetValue("CaFingerprint", Current);
            key.SetValue("CaCertificate", "synthetic-current-certificate");
            var next = CreateCa();
            MsiConfiguration.WriteServerCa(key, Current, next, promote: false);
            Assert.Equal(Current, key.GetValue("CaFingerprint"));
            Assert.Equal(next, MsiConfiguration.ReadNextServerCa(key, Current, Now));
            Assert.Null(MsiConfiguration.ReadNextServerCa(key, new string('c', 64), Now));

            MsiConfiguration.WriteServerCa(key, Current, next, promote: true);
            Assert.Equal(next.Fingerprint, key.GetValue("CaFingerprint"));
            Assert.Equal(next.Certificate, key.GetValue("CaCertificate"));
            Assert.Null(key.GetValue("CaFingerprintNext"));
            Assert.Null(key.GetValue("CaCertificateNext"));
            Assert.Null(key.GetValue("CaFingerprintNextFor"));
        }
        finally { Registry.CurrentUser.DeleteSubKey(path, throwOnMissingSubKey: false); }
    }

    private static JsonObject Offer(ServerCaPin candidate) => new()
    {
        ["server_trust"] = new JsonObject
        {
            ["next_ca_sha256"] = candidate.Fingerprint,
            ["next_ca_certificate"] = candidate.Certificate,
        },
    };

    private static ServerCaPin CreateCa(bool isCa = true)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=Synthetic Server CA", key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        using var cert = request.CreateSelfSigned(Now.AddDays(-1), Now.AddDays(1));
        return new(Convert.ToHexStringLower(SHA256.HashData(cert.RawData)), Convert.ToBase64String(cert.RawData));
    }
}
