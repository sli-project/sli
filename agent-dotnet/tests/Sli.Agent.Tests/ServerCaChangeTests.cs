using System.Data;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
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
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = OpenHive(directory.FullName);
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
        finally { directory.Delete(recursive: true); }
    }

    [SupportedOSPlatform("windows")]
    private static void TestRegistryPromotion()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = OpenHive(directory.FullName);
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
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public void TokenlessUpdateLeavesOnlyNextPairIntact()
    {
        if (!OperatingSystem.IsWindows()) return;
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = OpenHive(directory.FullName);
            var next = CreateCa();
            MsiConfiguration.WriteServerCa(key, Current, next, promote: false);
            foreach (var (name, value) in InstallerTrustWrites(new() { ["SAVED_SERVER_URL"] = "https://example.test" }))
                key.SetValue(name, value);

            Assert.Null(key.GetValue("CaFingerprint"));
            Assert.Equal(next.Fingerprint, key.GetValue("CaFingerprintNext"));
            Assert.Equal(next.Certificate, key.GetValue("CaCertificateNext"));
            Assert.Equal(Current, key.GetValue("CaFingerprintNextFor"));
        }
        finally { directory.Delete(recursive: true); }
    }

    [Theory]
    [InlineData(true, null)]
    [InlineData(false, null)]
    [InlineData(false, "ENROLL_TOKEN")]
    [InlineData(false, "TOKEN_FILE")]
    public void InstallerPreservesAgentTrustUnlessEnrolling(bool promoteDuringInstall, string? credential)
    {
        if (!OperatingSystem.IsWindows()) return;
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = OpenHive(directory.FullName);
            var old = CreateCa();
            var next = CreateCa();
            key.SetValue("CaFingerprint", old.Fingerprint);
            key.SetValue("CaCertificate", old.Certificate);
            MsiConfiguration.WriteServerCa(key, old.Fingerprint, next, promote: false);

            // At costing, even stale CA properties must be harmless without enrollment.
            var input = credential is null ? old : CreateCa();
            var properties = new Dictionary<string, string>
            {
                ["SERVER_URL"] = "https://example.test",
                ["CA_FINGERPRINT"] = input.Fingerprint,
                ["SERVER_CA"] = input.Certificate,
                ["CA_FILE"] = "",
            };
            if (credential is not null) properties[credential] = "synthetic";
            var writes = InstallerTrustWrites(properties);
            if (promoteDuringInstall)
                MsiConfiguration.WriteServerCa(key, old.Fingerprint, next, promote: true);
            foreach (var (name, value) in writes) key.SetValue(name, value);

            var expected = promoteDuringInstall ? next : input;
            Assert.Equal(expected.Fingerprint, key.GetValue("CaFingerprint"));
            Assert.Equal(expected.Certificate, key.GetValue("CaCertificate"));
            Assert.Equal(credential is null && !promoteDuringInstall ? next : null,
                MsiConfiguration.ReadNextServerCa(key, expected.Fingerprint, Now));
            if (credential is null) Assert.Empty(writes);
        }
        finally { directory.Delete(recursive: true); }
    }

    // Evaluate the WiX components' boolean property conditions without installing a service.
    private static Dictionary<string, string> InstallerTrustWrites(Dictionary<string, string> properties)
    {
        var wix = XDocument.Load(Path.Combine(AppContext.BaseDirectory, "SliAgent.wxs"));
        XNamespace ns = wix.Root!.Name.Namespace;
        using var conditions = new DataTable();
        var writes = new Dictionary<string, string>();
        foreach (var row in wix.Descendants(ns + "RegistryValue"))
        {
            if ((string?)row.Attribute("Name") is not { } name || !name.StartsWith("Ca", StringComparison.Ordinal)) continue;
            var condition = (string?)row.Ancestors(ns + "Component").Single().Attribute("Condition");
            if (condition is not null)
            {
                var expression = Regex.Replace(condition, @"\b[A-Z_]+\b", m => m.Value switch
                {
                    "AND" or "OR" or "NOT" => m.Value,
                    _ => string.IsNullOrEmpty(properties.GetValueOrDefault(m.Value)) ? "False" : "True",
                });
                if (!(bool)conditions.Compute(expression, "")) continue;
            }
            writes.Add(name, properties.GetValueOrDefault(row.Attribute("Value")!.Value.Trim('[', ']'), ""));
        }
        return writes;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegLoadAppKeyW", ExactSpelling = true)]
    private static extern int RegLoadAppKey(string file, out Microsoft.Win32.SafeHandles.SafeRegistryHandle handle,
        int access, int options, int reserved);

    [SupportedOSPlatform("windows")]
    private static RegistryKey OpenHive(string directory)
    {
        const int readWrite = 0x20019 | 0x20006;
        int error = RegLoadAppKey(Path.Combine(directory, "test.hiv"), out var handle, readWrite, 0, 0);
        if (error != 0) throw new System.ComponentModel.Win32Exception(error);
        return RegistryKey.FromHandle(handle);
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
