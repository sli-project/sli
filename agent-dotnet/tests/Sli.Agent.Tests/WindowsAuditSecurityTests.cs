using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

[SupportedOSPlatform("windows")]
public sealed class WindowsAuditSecurityTests
{
    public sealed record Property(object? data)
    {
        public object? Value => data is Exception error ? throw error : data;
    }

    public sealed record Properties(Dictionary<string, object?> values)
    {
        public Property Item(string name) => values.TryGetValue(name, out var value)
            ? new(value) : throw new COMException("private-value", unchecked((int)0x80041002));
    }

    public sealed record Gpo(object? extensionIds, object fileSystemPath, bool enabled = true,
        bool accessDenied = false, bool filterAllowed = true)
    {
        public Properties Properties_ => new(new()
        {
            ["enabled"] = enabled, ["accessDenied"] = accessDenied, ["filterAllowed"] = filterAllowed,
            ["fileSystemPath"] = fileSystemPath, ["extensionIds"] = extensionIds
        });
    }
    public sealed record RegistryPolicy(object keyName)
    {
        public Properties Properties_ => new(new() { ["keyName"] = keyName });
    }
    public sealed record Row(Properties Properties_);
    public sealed record AuditRows(object Count);

    [Fact]
    public void Only_missing_optional_lookup_is_ignored()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = new WindowsAuditApi();
        var row = new Row(new Gpo("other", @"\\example.test\SYSVOL").Properties_);
        var values = row.Properties_.values;
        values.Remove("extensionIds");
        Assert.Equal("ok", api.RsopRowOwnership(row, false));
        Assert.Null(api.ReadbackError);
        values["extensionIds"] = new COMException("private-value", unchecked((int)0x80041002));
        Assert.Equal("unknown", api.RsopRowOwnership(row, false));
        Assert.Contains("RSOP_GPO.extensionIds: COMException (HRESULT 0x80041002)", api.ReadbackError);
        Assert.DoesNotContain("private-value", api.ReadbackError);
        values["enabled"] = 1;
        Assert.Equal("unknown", api.RsopRowOwnership(row, false));
        Assert.Contains("RSOP_GPO.enabled: InvalidCastException", api.ReadbackError);
        values.Remove("enabled");
        Assert.Equal("unknown", api.RsopRowOwnership(row, false));
        Assert.Contains("RSOP_GPO.enabled: COMException", api.ReadbackError);
        Assert.Equal("unknown", api.RsopRowOwnership(new RegistryPolicy(
            new COMException("private-value", unchecked((int)0x80070005))), true));
        Assert.Contains("RSOP_RegistryPolicySetting.keyName: COMException (HRESULT 0x80070005)", api.ReadbackError);
        Assert.DoesNotContain("private-value", api.ReadbackError);
    }

    [Fact]
    public void Audit_policy_count_must_be_a_nonnegative_integer()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = new WindowsAuditApi();
        Assert.Equal("managed_by_gpo", api.AuditPolicyOwnership(new AuditRows(1)));
        foreach (var count in new object[] { -1, "0", false })
        {
            Assert.Equal("unknown", api.AuditPolicyOwnership(new AuditRows(count)));
            Assert.Contains("RSOP_AuditPolicy.Count: InvalidCastException", api.ReadbackError);
        }
    }

    [Fact]
    public void Reads_scalar_and_array_rsop_properties_for_applicable_domain_policies()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string audit = "{F3CCC681-B74C-4060-9F26-CD84525DCA2A}";
        const string other = "{00000000-0000-0000-0000-000000000001}";
        const string domain = @"\\example.test\SYSVOL";
        var api = new WindowsAuditApi();
        var policy = new Gpo(audit, domain);
        foreach (var ids in new object[] { audit[1..^1], $"[{other}{audit}]", new[] { other, audit }, new object[] { other, audit } })
            Assert.Equal("managed_by_gpo", api.RsopRowOwnership(policy with { extensionIds = ids }, false));
        foreach (var ids in new object[] { other, new[] { other }, new object[] { other }, Array.Empty<string>() })
            Assert.Equal("ok", api.RsopRowOwnership(policy with { extensionIds = ids }, false));
        Assert.Equal("managed_by_gpo", api.RsopRowOwnership(policy with { fileSystemPath = new object[] { "local", domain } }, false));
        Assert.Equal("ok", api.RsopRowOwnership(policy with { fileSystemPath = "local" }, false));
        Assert.Equal("ok", api.RsopRowOwnership(policy with { enabled = false }, false));
        Assert.Equal("ok", api.RsopRowOwnership(policy with { accessDenied = true }, false));
        Assert.Equal("ok", api.RsopRowOwnership(policy with { filterAllowed = false }, false));
        var registry = new RegistryPolicy(new[] { "other", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" });
        Assert.Equal("managed_by_gpo", api.RsopRowOwnership(registry, true));
        Assert.Null(api.ReadbackError);
    }

    [Fact]
    public void Invalid_rsop_values_report_unknown_without_exposing_policy_data()
    {
        if (!OperatingSystem.IsWindows()) return;
        foreach (var ids in new object?[] { null, 42, new object[] { "private-value", 42 }, new object?[] { null } })
        {
            var api = new WindowsAuditApi();
            var owner = api.RsopRowOwnership(new Gpo(ids, @"\\example.test\SYSVOL"), false);
            Assert.Equal("unknown", owner);
            Assert.Contains("extensionIds", api.ReadbackError);
            Assert.DoesNotContain("private-value", api.ReadbackError);
        }
    }

    [Theory]
    [InlineData("S:(AU;CISA;WP;;;WD)", true)]
    [InlineData("S:(AU;CISAFA;WP;;;AU)", true)]
    [InlineData("S:(AU;SA;WP;;;WD)", false)]
    [InlineData("S:(AU;CIFA;WP;;;WD)", false)]
    [InlineData("S:(AU;CINPSA;WP;;;WD)", false)]
    [InlineData("S:(AU;CISA;RP;;;WD)", false)]
    [InlineData("S:(OU;CISA;WP;00000000-0000-0000-0000-000000000001;;WD)", false)]
    [InlineData("", false)]
    public void ReadsOnlySuccessfulWritePropertyAuditInheritedByAllDescendants(string sddl, bool expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, WindowsAuditApi.HasDomainRootAudit(sddl));
    }

    [Fact]
    public void AddsOneEntryPreservingExistingAuditAndDoesNotDuplicateIt()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string previous = "S:(AU;SAFA;RP;;;AU)";
        var api = new WindowsAuditApi();
        var applied = api.WithDomainRootAudit(previous);
        var acl = new RawSecurityDescriptor(applied).SystemAcl!;
        Assert.Equal(2, acl.Count);
        Assert.True(new RawSecurityDescriptor(previous).SystemAcl![0].Equals(acl[0]));
        Assert.True(WindowsAuditApi.HasDomainRootAudit(applied));
        Assert.Equal(applied, api.WithDomainRootAudit(applied));
        Assert.True(WindowsAuditApi.HasDomainRootAudit(api.WithDomainRootAudit("")));
    }
}
