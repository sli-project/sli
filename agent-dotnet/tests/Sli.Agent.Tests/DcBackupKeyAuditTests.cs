using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DcBackupKeyAuditTests : IDisposable
{
    private const string Group = DcAuditPlan.DpapiBackupKey;
    private const string Other = "S:(AU;FA;RP;;;AU)";
    private readonly string _directory = Helpers.TempDirectory();
    private readonly DcWindowsAuditTests.AuditApi _api = new();
    public void Dispose() => Directory.Delete(_directory, true);

    private string AddKey(string suffix, string sddl = Other)
    {
        string name = $"{Group}/{Guid.NewGuid():D}";
        _api.Secrets[name] = sddl;
        _api.Names[name] = $"CN=BCKUPKEY_{suffix} Secret,CN=System,DC=example,DC=test";
        return name;
    }

    private JsonObject Reconcile(bool consent)
    {
        var control = CollectionControl.Parse(new JsonObject {
            ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray(Group),
            [DcAuditPlan.BackupKeyConsent] = consent
        });
        var policy = new AgentPolicy(3, control, [], new JsonObject(), null, null);
        // Reopen the on-disk journal on each pass, including revoke.
        return new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api).Reconcile(policy, Helpers.Now);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Consent_covers_existing_keys_and_revoke_preserves_external_entries(bool externalContainer)
    {
        if (!OperatingSystem.IsWindows()) return;
        var container = externalContainer ? WindowsAuditApi.WithDirectoryMask(Group, Other, 1, _api.SecretClass) : Other;
        _api.Secrets[Group] = container;
        string[] keys = [AddKey("P"), AddKey("PREFERRED"), AddKey(Guid.NewGuid().ToString("B")),
            AddKey(Guid.NewGuid().ToString("B"), Other + "(AU;IDSA;RPCR;;;WD)")];
        var external = AddKey("EXTERNAL", Other + "(AU;SA;RPCR;;;WD)");
        var original = new Dictionary<string, string>(_api.Secrets);
        Reconcile(false);
        Assert.Empty(_api.Writes);

        var row = DcBackupKeyAudit.Setting(Reconcile(true))!;
        Assert.Equal("ok", row["state"]!.ToString());
        Assert.Equal(1, _api.ReadDcSetting(Group));
        foreach (var key in keys)
        {
            var acl = new RawSecurityDescriptor(_api.Secrets[key]).SystemAcl!;
            var ace = Assert.Single(acl.OfType<CommonAce>(), entry => OperatingSystem.IsWindows()
                && entry.AceFlags == AceFlags.SuccessfulAccess);
            Assert.Equal(AceQualifier.SystemAudit, ace.AceQualifier);
            Assert.Equal(0x110, ace.AccessMask);
            Assert.True(ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.WorldSid));
            Assert.False(ace.IsInherited);
        }
        Assert.DoesNotContain(external, _api.Writes);
        _api.Writes.Clear();
        Reconcile(true);
        Assert.Empty(_api.Writes);

        const string added = "(AU;SA;WP;;;WD)";
        _api.Secrets[keys[0]] += added;
        original[keys[0]] += added;
        Reconcile(false);
        Assert.DoesNotContain(external, _api.Writes);
        foreach (var (name, sddl) in original) Assert.Equal(sddl, _api.Secrets[name]);
    }

    [Theory]
    [InlineData("SACL read")]
    [InlineData("SACL write")]
    public void Key_failure_blocks_consent_and_reports_the_safe_step_and_hresult(string step)
    {
        // A preconfigured container must not hide a failure on an existing key.
        _api.Settings[Group] = 1;
        var key = AddKey("P");
        var failure = new BackupKeyAuditException(step, unchecked((int)0x80072020), "COMException");
        if (step == "SACL read") _api.ReadFailures[key] = failure;
        else _api.WriteFailure = failure;
        var report = Reconcile(true);
        Assert.Equal("blocked", report["windows_audit"]!["management_state"]!.ToString());
        Assert.Null(DcBackupKeyAudit.Setting(report)!["enabled"]);
        Assert.Equal($"Windows audit read-back failed. DPAPI backup key {step} (COMException, HRESULT 0x80072020).", _api.BackupError);
        _api.ReadFailures.Clear();
        _api.WriteFailure = null;
        Reconcile(true);
        Assert.Null(_api.BackupError);
        Assert.Equal(1, _api.ReadDcSetting(key));
    }
}
