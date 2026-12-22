using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DcBackupKeyAuditTests : IDisposable
{
    private const string Sid = "S-1-5-21-100000001-200000002-300000003-1001";
    private static readonly LocalController Local = new(Sid, "dc.example.test", "EXAMPLE");
    private static readonly Guid Key = Guid.NewGuid();
    private static readonly Guid Laps = Guid.NewGuid();
    private const string Replication = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
    private static readonly EventCatalog Catalog = EventCatalog.Load();
    private static readonly AdDcConfig Config = AdDcConfig.Parse(new JsonObject
        { ["source_name"] = "dc.example.test", ["connect_address"] = "localhost", ["batch_size"] = 128 }, Catalog);

    private static string Read(int id, string extra = "") => $"""
        <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{DcDpapiAudit.Provider}"/><EventID>4662</EventID>
        <EventRecordID>{id}</EventRecordID><Channel>Security</Channel><Computer>dc.example.test</Computer>
        <Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-10-07T11:00:00Z"/></System>
        <EventData><Data Name="SubjectUserSid">{Sid}</Data><Data Name="SubjectUserName">DC$</Data>
        <Data Name="SubjectDomainName">EXAMPLE</Data><Data Name="SubjectLogonId">0x3e7</Data>
        <Data Name="ObjectName">%{Key:B}</Data><Data Name="ObjectType">secret</Data>
        <Data Name="AccessMask">0x10</Data>{extra}</EventData></Event>
        """;

    private sealed class Batch(IEnumerable<string> rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new(rows.Skip((int)(progress.RecordId ?? 0)).Take(limit).Select(xml => new EventRow(xml, "bookmark")).ToArray());
    }

    private static AdDcModule Module(IEnumerable<string> rows, LocalController? dc) =>
        new(Helpers.HostId, Config, new Batch(rows), Catalog, new HashSet<Guid> { Key }, () => new HashSet<Guid> { Laps }, () => dc);

    [Fact]
    public void Uncertain_identity_remote_context_and_overlapping_rights_survive_intact()
    {
        var one = Read(1);
        string[] reads = [
            one.Replace("secret", Guid.NewGuid().ToString("B")),
            one.Replace("secret", "%{bf967a86-0de6-11d0-a285-00aa003049e2}"),
            one.Replace($"<Data Name=\"SubjectUserSid\">{Sid}</Data>", ""),
            one.Replace(Sid, Sid[..^1] + "2"), one.Replace(Sid, "S-1-5-18"), one.Replace(Sid, "invalid"),
            one.Replace("DC$", "OTHER$"), one.Replace("EXAMPLE", "OTHER"), one.Replace("dc.example", "other.example"),
            one.Replace("0x3e7", "0x457"), one.Replace("0x3e7", ""), one.Replace("0x10", "0x30"),
            Read(1, "<Data Name='IpAddress'>192.0.2.1</Data>"),
            Read(1, $"<Data Name='SubjectUserSid'>{Sid}</Data>"),
            Read(1, $"<Data Name='Properties'>{Replication}</Data>"),
            Read(1, $"<Data Name='Properties'>{Laps:B}</Data>") ];
        foreach (var xml in reads)
        {
            var sample = Module([xml], Local).Collect(null, Helpers.Now, "Security").Sample!;
            Assert.Equal(xml, Assert.Single(sample.Payload["records"]!.AsArray())!["payload"]!["xml"]!.ToString());
        }
        Assert.Single(Module([one], null).Collect(null, Helpers.Now, "Security").Sample!.Payload["records"]!.AsArray());
    }

    [Fact]
    public void Network_logon_vetoes_self_read_even_when_it_follows_the_read_in_the_batch()
    {
        var logon = Read(2, "<Data Name='TargetLogonId'>0x3e7</Data><Data Name='LogonType'>3</Data>")
            .Replace(">4662<", ">4624<");
        var sample = Module([Read(1), logon], Local).Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(2, sample.Payload["records"]!.AsArray().Count);
        Assert.Equal(0, sample.FilteredCount);
    }

    [Theory]
    [InlineData(184)]
    [InlineData(480)]
    public void Minute_replay_restarts_from_filtered_checkpoint_and_keeps_other_events(int count)
    {
        var rows = Enumerable.Range(1, count).Select(id => Read(id)).ToList();
        rows.InsertRange(128, [
            Read(129).Replace(Sid, Sid[..^1] + "2"),
            Read(130, $"<Data Name='Properties'>{Laps:B}</Data>").Replace("secret", "computer"),
            Read(131, $"<Data Name='Properties'>{Replication}</Data>"),
            Read(132).Replace(">4662<", ">5136<") ]);
        for (int i = 132; i < rows.Count; i++) rows[i] = Read(i + 1);
        CapturedPosition? saved = null;
        long filtered = 0;
        var sent = new List<int>();
        for (int offset = 0; offset < rows.Count; offset += 128)
        {
            var result = Module(rows, Local).Collect(saved, Helpers.Now, "Security");
            var sample = result.Sample!;
            var records = sample.Payload["records"]!.AsArray();
            if (offset == 0)
            {
                Assert.Empty(records);
                Assert.Equal("Security", result.CatchUpChannel);
                Assert.Equal("filtered", sample.ContinuityState);
                Assert.Equal(0, sample.LostCount);
                Assert.Null(sample.Payload["context"]!["ad_dc"]![DcBackupKeyAudit.Inventory]);
            }
            Assert.Equal(Math.Min(offset + 128, rows.Count), DcCursor.Parse(sample.CursorAfter).Progress["Security"].RecordId);
            saved = new(Helpers.HostId, sample.CursorAfter);
            filtered += (long)sample.FilteredCount;
            sent.AddRange(records.Select(row => int.Parse(row!["record_id"]!.ToString())));
        }
        Assert.Equal(count, filtered);
        Assert.Equal([129, 130, 131, 132], sent);
    }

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
