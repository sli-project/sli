using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class FirewallAuditPlanTests : IDisposable
{
    private readonly string directory = Helpers.TempDirectory();
    private readonly FakeWindows api = new();
    private string Backup => Path.Combine(directory, "firewall-audit-consent.json");
    public void Dispose() => Directory.Delete(directory, true);

    private sealed class FakeWindows : IWindowsAuditApi
    {
        public Dictionary<string, int> Masks { get; } = [];
        public int Channel { get; set; }
        public string Owner { get; set; } = "ok";
        public bool IgnoreWrite { get; set; }
        public bool IsSystem { get; set; } = true;
        public int? CommandLine { get; set; }
        public int Writes { get; private set; }
        public bool? DomainPolicy { get; set; } = false;
        public bool? DomainAuditPolicy() => DomainPolicy;
        public string Ownership() => Owner;
        public string CommandLineOwnership() => Owner;
        public Dictionary<string, int> Query(IReadOnlyCollection<string> guids) =>
            guids.ToDictionary(guid => guid, guid => Masks.GetValueOrDefault(guid));
        public void Set(IReadOnlyDictionary<string, int> changes)
        {
            var item = Assert.Single(changes);
            Assert.Contains(item.Key, FirewallAuditPlan.Requirements.Values.Select(setting => setting.Guid));
            Writes++;
            if (!IgnoreWrite) Masks[item.Key] = item.Value;
        }
        public string DcSettingOwnership(string name) => name == DcFirewallAudit.Channel ? Owner : "unknown";
        public int? ReadDcSetting(string name) => name == DcFirewallAudit.Channel ? Channel : throw new NotSupportedException();
        public void SetDcSetting(string name, int? expected, int? value)
        {
            Assert.Equal(DcFirewallAudit.Channel, name);
            Assert.Equal(expected, Channel);
            Writes++;
            if (!IgnoreWrite) Channel = value!.Value;
        }
    }

    private static AgentPolicy Policy(string[]? choices = null, string state = "active", string registration = Helpers.AgentId)
    {
        var wire = PolicyCycleTests.Assignment(state);
        wire["agent_id"] = registration;
        wire["workstation_audit_report_v1"] = true;
        wire[FirewallAuditPlan.Capability] = true;
        if (choices is not null) wire[FirewallAuditPlan.Selection] = new JsonArray(choices.Select(name => (JsonNode?)JsonValue.Create(name)).ToArray());
        return AgentPolicy.Parse(wire, registration, EventCatalog.Load());
    }
    private JsonObject Report(AgentPolicy policy, IDurableFiles? files = null) =>
        new WindowsAuditManager(directory, files ?? new PhysicalDurableFiles(), api).Reconcile(policy, Helpers.Now)
            ["windows_audit"]![FirewallAuditPlan.Observation]!.AsObject();
    private static JsonObject Check(JsonObject report, string name) =>
        report["checks"]!.AsArray().Single(item => item!["name"]!.ToString() == name)!.AsObject();

    [Fact]
    public void Domain_policy_preserves_satisfied_unlisted_firewall_mask()
    {
        var rule = DcFirewallAudit.Rules;
        Report(Policy([rule.Name]));
        api.DomainPolicy = true;
        Assert.Equal("ok", Check(Report(Policy([])), rule.Name)["state"]!.ToString());
        Assert.Equal(1, api.Writes);
    }

    [Fact]
    public void Domain_policy_blocks_masks_but_allows_the_channel()
    {
        api.DomainPolicy = true;
        var rule = DcFirewallAudit.Rules;
        var report = Report(Policy([rule.Name, FirewallAuditPlan.ChannelSetting]));
        Assert.Equal("managed_by_gpo", Check(report, rule.Name)["state"]!.ToString());
        Assert.Equal(1, api.Channel);
        Assert.Equal(1, api.Writes);
    }

    [Fact]
    public void Explicit_choice_adds_only_missing_bits_and_revocation_restores_recorded_values_once()
    {
        var rules = DcFirewallAudit.Rules;
        var blocks = DcFirewallAudit.RejectedConnections;
        api.Masks[rules.Guid] = 3;
        api.Masks[blocks.Guid] = 1;
        var initial = Report(Policy());
        Assert.Equal("ok", Check(initial, rules.Name)["state"]!.ToString());
        Assert.Equal(0, api.Writes);
        Assert.False(File.Exists(Backup));
        var selected = Policy([rules.Name, blocks.Name, FirewallAuditPlan.ChannelSetting]);
        var first = Report(selected);
        Assert.False(Check(first, rules.Name)["owned"]!.GetValue<bool>());
        Assert.True(Check(first, blocks.Name)["owned"]!.GetValue<bool>());
        Assert.Equal("applied", Check(first, FirewallAuditPlan.ChannelSetting)["state"]!.ToString());
        Assert.Equal(1, api.Channel);
        Assert.Equal(3, api.Masks[blocks.Guid]);
        Assert.Equal(2, api.Writes);
        Assert.DoesNotContain(blocks.Guid, File.ReadAllText(Path.Combine(directory, "state.json")));
        Assert.True(File.Exists(Backup));
        Report(selected);
        Assert.Equal(2, api.Writes);
        var partial = Report(Policy([FirewallAuditPlan.ChannelSetting]));
        Assert.Equal("restored", Check(partial, blocks.Name)["state"]!.ToString());
        Assert.Equal(1, api.Masks[blocks.Guid]);
        Assert.Equal(1, api.Channel);
        Assert.Equal(3, api.Writes);
        var restored = Report(Policy([]));
        Assert.Equal("restored", Check(restored, FirewallAuditPlan.ChannelSetting)["state"]!.ToString());
        Assert.Equal(0, api.Channel);
        Assert.Equal(3, api.Masks[rules.Guid]);
        Assert.Equal(4, api.Writes);
        Report(Policy([]));
        Assert.Equal(4, api.Writes);
    }

    [Theory]
    [InlineData("managed_by_gpo")]
    [InlineData("access_denied")]
    [InlineData("unknown")]
    [InlineData("unavailable")]
    public void Missing_ownership_prevents_apply_and_restore(string owner)
    {
        var selected = Policy([DcFirewallAudit.Rules.Name, FirewallAuditPlan.ChannelSetting]);
        api.Owner = owner;
        Assert.Equal(owner, Check(Report(selected), DcFirewallAudit.Rules.Name)["state"]!.ToString());
        Assert.Equal(0, api.Writes);
        api.Owner = "ok";
        Report(selected);
        Assert.Equal(2, api.Writes);
        api.Owner = owner;
        Assert.Equal(owner, Check(Report(Policy([])), FirewallAuditPlan.ChannelSetting)["state"]!.ToString());
        Assert.Equal(2, api.Writes);
        Assert.Equal(1, api.Channel);
    }

    [Fact]
    public void Absent_consent_registration_change_or_pause_never_assumes_permission()
    {
        var name = DcFirewallAudit.Rules.Name;
        Report(Policy([name], "paused"));
        Assert.Equal(0, api.Writes);
        Report(Policy([name]));
        Assert.Equal("restore_required", Check(Report(Policy()), name)["state"]!.ToString());
        Assert.Equal("registration_changed", Check(Report(Policy([], registration: Guid.NewGuid().ToString("D"))), name)["state"]!.ToString());
        Assert.Equal(1, api.Writes);
        Report(Policy([], "paused"));
        Assert.Equal(2, api.Writes);
    }

    [Fact]
    public void External_changes_and_unconfirmed_writes_are_never_overwritten()
    {
        var setting = DcFirewallAudit.PolicyErrors;
        Report(Policy([setting.Name]));
        api.Masks[setting.Guid] = 3;
        Assert.Equal("conflict", Check(Report(Policy([])), setting.Name)["state"]!.ToString());
        Assert.Equal(3, api.Masks[setting.Guid]);
        Assert.Equal(1, api.Writes);
        api.IgnoreWrite = true;
        var selected = Policy([FirewallAuditPlan.ChannelSetting]);
        Assert.Equal("conflict", Check(Report(selected), FirewallAuditPlan.ChannelSetting)["state"]!.ToString());
        Report(selected);
        Assert.Equal(2, api.Writes);
    }

    [Fact]
    public void Failed_backup_corrupt_state_and_non_system_account_block_mutation()
    {
        var selected = Policy([DcFirewallAudit.Rules.Name]);
        api.IsSystem = false;
        Report(selected);
        api.IsSystem = true;
        var failed = new FaultyFiles(new PhysicalDurableFiles()) { FailWrite = path => path == Backup };
        Assert.Equal("unknown", Check(Report(selected, failed), DcFirewallAudit.Rules.Name)["state"]!.ToString());
        File.WriteAllText(Backup, "{}");
        Assert.Equal("unknown", Check(Report(selected), DcFirewallAudit.Rules.Name)["state"]!.ToString());
        Assert.Equal(0, api.Writes);
    }

    [Fact]
    public void Plan_requires_capability_known_groups_and_the_correct_module()
    {
        var wire = PolicyCycleTests.Assignment();
        wire[FirewallAuditPlan.Selection] = new JsonArray(DcFirewallAudit.Rules.Name);
        AgentPolicy Parse() => AgentPolicy.Parse(wire, Helpers.AgentId, EventCatalog.Load());
        Assert.Throws<AgentException>(Parse);
        wire[FirewallAuditPlan.Capability] = true;
        Assert.Throws<AgentException>(Parse);
        wire["workstation_audit_report_v1"] = true;
        Assert.Single(Parse().FirewallAuditSelection!);
        wire[FirewallAuditPlan.Selection] = new JsonArray(DcFirewallAudit.Rules.Name, DcFirewallAudit.Rules.Name);
        Assert.Throws<AgentException>(Parse);
        wire[FirewallAuditPlan.Selection] = new JsonArray("arbitrary_channel");
        Assert.Throws<AgentException>(Parse);
        wire[FirewallAuditPlan.Selection] = new JsonArray(DcFirewallAudit.Rules.Name);
        wire["assigned_modules"] = new JsonArray();
        Assert.Throws<AgentException>(Parse);
    }

    [Fact]
    public void Workstation_security_is_opt_in_and_operational_cursor_survives_deselection()
    {
        var empty = WorkstationPolicy.Parse(new JsonObject());
        var start = ChannelProgress.Start("test");
        Assert.DoesNotContain("5157", EventQueries.BuildWorkstation("Security", start, empty));
        Assert.DoesNotContain(DcFirewallAudit.Channel, empty.RotationChannels);
        var config = new JsonObject
        {
            ["allow_event_ids"] = new JsonArray(4624, 5157, 2004), [WorkstationFirewall.Extension] = true,
            ["rate_limits"] = new JsonObject { ["5157"] = 999 },
        };
        var active = WorkstationPolicy.Parse(config);
        Assert.Contains("EventID=5157", EventQueries.BuildWorkstation("Security", start, active));
        Assert.DoesNotContain("4954", EventQueries.BuildWorkstation("Security", start, active));
        Assert.Contains("EventID=2004", EventQueries.BuildWorkstation(DcFirewallAudit.Channel, start, active));
        Assert.Equal("60", active.Value["rate_limits"]!["5157"]!.ToString());
        var sample = Assert.IsType<Sample>(new WorkstationsModule(Helpers.HostId, active, new EmptyLog())
            .Collect(null, Helpers.Now, DcFirewallAudit.Channel).Sample);
        Assert.Equal(WorkstationFirewall.ModuleVersion, sample.ModuleVersion);
        config["allow_event_ids"] = new JsonArray(4624);
        var retained = WorkstationPolicy.Parse(config);
        Assert.DoesNotContain(DcFirewallAudit.Channel, retained.EnabledChannels);
        var resume = new CapturedPosition(sample.Generation, sample.CursorAfter);
        var next = Assert.IsType<Sample>(new WorkstationsModule(Helpers.HostId, retained, new EmptyLog())
            .Collect(resume, Helpers.Now).Sample);
        Assert.Equal(sample.CursorAfter, next.CursorBefore);
        Assert.Contains(DcFirewallAudit.Channel, next.CursorAfter.Token);
    }

    private sealed class EmptyLog : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new([]);
    }
}
