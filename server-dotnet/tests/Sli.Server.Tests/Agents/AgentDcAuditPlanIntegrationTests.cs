using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Diagnostics;
using Sli.Server.Agents.Registry;
using Sli.Server.Tests.Domains;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentDcAuditPlanIntegrationTests
{
    public static TheoryData<string, bool, string, bool> DcPolicyCases()
    {
        var cases = new TheoryData<string, bool, string, bool>();
        foreach (var owner in new[] { "none", "sufficient", "insufficient" })
        foreach (bool files in new[] { false, true })
        foreach (var local in new[] { "enabled", "disabled", "ignored", "ignored_mask" })
        foreach (bool v2 in new[] { false, true })
            cases.Add(owner, files, local, v2);
        cases.Add("lab", true, "disabled", true);
        return cases;
    }

    [Theory]
    [MemberData(nameof(DcPolicyCases))]
    public void Dc_policy_masks_round_trip(string owner, bool files, string local, bool v2)
    {
        var now = DateTimeOffset.UtcNow;
        var id = Guid.NewGuid().ToString();
        var policy = new JsonObject { ["manage_windows_audit"] = true, ["audit_powershell_modules"] = true,
            ["dc_audit_groups"] = new JsonArray("policy_changes", "processes", DcAuditPlan.Shares, "powershell") };
        bool lab = owner == "lab";
        if (lab)
        {
            policy.Remove("audit_powershell_modules");
            policy["dc_audit_groups"] = JsonSerializer.SerializeToNode(
                DcAuditPlan.CoreGroups.Concat([HostIntegrityAudit.Devices, DcDpapiAudit.Group]));
        }
        var control = CollectionControl.Parse(policy);
        policy[AgentDcAuditConsent.RegistrationKey] = id;
        var agent = JsonSerializer.SerializeToNode(new {
            id, machine_role = "domain_controller", policy_revision = 3L, collection_policy = policy,
            rights_probe = new JsonObject { ["dc_audit_client_v1"] = true, [WorkstationAuditPlan.AdminCapability] = true,
                [HostIntegrityAudit.CapabilityKey] = lab, [DcDpapiAudit.CapabilityKey] = lab },
            assigned_modules = new[] { new { module_id = AdDcModule.ModuleId, enabled = true, config = new { } } }
        })!.AsObject();
        string GuidFor(string suffix) => $"0cce{suffix}-69ae-11d9-bed3-505054503030";
        var assignment = new AgentPolicy(3, control, [], new JsonObject(), null, null) {
            WindowsAuditV2 = v2, WindowsAuditGroupOff = v2,
            FileAuditMasks = files ? new[] { "9215", "921d", "9224", "922f", "9244" }
                .ToDictionary(GuidFor, suffix => suffix == "922f" ? 1 : 3) : new Dictionary<string, int>()
        };
        var api = new ObservedWindows { IgnoreWrite = local == "ignored" };
        // Matching audit.csv GUIDs from the two LAB policies, including both shared rows.
        if (owner != "none")
        {
            foreach (var suffix in new[] { "921d", "9224", "9244", "922f", "9215", "9211", "9230", "9231" })
                api.Policies[GuidFor(suffix)] = suffix is "922f" or "9215"
                    ? "LAB-Audit; SLI LAB-DC01 Audit" : "SLI LAB-DC01 Audit";
            if (lab)
                foreach (var suffix in new[] { "9216", "921b", "9242", "9240", "923f", "9235", "9237", "9236",
                    "923a", "923c", "923b", "9227", "9213", "9214", "9217", "9218", "9219" })
                    api.Policies[GuidFor(suffix)] = "LAB-Audit";
            api.Set(api.Policies.Keys.ToDictionary(guid => guid, _ => 3));
            if (owner == "insufficient") api.Set(new Dictionary<string, int> { [GuidFor("922f")] = 2 });
        }
        if (local == "ignored_mask" && owner == "none")
            api.IgnoreGuid = DcAuditPlan.Requirements(control.DcAuditGroups!).First(r => !api.Policies.ContainsKey(r.Guid)).Guid;
        if (local == "enabled")
        {
            api.Set(DcAuditPlan.Requirements(control.DcAuditGroups!).Where(r => !api.Policies.ContainsKey(r.Guid))
                .ToDictionary(r => r.Guid, r => 3));
            api.SetExisting(DcAuditPlan.ModuleLogging, 7);
        }
        api.MaskWrites.Clear();
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var manager = new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api);
            var report = JsonNode.Parse(manager.Reconcile(assignment, now).ToJsonString())!.AsObject();
            var audit = report["windows_audit"]!;
            if (v2 && api.IgnoreGuid is not null)
            {
                var legacy = manager.Reconcile(assignment with { WindowsAuditGroupOff = false }, now);
                var oldAudit = legacy["windows_audit"]!;
                Assert.False(oldAudit.AsObject().ContainsKey(WindowsAuditManager.GroupOffCapability));
                string[] keys = ["subcategory", "guid", "success", "failure", "actual_success", "actual_failure",
                    "state", "detections", "domain_changes", "enabled_at", "policy_name"];
                foreach (var row in oldAudit["families"]!["domain_controller"]!["required"]!.AsArray())
                    Assert.True(AgentDiagnosticRules.Keys(row!.AsObject(), keys));
                Assert.Equal("blocked", AgentWindowsAuditReport.Prepare(agent, legacy, now).State["management_state"]!.ToString());
            }
            var saved = AgentWindowsAuditReport.Prepare(agent, report, now).State;
            bool blocked = local is "ignored" or "ignored_mask" || owner == "insufficient" || owner != "none" && (!v2 || local != "enabled");
            Assert.Equal(blocked ? "blocked" : "applied", saved["management_state"]!.ToString());
            Assert.Equal(v2, audit["windows_audit_v2"] is not null);
            var family = saved["families"]!["domain_controller"]!;
            Assert.True(JsonNode.DeepEquals(audit["families"]!["domain_controller"], family));
            Assert.Equal(owner == "none" ? local == "ignored_mask" ? "missing" : "ok" : "managed_by_gpo", family["state"]!.ToString());
            foreach (var row in family["required"]!.AsArray())
            {
                var name = api.Policies.GetValueOrDefault(row!["guid"]!.ToString());
                Assert.Equal(name, row["policy_name"]?.ToString());
                bool ignored = row["guid"]!.ToString() == api.IgnoreGuid;
                Assert.Equal(ignored ? "missing" : name is null && (owner == "none" || local == "enabled") ? "ok" : "managed_by_gpo", row["state"]!.ToString());
                Assert.Equal(ignored && v2 ? "write" : null, row["write_failure"]?["reason"]?.ToString());
                if (ignored && v2) Assert.True(JsonNode.DeepEquals(audit["checked_at"], row["write_failure"]!["observed_at"]));
            }
            if (owner != "none") Assert.Empty(api.MaskWrites);
            if (lab)
            {
                string[] expected = ["detailed_directory_service_replication", "security_state_change", "system_integrity",
                    "process_creation", "process_termination", "pnp_activity", "dpapi_activity", "other_policy_change"];
                var requirements = DcAuditPlan.Requirements(control.DcAuditGroups!);
                var unlisted = expected.Select(name => requirements.Single(r => r.Name == name)).ToArray();
                Assert.Equal(expected.Order(), family["required"]!.AsArray().Where(row => row!["policy_name"] is null)
                    .Select(row => row!["subcategory"]!.ToString()).Order());
                foreach (var item in unlisted)
                {
                    Assert.Equal(0, api.Query([item.Guid])[item.Guid]);
                    Assert.Contains(family["required"]!.AsArray(), row => row!["guid"]!.ToString() == item.Guid);
                }
                return;
            }
            Assert.Equal(local != "enabled", api.Writes.Contains(DcAuditPlan.ModuleLogging));
            var module = saved["dc_settings"]!.AsArray().Single(r => r!["name"]!.ToString() == DcAuditPlan.ModuleLogging)!;
            Assert.Equal(local == "ignored" ? "conflict" : "ok", module["state"]!.ToString());
            Assert.Equal(v2 && local == "ignored" ? "write" : null, module["failure"]?["reason"]?.ToString());
            if (owner == "insufficient" && local != "ignored")
            {
                audit["management_state"] = "applied";
                Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, report, now));
            }
        }
        finally { directory.Delete(true); }
    }

    [Theory]
    [InlineData("domain_controller")]
    [InlineData(null)]
    public void Dc_patch_requires_a_signed_local_build_and_revision(string? role)
    {
        var now = DateTimeOffset.Parse("2026-12-15T00:00:00Z");
        var id = Guid.NewGuid().ToString();
        var agent = JsonSerializer.SerializeToNode(new {
            id, machine_role = role, policy_revision = 3L, collection_policy = new { },
            rights_probe = new { dc_audit_client_v1 = true },
            assigned_modules = new[] { new { module_id = AdDcModule.ModuleId, enabled = true,
                config = new { source_name = "dc02.example.test", connect_address = "localhost",
                    channels = DcCursor.Channels.ToDictionary(name => name, _ => true), allow_event_ids = new[] { 4624 } } } }
        })!.AsObject();
        var assignment = AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: true);
        var policy = AgentPolicy.Parse(assignment, id, EventCatalog.Load());
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var signer = new EcdsaPacketSigner(key);
            var api = new ObservedWindows { Patch = (20348, 587) };
            var report = new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api).Reconcile(policy, now);
            Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, report, now, key));
            WindowsAuditManager.SignDcPatchReport(report, signer);
            var saved = AgentWindowsAuditReport.Prepare(agent, report, now, key).State;
            Assert.Equal(587, saved["dc_patch"]!["ubr"]!.GetValue<int>());
            var patch = report["windows_audit"]!["dc_patch"]!;
            patch["ubr"] = 5870;
            Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, report, now, key));
            foreach (var invalid in new[] { """{"build":20348}""", """{"build":"20348","ubr":0}""",
                """{"build":20348,"ubr":-1}""", """{"build":20348,"ubr":0,"target":"dc01"}""" })
            {
                report["windows_audit"]!["dc_patch"] = JsonNode.Parse(invalid);
                WindowsAuditManager.SignDcPatchReport(report, signer);
                Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, report, now, key));
            }
        }
        finally { directory.Delete(true); }
    }

    [Fact]
    public async Task Subscribed_DC_receives_a_CA_read_request_and_collects_all_six_Security_events()
    {
        var assignment = await CertificateAuthorityTests.VerifyRegistrationAsync(dc: true);
        var request = Assert.IsType<JsonObject>(assignment[CertificateAuthorityAudit.Request]);
        Assert.Equal("read", request["command"]!.ToString());
        var catalog = EventCatalog.Load();
        var policy = AgentPolicy.Parse(assignment, request["agent_id"]!.ToString(), catalog);
        Assert.Equal(policy.Revision, request["revision"]!.GetValue<long>());
        var config = AdDcConfig.Parse(policy.AdDc, catalog);
        int[] ids = [4870, 4882, 4885, 4886, 4887, 4898];
        Assert.True(config.Channels[CertificateAuthorityAudit.Channel]);
        Assert.Empty(ids.Except(Assert.IsAssignableFrom<IEnumerable<int>>(config.AllowEventIds)));

        // The signed diagnostic sample is narrower than the continuous DC Security stream.
        var module = new AdDcModule(request["source_id"]!.ToString(), config, new CaSecurityLog(ids), catalog);
        var sample = module.Collect(null, DateTimeOffset.UtcNow, CertificateAuthorityAudit.Channel).Sample;
        Assert.NotNull(sample);
        Assert.Equal(ids, sample.Payload["records"]!.AsArray().Select(row => row!["payload"]!["event_id"]!.GetValue<int>()));
    }

    private sealed class CaSecurityLog(int[] ids) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            Assert.Equal("Security", channel);
            return new(ids.Take(limit).Select((id, index) => new EventRow($"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
                <EventID>{id}</EventID><EventRecordID>{index + 1}</EventRecordID><Channel>Security</Channel>
                <Computer>ca-fixture.example.test</Computer><TimeCreated SystemTime="{DateTimeOffset.UtcNow:O}"/>
                </System></Event>
                """, $"b{index + 1}")).ToArray());
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Existing_collection_without_journal_is_unchanged_on_preview_and_can_be_removed(bool managed)
    {
        var config = JsonNode.Parse("""
            {"source_name":"dc.example.test","connect_address":"localhost","batch_size":128,
             "channels":{"Security":true,"System":true,"Directory Service":true},"allow_event_ids":[4624]}
            """)!.AsObject();
        var groups = JsonSerializer.SerializeToElement(new[] { "powershell" });
        var none = JsonSerializer.SerializeToElement<object?>(null);
        var legacy = AgentDcAuditPlanService.Plan(config, [], groups, none);
        Assert.Empty(legacy.Policy);
        Assert.False(AgentDcAuditPlanService.Plan(legacy.Config!, [], groups, none, track: true).HasChanges);
        var empty = JsonSerializer.SerializeToElement(Array.Empty<string>());
        var control = managed ? new JsonObject { ["dc_audit_groups"] = new JsonArray("powershell"),
            ["manage_windows_audit"] = true, ["audit_powershell_modules"] = true } : new JsonObject();
        var change = AgentDcAuditPlanService.Plan(legacy.Config!, control, empty, none, removed: ["powershell"], track: true);
        if (managed) Assert.False(change.Policy["audit_powershell_modules"]!.GetValue<bool>());
        var restored = AdDcConfig.Parse(change.Config!, EventCatalog.Load());
        Assert.False(restored.Channels[DcAuditPlan.PowerShell]);
        Assert.Equal(new[] { 4624 }, restored.AllowEventIds);
        Assert.Throws<AgentControlException>(() =>
            AgentDcAuditPlanService.Plan(config, [], empty, none, removed: ["powershell"], track: true));
    }

    [Theory]
    [InlineData(25)]
    [InlineData(0)]
    public void Removal_preview_matches_policy(int threshold)
    {
        var (config, _) = BeforeJournal([]);
        var empty = JsonSerializer.SerializeToElement(Array.Empty<string>());
        var none = JsonSerializer.SerializeToElement<object?>(null);
        foreach (var group in DcAuditPlan.Groups.Keys)
        {
            var flags = new JsonObject();
            if (group == DcAuditPlan.Adws)
            {
                flags[DcAuditPlan.AdwsConsent] = true;
                flags[AgentDcAuditPlanService.AdwsThreshold] = threshold;
            }
            if (group == "processes") flags["audit_process_command_line"] = true;
            if (group == "powershell")
            {
                flags["audit_powershell_script_block"] = true;
                flags["audit_powershell_modules"] = true;
            }
            if (group is "directory_changes" or "group_policy")
            {
                flags["manage_domain_root_sacl"] = true;
                flags["audit_gpo_children_sacl"] = true;
            }
            if (group == "directory_changes") flags["audit_replication_rights_sacl"] = true;
            if (group == DcAuditPlan.DpapiBackupKey) flags[DcAuditPlan.BackupKeyConsent] = true;
            if (group == DcAuditPlan.CertificateTemplates) flags[DcAuditPlan.TemplateConsent] = true;
            foreach (var (name, consent) in DcAuthSmbSettings.Consents)
                if (consent.Group == group) flags[name] = true;
            bool managed = !DcAuditPlan.IsCollectionOnly(group);
            if (managed && DcAuditPlan.Channels([group]).Any(DcAuditPlan.CanEnableWindowsChannel))
                flags["audit_event_channels"] = true;
            var add = AgentDcAuditPlanService.Plan(config, [], JsonSerializer.SerializeToElement(new[] { group }),
                managed ? JsonSerializer.SerializeToElement(flags) : none, track: true);
            var off = AgentDcAuditPlanService.Plan(add.Config ?? config, add.Policy, empty, none, removed: [group], track: true);
            var preview = off.Windows;
            foreach (var (key, value) in off.Policy)
            {
                if (key is AgentDcAuditPlanService.JournalKey or AgentDcAuditConsent.RegistrationKey) continue;
                var after = key switch
                {
                    "dc_audit_groups" => preview["audit_groups_after"],
                    "dc_audit_managed_event_channels" => preview["event_channels_after"],
                    AgentDcAuditPlanService.AdwsThreshold => preview[key],
                    _ => preview["flags"]!.AsArray().Single(flag => flag!["name"]!.ToString() == key)!["after"],
                };
                Assert.True(JsonNode.DeepEquals(value, after), $"{group}: {key} expected {value}, preview {after}");
            }
            if (group != DcAuditPlan.Adws) continue;
            Assert.False(off.Policy[DcAuditPlan.AdwsConsent]!.GetValue<bool>());
            if (threshold == 0) Assert.False(preview.ContainsKey(AgentDcAuditPlanService.AdwsThreshold));
            else Assert.Equal(0, preview[AgentDcAuditPlanService.AdwsThreshold]!.GetValue<int>());
        }
    }

    public static TheoryData<string, bool> CollectionCases()
    {
        var cases = new TheoryData<string, bool>();
        foreach (var group in DcAuditPlan.Groups.Keys)
        foreach (var print in new[] { false, true }) cases.Add(group, print);
        return cases;
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void Removing_processes_releases_partial_print_filters(bool admin, bool failure)
    {
        var (config, _) = BeforeJournal([]);
        config["allow_event_ids"] = new JsonArray(4870);
        var none = JsonSerializer.SerializeToElement<object?>(null);
        var add = AgentDcAuditPlanService.Plan(config, [], JsonSerializer.SerializeToElement(new[] { "processes", "accounts" }),
            none, true, track: true);
        var active = add.Config!;
        var ids = active["allow_event_ids"]!.Deserialize<int[]>()!;
        active["allow_event_ids"] = JsonSerializer.SerializeToNode(ids.Where(id => (id != 316 || admin) && (id != 808 || failure)));
        var off = AgentDcAuditPlanService.Plan(active, add.Policy, JsonSerializer.SerializeToElement(Array.Empty<string>()),
            none, true, ["processes"], true);
        var result = AdDcConfig.Parse(off.Config!, EventCatalog.Load());
        Assert.False(result.Channels.GetValueOrDefault(DcCursor.PrintAdmin));
        Assert.True(result.Channels["Security"]);
        Assert.Empty(DcAuditPlan.PrintIds.Intersect(result.AllowEventIds!));
        Assert.Contains(4870, result.AllowEventIds!);
    }

    [Theory]
    [MemberData(nameof(CollectionCases))]
    public void Collection_by_channel_after_removal(string removed, bool print)
    {
        var catalog = EventCatalog.Load();
        var none = JsonSerializer.SerializeToElement<object?>(null);
        var empty = JsonSerializer.SerializeToElement(Array.Empty<string>());
        var (config, _) = BeforeJournal([]);
        config["allow_event_ids"] = new JsonArray(4870);
        config["channels"]!["Directory Service"] = false;
        foreach (var keep in DcAuditPlan.Groups.Keys.Except([removed]).Prepend(null))
        {
            string[] groups = keep is null ? [removed] : [keep, removed];
            var flags = groups.Contains(DcAuditPlan.Adws)
                ? JsonSerializer.SerializeToElement(new JsonObject { [DcAuditPlan.AdwsConsent] = true }) : none;
            var add = AgentDcAuditPlanService.Plan(config, [], JsonSerializer.SerializeToElement(groups), flags, print, track: keep is not null);
            var active = add.Config ?? config;
            Check(active, groups);
            var off = AgentDcAuditPlanService.Plan(active, add.Policy, empty, none, print, [removed], true);
            Check(off.Config ?? active, keep is null ? [] : [keep]);
            var applied = AdDcConfig.Parse(off.Config ?? active, catalog);
            foreach (var preview in off.Collection["channels"]!.AsArray().OfType<JsonObject>())
            {
                string channel = preview["name"]!.ToString();
                bool enabled = applied.Channels.GetValueOrDefault(channel);
                Assert.Equal(enabled, preview["after"]!.GetValue<bool>());
                var events = catalog.EventIds(channel).Where(id => enabled
                    && (DcCursor.AuthSmbLog(channel) || applied.AllowEventIds!.Contains(id)));
                Assert.Equal(events, preview["event_ids_after"]!.Deserialize<int[]>());
            }

            void Check(JsonObject assignment, string[] expected)
            {
                var effective = AdDcConfig.Parse(assignment, catalog);
                var channels = DcAuditPlan.CollectionChannels(expected).Append("Security").ToHashSet();
                var ids = DcAuditPlan.EventIds(expected.Where(g => !DcAuditPlan.Groups[g].Channels.Any(DcCursor.AuthSmbLog))).Append(4870).ToHashSet();
                if (print && expected.Contains("processes"))
                {
                    channels.Add(DcCursor.PrintAdmin);
                    ids.UnionWith(DcAuditPlan.PrintIds);
                }
                foreach (string channel in DcCursor.AllChannels)
                {
                    var context = $"keep={keep}, removed={removed}, channel={channel}";
                    Assert.True(channels.Contains(channel) == effective.Channels.GetValueOrDefault(channel), context);
                    if (!channels.Contains(channel)) continue;
                    foreach (var id in catalog.EventIds(channel))
                    {
                        bool collected = DcCursor.AuthSmbLog(channel) || effective.AllowEventIds?.Contains(id) == true;
                        Assert.True(collected == (DcCursor.AuthSmbLog(channel) || ids.Contains(id)), $"{context}, id={id}");
                    }
                }
            }
        }
    }

    [Fact]
    public void Independent_legacy_group_policy_keeps_shared_events()
    {
        var (config, _) = BeforeJournal(["directory_changes", "group_policy"]);
        var result = SwitchGroup(config, [], "directory_changes", false);
        var effective = AdDcConfig.Parse(result, EventCatalog.Load());
        Assert.Equal(DcAuditPlan.Groups["group_policy"].EventIds.Append(4624).Order(), effective.AllowEventIds!.Order());
        Assert.True(effective.Channels["System"]);
    }

    [Fact]
    public void Adding_accounts_then_removing_pre_journal_powershell_stops_powershell_collection()
    {
        var (config, policy) = BeforeJournal(["powershell"]);
        config = SwitchGroup(config, policy, "accounts", true);
        config = SwitchGroup(config, policy, "powershell", false);

        var effective = AdDcConfig.Parse(config, EventCatalog.Load());
        Assert.False(effective.Channels[DcAuditPlan.PowerShell]);
        Assert.Equal(DcAuditPlan.Groups["accounts"].EventIds.Append(4624).Order(), effective.AllowEventIds!.Order());
    }

    [Theory]
    [InlineData()]
    [InlineData("powershell")]
    [InlineData("powershell", "processes")]
    public void Collection_follows_every_switch_sequence(params string[] initial)
    {
        var (config, policy) = BeforeJournal(initial);
        var catalog = EventCatalog.Load();
        Walk(config, policy, initial.ToHashSet(), 3);

        void Walk(JsonObject current, JsonObject control, HashSet<string> active, int depth)
        {
            foreach (var group in new[] { "accounts", "powershell", "processes" })
            foreach (bool add in new[] { true, false })
            {
                var nextPolicy = control.DeepClone().AsObject();
                var expected = new HashSet<string>(active);
                JsonObject next;
                if (!add && !expected.Remove(group))
                {
                    Assert.Throws<AgentControlException>(() => SwitchGroup(current, nextPolicy, group, false));
                    next = current;
                }
                else
                {
                    if (add) expected.Add(group);
                    next = SwitchGroup(current, nextPolicy, group, add);
                }
                var effective = AdDcConfig.Parse(next, catalog);
                Assert.Equal(DcAuditPlan.EventIds(expected).Append(4624).Order(), effective.AllowEventIds!.Order());
                Assert.Equal(DcAuditPlan.CollectionChannels(expected).Union(["Security", "Directory Service"]).Order(),
                    effective.Channels.Where(pair => pair.Value).Select(pair => pair.Key).Order());
                Assert.Equal(expected.Order(), nextPolicy["dc_audit_groups"]?.Deserialize<string[]>()?.Order() ?? Array.Empty<string>().Order());
                if (depth > 1) Walk(next, nextPolicy, expected, depth - 1);
            }
        }
    }

    private static (JsonObject Config, JsonObject Policy) BeforeJournal(string[] groups)
    {
        var config = JsonNode.Parse("""
            {"source_name":"dc.example.test","connect_address":"localhost","batch_size":128,
             "channels":{"Security":true,"System":false,"Directory Service":true},"allow_event_ids":[4624]}
            """)!.AsObject();
        if (groups.Length == 0) return (config, []);
        var initial = AgentDcAuditPlanService.Plan(config, [], JsonSerializer.SerializeToElement(groups),
            JsonSerializer.SerializeToElement(new { }));
        return (initial.Config!, initial.Policy);
    }

    private static JsonObject SwitchGroup(JsonObject config, JsonObject policy, string group, bool add)
    {
        var change = AgentDcAuditPlanService.Plan(config, policy,
            JsonSerializer.SerializeToElement<string[]>(add ? [group] : []),
            JsonSerializer.SerializeToElement(add ? new { } : null), removed: add ? [] : [group], track: true);
        foreach (var (key, value) in change.Policy) policy[key] = value?.DeepClone();
        return change.Config ?? config;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Remove_one_then_last_preserves_manual_subscription_and_shared_ids(bool track)
    {
        var config = JsonNode.Parse("""
            {"source_name":"dc.example.test","connect_address":"localhost","batch_size":128,
             "channels":{"Security":true,"System":true,"Directory Service":true},"allow_event_ids":[4624,4688]}
            """)!.AsObject();
        var policy = new JsonObject();
        void Apply(string[] add, string[] remove, object? flags)
        {
            var change = AgentDcAuditPlanService.Plan(config, policy, JsonSerializer.SerializeToElement(add),
                JsonSerializer.SerializeToElement(flags), removed: remove, track: track || remove.Length > 0);
            config = change.Config ?? config;
            foreach (var (key, value) in change.Policy) policy[key] = value?.DeepClone();
            _ = AgentPolicyStore.NormalizeCollectionPolicy(JsonSerializer.SerializeToElement(policy));
        }
        Apply(["processes", "powershell"], [], new { audit_event_channels = true, audit_powershell_modules = true });
        Apply([], ["processes"], null);
        Assert.Contains(4104, AdDcConfig.Parse(config, EventCatalog.Load()).AllowEventIds!);
        Assert.True(policy["audit_powershell_modules"]!.GetValue<bool>());
        Apply([], ["powershell"], null);
        var restored = AdDcConfig.Parse(config, EventCatalog.Load());
        Assert.Equal(new[] { 4624 }, restored.AllowEventIds);
        Assert.False(restored.Channels[DcAuditPlan.PowerShell]);
        Assert.False(policy["audit_powershell_modules"]!.GetValue<bool>());
        Assert.False(policy["manage_windows_audit"]!.GetValue<bool>());
    }

    [Theory]
    [InlineData(DcAuditPlan.DpapiBackupKey)]
    [InlineData(DcAuditPlan.CertificateTemplates)]
    public void Removed_sacl_reports_refused_restore_until_it_succeeds(string group)
    {
        var now = DateTimeOffset.UtcNow;
        var id = Guid.NewGuid().ToString();
        var consent = group == DcAuditPlan.DpapiBackupKey ? DcAuditPlan.BackupKeyConsent : DcAuditPlan.TemplateConsent;
        var policy = new JsonObject { ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray(group), [consent] = true };
        var agent = new JsonObject {
            ["id"] = id, ["machine_role"] = "domain_controller", ["policy_revision"] = 3L,
            ["collection_policy"] = policy, ["rights_probe"] = new JsonObject { ["dc_audit_client_v1"] = true,
                [DcAuditPlan.TemplateCapability] = true, [DcAuditPlan.BackupKeyCapability] = true },
            ["assigned_modules"] = new JsonArray(new JsonObject {
                ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = new JsonObject() }),
        };
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var api = new ObservedWindows();
            var manager = new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api);
            JsonObject Report(bool v2, bool groupOff = true)
            {
                var control = policy.DeepClone().AsObject();
                control.Remove(AgentDcAuditConsent.RegistrationKey);
                var assignment = new AgentPolicy(agent["policy_revision"]!.GetValue<long>(), CollectionControl.Parse(control),
                    [], new JsonObject(), null, null) { WindowsAuditV2 = v2, WindowsAuditGroupOff = v2 && groupOff };
                return JsonNode.Parse(manager.Reconcile(assignment, now).ToJsonString())!.AsObject();
            }
            policy[AgentDcAuditConsent.RegistrationKey] = id;
            Report(true);
            Assert.Equal(1, api.ReadDcSetting(group));
            agent["policy_revision"] = 4L;
            policy["dc_audit_groups"] = new JsonArray("accounts");
            policy[consent] = false;
            api.RefuseRestore = group;
            bool Match(JsonNode? row) => row?["name"]?.ToString() == group;
            Assert.DoesNotContain(Report(false)["windows_audit"]!["dc_settings"]!.AsArray(), Match);
            var legacy = Report(true, false);
            Assert.DoesNotContain(legacy["windows_audit"]!["dc_settings"]!.AsArray(), Match);
            Assert.Equal("blocked", AgentWindowsAuditReport.Prepare(agent, legacy, now).State["management_state"]!.ToString());
            var report = Report(true);
            var saved = AgentWindowsAuditReport.Prepare(agent, report, now).State;
            Assert.Equal("blocked", saved["management_state"]!.ToString());
            var failure = Assert.Single(saved["dc_settings"]!.AsArray(), Match)!["failure"]!;
            Assert.Equal("write", failure["reason"]!.ToString());
            Assert.Equal(5, failure["native_code"]!.GetValue<int>());
            Assert.Equal(report["windows_audit"]!["checked_at"]!.ToString(), failure["observed_at"]!.ToString());
            var rows = report["windows_audit"]!["dc_settings"]!.AsArray();
            rows.Remove(Assert.Single(rows, Match));
            rows.Add(new JsonObject { ["name"] = group, ["enabled"] = true, ["state"] = "ok" });
            Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, report, now));
            api.RefuseRestore = null;
            var restored = AgentWindowsAuditReport.Prepare(agent, Report(true), now).State;
            Assert.DoesNotContain(restored["dc_settings"]!.AsArray(), Match);
            Assert.Equal(0, api.ReadDcSetting(group));
        }
        finally { directory.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void One_unreadable_setting_preserves_the_complete_report(bool denied)
    {
        var now = DateTimeOffset.UtcNow;
        var id = Guid.NewGuid().ToString();
        var policy = new JsonObject { ["manage_windows_audit"] = true,
            ["dc_audit_groups"] = new JsonArray(DcAuditPlan.CertificateTemplates, DcAuditPlan.DpapiBackupKey),
            [DcAuditPlan.TemplateConsent] = true, [DcAuditPlan.BackupKeyConsent] = true };
        var assignment = new AgentPolicy(3, CollectionControl.Parse(policy), [], new JsonObject(), null, null)
        {
            WindowsAuditV2 = true, OptionalDcLogs = true, NtlmDcLog = true, AuthSmbDcLogs = true,
            AuthSmbManagement = true, FirewallAudit = true
        };
        policy[AgentDcAuditConsent.RegistrationKey] = id;
        var agent = new JsonObject {
            ["id"] = id, ["machine_role"] = "domain_controller", ["policy_revision"] = 3L,
            ["collection_policy"] = policy, ["rights_probe"] = new JsonObject {
                ["dc_audit_client_v1"] = true, ["dc_optional_logs"] = true, ["dc_ntlm_v1"] = true,
                [DcAuditPlan.TemplateCapability] = true, [DcAuditPlan.BackupKeyCapability] = true,
                [DcAuditPlan.AuthSmbCapability] = true, [DcAuthSmbSettings.Capability] = true, [DcFirewallAudit.Capability] = true },
            ["assigned_modules"] = new JsonArray(new JsonObject {
                ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = new JsonObject() }),
        };
        string[] names = [.. DcAuditPlan.NtlmSettingNames, .. DcAuditPlan.AuthSmbSettingNames,
            .. DcAuthSmbSettings.ReportNames, .. DcAuthSmbSettings.NtlmNames, DcFirewallAudit.Channel,
            DcAuditPlan.DpapiBackupKey, DcAuditPlan.CertificateTemplates];
        Assert.All(names, name =>
        {
            var directory = Directory.CreateTempSubdirectory();
            try
            {
                var api = denied ? new ObservedWindows { Denied = name } : new ObservedWindows { Absent = name };
                var manager = new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api);
                var report = JsonNode.Parse(manager.Reconcile(assignment, now).ToJsonString())!.AsObject();
                var saved = AgentWindowsAuditReport.Prepare(agent, report, now).State["dc_settings"]!.AsArray();
                Assert.Equal(names, saved.Select(row => row!["name"]!.ToString()));
                var failed = Assert.Single(saved, row => row!["failure"] is not null)!;
                Assert.Equal(name, failed["name"]!.ToString());
                Assert.Equal(denied ? unchecked((int)0x80070005) : 1234,
                    failed["failure"]!["native_code"]!.GetValue<int>());
                if (name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.CertificateTemplates)
                {
                    var audit = report["windows_audit"]!.AsObject();
                    audit.Remove("windows_audit_v2");
                    var row = audit["dc_settings"]!.AsArray().Single(item => item!["name"]!.ToString() == name)!.AsObject();
                    row.Remove("failure");
                    Assert.Equal("SACL read", row["step"]!.ToString());
                    AgentWindowsAuditReport.Prepare(agent, report, now);
                    var legacy = manager.Reconcile(assignment with { WindowsAuditV2 = false }, now);
                    var setting = legacy["windows_audit"]!["dc_settings"]!.AsArray().Single(item => item!["name"]!.ToString() == name)!.AsObject();
                    bool template = name == DcAuditPlan.CertificateTemplates;
                    Assert.Equal(template, setting.ContainsKey("step"));
                    Assert.Equal(template, setting.ContainsKey("hresult"));
                    Assert.Equal(denied ? "access_denied" : template ? "unknown" : "unavailable", setting["state"]!.ToString());
                    Assert.False(setting.ContainsKey("failure"));
                }
            }
            finally { directory.Delete(true); }
        });
    }

    [Theory]
    [InlineData(DcAuditPlan.ModuleLogging)]
    [InlineData(DcAuditPlan.GpoChildren)]
    [InlineData(DcAuditPlan.ReplicationRights)]
    [InlineData(DcAuditPlan.CertificateTemplates)]
    [InlineData(DcAuditPlan.DpapiBackupKey)]
    public void Failed_verification_after_a_successful_write_reports_read(string name)
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var api = new ObservedWindows { FailAfterWrite = name };
            var control = CollectionControl.Parse(new JsonObject { ["manage_windows_audit"] = true,
                ["dc_audit_groups"] = new JsonArray("powershell", "directory_changes", DcAuditPlan.CertificateTemplates, DcAuditPlan.DpapiBackupKey),
                ["audit_powershell_modules"] = true, ["audit_gpo_children_sacl"] = true, ["audit_replication_rights_sacl"] = true,
                [DcAuditPlan.TemplateConsent] = true, [DcAuditPlan.BackupKeyConsent] = true });
            var report = new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api)
                .Reconcile(new AgentPolicy(3, control, [], new JsonObject(), null, null) { WindowsAuditV2 = true }, DateTimeOffset.UtcNow);
            Assert.Contains(name, api.Writes);
            var row = report["windows_audit"]!["dc_settings"]!.AsArray().Single(item => item!["name"]!.ToString() == name)!;
            Assert.Equal("read", row["failure"]!["reason"]!.ToString());
        }
        finally { directory.Delete(true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Module_failure_is_negotiated_and_validated(bool ignoredWrite)
    {
        var id = Guid.NewGuid().ToString();
        var now = DateTimeOffset.Parse("2026-12-15T00:00:00.123456+00:00");
        var policy = new JsonObject { ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray("powershell"),
            ["audit_powershell_modules"] = true };
        var control = CollectionControl.Parse(policy);
        policy[AgentDcAuditConsent.RegistrationKey] = id;
        var agent = new JsonObject {
            ["id"] = id, ["machine_role"] = "domain_controller", ["policy_revision"] = 3L,
            ["collection_policy"] = policy, ["rights_probe"] = new JsonObject { ["dc_audit_client_v1"] = true },
            ["assigned_modules"] = new JsonArray(new JsonObject {
                ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = new JsonObject() }),
        };
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            // LAB-DC01 sample-lab-gpo-audit-1223.md, invalid WMI query.
            var api = new ObservedWindows { SettingOwnershipError = unchecked((int)0x80041017) };
            JsonObject Report(bool v2) => JsonNode.Parse(new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api)
                .Reconcile(new AgentPolicy(3, control, [], new JsonObject { ["source_name"] = "dc01.example.test" }, null, null) { WindowsAuditV2 = v2 }, now).ToJsonString())!.AsObject();
            JsonNode Module(JsonNode report) => report["dc_settings"]!.AsArray().Single(row => row!["name"]!.ToString() == DcAuditPlan.ModuleLogging)!;
            if (ignoredWrite)
            {
                api.SettingOwnershipError = null;
                api.IgnoreWrite = true;
                var report = Report(true);
                var row = Module(report["windows_audit"]!);
                Assert.Equal("conflict", row["state"]!.ToString());
                var failure = Assert.IsType<JsonObject>(row["failure"]);
                Assert.Equal("write", failure["reason"]!.ToString());
                Assert.False(failure.ContainsKey("native_code"));
                Assert.Equal(now, failure["observed_at"]!.GetValue<DateTimeOffset>());
                var accepted = AgentWindowsAuditReport.Prepare(agent, report, now).State;
                Assert.True(JsonNode.DeepEquals(failure, Module(accepted)["failure"]));
                failure["native_code"] = 0;
                Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, report, now));
                return;
            }
            const string frozen = """
                {"windows_audit":{"policy_revision":3,"management_state":"blocked","command_line_enabled":false,
                 "families":{"domain_controller":{"state":"ok","required":[],"non_security_channels":[]}},
                 "checked_at":"2026-12-15T00:00:00.123456+00:00","dc_audit_support":"v1","dc_audit_groups":["powershell"],
                 "dc_settings":[
                    {"name":"Security","state":"missing","enabled":false},
                    {"name":"System","state":"missing","enabled":false},
                    {"name":"Directory Service","state":"missing","enabled":false},
                    {"name":"Microsoft-Windows-PowerShell/Operational","state":"missing","enabled":false},
                    {"name":"Microsoft-Windows-TaskScheduler/Operational","state":"missing","enabled":false},
                    {"name":"DNS Server","state":"missing","enabled":false},
                    {"name":"DFS Replication","state":"missing","enabled":false},
                    {"name":"powershell_script_block","state":"missing","enabled":false},
                    {"name":"powershell_module_logging","state":"unknown","enabled":false},
                    {"name":"gpo_children_sacl","state":"missing","enabled":false},
                    {"name":"replication_rights_sacl","state":"missing","enabled":false}]}}
                """;
            var original = JsonNode.Parse(frozen)!.AsObject();
            Assert.True(JsonNode.DeepEquals(original, Report(false)));
            var legacy = AgentWindowsAuditReport.Prepare(agent, original, now).State;
            Assert.Null(legacy["windows_audit_v2"]);
            Assert.Null(Module(legacy)["failure"]);
            var failed = Report(true);
            var saved = AgentWindowsAuditReport.Prepare(agent, failed, now).State;
            Assert.Equal("ownership", Module(saved)["failure"]!["reason"]!.ToString());
            Assert.Equal(api.SettingOwnershipError, Module(saved)["failure"]!["native_code"]!.GetValue<int>());
            Module(failed["windows_audit"]!)["failure"]!["reason"] = "private text";
            Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, failed, now));
            foreach (var field in new[] { "native_code", "observed_at", "extra" })
            {
                var malformed = Report(true);
                Module(malformed["windows_audit"]!)["failure"]![field] = "private text";
                Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, malformed, now));
            }
            agent["windows_audit"] = saved;
            api.SettingOwnershipError = null;
            now = now.AddSeconds(1);
            var recovered = AgentWindowsAuditReport.Prepare(agent, Report(true), now).State;
            Assert.Null(Module(recovered)["failure"]);
            Assert.True(Module(recovered)["enabled"]!.GetValue<bool>());
        }
        finally { directory.Delete(true); }
    }

    [Fact]
    public void Template_readback_accepts_only_known_steps_and_tracks_the_applied_entry()
    {
        var id = Guid.NewGuid().ToString();
        var now = DateTimeOffset.Parse("2026-12-15T00:00:00Z");
        const string group = DcAuditPlan.CertificateTemplates;
        var policy = new JsonObject { ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray(group),
            [DcAuditPlan.TemplateConsent] = true };
        var control = CollectionControl.Parse(policy);
        policy[AgentDcAuditConsent.RegistrationKey] = id;
        var agent = new JsonObject {
            ["id"] = id, ["machine_role"] = "domain_controller", ["policy_revision"] = 3L,
            ["collection_policy"] = policy, ["rights_probe"] = new JsonObject {
                ["dc_audit_client_v1"] = true, [DcAuditPlan.TemplateCapability] = true },
            ["assigned_modules"] = new JsonArray(new JsonObject {
                ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = new JsonObject() }),
        };
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var api = new ObservedWindows { Absent = group };
            JsonObject Report()
            {
                var report = new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api)
                    .Reconcile(new AgentPolicy(3, control, [], new JsonObject(), null, null), now);
                return report;
            }
            JsonNode Setting(JsonObject report) => report["dc_settings"]!.AsArray().Single(row => row!["name"]!.ToString() == group)!;
            var failed = Report();
            var saved = AgentWindowsAuditReport.Prepare(agent, failed, now).State;
            Assert.Equal("unknown", Setting(saved)["state"]!.ToString());
            Assert.Null(Setting(saved)["enabled"]);
            Assert.Equal("SACL read", Setting(saved)["step"]!.ToString());
            Assert.Equal(new NotSupportedException().HResult, Setting(saved)["hresult"]!.GetValue<int>());
            Setting(failed["windows_audit"]!.AsObject())["step"] = "CN=private";
            Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, failed, now));
            api.Absent = null;
            var applied = AgentWindowsAuditReport.Prepare(agent, Report(), now).State;
            var task = Assert.Single(AgentDcAuditPlanService.ObserveTasks([group], applied, policy));
            Assert.Contains(task.checks, row => row.name == group && row.state == "ok" && row.confirmed == true);
        }
        finally { directory.Delete(true); }
    }

    [Fact]
    public void Backup_key_inventory_refreshes_during_audit_cache_and_accepts_only_guids()
    {
        var id = Guid.NewGuid().ToString();
        var now = DateTimeOffset.Parse("2026-12-15T00:00:00Z");
        const string group = DcAuditPlan.DpapiBackupKey;
        var policy = new JsonObject { ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray(group),
            [DcAuditPlan.BackupKeyConsent] = true };
        var assignment = new AgentPolicy(3, CollectionControl.Parse(policy), [], new JsonObject(), null, null);
        policy[AgentDcAuditConsent.RegistrationKey] = id;
        var agent = new JsonObject {
            ["id"] = id, ["machine_role"] = "domain_controller", ["policy_revision"] = 3L,
            ["collection_policy"] = policy, ["rights_probe"] = new JsonObject {
                ["dc_audit_client_v1"] = true, [DcAuditPlan.BackupKeyCapability] = true },
            ["assigned_modules"] = new JsonArray(new JsonObject {
                ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = new JsonObject() }),
        };
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var api = new ObservedWindows();
            var audit = new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api);
            JsonNode Setting(JsonObject report) => report["dc_settings"]!.AsArray().Single(row => row!["name"]!.ToString() == group)!;
            var empty = Setting(AgentWindowsAuditReport.Prepare(agent, audit.Reconcile(assignment, now), now).State);
            Assert.Equal("ok", empty["state"]!.ToString());
            Assert.Empty(empty[DcBackupKeyAudit.Inventory]!.AsArray());
            api.Keys = [Guid.NewGuid()];
            now = now.AddMinutes(3);
            var later = audit.Reconcile(assignment, now);
            var saved = Setting(AgentWindowsAuditReport.Prepare(agent, later, now).State);
            Assert.Equal(api.Keys[0], Assert.Single(DcBackupKeyAudit.ReadInventory(saved[DcBackupKeyAudit.Inventory])!));
            Setting(later["windows_audit"]!.AsObject())[DcBackupKeyAudit.Inventory] = new JsonArray("invalid");
            Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, later, now));
        }
        finally { directory.Delete(true); }
    }

    [Fact]
    public void Preview_digest_changes_when_observed_state_changes_and_ignores_timestamps()
    {
        var plan = new JsonObject { ["groups"] = new JsonArray("dns") };
        var check = new AgentDcAuditPlanService.TaskCheck("DNS Server", "ok", null, true, "2026-12-14T01:00:00Z");
        string Digest(AgentDcAuditPlanService.TaskCheck observation) => AgentDcAuditPlanService.PlanDigest(plan,
            [new("dns", observation.state, [observation])]);
        Assert.Equal(Digest(check), Digest(check with { enabled_at = "2026-12-14T01:10:00Z" }));
        Assert.NotEqual(Digest(check), Digest(check with { state = "managed_by_gpo", confirmed = false, policy_name = "Fixture Domain Policy" }));
        Assert.NotEqual(Digest(check), Digest(check with { state = "access_denied", confirmed = null }));
    }

    [Fact]
    public void Ntlm_traffic_consent_is_independent_of_channel_consent_and_scoped_to_ntlm()
    {
        var config = JsonNode.Parse("""{"source_name":"dc.example.test","connect_address":"localhost"}""")!.AsObject();
        var groups = JsonSerializer.SerializeToElement(new[] { "ntlm_dc" });
        var consent = JsonSerializer.SerializeToElement(new { audit_dc_ntlm_traffic = true });
        var grant = AgentDcAuditPlanService.Plan(config, new JsonObject(), groups, consent);
        Assert.True(grant.Policy[DcAuthSmbSettings.NtlmConsent]!.GetValue<bool>());
        Assert.False(grant.Policy["audit_event_channels"]?.GetValue<bool>() ?? false);
        var revoke = AgentDcAuditPlanService.Plan(config, grant.Policy, groups,
            JsonSerializer.SerializeToElement(new { audit_dc_ntlm_traffic = false }));
        Assert.False(revoke.Policy[DcAuthSmbSettings.NtlmConsent]!.GetValue<bool>());
        Assert.Throws<AgentControlException>(() => AgentDcAuditPlanService.Plan(config, new JsonObject(),
            JsonSerializer.SerializeToElement(new[] { "dns" }), consent));
    }

    [Fact]
    public void Channel_consent_applies_or_is_removed_only_for_selected_groups()
    {
        var config = JsonNode.Parse("""{"source_name":"dc.example.test","connect_address":"localhost"}""")!.AsObject();
        var control = JsonNode.Parse("""
            {"manage_windows_audit":true,"dc_audit_groups":["powershell","dns"],"audit_event_channels":true,
             "dc_audit_managed_event_channels":["Microsoft-Windows-PowerShell/Operational","DNS Server"]}
            """)!.AsObject();
        var delta = AgentDcAuditPlanService.Plan(config, control, JsonSerializer.SerializeToElement(new[] { "dns" }),
            JsonSerializer.SerializeToElement(new { audit_event_channels = false }));
        Assert.True(delta.Windows["flags"]!.AsArray().Single(item => item?["name"]?.ToString() == "audit_event_channels")!["after"]!.GetValue<bool>());
        Assert.Equal(DcAuditPlan.PowerShell, Assert.Single(delta.Policy["dc_audit_managed_event_channels"]!.AsArray())!.GetValue<string>());
        var add = AgentDcAuditPlanService.Plan(config, control, JsonSerializer.SerializeToElement(new[] { "replication", "dfsr" }),
            JsonSerializer.SerializeToElement(new { audit_event_channels = true }));
        Assert.Equal(new[] { DcCursor.DfsReplication, "DNS Server", "Directory Service", DcAuditPlan.PowerShell }.Order(StringComparer.Ordinal),
            add.Policy["dc_audit_managed_event_channels"]!.AsArray().Select(item => item!.GetValue<string>()));
    }

    [Fact]
    public void Kerberos_106_does_not_expand_an_existing_task_scheduler_filter()
    {
        var config = JsonNode.Parse("""
            {"source_name":"dc.example.test","connect_address":"localhost","allow_event_ids":[4624,140]}
            """)!.AsObject();
        var plan = AgentDcAuditPlanService.Plan(config, new JsonObject(),
            JsonSerializer.SerializeToElement(new[] { "authentication_policies" }), JsonSerializer.SerializeToElement<object?>(null));
        Assert.Empty(plan.Policy);
        Assert.Equal(new[] { 4624, 140 }, plan.Config!["allow_event_ids"]!.AsArray().Select(v => v!.GetValue<int>()));
        var channels = plan.Collection["channels"]!.AsArray().OfType<JsonObject>().ToDictionary(node => node["name"]!.ToString());
        Assert.Equal(new[] { 140 }, channels[DcAuditPlan.Scheduler]["event_ids_after"]!.AsArray().Select(v => v!.GetValue<int>()));
        Assert.Equal(DcAuditPlan.AuthenticationPolicyEvents, channels[DcCursor.AuthenticationPolicy]["event_ids_after"]!.AsArray().Select(v => v!.GetValue<int>()));
    }

    [Fact]
    public Task Dc_plan_requires_authorized_preview_and_keeps_collection_channels_separate_from_windows_and_sacl() =>
        ExercisePlan(null);

    [Theory]
    [InlineData("processes", false)]
    [InlineData("powershell", false)]
    [InlineData("processes", true)]
    [InlineData("powershell", true)]
    public Task Removing_a_group_keeps_the_other_collection_after_a_collection_only_request(string removeGroup, bool shellFirst) =>
        ExercisePlan(removeGroup, shellFirst);

    private static async Task ExercisePlan(string? removeGroup, bool shellFirst = false)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        using var certificates = new WriteSqlPostgresTests.Certificates();
        var identities = new AgentIdentityService(certificates.Ca);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var id = Guid.NewGuid();
        const string name = "audit-plan-dc.example.test";
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var fingerprint = Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
        string deniedToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into servers(domain_id,hostname,fqdn,role)
                select id,@name,@name,'domain_controller' from domains where fqdn='example.test';
            insert into sli_agent_enrollment_tokens(id,token_hash,host_id,key_fingerprint,created_at,expires_at)
                values(@token, @hash,@host,@fingerprint,clock_timestamp(),clock_timestamp()+interval '15 minutes');
            with denied as (
                insert into auth_users(username,password_hash,role) values('audit-denied','synthetic-unusable-hash','admin') returning id
            ), session as (
                insert into auth_sessions(user_id,token_hash,expires_at)
                select id,@denied,now()+interval '1 hour' from denied
            ) insert into access_capability_assignments(subject_type,subject_id,capability_id,effect,business_reason)
                select 'user',denied.id,c.id,'deny','synthetic explicit deny'
                from denied cross join access_capabilities c where c.capability_key='access.manage';
            """, owner))
        {
            seed.Parameters.AddWithValue("name", name);
            seed.Parameters.AddWithValue("token", Guid.NewGuid());
            seed.Parameters.AddWithValue("hash", Hash(token));
            seed.Parameters.AddWithValue("host", id);
            seed.Parameters.AddWithValue("fingerprint", fingerprint);
            seed.Parameters.AddWithValue("denied", Hash(deniedToken));
            await seed.ExecuteNonQueryAsync(ct);
        }

        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        Guid agent;
        X509Certificate2 cert;
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var csr = new CertificateRequest($"CN={id}", key, HashAlgorithmName.SHA256);
            var enrollment = new AgentEnrollmentService(certificates.Ca, identities);
            var enrolled = await enrollment.EnrollAsync(app, tx, new JsonObject
            {
                ["token"] = token, ["csr_pem"] = csr.CreateSigningRequestPem(),
                ["machine_role"] = "domain_controller", ["reported_hostname"] = name,
            }, ct);
            agent = Guid.Parse(enrolled["agent_id"]!.GetValue<string>());
            cert = X509Certificate2.CreateFromPem(enrolled["certificate_pem"]!.GetValue<string>());
            await tx.CommitAsync(ct);
        }
        using var certificate = cert;
        const string path = "/api/v1/admin/agents";
        string ownerToken = await fixture.SeedOwnerAsync(ct);
        using var host = new WebApplicationFactory<Program>().WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, settings) => settings.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:AuthRequired"] = "1",
                ["Sli:OwnerSetup"] = "0", ["Sli:AuthAllowInsecureHttp"] = "1",
                ["modules:preview"] = "false",
                ["Sli:ProjectRoot"] = SqlPostgresFixture.Repository(), ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "app-data"),
            })));
        host.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
        host.StartServer();
        var address = Assert.Single(host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses);
        using var client = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false }) { BaseAddress = new Uri(address) };

        async Task<JsonNode> Send(string route, object payload, HttpStatusCode status, string? error = null, string? session = "owner")
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path + route)
                { Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json") };
            if (session is not null) request.Headers.Add("Cookie", "adlog_session=" + (session == "owner" ? ownerToken : session));
            using var response = await client.SendAsync(request, ct);
            string text = await response.Content.ReadAsStringAsync(ct);
            Assert.True(response.StatusCode == status, $"Expected {status}, received {response.StatusCode}: {text}");
            var body = JsonNode.Parse(text)!;
            if (error is not null) Assert.Equal(error, body["error"]?.ToString());
            return body;
        }

        async Task<JsonNode> State()
        {
            await using var query = new NpgsqlCommand("""
                select jsonb_build_object('revision',policy_revision,'control',collection_policy,'modules',assigned_modules,'report',windows_audit,
                    'audits',(select count(*) from sli_agent_audit where target=@id::text),
                    'plan_audits',(select coalesce(jsonb_agg(details order by id),'[]'::jsonb) from sli_agent_audit
                        where target=@id::text and action='policy_update' and details->>'kind'='windows_audit_plan'))::text
                from sli_agents where id=@id
                """, app);
            query.Parameters.AddWithValue("id", agent);
            return JsonNode.Parse((string)(await query.ExecuteScalarAsync(ct))!)!;
        }

        var audit = new AgentControlAudit();
        var diagnostics = new AgentDiagnosticsService(new AgentLifecycleService(new AgentManagementService(audit), audit), audit, TimeProvider.System);
        var control = new AgentClientControlService(audit, TimeProvider.System);
        var simulatedWindows = new ObservedWindows();
        var manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        async Task<AgentPolicy> CheckInAndReport(bool optionalLogs = false, bool ldap = false, bool certificates = false, bool ntlm = false, bool authSmb = false, bool authSmbManagement = false, bool dpapi = false, bool hostIntegrity = false, bool firewall = false, bool adws = false, bool groupOff = true)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            await AgentClientControlService.LockUpdateWavesAsync(app, tx, ct);
            var subject = await identities.AuthenticateAsync(app, tx, certificate, false, ct);
            var wire = await control.CheckInAsync(app, tx, subject, ct, dcAuditClientV1: true, optionalLogs: optionalLogs,
                dcLdapAuditClientV1: ldap, dcCertificatesClientV1: certificates, ntlm: ntlm, authSmb: authSmb, authSmbManagement: authSmbManagement,
                dpapi: dpapi, hostIntegrity: hostIntegrity, firewall: firewall, adws: adws, groupOff: groupOff);
            Assert.Equal(authSmbManagement, wire[DcAuthSmbSettings.Capability]?.GetValue<bool>() == true);
            Assert.Equal(authSmb, wire[DcAuditPlan.AuthSmbCapability]?.GetValue<bool>() == true);
            Assert.Equal(optionalLogs, wire["dc_optional_logs"]?.GetValue<bool>() == true);
            Assert.Equal(firewall, wire[DcFirewallAudit.Capability]?.GetValue<bool>() == true);
            var policy = AgentPolicy.Parse(wire, agent.ToString("D"), EventCatalog.Load());
            Assert.True(policy.WindowsAuditGroupOff);
            if (!groupOff) policy = policy with { WindowsAuditGroupOff = false };
            await control.ReportAsync(app, tx, subject, policy.Report("active"), ct);
            await diagnostics.WindowsAuditAsync(app, tx, subject, manager.Reconcile(policy, DateTimeOffset.UtcNow), ct);
            await tx.CommitAsync(ct);
            return policy;
        }

        async Task ExpireWindowsReadback()
        {
            await using var owner = await fixture.Pg.OpenAsync(ct);
            await using var ageReadback = new NpgsqlCommand("""
                update public.sli_agents set windows_audit =
                    windows_audit || '{"checked_at":"2020-01-01T00:00:00Z","reported_at":"2020-01-01T00:00:00Z"}'::jsonb
                where id=@id
                """, owner);
            ageReadback.Parameters.AddWithValue("id", agent);
            Assert.Equal(1, await ageReadback.ExecuteNonQueryAsync(ct));
        }

        static void AssertCollectionOnly(JsonNode? before, JsonNode? after, IEnumerable<string> requested)
        {
            var previous = before!.DeepClone().AsObject();
            var saved = after!.DeepClone().AsObject();
            var groups = saved[AgentDcAuditPlanService.JournalKey]!["groups"]!.Deserialize<string[]>()!;
            Assert.Empty(requested.Except(groups));
            previous.Remove(AgentDcAuditPlanService.JournalKey);
            saved.Remove(AgentDcAuditPlanService.JournalKey);
            Assert.True(JsonNode.DeepEquals(previous, saved));
        }

        var before = await State();
        var assignment = await Send("/modules", new
        {
            agent_id = agent, expected_revision = before["revision"]!.GetValue<long>(), module_id = "sli.windows.ad-dc", enabled = true,
            config = new { source_name = name, connect_address = "localhost", initial_read_hours = 17,
                channels = new Dictionary<string, bool> { ["Directory Service"] = true, ["Security"] = true, ["System"] = true },
                allow_event_ids = new[] { 4624, 1102 } },
        }, HttpStatusCode.OK);
        await Send("/policy", new { agent_id = agent, expected_revision = assignment["policy_revision"]!.GetValue<long>(),
            collection_policy = new { audit_process_command_line = true } }, HttpStatusCode.Conflict, "agent_audit_plan_required");
        var legacy = await Send("/policy", new { agent_id = agent, expected_revision = assignment["policy_revision"]!.GetValue<long>(),
            collection_policy = new { interval_seconds = 13 } }, HttpStatusCode.OK);
        long revision = legacy["policy_revision"]!.GetValue<long>();
        if (removeGroup is not null)
        {
            var current = await CheckInAndReport();
            async Task Apply(string[] groups, object? windows, string? remove = null)
            {
                var body = new JsonObject { ["agent_id"] = agent.ToString(), ["expected_revision"] = current.Revision,
                    ["groups"] = JsonSerializer.SerializeToNode(groups), ["windows"] = JsonSerializer.SerializeToNode(windows) };
                if (remove is not null) body["remove_groups"] = new JsonArray(remove);
                var plan = await Send("/audit-plan", body, HttpStatusCode.OK);
                Assert.True(plan["can_apply"]!.GetValue<bool>());
                body["plan_sha256"] = plan["plan_sha256"]!.ToString();
                await Send("/audit-plan/apply", body, HttpStatusCode.OK);
                current = await CheckInAndReport();
            }
            if (shellFirst) await Apply(["powershell"], null);
            await Apply(["processes"], new { audit_process_command_line = true });
            if (!shellFirst) await Apply(["powershell"], null);
            current = await CheckInAndReport(groupOff: false);
            var oldBody = new JsonObject { ["agent_id"] = agent.ToString(), ["expected_revision"] = current.Revision,
                ["groups"] = new JsonArray(), ["remove_groups"] = new JsonArray(removeGroup), ["windows"] = null };
            var unchanged = await State();
            var oldPreview = await Send("/audit-plan", oldBody, HttpStatusCode.OK);
            Assert.False(oldPreview["can_apply"]!.GetValue<bool>());
            Assert.True(oldPreview["requires_agent_update"]!.GetValue<bool>());
            Assert.False(oldPreview["supports_group_removal"]!.GetValue<bool>());
            oldBody["plan_sha256"] = oldPreview["plan_sha256"]!.ToString();
            await Send("/audit-plan/apply", oldBody, HttpStatusCode.Conflict, "agent_audit_plan_agent_upgrade");
            Assert.True(JsonNode.DeepEquals(unchanged, await State()));
            current = await CheckInAndReport();
            await Apply([], null, removeGroup);
            var kept = DcAuditPlan.Groups[removeGroup == "processes" ? "powershell" : "processes"];
            var remainingConfig = AdDcConfig.Parse(current.AdDc!, EventCatalog.Load());
            Assert.All(kept.Channels, channel => Assert.True(remainingConfig.Channels[channel]));
            Assert.Empty(kept.EventIds.Except(remainingConfig.AllowEventIds!));
            await Apply([], null, removeGroup == "processes" ? "powershell" : "processes");
            var final = AdDcConfig.Parse(current.AdDc!, EventCatalog.Load());
            Assert.Equal(new[] { 1102, 4624 }, final.AllowEventIds!.Order());
            Assert.Equal(new[] { "Directory Service", "Security", "System" },
                final.Channels.Where(pair => pair.Value).Select(pair => pair.Key).Order(StringComparer.Ordinal));
            Assert.False(current.Control.AuditProcessCommandLine);
            await using var owner = await fixture.Pg.OpenAsync(ct);
            await CheckPrivateHistory(owner, agent, current.Revision, false, ct);
            return;
        }
        var request = new { agent_id = agent, expected_revision = revision, groups = new[] { "powershell" }, windows = (object?)null };
        before = await State();
        await Send("/nps-audit-plan", new { agent_id = agent, expected_revision = revision, action = "inspect" },
            HttpStatusCode.Unauthorized, "authentication_required", null);
        await Send("/nps-audit-plan/apply", new { agent_id = agent, expected_revision = revision, action = "enable", plan_sha256 = new string('0', 64) },
            HttpStatusCode.Forbidden, "explicit_deny", deniedToken);
        var hiddenNps = await Send("/nps-audit-plan", new { agent_id = agent, expected_revision = revision, action = "inspect" }, HttpStatusCode.OK);
        Assert.Equal("hidden", hiddenNps["availability"]!.GetValue<string>());
        Assert.False(hiddenNps["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan", request, HttpStatusCode.Unauthorized, "authentication_required", null);
        await Send("/audit-plan", request, HttpStatusCode.Forbidden, "explicit_deny", deniedToken);
        var preview = await Send("/audit-plan", request, HttpStatusCode.OK);
        Assert.True(preview["requires_agent_update"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { request.agent_id, request.expected_revision, request.groups, request.windows,
            plan_sha256 = preview["plan_sha256"]!.ToString() }, HttpStatusCode.Conflict, "agent_audit_plan_agent_upgrade");
        Assert.True(JsonNode.DeepEquals(before, await State()));

        await CheckInAndReport();
        before = await State();
        preview = await Send("/audit-plan", request, HttpStatusCode.OK);
        Assert.True(preview["can_apply"]!.GetValue<bool>());
        Assert.True(JsonNode.DeepEquals(before, await State()));
        var planHash = preview["plan_sha256"]!.ToString();
        await Send("/audit-plan/apply", new { request.agent_id, request.expected_revision, request.groups, request.windows,
            plan_sha256 = new string('0', 64) }, HttpStatusCode.Conflict, "agent_audit_plan_changed");
        await Send("/audit-plan/apply", new { request.agent_id, request.expected_revision, request.groups, request.windows,
            plan_sha256 = planHash }, HttpStatusCode.Forbidden, "explicit_deny", deniedToken);
        Assert.True(JsonNode.DeepEquals(before, await State()));
        await Send("/audit-plan/apply", new { request.agent_id, request.expected_revision, request.groups, request.windows,
            plan_sha256 = planHash }, HttpStatusCode.OK);
        var collected = await State();
        AssertCollectionOnly(before["control"], collected["control"], request.groups);
        revision = collected["revision"]!.GetValue<long>();
        await CheckInAndReport();

        var combined = new { agent_id = agent, expected_revision = revision, groups = new[] { "powershell", "scheduled_tasks" },
            windows = new { audit_event_channels = true, audit_powershell_script_block = true } };
        preview = await Send("/audit-plan", combined, HttpStatusCode.OK);
        await Send("/audit-plan/apply", new { combined.agent_id, combined.expected_revision, combined.groups, combined.windows,
            plan_sha256 = preview["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var enabled = await State();
        Assert.Equal(revision + 2, enabled["revision"]!.GetValue<long>());
        Assert.Equal(13, enabled["control"]!["interval_seconds"]!.GetValue<int>());
        var config = enabled["modules"]!.AsArray().Single(module => module?["module_id"]?.ToString() == "sli.windows.ad-dc")!["config"]!;
        Assert.Equal(17, config["initial_read_hours"]!.GetValue<int>());
        Assert.Contains(4624, config["allow_event_ids"]!.AsArray().Select(value => value!.GetValue<int>()));
        foreach (string channel in new[] { "Security", "System", "Directory Service", DcAuditPlan.PowerShell, DcAuditPlan.Scheduler })
            Assert.True(config["channels"]![channel]!.GetValue<bool>());
        Assert.Equal(2, enabled["plan_audits"]!.AsArray().Count);
        Assert.Equal(revision + 2, enabled["plan_audits"]![1]!["revision"]!.GetValue<long>());

        var applied = await CheckInAndReport();
        Assert.False(applied.Control.ManageDomainRootSacl);
        Assert.Equal(new[] { DcAuditPlan.PowerShell, DcAuditPlan.Scheduler }, applied.Control.DcAuditManagedEventChannels.Order(StringComparer.Ordinal));
        Assert.Equal(new[] { DcAuditPlan.PowerShell, DcAuditPlan.Scheduler, DcAuditPlan.ScriptBlock }.Order(StringComparer.Ordinal), simulatedWindows.Writes.Order(StringComparer.Ordinal));
        Assert.Equal(revision + 2, (await State())["report"]!["policy_revision"]!.GetValue<long>());

        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            await AgentClientControlService.LockUpdateWavesAsync(app, tx, ct);
            var subject = await identities.AuthenticateAsync(app, tx, certificate, false, ct);
            var oldWire = await control.CheckInAsync(app, tx, subject, ct);
            Assert.Null(oldWire["dc_audit_report_v1"]);
            Assert.Null(oldWire["collection_policy"]!["dc_audit_groups"]);
            Assert.Null(oldWire["collection_policy"]!["manage_windows_audit"]);
            Assert.True(JsonNode.DeepEquals(enabled["modules"], oldWire["assigned_modules"]));
            await tx.CommitAsync(ct);
        }
        var afterDowngrade = await Send("/audit-plan", new { agent_id = agent, expected_revision = revision + 2,
            groups = new[] { "dns" }, windows = (object?)null }, HttpStatusCode.OK);
        Assert.True(afterDowngrade["requires_agent_update"]!.GetValue<bool>());

        await Send("/policy", new { agent_id = agent, expected_revision = revision + 2,
            collection_policy = new { manage_windows_audit = false, manage_domain_root_sacl = false, audit_process_command_line = false } }, HttpStatusCode.OK);
        var restored = await CheckInAndReport();
        Assert.False(restored.Control.ManageWindowsAudit);
        Assert.Equal(0, simulatedWindows.ReadDcSetting(DcAuditPlan.PowerShell));
        Assert.Equal(0, simulatedWindows.ReadDcSetting(DcAuditPlan.Scheduler));
        Assert.Null(simulatedWindows.ReadDcSetting(DcAuditPlan.ScriptBlock));
        var restoredState = await State();
        Assert.Equal("restored", restoredState["report"]!["management_state"]!.GetValue<string>());
        Assert.True(JsonNode.DeepEquals(enabled["modules"], restoredState["modules"]));
        await Send("/policy", new { agent_id = agent, expected_revision = revision + 3,
            collection_policy = new { manage_windows_audit = true } }, HttpStatusCode.Conflict, "agent_audit_plan_required");

        var ldapRequest = new { agent_id = agent, expected_revision = revision + 3,
            groups = new[] { DcLdapAudit.Group }, windows = (object?)null };
        var ldapPreview = await Send("/audit-plan", ldapRequest, HttpStatusCode.OK);
        Assert.True(ldapPreview["requires_agent_update"]!.GetValue<bool>());
        await CheckInAndReport(ldap: true);
        var beforeLdap = await State();
        ldapPreview = await Send("/audit-plan", ldapRequest, HttpStatusCode.OK);
        Assert.True(ldapPreview["can_apply"]!.GetValue<bool>());
        Assert.False(ldapPreview["windows"]!["requested"]!.GetValue<bool>());
        Assert.Contains(Assert.Single(ldapPreview["tasks"]!.AsArray())!["checks"]!.AsArray(),
            check => check!["name"]!.ToString() == "ldap_interface_events" && check["audit_level"]!.GetValue<int>() == 2);
        int writes = simulatedWindows.Writes.Count;
        var ldapSaved = await Send("/audit-plan/apply", new { ldapRequest.agent_id, ldapRequest.expected_revision, ldapRequest.groups,
            ldapRequest.windows, plan_sha256 = ldapPreview["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var ldapApplied = await CheckInAndReport(ldap: true);
        Assert.Equal(ldapSaved["policy_revision"]!.GetValue<long>(), ldapApplied.Revision);
        Assert.All(DcLdapAudit.EventIds, code => Assert.Contains(code, AdDcConfig.Parse(ldapApplied.AdDc!, EventCatalog.Load()).AllowEventIds!));
        var savedLdap = await State();
        Assert.Equal(2, savedLdap["report"]![DcLdapAudit.ReportKey]!["interface_events"]!.GetValue<int>());
        AssertCollectionOnly(beforeLdap["control"], savedLdap["control"], ldapRequest.groups);
        Assert.Equal(writes, simulatedWindows.Writes.Count);
        var withoutLdap = await CheckInAndReport();
        Assert.DoesNotContain(AdDcConfig.Parse(withoutLdap.AdDc!, EventCatalog.Load()).AllowEventIds!, DcLdapAudit.EventIds.Contains);

        var newLogs = new { agent_id = agent, expected_revision = ldapApplied.Revision,
            groups = new[] { "dc_laps" }, windows = new { audit_event_channels = true } };
        var unsupported = await Send("/audit-plan", newLogs, HttpStatusCode.OK);
        Assert.True(unsupported["requires_agent_update"]!.GetValue<bool>());
        Assert.False(unsupported["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { newLogs.agent_id, newLogs.expected_revision, newLogs.groups, newLogs.windows,
            plan_sha256 = unsupported["plan_sha256"]!.ToString() }, HttpStatusCode.Conflict, "agent_audit_plan_agent_upgrade");
        simulatedWindows.Absent = DcCursor.DnsAudit;
        await CheckInAndReport(optionalLogs: true);
        var dnsRecords = new { newLogs.agent_id, newLogs.expected_revision, groups = new[] { "dns_records" }, newLogs.windows };
        var absent = await Send("/audit-plan", dnsRecords, HttpStatusCode.OK);
        Assert.True(absent["channel_unavailable"]!.GetValue<bool>());
        Assert.False(absent["can_apply"]!.GetValue<bool>());

        await ExpireWindowsReadback();
        var staleWindows = await Send("/audit-plan", dnsRecords, HttpStatusCode.OK);
        Assert.False(staleWindows["can_apply"]!.GetValue<bool>());
        Assert.True(staleWindows["awaiting_current_report"]!.GetValue<bool>());
        Assert.Null(staleWindows["channel_unavailable"]);
        Assert.All(Assert.Single(staleWindows["tasks"]!.AsArray())!["checks"]!.AsArray(),
            check => Assert.Equal("unknown", check!["state"]!.ToString()));
        await Send("/audit-plan/apply", new { dnsRecords.agent_id, dnsRecords.expected_revision, dnsRecords.groups, dnsRecords.windows,
            plan_sha256 = staleWindows["plan_sha256"]!.ToString() }, HttpStatusCode.Conflict, "agent_audit_plan_agent_check_pending");
        await CheckInAndReport(optionalLogs: true);
        var ready = await Send("/audit-plan", newLogs, HttpStatusCode.OK);
        Assert.True(ready["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { newLogs.agent_id, newLogs.expected_revision, newLogs.groups, newLogs.windows,
            plan_sha256 = ready["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var newPolicy = await CheckInAndReport(optionalLogs: true, ldap: true);
        Assert.True(newPolicy.AdDc!["channels"]![DcCursor.Laps]!.GetValue<bool>());
        Assert.False(newPolicy.AdDc["channels"]![DcCursor.DnsAudit]!.GetValue<bool>());
        Assert.All(DcLdapAudit.EventIds, id => Assert.Contains(id, AdDcConfig.Parse(newPolicy.AdDc, EventCatalog.Load()).AllowEventIds!));
        Assert.Equal(2, (await State())["report"]![DcLdapAudit.ReportKey]!["interface_events"]!.GetValue<int>());
        Assert.Equal([DcCursor.Laps], newPolicy.Control.DcAuditManagedEventChannels);
        Assert.Contains(DcCursor.Laps, simulatedWindows.Writes);
        Assert.DoesNotContain(DcCursor.DnsAudit, simulatedWindows.Writes);

        var savedModules = (await State())["modules"]!.DeepClone();
        var beforeLdapMsi = await CheckInAndReport(optionalLogs: true);
        Assert.True(JsonNode.DeepEquals(newPolicy.AdDc["channels"], beforeLdapMsi.AdDc!["channels"]));
        Assert.Contains(10031, AdDcConfig.Parse(beforeLdapMsi.AdDc!, EventCatalog.Load()).AllowEventIds!);
        Assert.DoesNotContain(AdDcConfig.Parse(beforeLdapMsi.AdDc!, EventCatalog.Load()).AllowEventIds!, DcLdapAudit.EventIds.Contains);
        Assert.Null((await State())["report"]![DcLdapAudit.ReportKey]);
        var downgraded = await CheckInAndReport(optionalLogs: false);
        Assert.Null(downgraded.AdDc);
        Assert.False(downgraded.Control.ManageWindowsAudit);
        Assert.Null(downgraded.Control.DcAuditGroups);
        Assert.True(JsonNode.DeepEquals(savedModules, (await State())["modules"]));
        var resumed = await CheckInAndReport(optionalLogs: true, ldap: true);
        Assert.True(JsonNode.DeepEquals(newPolicy.AdDc, resumed.AdDc));
        Assert.Equal([DcCursor.Laps], resumed.Control.DcAuditManagedEventChannels);
        simulatedWindows.Absent = DcCursor.Laps;
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        await CheckInAndReport(optionalLogs: true, ldap: true);
        var revokeLog = new { agent_id = agent, expected_revision = newPolicy.Revision,
            newLogs.groups, windows = new { audit_event_channels = false } };
        var revokePreview = await Send("/audit-plan", revokeLog, HttpStatusCode.OK);
        Assert.True(revokePreview["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { revokeLog.agent_id, revokeLog.expected_revision, revokeLog.groups, revokeLog.windows,
            plan_sha256 = revokePreview["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        simulatedWindows.Absent = null;
        var revoked = await CheckInAndReport(optionalLogs: true, ldap: true);
        Assert.Empty(revoked.Control.DcAuditManagedEventChannels);
        Assert.True(JsonNode.DeepEquals(newPolicy.AdDc, revoked.AdDc));
        Assert.Equal(0, simulatedWindows.ReadDcSetting(DcCursor.Laps));

        var certificatePlan = new { agent_id = agent, expected_revision = revoked.Revision,
            groups = new[] { DcKerberosCertificateAudit.Group }, windows = (object?)null };
        var oldAgent = await Send("/audit-plan", certificatePlan, HttpStatusCode.OK);
        Assert.True(oldAgent["requires_agent_update"]!.GetValue<bool>());
        Assert.False(oldAgent["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { certificatePlan.agent_id, certificatePlan.expected_revision, certificatePlan.groups,
            certificatePlan.windows, plan_sha256 = oldAgent["plan_sha256"]!.ToString() }, HttpStatusCode.Conflict, "agent_audit_plan_agent_upgrade");
        await CheckInAndReport(optionalLogs: true, ldap: true, certificates: true);
        var existing = await State();
        int existingWrites = simulatedWindows.Writes.Count;
        var confirm = await Send("/audit-plan", certificatePlan, HttpStatusCode.OK);
        Assert.True(confirm["can_apply"]!.GetValue<bool>());
        Assert.False(confirm["windows"]!["requested"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { certificatePlan.agent_id, certificatePlan.expected_revision, certificatePlan.groups,
            certificatePlan.windows, plan_sha256 = confirm["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var certificatesApplied = await CheckInAndReport(optionalLogs: true, ldap: true, certificates: true);
        var selectedIds = AdDcConfig.Parse(certificatesApplied.AdDc!, EventCatalog.Load()).AllowEventIds!;
        Assert.All(DcKerberosCertificateAudit.EventIds, id => Assert.Contains(id, selectedIds));
        Assert.True(JsonNode.DeepEquals(revoked.AdDc!["channels"], certificatesApplied.AdDc!["channels"]));
        AssertCollectionOnly(existing["control"], (await State())["control"], certificatePlan.groups);
        Assert.Equal(existingWrites, simulatedWindows.Writes.Count);
        var older = await CheckInAndReport(optionalLogs: true, ldap: true);
        Assert.True(JsonNode.DeepEquals(certificatesApplied.AdDc["channels"], older.AdDc!["channels"]));
        Assert.Equal(selectedIds.Except(DcKerberosCertificateAudit.EventIds).Order(),
            AdDcConfig.Parse(older.AdDc!, EventCatalog.Load()).AllowEventIds!.Order());
        Assert.True(JsonNode.DeepEquals(certificatesApplied.AdDc,
            (await CheckInAndReport(optionalLogs: true, ldap: true, certificates: true)).AdDc));

        var ntlmPlan = new { agent_id = agent, expected_revision = certificatesApplied.Revision,
            groups = new[] { "ntlm_dc" }, windows = new { audit_event_channels = true } };
        var oldClient = await Send("/audit-plan", ntlmPlan, HttpStatusCode.OK);
        Assert.False(oldClient["can_apply"]!.GetValue<bool>());
        await CheckInAndReport(true, true, true, ntlm: true);
        var ntlmPreview = await Send("/audit-plan", ntlmPlan, HttpStatusCode.OK);
        Assert.True(ntlmPreview["can_apply"]!.GetValue<bool>());
        Assert.Contains(Assert.Single(ntlmPreview["tasks"]!.AsArray())!["checks"]!.AsArray(),
            check => check!["name"]!.ToString() == "ntlm_generation" && check["state"]!.ToString() == "unknown");
        await Send("/audit-plan/apply", new { ntlmPlan.agent_id, ntlmPlan.expected_revision, ntlmPlan.groups,
            ntlmPlan.windows, plan_sha256 = ntlmPreview["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var activeNtlm = await CheckInAndReport(true, true, true, ntlm: true);
        Assert.True(activeNtlm.AdDc!["channels"]![DcCursor.Ntlm]!.GetValue<bool>());
        Assert.Equal([DcCursor.Ntlm], activeNtlm.Control.DcAuditManagedEventChannels);
        Assert.Equal(1, simulatedWindows.ReadDcSetting(DcCursor.Ntlm));
        var previousClient = await CheckInAndReport(true, true, true, ntlm: false);
        Assert.Null(previousClient.AdDc);
        Assert.Null(previousClient.Control.DcAuditGroups);
        var restoredNtlm = await CheckInAndReport(true, true, true, ntlm: true);
        Assert.True(JsonNode.DeepEquals(activeNtlm.AdDc, restoredNtlm.AdDc));

        var protocols = new { agent_id = agent, expected_revision = restoredNtlm.Revision,
            groups = new[] { "authentication_policies", "smb_server_audit" }, windows = (object?)null };
        // A pre-450 registration can be running a current MSI, with a valid DC subscription and no role.
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        await using (var legacyRole = new NpgsqlCommand("""
            update sli_agents set machine_role=null,rights_probe=rights_probe || '{"windows_product_type":"LanmanNT"}'::jsonb
            where id=@id
            """, owner))
        {
            legacyRole.Parameters.AddWithValue("id", agent);
            Assert.Equal(1, await legacyRole.ExecuteNonQueryAsync(ct));
        }
        async Task<JsonElement> LegacyCard()
        {
            await using var readTx = await app.BeginTransactionAsync(ct);
            var list = await new AgentManagementService(audit).ListAgentsAsync(app, readTx, agent.ToString("D"), "synthetic", ct);
            return Assert.Single(list.GetProperty("items").EnumerateArray());
        }
        await using (var check = await app.BeginTransactionAsync(ct))
        {
            var subject = await identities.AuthenticateAsync(app, check, certificate, false, ct);
            var wire = await control.CheckInAsync(app, check, subject, ct, dcAuditClientV1: true, optionalLogs: true,
                dcLdapAuditClientV1: true, dcCertificatesClientV1: true, ntlm: true, authSmb: true, authSmbManagement: true,
                dpapi: true, hostIntegrity: true, firewall: true);
            Assert.Null(wire[DcAuditPlan.AuthSmbCapability]);
            Assert.Null(wire[DcAuthSmbSettings.Capability]);
            Assert.True(wire["dc_ntlm_v1"]!.GetValue<bool>());
            Assert.True(JsonNode.DeepEquals(restoredNtlm.AdDc, AgentPolicy.Parse(wire, agent.ToString("D"), EventCatalog.Load()).AdDc));
            await check.CommitAsync(ct);
        }
        var unconfirmed = await LegacyCard();
        Assert.Equal("available", unconfirmed.GetProperty("dc_role_confirmation").GetString());
        Assert.False(unconfirmed.TryGetProperty(DcDpapiAudit.CapabilityKey, out _));
        var role = new { protocols.agent_id, protocols.expected_revision,
            expected_server_id = unconfirmed.GetProperty("server_id").GetInt64(), confirm_dc_role = true };
        await Send("/audit-plan", protocols, HttpStatusCode.Conflict, "agent_audit_plan_dc_required");
        await Send("/role", role, HttpStatusCode.Forbidden, "explicit_deny", deniedToken);
        await Send("/role", role with { expected_revision = role.expected_revision - 1 }, HttpStatusCode.Conflict, "agent_policy_revision_conflict");
        await Send("/role", role with { expected_server_id = role.expected_server_id + 1 }, HttpStatusCode.Conflict, "agent_dc_confirmation_conflict");
        await Send("/role", role with { confirm_dc_role = false }, HttpStatusCode.BadRequest, "invalid_agent_machine_role");
        await Send("/role", new { agent_id = agent, machine_role = "domain_controller" }, HttpStatusCode.NotFound, "agent_not_found");
        var legacyBefore = await State();
        int writesBefore = simulatedWindows.Writes.Count;
        Assert.Equal("pending", (await Send("/role", role, HttpStatusCode.OK))["status"]!.ToString());
        await Send("/role", role, HttpStatusCode.Conflict, "agent_dc_confirmation_conflict");
        await Send("/audit-plan", protocols, HttpStatusCode.Conflict, "agent_audit_plan_agent_check_pending");
        var roleSaved = await State();
        Assert.Equal(legacyBefore["audits"]!.GetValue<long>() + 1, roleSaved["audits"]!.GetValue<long>());
        foreach (string field in new[] { "control", "revision", "modules", "report" })
            Assert.True(JsonNode.DeepEquals(legacyBefore[field], roleSaved[field]), field);
        Assert.Equal("pending", (await LegacyCard()).GetProperty("dc_role_confirmation").GetString());
        // A policy acknowledgement alone cannot unlock a task without an actual Windows report.
        await using (var check = await app.BeginTransactionAsync(ct))
        {
            var subject = await identities.AuthenticateAsync(app, check, certificate, false, ct);
            var wire = await control.CheckInAsync(app, check, subject, ct, dcAuditClientV1: true, optionalLogs: true,
                dcLdapAuditClientV1: true, dcCertificatesClientV1: true, ntlm: true, authSmb: true, authSmbManagement: true, dpapi: true);
            Assert.True(wire["windows_product_type_required"]!.GetValue<bool>());
            var policy = AgentPolicy.Parse(wire, agent.ToString("D"), EventCatalog.Load());
            Assert.True(JsonNode.DeepEquals(restoredNtlm.AdDc, policy.AdDc));
            var ack = policy.Report("active");
            ack["windows_product_type"] = "LanmanNT";
            await control.ReportAsync(app, check, subject, ack, ct);
            await check.CommitAsync(ct);
        }
        await Send("/audit-plan", protocols, HttpStatusCode.Conflict, "agent_audit_plan_agent_check_pending");
        await using (var check = await app.BeginTransactionAsync(ct))
        {
            var subject = await identities.AuthenticateAsync(app, check, certificate, false, ct);
            var wire = await control.CheckInAsync(app, check, subject, ct, dcAuditClientV1: true, optionalLogs: true,
                dcLdapAuditClientV1: true, dcCertificatesClientV1: true, ntlm: true, authSmb: true, authSmbManagement: true, dpapi: true);
            var policy = AgentPolicy.Parse(wire, agent.ToString("D"), EventCatalog.Load());
            var ack = policy.Report("active");
            ack["windows_product_type"] = "LanmanNT";
            await control.ReportAsync(app, check, subject, ack, ct);
            await diagnostics.WindowsAuditAsync(app, check, subject, manager.Reconcile(policy, DateTimeOffset.UtcNow), ct);
            await check.CommitAsync(ct);
        }
        var confirmedCard = await LegacyCard();
        Assert.False(confirmedCard.TryGetProperty("dc_role_confirmation", out _));
        Assert.True(confirmedCard.GetProperty(DcDpapiAudit.CapabilityKey).GetBoolean());
        Assert.True(confirmedCard.GetProperty(DcAuditPlan.AuthSmbCapability).GetBoolean());
        Assert.True(confirmedCard.GetProperty(DcAuthSmbSettings.Capability).GetBoolean());
        Assert.Equal(writesBefore, simulatedWindows.Writes.Count);
        var legacyAfterRole = await CheckInAndReport(true, true, true, ntlm: true);
        Assert.True(JsonNode.DeepEquals(restoredNtlm.AdDc, legacyAfterRole.AdDc));
        Assert.True(JsonNode.DeepEquals(legacyBefore["control"], (await State())["control"]));
        var incompatible = await Send("/audit-plan", protocols, HttpStatusCode.OK);
        Assert.True(incompatible["requires_agent_update"]!.GetValue<bool>());
        simulatedWindows.SetExisting(DcCursor.AuthenticationPolicy, 1);
        await CheckInAndReport(true, true, true, ntlm: true, authSmb: true);
        var unavailable = await Send("/audit-plan", protocols, HttpStatusCode.OK);
        Assert.True(unavailable["channel_unavailable"]!.GetValue<bool>());
        Assert.False(unavailable["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { protocols.agent_id, protocols.expected_revision, protocols.groups, protocols.windows,
            plan_sha256 = unavailable["plan_sha256"]!.ToString() }, HttpStatusCode.Conflict, "agent_audit_channel_unavailable");

        simulatedWindows.SetExisting(DcCursor.SmbAudit, 1);
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        await CheckInAndReport(true, true, true, ntlm: true, authSmb: true);
        var explicitlyDenied = await State();
        await Send("/audit-plan", protocols, HttpStatusCode.Forbidden, "explicit_deny", deniedToken);
        Assert.True(JsonNode.DeepEquals(explicitlyDenied, await State()));
        await Send("/audit-plan", new { protocols.agent_id, protocols.expected_revision, protocols.groups,
            windows = new { audit_event_channels = true } }, HttpStatusCode.BadRequest, "invalid_agent_audit_plan");
        var protocolsPreview = await Send("/audit-plan", protocols, HttpStatusCode.OK);
        Assert.True(protocolsPreview["can_apply"]!.GetValue<bool>());
        var newChannels = protocolsPreview["collection"]!["channels"]!.AsArray().OfType<JsonObject>();
        Assert.Equal(DcAuditPlan.AuthenticationPolicyEvents, newChannels.Single(row => row["name"]!.ToString() == DcCursor.AuthenticationPolicy)
            ["event_ids_after"]!.AsArray().Select(id => id!.GetValue<int>()));
        Assert.True(JsonNode.DeepEquals(protocolsPreview["collection"]!["allow_event_ids_before"], protocolsPreview["collection"]!["allow_event_ids_after"]));
        await Send("/audit-plan/apply", new { protocols.agent_id, protocols.expected_revision, protocols.groups, protocols.windows,
            plan_sha256 = protocolsPreview["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var sources = new NpgsqlCommand("select name from log_sources where name=any(@channels)", db))
        {
            string[] channels = [DcCursor.SmbAudit, DcCursor.Ntlm, DcCursor.AuthenticationPolicy];
            sources.Parameters.AddWithValue("channels", channels);
            await using var reader = await sources.ExecuteReaderAsync(ct);
            var registered = new HashSet<string>();
            while (await reader.ReadAsync(ct)) registered.Add(reader.GetString(0));
            Assert.All(channels, channel => Assert.Contains(channel, registered));
        }
        var savedProtocols = await State();
        AssertCollectionOnly(explicitlyDenied["control"], savedProtocols["control"], protocols.groups);
        var currentProtocols = await CheckInAndReport(true, true, true, ntlm: true, authSmb: true);
        Assert.True(currentProtocols.AdDc!["channels"]![DcCursor.SmbAudit]!.GetValue<bool>());
        Assert.True(currentProtocols.AdDc["channels"]![DcCursor.AuthenticationPolicy]!.GetValue<bool>());
        Assert.True(currentProtocols.AdDc["channels"]![DcCursor.Ntlm]!.GetValue<bool>());
        Assert.DoesNotContain(simulatedWindows.Writes, DcCursor.AuthSmbLog);
        var oldProtocols = await CheckInAndReport(true, true, true, ntlm: true);
        Assert.Null(oldProtocols.AdDc);
        Assert.True(JsonNode.DeepEquals(savedProtocols["modules"], (await State())["modules"]));
        Assert.True(JsonNode.DeepEquals(currentProtocols.AdDc, (await CheckInAndReport(true, true, true, ntlm: true, authSmb: true)).AdDc));

        Task<AgentPolicy> Modern(bool management = true) => CheckInAndReport(true, true, true,
            ntlm: true, authSmb: true, authSmbManagement: management);
        long lastRevision = currentProtocols.Revision;
        var windowsOnly = new { agent_id = agent, expected_revision = lastRevision,
            groups = new[] { DcAuthSmbSettings.SmbGroup }, windows = new { audit_dc_smb_channel = true, audit_dc_smb1_access = true } };
        var oldManagement = await Send("/audit-plan", windowsOnly, HttpStatusCode.OK);
        Assert.True(oldManagement["requires_agent_update"]!.GetValue<bool>());

        simulatedWindows.SetExisting(DcCursor.SmbAudit, 0);
        simulatedWindows.Gpo = DcCursor.SmbAudit;
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        await Modern();
        var deniedWindows = await Send("/audit-plan", windowsOnly, HttpStatusCode.OK);
        Assert.False(deniedWindows["can_apply"]!.GetValue<bool>());
        Assert.True(deniedWindows["channel_unavailable"]!.GetValue<bool>());

        await ExpireWindowsReadback();
        var staleSmb = await Send("/audit-plan", windowsOnly, HttpStatusCode.OK);
        Assert.False(staleSmb["can_apply"]!.GetValue<bool>());
        Assert.True(staleSmb["awaiting_current_report"]!.GetValue<bool>());
        Assert.Null(staleSmb["channel_unavailable"]);
        Assert.All(Assert.Single(staleSmb["tasks"]!.AsArray())!["checks"]!.AsArray(),
            check => Assert.Equal("unknown", check!["state"]!.ToString()));
        await using (var readTx = await app.BeginTransactionAsync(ct))
        {
            var inventory = await new AgentManagementService(audit).ListAgentsAsync(app, readTx, agent.ToString("D"), "synthetic", ct);
            var listed = Assert.Single(inventory.GetProperty("items").EnumerateArray());
            Assert.False(listed.GetProperty("audit_plan_ready").GetBoolean());
            var smb = Assert.Single(listed.GetProperty("audit_plan_tasks").EnumerateArray(),
                task => task.GetProperty("group").GetString() == DcAuthSmbSettings.SmbGroup);
            Assert.Equal("unknown", smb.GetProperty("state").GetString());
            Assert.All(smb.GetProperty("checks").EnumerateArray(), check => Assert.Equal("unknown", check.GetProperty("state").GetString()));
        }
        await Send("/audit-plan/apply", new { windowsOnly.agent_id, windowsOnly.expected_revision, windowsOnly.groups, windowsOnly.windows,
            plan_sha256 = staleSmb["plan_sha256"]!.ToString() }, HttpStatusCode.Conflict, "agent_audit_plan_agent_check_pending");

        simulatedWindows.Gpo = DcAuthSmbSettings.Signing;
        simulatedWindows.Absent = DcAuthSmbSettings.Spn;
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        await Modern();
        var configuredWindows = await Send("/audit-plan", windowsOnly, HttpStatusCode.OK);
        Assert.True(configuredWindows["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { windowsOnly.agent_id, windowsOnly.expected_revision, windowsOnly.groups, windowsOnly.windows,
            plan_sha256 = configuredWindows["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var writeStart = simulatedWindows.Writes.Count;
        var enabledWindows = await Modern();
        Assert.Equal(new[] { DcCursor.SmbAudit, DcAuthSmbSettings.Smb1 }, simulatedWindows.Writes.Skip(writeStart));
        Assert.Equal(1, simulatedWindows.ReadDcSetting(DcCursor.SmbAudit));
        Assert.Equal(1, simulatedWindows.ReadDcSetting(DcAuthSmbSettings.Smb1));
        Assert.Equal(0, simulatedWindows.ReadDcSetting(DcAuthSmbSettings.Signing));
        Assert.True(enabledWindows.Control.ManageWindowsAudit);

        simulatedWindows.Absent = DcCursor.SmbAudit;
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        await Modern();
        var revokeAudit = new { agent_id = agent, expected_revision = enabledWindows.Revision,
            groups = windowsOnly.groups, windows = new { audit_dc_smb1_access = false } };
        var auditRestore = await Send("/audit-plan", revokeAudit, HttpStatusCode.OK);
        Assert.True(auditRestore["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { revokeAudit.agent_id, revokeAudit.expected_revision, revokeAudit.groups, revokeAudit.windows,
            plan_sha256 = auditRestore["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var auditRestored = await Modern();
        Assert.Equal(0, simulatedWindows.ReadDcSetting(DcAuthSmbSettings.Smb1));
        Assert.Equal([DcCursor.SmbAudit], auditRestored.Control.DcAuthSmbSettings);

        simulatedWindows.Absent = null;
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        await Modern();
        var revoke = new { agent_id = agent, expected_revision = auditRestored.Revision,
            groups = windowsOnly.groups, windows = new { audit_dc_smb_channel = false } };
        var previewRestore = await Send("/audit-plan", revoke, HttpStatusCode.OK);
        Assert.True(previewRestore["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { revoke.agent_id, revoke.expected_revision, revoke.groups, revoke.windows,
            plan_sha256 = previewRestore["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        var restoredWindows = await Modern();
        Assert.Equal(0, simulatedWindows.ReadDcSetting(DcCursor.SmbAudit));
        Assert.Equal(0, simulatedWindows.ReadDcSetting(DcAuthSmbSettings.Smb1));
        Assert.True(JsonNode.DeepEquals(currentProtocols.AdDc, restoredWindows.AdDc));
        Assert.Empty(restoredWindows.Control.DcAuthSmbSettings);
        var readOnlyClient = await Modern(false);
        Assert.True(JsonNode.DeepEquals(restoredWindows.AdDc, readOnlyClient.AdDc));
        Assert.DoesNotContain(DcAuthSmbSettings.SmbGroup, readOnlyClient.Control.DcAuditGroups ?? []);
        Assert.Contains("ntlm_dc", readOnlyClient.Control.DcAuditGroups ?? []);

        var dpapi = new { agent_id = agent, expected_revision = readOnlyClient.Revision,
            groups = new[] { DcDpapiAudit.Group }, windows = new { } };
        var dpapiUnavailable = await Send("/audit-plan", dpapi, HttpStatusCode.OK);
        Assert.True(dpapiUnavailable["requires_agent_update"]!.GetValue<bool>());
        await CheckInAndReport(true, true, true, true, authSmb: true, authSmbManagement: true, dpapi: true);
        var proposal = await Send("/audit-plan", dpapi, HttpStatusCode.OK);
        Assert.True(proposal["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { dpapi.agent_id, dpapi.expected_revision, dpapi.groups,
            dpapi.windows, plan_sha256 = proposal["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var dpapiEnabled = await CheckInAndReport(true, true, true, true, authSmb: true, authSmbManagement: true, dpapi: true);
        Assert.Contains(DcDpapiAudit.Group, dpapiEnabled.Control.DcAuditGroups!);
        Assert.All(DcDpapiAudit.EventIds, id => Assert.Contains(id, AdDcConfig.Parse(dpapiEnabled.AdDc!, EventCatalog.Load()).AllowEventIds!));
        var priorMsi = await CheckInAndReport(true, true, true, true, authSmb: true, authSmbManagement: true);
        Assert.DoesNotContain(DcDpapiAudit.Group, priorMsi.Control.DcAuditGroups!);
        Assert.Contains("ntlm_dc", priorMsi.Control.DcAuditGroups!);
        Assert.Empty(AdDcConfig.Parse(priorMsi.AdDc!, EventCatalog.Load()).AllowEventIds!.Intersect(DcDpapiAudit.EventIds));
        var resumedAudit = await CheckInAndReport(true, true, true, true, authSmb: true, authSmbManagement: true, dpapi: true);
        Assert.True(JsonNode.DeepEquals(dpapiEnabled.AdDc, resumedAudit.AdDc));

        Task<AgentPolicy> IntegrityCheckIn(bool support = true) => CheckInAndReport(true, true, true, true,
            authSmb: true, authSmbManagement: true, dpapi: true, hostIntegrity: support);
        var observe = new { agent_id = agent, expected_revision = resumedAudit.Revision, groups = HostIntegrityAudit.Groups, windows = (object?)null };
        Assert.True((await Send("/audit-plan", observe, HttpStatusCode.OK))["requires_agent_update"]!.GetValue<bool>());
        await IntegrityCheckIn();
        await Send("/audit-plan", new { observe.agent_id, observe.expected_revision, groups = new[] { HostIntegrityAudit.Boot }, windows = new { } },
            HttpStatusCode.BadRequest, "invalid_agent_audit_plan");
        var previousControl = (await State())["control"];
        var select = await Send("/audit-plan", observe, HttpStatusCode.OK);
        Assert.True(select["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan/apply", new { observe.agent_id, observe.expected_revision, observe.groups, observe.windows,
            plan_sha256 = select["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var integrity = await IntegrityCheckIn();
        AssertCollectionOnly(previousControl, (await State())["control"], observe.groups);
        Assert.All(HostIntegrityAudit.EventIds, code => Assert.Contains(code, AdDcConfig.Parse(integrity.AdDc!, EventCatalog.Load()).AllowEventIds!));
        Assert.Equal(0, simulatedWindows.Query([HostIntegrityAudit.DeviceRequirement.Guid])[HostIntegrityAudit.DeviceRequirement.Guid]);

        simulatedWindows.InheritedAuditGuid = HostIntegrityAudit.DeviceRequirement.Guid;
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        await IntegrityCheckIn();
        var manage = new { agent_id = agent, expected_revision = integrity.Revision, groups = new[] { HostIntegrityAudit.Devices }, windows = new { } };
        var managePlan = await Send("/audit-plan", manage, HttpStatusCode.OK);
        var group = Assert.Single(managePlan["tasks"]!.AsArray())!;
        Assert.Equal("managed_by_gpo", Assert.Single(group["checks"]!.AsArray(), row => row?["name"]?.ToString() == "pnp_activity")!["state"]!.ToString());
        await Send("/audit-plan/apply", new { manage.agent_id, manage.expected_revision, manage.groups, manage.windows,
            plan_sha256 = managePlan["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
        var confirmed = await IntegrityCheckIn();
        Assert.Contains(HostIntegrityAudit.Devices, confirmed.Control.DcAuditGroups!);
        Assert.Equal(0, simulatedWindows.Query([HostIntegrityAudit.DeviceRequirement.Guid])[HostIntegrityAudit.DeviceRequirement.Guid]);
        Assert.Empty(AdDcConfig.Parse((await IntegrityCheckIn(false)).AdDc!, EventCatalog.Load()).AllowEventIds!.Intersect(HostIntegrityAudit.EventIds));
        var afterIntegrity = await IntegrityCheckIn();
        Assert.True(JsonNode.DeepEquals(confirmed.AdDc, afterIntegrity.AdDc));

        Task<AgentPolicy> FirewallCheckIn(bool support = true) => CheckInAndReport(true, true, true, true,
            authSmb: true, authSmbManagement: true, dpapi: true, hostIntegrity: true, firewall: support);
        object FirewallRequest(AgentPolicy saved, string task) => new
        {
            agent_id = agent, expected_revision = saved.Revision, groups = new[] { task }, windows = (object?)null,
        };
        async Task<JsonNode> SaveFirewall(AgentPolicy saved, string task)
        {
            var proposed = await Send("/audit-plan", FirewallRequest(saved, task), HttpStatusCode.OK);
            Assert.True(proposed["can_apply"]!.GetValue<bool>());
            await Send("/audit-plan/apply", new { agent_id = agent, expected_revision = saved.Revision, groups = new[] { task },
                windows = (object?)null, plan_sha256 = proposed["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
            return proposed;
        }

        Assert.True((await Send("/audit-plan", FirewallRequest(afterIntegrity, DcFirewallAudit.Blocks), HttpStatusCode.OK))
            ["requires_agent_update"]!.GetValue<bool>());
        await Send("/audit-plan", FirewallRequest(afterIntegrity, DcFirewallAudit.Blocks), HttpStatusCode.Forbidden, "explicit_deny", deniedToken);
        simulatedWindows.Gpo = DcFirewallAudit.Channel;
        simulatedWindows.InheritedAuditGuid = DcFirewallAudit.RejectedConnections.Guid;
        var modernFirewall = await FirewallCheckIn();
        var blockedChannel = await Send("/audit-plan", FirewallRequest(modernFirewall, DcFirewallAudit.Operational), HttpStatusCode.OK);
        Assert.True(blockedChannel["channel_unavailable"]!.GetValue<bool>());
        Assert.False(blockedChannel["can_apply"]!.GetValue<bool>());
        await Send("/audit-plan", new { agent_id = agent, expected_revision = modernFirewall.Revision,
            groups = new[] { DcFirewallAudit.Blocks }, windows = new { } }, HttpStatusCode.BadRequest, "invalid_agent_audit_plan");
        var oldControl = (await State())["control"];
        await SaveFirewall(modernFirewall, DcFirewallAudit.Blocks);
        var blockedFlow = await FirewallCheckIn();
        Assert.DoesNotContain(DcFirewallAudit.Blocks, blockedFlow.Control.DcAuditGroups ?? []);
        Assert.Equal(0, simulatedWindows.Query([DcFirewallAudit.RejectedConnections.Guid])[DcFirewallAudit.RejectedConnections.Guid]);
        var report = (await State())["report"]!["families"]!["domain_controller"]!["required"]!.AsArray();
        Assert.Equal("managed_by_gpo", Assert.Single(report, row => row?["subcategory"]?.ToString() == DcFirewallAudit.RejectedConnections.Name)!["state"]!.ToString());
        Assert.DoesNotContain(5157, AdDcConfig.Parse((await FirewallCheckIn(false)).AdDc!, EventCatalog.Load()).AllowEventIds!);

        simulatedWindows.SetExisting(DcFirewallAudit.Channel, 1);
        manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
        await FirewallCheckIn();
        await SaveFirewall(blockedFlow, DcFirewallAudit.Operational);
        var operationalFirewall = await FirewallCheckIn();
        Assert.True(AdDcConfig.Parse(operationalFirewall.AdDc!, EventCatalog.Load()).Channels[DcFirewallAudit.Channel]);
        AssertCollectionOnly(oldControl, (await State())["control"], [DcFirewallAudit.Blocks, DcFirewallAudit.Operational]);
        Assert.DoesNotContain(DcFirewallAudit.Channel, simulatedWindows.Writes);
        Assert.Null((await FirewallCheckIn(false)).AdDc);
        Assert.True(JsonNode.DeepEquals(operationalFirewall.AdDc, (await FirewallCheckIn()).AdDc));

        simulatedWindows.InheritedAuditGuid = null;
        Task<AgentPolicy> AdwsCheckIn() => CheckInAndReport(true, true, true, true,
            authSmb: true, authSmbManagement: true, dpapi: true, hostIntegrity: true, firewall: true, adws: true);
        async Task<AgentPolicy> SetAdws(bool enable)
        {
            var current = await AdwsCheckIn();
            var groups = new[] { DcAuditPlan.Adws };
            var windows = new JsonObject { [DcAuditPlan.AdwsConsent] = enable };
            if (enable) windows[AgentDcAuditPlanService.AdwsThreshold] = 12;
            var preview = await Send("/audit-plan", new { agent_id = agent, expected_revision = current.Revision,
                groups, windows }, HttpStatusCode.OK);
            Assert.True(preview["can_apply"]!.GetValue<bool>());
            await Send("/audit-plan/apply", new { agent_id = agent, expected_revision = current.Revision,
                groups, windows, plan_sha256 = preview["plan_sha256"]!.ToString() }, HttpStatusCode.OK);
            return await AdwsCheckIn();
        }
        var enabledAdws = await SetAdws(true);
        Assert.Contains(5156, AdDcConfig.Parse(enabledAdws.AdDc!, EventCatalog.Load()).AllowEventIds!);
        Assert.Equal(1, simulatedWindows.Query([DcFirewallAudit.RejectedConnections.Guid])[DcFirewallAudit.RejectedConnections.Guid]);
        Assert.DoesNotContain(5156, AdDcConfig.Parse((await FirewallCheckIn()).AdDc!, EventCatalog.Load()).AllowEventIds!);
        var restoredAdws = await SetAdws(false);
        Assert.DoesNotContain(5156, AdDcConfig.Parse(restoredAdws.AdDc!, EventCatalog.Load()).AllowEventIds!);
        Assert.Contains(5157, AdDcConfig.Parse(restoredAdws.AdDc!, EventCatalog.Load()).AllowEventIds!);
        Assert.Equal(0, simulatedWindows.Query([DcFirewallAudit.RejectedConnections.Guid])[DcFirewallAudit.RejectedConnections.Guid]);

        var active = await AdwsCheckIn();
        var toRemove = active.Control.DcAuditGroups!.ToArray();
        Assert.NotEmpty(toRemove);
        foreach (var remove in new[] { toRemove.Take(1).ToArray(), toRemove.Skip(1).ToArray() }.Where(items => items.Length > 0))
        {
            var body = new JsonObject { ["agent_id"] = agent.ToString(), ["expected_revision"] = active.Revision,
                ["groups"] = new JsonArray(), ["remove_groups"] = JsonSerializer.SerializeToNode(remove), ["windows"] = null };
            var plan = await Send("/audit-plan", body, HttpStatusCode.OK);
            Assert.True(plan["supports_group_removal"]!.GetValue<bool>());
            Assert.True(plan["can_apply"]!.GetValue<bool>());
            body["plan_sha256"] = new string('0', 64);
            await Send("/audit-plan/apply", body, HttpStatusCode.Conflict, "agent_audit_plan_changed");
            body["plan_sha256"] = plan["plan_sha256"]!.ToString();
            await Send("/audit-plan/apply", body, HttpStatusCode.Forbidden, "explicit_deny", deniedToken);
            await Send("/audit-plan/apply", body, HttpStatusCode.OK);
            await Send("/audit-plan/apply", body, HttpStatusCode.Conflict, "agent_policy_revision_conflict");
            manager = new WindowsAuditManager(Path.Combine(fixture.Pg.Root, "audit"), new PhysicalDurableFiles(), simulatedWindows);
            active = await AdwsCheckIn();
            Assert.Empty((active.Control.DcAuditGroups ?? []).Intersect(remove));
        }
        Assert.False(active.Control.ManageWindowsAudit);
        Assert.Contains(4624, AdDcConfig.Parse(active.AdDc!, EventCatalog.Load()).AllowEventIds!);
    }

    private static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    internal static async Task CheckPrivateHistory(NpgsqlConnection db, Guid id, long revision, bool workstation, CancellationToken ct)
    {
        await using var tx = await db.BeginTransactionAsync(ct);
        async Task<string> History()
        {
            await using var query = new NpgsqlCommand("""
                select jsonb_build_array(
                    (select jsonb_agg(details order by id) from sli_agent_audit where target=@id),
                    (select jsonb_agg(details_json order by id) from access_audit_v4 where action='agent_collection_update' and target_key=@id),
                    (select jsonb_agg(changes order by id) from action_journal673 where object_key=@id))::text
                """, db, tx);
            query.Parameters.AddWithValue("id", id.ToString());
            return (string)(await query.ExecuteScalarAsync(ct))!;
        }
        var before = await History();
        var audit = new AgentControlAudit();
        var service = new AgentPolicyService(audit);
        var changes = workstation
            ? new JsonObject { [AgentWorkstationAuditConsent.RemovedKey] = new JsonArray() }
            : new JsonObject { [AgentDcAuditPlanService.JournalKey] = new JsonObject() };
        var body = JsonSerializer.SerializeToElement(new { agent_id = id, expected_revision = revision, collection_policy = changes });
        if (workstation) await service.UpdateWorkstationAuditPlanAsync(db, tx, body, "session:1", ct);
        else await service.UpdateAuditPlanAsync(db, tx, body, "session:1", ct);
        Assert.DoesNotContain(AgentDcAuditPlanService.JournalKey, before);
        Assert.DoesNotContain(AgentWorkstationAuditConsent.RemovedKey, before);
        Assert.Empty(audit.Changes);
        Assert.Equal(before, await History());
    }

    internal sealed class ObservedWindows : IWindowsAuditApi
    {
        public (int Build, int Ubr)? Patch { get; set; }
        public (int Build, int Ubr)? ReadDcPatch() => Patch;
        public Guid[] Keys { get; set; } = [];
        public Guid[] BackupKeyObjects() => Keys;
        private readonly Dictionary<string, int> masks = [];
        private readonly Dictionary<string, int?> settings = new() { [DcAuditPlan.ScriptBlock] = null };
        public List<string> Writes { get; } = [];
        public List<string> MaskWrites { get; } = [];
        public bool IsSystem => true;
        public int? CommandLine { get; set; }
        public bool? DomainAuditPolicy() => Policies.Count > 0 || InheritedAuditGuid is not null;
        public string Ownership() => "ok";
        public string? InheritedAuditGuid { get; set; }
        public Dictionary<string, string> Policies { get; } = [];
        public string Ownership(IReadOnlyCollection<string> guids) => PolicyNames(guids).Count > 0 ? "managed_by_gpo" : "ok";
        public IReadOnlyDictionary<string, string> PolicyNames(IReadOnlyCollection<string> guids)
        {
            var names = Policies.Where(pair => guids.Contains(pair.Key)).ToDictionary();
            if (InheritedAuditGuid is string guid && guids.Contains(guid)) names[guid] = "Synthetic inherited policy";
            return names;
        }
        public string CommandLineOwnership() => "ok";
        public string? Gpo { get; set; }
        public int? SettingOwnershipError { get; set; }
        public string DcSettingOwnership(string name) => name == DcAuditPlan.ModuleLogging && SettingOwnershipError.HasValue
            ? "unknown" : name == Gpo ? "managed_by_gpo" : "ok";
        public DomainRootAuditSnapshot ReadDomainRootAudit() => new("example.test", "synthetic", false);
        public Dictionary<string, int> Query(IReadOnlyCollection<string> guids) => guids.ToDictionary(guid => guid, guid => masks.GetValueOrDefault(guid));
        public void Set(IReadOnlyDictionary<string, int> changes)
        {
            MaskWrites.AddRange(changes.Keys);
            foreach (var change in changes) if (change.Key != IgnoreGuid) masks[change.Key] = change.Value;
        }
        public string? Absent { get; set; }
        public void SetExisting(string name, int value) => settings[name] = value;
        public string? Denied { get; init; }
        public string? RefuseRestore { get; set; }
        public string? IgnoreGuid { get; set; }
        public bool IgnoreWrite { get; set; }
        public string? FailAfterWrite { get; init; }
        public int? ReadDcSetting(string name) => name == Denied ? throw new UnauthorizedAccessException()
            : name == Absent ? throw new NotSupportedException("wrapped", new System.ComponentModel.Win32Exception(1234))
            : name == FailAfterWrite && Writes.Contains(name) ? throw new NotSupportedException()
            : settings.GetValueOrDefault(name, 0);
        public DcLdapAudit.RegistryObservation ReadLdapAudit() => new(2, 1, 0);
        public void SetDcSetting(string name, int? expected, int? value)
        {
            Assert.Equal(expected, ReadDcSetting(name));
            if (name == RefuseRestore) throw new NotSupportedException("wrapped", new System.ComponentModel.Win32Exception(5));
            Writes.Add(name);
            if (!IgnoreWrite) settings[name] = value;
        }
    }
}
