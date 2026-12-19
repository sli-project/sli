using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Sli.Server.Hosting;
using Sli.Server.Semantic;
using System.Xml;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentCollectionProfileTests
{
    private static readonly Guid Host = Guid.Parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    private static JsonObject Domain() => new() { ["domain_sid"]="S-1-5-21-100000001-200000002-300000003", ["fqdn"]="example.test" };

    [Fact]
    public void Default_profile_does_not_start_workstation_collection()
    {
        var config = new ConfigurationBuilder().Build();
        Assert.Empty(AgentEnrollmentService.DefaultModules(config,"workstation",Host,"fixture",null));
    }

    [Fact]
    public void Beta_dc_collects_journal_and_domain_bound_snapshots()
    {
        var modules = AgentEnrollmentService.DefaultModules(new ConfigurationBuilder().Build(),"domain_controller",Host,"fixture",Domain());
        var journal = modules.OfType<JsonObject>().Single(m=>m["module_id"]!.GetValue<string>()=="sli.windows.ad-dc");
        var dc = AdDcConfig.Parse(journal["config"]!.AsObject(),EventCatalog.Load());
        Assert.Contains(4625,dc.AllowEventIds!);
        Assert.Contains(4769,dc.AllowEventIds!);
        Assert.Contains(5136,dc.AllowEventIds!);
        Assert.Contains(4727,dc.AllowEventIds!);
        Assert.Contains(4741,dc.AllowEventIds!);
        Assert.DoesNotContain(4772,dc.AllowEventIds!);
        foreach (var module in new[] { SnapshotPolicy.Ad, SnapshotPolicy.Gpo })
        {
            var assignment=modules.OfType<JsonObject>().Single(m=>m["module_id"]!.GetValue<string>()==module);
            var policy=SnapshotPolicy.Parse(module,assignment["config"]!.AsObject());
            Assert.Equal("example.test",policy.Config["domain_dns"]!.GetValue<string>());
            Assert.Equal(Host.ToString(),policy.SourceId);
            if(module==SnapshotPolicy.Ad) Assert.DoesNotContain("ad_vpn_membership",policy.Families);
        }
        Assert.DoesNotContain(modules.OfType<JsonObject>(),m=>m["module_id"]!.GetValue<string>() is "sli.workstations" or "sli.file-audit" or "sli.nps-eventlog" or "sli.radius-accounting");
        AgentModuleAssignmentRules.ValidateChannelOwnership(modules);
    }

    [Fact]
    public void Initial_beta_assignment_is_usable_before_capability_and_can_expand_by_plan()
    {
        var catalog = EventCatalog.Load();
        var modules = AgentEnrollmentService.DefaultModules(null, "domain_controller", Host, "fixture", null);
        var agent = new JsonObject
        {
            ["id"] = Host.ToString(), ["policy_revision"] = 2, ["rights_probe"] = new JsonObject(),
            ["assigned_modules"] = modules, ["collection_policy"] = new JsonObject {
                [AgentDcAuditConsent.RegistrationKey] = Host.ToString(),
                ["dc_audit_groups"] = JsonSerializer.SerializeToNode(DcAuditPlan.CoreGroups) },
        };
        AgentPolicy Receive(bool current) => AgentPolicy.Parse(AgentClientPolicy.CheckIn(agent, false,
            dcAuditClientV1: current, optionalLogs: current, dcLdapAuditClientV1: current, dcCertificatesClientV1: current, ntlm: current, netlogonEvents: current, adminEvents: current), Host.ToString(), catalog);
        var original = modules.ToJsonString();
        var legacy = AdDcConfig.Parse(Assert.IsType<JsonObject>(Receive(false).AdDc), catalog);
        Assert.Equal(DcCursor.Channels, legacy.RotationChannels);
        var ids = Assert.IsAssignableFrom<IReadOnlyCollection<int>>(legacy.AllowEventIds);
        Assert.Contains(4624, ids);
        Assert.Contains(5136, ids);
        Assert.Contains(4794, ids);
        Assert.Empty(ids.Intersect(new[] { 1058, 1988, 2042, 2087, 2088, 2095, 2213, 4012, 4602, 4604, 4930, 6144, 6145,
            513, 514, 515, 516, 517, 518, 519, 520, 10031, 10043, 10044 }));
        Assert.Empty(ids.Intersect(DcAuditPlan.NtlmEvents));
        Assert.Empty(ids.Intersect(DcAuditPlan.ShareIds));
        Assert.DoesNotContain(4773, ids);
        Assert.DoesNotContain(ids, DcAuditPlan.ExplicitEventIds.Contains);
        var currentConfig = AdDcConfig.Parse(Receive(true).AdDc, catalog);
        Assert.Empty(DcAuditPlan.EventIds(DcAuditPlan.CoreGroups).Except(currentConfig.AllowEventIds!));
        Assert.True(currentConfig.Channels[DcAuditPlan.PowerShell]);
        Assert.Contains(4104, currentConfig.AllowEventIds!);
        Assert.DoesNotContain(4103, currentConfig.AllowEventIds!);
        Assert.False(currentConfig.Channels[DcAuditPlan.DnsServer]);
        var plan = AgentDcAuditPlanService.Plan(Receive(true).AdDc!, agent["collection_policy"]!.AsObject(),
            JsonSerializer.SerializeToElement(new[] { "replication", "group_policy", "dfsr", DcLdapAudit.Group, DcKerberosCertificateAudit.Group, DcDpapiAudit.Group,
                HostIntegrityAudit.Boot, HostIntegrityAudit.Integrity, HostIntegrityAudit.Devices }),
            JsonSerializer.SerializeToElement<object?>(null));
        var expanded = AdDcConfig.Parse(Assert.IsType<JsonObject>(plan.Config), catalog);
        Assert.Equal(DcCursor.DfsChannels, expanded.RotationChannels);
        int[] requestedExplicit = [.. DcLdapAudit.EventIds, .. DcKerberosCertificateAudit.EventIds,
            .. DcDpapiAudit.EventIds, .. HostIntegrityAudit.EventIds];
        Assert.Empty(new[] { 1058, 2087, 2213, 4012, 4602, 4604, 4930, 6144, 6145 }.Concat(requestedExplicit).Except(expanded.AllowEventIds!));
        Assert.Empty(expanded.AllowEventIds!.Intersect(DcFirewallAudit.EventIds));
        Assert.DoesNotContain(5156, expanded.AllowEventIds!);
        var adws = AgentDcAuditPlanService.Plan(Receive(true).AdDc!, agent["collection_policy"]!.AsObject(),
            JsonSerializer.SerializeToElement(new[] { DcAuditPlan.Adws }),
            JsonSerializer.SerializeToElement(new JsonObject { [DcAuditPlan.AdwsConsent] = true }));
        var optedIn = AdDcConfig.Parse(Assert.IsType<JsonObject>(adws.Config), catalog);
        Assert.Contains(5156, optedIn.AllowEventIds!);
        Assert.Empty(optedIn.AllowEventIds!.Intersect(DcFirewallAudit.EventIds));
        Assert.Equal(original, modules.ToJsonString());
    }

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(9)]
    public void Independent_dc_capabilities_filter_only_the_response_and_restore_the_original_checkpoint(int core)
    {
        var catalog = EventCatalog.Load();
        foreach (bool extension in new[] { false, true })
        {
            var channels = DcCursor.SupportedChannels.Take(core).ToDictionary(name => name, _ => true);
            if (extension) channels.Add(DcCursor.Ntlm, true);
            int[] ids = [4624, .. DcAuditPlan.ExplicitEventIds, .. (extension ? DcAuditPlan.NtlmEvents : Array.Empty<int>())];
            var config = JsonSerializer.SerializeToNode(new { source_name = "fixture", connect_address = "localhost",
                channels, allow_event_ids = ids });
            var checkpoint = new DcCursor();
            checkpoint.Progress.Add(channels.Keys.Last(), new ChannelProgress(42, "saved", "fixture"));
            var agent = new JsonObject
            {
                ["id"] = Host.ToString(), ["policy_revision"] = 7, ["source_host_id"] = Host.ToString(),
                ["assigned_modules"] = new JsonArray(new JsonObject
                    { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = config }),
                ["runtime_resume"] = new JsonObject { [AdDcModule.ModuleId] =
                    new JsonObject { ["generation"] = "fixture", ["cursor_after"] = checkpoint.ToCursor().ToJson() } },
                ["rights_probe"] = new JsonObject(), ["collection_policy"] = new JsonObject(),
            };
            var original = agent.ToJsonString();
            for (int mask = 0; mask < 128; mask++)
            {
                bool plan = (mask & 1) != 0, optional = (mask & 2) != 0, ntlm = (mask & 4) != 0;
                bool ldap = (mask & 8) != 0, certificates = (mask & 16) != 0, dpapi = (mask & 32) != 0;
                bool integrity = plan && (mask & 64) != 0;
                var response = AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: plan, optionalLogs: optional,
                    dcLdapAuditClientV1: ldap, dcCertificatesClientV1: certificates, ntlm: ntlm, ntlmAudit: true, dpapi: dpapi, hostIntegrity: integrity);
                var policy = AgentPolicy.Parse(response, Host.ToString(), catalog);
                Assert.Equal(plan && optional && ntlm, policy.NtlmDcLog);
                Assert.Equal(plan && ldap, policy.DcLdapAuditReportV1);
                var cursors = response["runtime_handoff"]!["cursors"]!.AsObject();
                bool compatible = (core < 7 || plan) && (core < 9 || plan && optional) && (!extension || plan && optional && ntlm);
                Assert.Equal(compatible, policy.AdDc is not null);
                Assert.Equal(compatible, cursors.ContainsKey(AdDcModule.ModuleId));
                if (compatible)
                {
                    Assert.True(JsonNode.DeepEquals(agent["runtime_resume"], cursors));
                    var delivered = AdDcConfig.Parse(policy.AdDc, catalog);
                    Assert.Equal(channels.Keys, delivered.RotationChannels);
                    Assert.Contains(4624, delivered.AllowEventIds!);
                    Assert.All(DcLdapAudit.EventIds, id => Assert.Equal(plan && ldap, delivered.AllowEventIds!.Contains(id)));
                    Assert.All(DcKerberosCertificateAudit.EventIds, id => Assert.Equal(plan && certificates, delivered.AllowEventIds!.Contains(id)));
                    Assert.All(DcDpapiAudit.EventIds, id => Assert.Equal(plan && dpapi, delivered.AllowEventIds!.Contains(id)));
                    Assert.All(HostIntegrityAudit.EventIds, id => Assert.Equal(integrity, delivered.AllowEventIds!.Contains(id)));
                    Assert.All(DcAuditPlan.NtlmEvents, id => Assert.Equal(extension, delivered.AllowEventIds!.Contains(id)));
                }
                Assert.Equal(original, agent.ToJsonString());
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Dpapi_selection_materializes_the_explicit_filter_even_on_full_profiles(bool protocols)
    {
        var catalog = EventCatalog.Load();
        var channels = new JsonObject { ["Security"] = true, ["System"] = true, ["Directory Service"] = true };
        if (protocols) { channels[DcCursor.AuthenticationPolicy] = true; channels[DcCursor.SmbAudit] = true; }
        var original = new JsonObject { ["source_name"] = "fixture", ["connect_address"] = "localhost", ["channels"] = channels };
        var preview = AgentDcAuditPlanService.Plan(original, new JsonObject(),
            JsonSerializer.SerializeToElement(new[] { DcDpapiAudit.Group }), JsonSerializer.SerializeToElement<object?>(null));
        Assert.Empty(preview.Policy);
        var configured = Assert.IsType<JsonObject>(preview.Config);
        Assert.True(JsonNode.DeepEquals(original["channels"], configured["channels"]));
        var ids = AdDcConfig.Parse(configured, catalog).AllowEventIds!;
        Assert.Equal(DcDpapiAudit.EventIds, ids.Intersect(DcAuditPlan.ExplicitEventIds).Order());
        Assert.Contains(4624, ids);
        Assert.DoesNotContain(106, ids);
        Assert.Empty(ids.Intersect(DcAuditPlan.AuthSmbNewIds));
        Assert.Empty(ids.Intersect(DcFirewallAudit.EventIds));
        Assert.Null(original["allow_event_ids"]);
    }

    [Fact]
    public void Firewall_tasks_are_separate_collection_only_choices()
    {
        var config = new JsonObject { ["source_name"] = "fixture", ["connect_address"] = "localhost" };
        var windows = JsonSerializer.SerializeToElement<object?>(null);
        var catalog = EventCatalog.Load();
        var selected = new (string Group, int[] Added, bool Operational)[]
        {
            (DcFirewallAudit.Policy, DcFirewallAudit.PolicyIds, false),
            (DcFirewallAudit.Blocks, DcFirewallAudit.BlockIds, false),
            (DcFirewallAudit.Operational, DcFirewallAudit.OperationalIds, true)
        };
        foreach (var (group, expected, operational) in selected)
        {
            var preview = AgentDcAuditPlanService.Plan(config, [], JsonSerializer.SerializeToElement(new[] { group }), windows);
            Assert.Empty(preview.Policy);
            var result = AdDcConfig.Parse(preview.Config, catalog);
            Assert.Equal(expected, result.AllowEventIds!.Intersect(DcFirewallAudit.EventIds).Order());
            Assert.Equal(operational, result.Channels.GetValueOrDefault(DcFirewallAudit.Channel));
            Assert.Contains(4624, result.AllowEventIds!);
        }
        Assert.Empty(AgentEnrollmentService.BetaEventIds().Intersect(DcFirewallAudit.EventIds));
    }

    [Fact]
    public void Boot_collection_adds_only_4826_and_keeps_os_policy_untouched()
    {
        var config = new JsonObject { ["source_name"] = "fixture", ["connect_address"] = "localhost" };
        var options = JsonSerializer.SerializeToElement(new[] { HostIntegrityAudit.Boot });
        var preview = AgentDcAuditPlanService.Plan(config, new JsonObject(), options, JsonSerializer.SerializeToElement<object?>(null));
        Assert.Empty(preview.Policy);
        var ids = AdDcConfig.Parse(preview.Config, EventCatalog.Load()).AllowEventIds!;
        Assert.Equal(new[] { 4826 }, ids.Intersect(DcAuditPlan.ExplicitEventIds));
    }

    [Fact]
    public void Unbound_dc_does_not_invent_a_domain_for_snapshots()
    {
        var modules=AgentEnrollmentService.DefaultModules(new ConfigurationBuilder().Build(),"domain_controller",Host,"fixture",null);
        Assert.DoesNotContain(modules.OfType<JsonObject>(),m=>m["module_id"]!.GetValue<string>() is SnapshotPolicy.Ad or SnapshotPolicy.Gpo);
    }

    [Theory]
    [InlineData("workstation","sli.workstations")]
    [InlineData("domain_controller","sli.windows.ad-dc")]
    public void Full_preserves_previous_default_assignments(string role,string expected)
    {
        var config=new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> { ["Sli:CollectionProfile"]="full" }).Build();
        var module=Assert.IsType<JsonObject>(Assert.Single(AgentEnrollmentService.DefaultModules(config,role,Host,"fixture",Domain())));
        Assert.Equal(expected,module["module_id"]!.GetValue<string>());
        Assert.Null(module["config"]!["allow_event_ids"]);
    }

    [Fact]
    public void Invalid_profile_cannot_silently_enable_full_collection()
    {
        var config=new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> { ["Sli:CollectionProfile"]="ful" }).Build();
        Assert.Throws<ServerConfigurationException>(()=>AgentEnrollmentService.DefaultModules(config,"workstation",Host,"fixture",null));
    }

    [Theory]
    [InlineData(1104,true,true)]
    [InlineData(4625,true,true)]
    [InlineData(4727,true,true)]
    [InlineData(4741,true,true)]
    [InlineData(5136,true,true)]
    [InlineData(4662,true,true)]
    [InlineData(4706,true,true)]
    [InlineData(4707,true,true)]
    [InlineData(4713,true,true)]
    [InlineData(4716,true,true)]
    [InlineData(4739,true,true)]
    [InlineData(4743,true,true)]
    [InlineData(4765,true,true)]
    [InlineData(4766,true,true)]
    [InlineData(4794,true,true)]
    [InlineData(5137,true,true)]
    [InlineData(5141,true,true)]
    [InlineData(5142,true,true)]
    [InlineData(5143,true,true)]
    [InlineData(5144,true,true)]
    [InlineData(5140,false,false)]
    [InlineData(5145,false,false)]
    [InlineData(4634,true,true)]
    [InlineData(4772,false,false)]
    [InlineData(4663,false,false)]
    public void Both_profiles_collect_only_table_events_that_the_server_accepts(int id,bool beta,bool full)
    {
        var catalog=EventCatalog.Load();
        var cursor=ChannelProgress.Start("fixture");
        var document=new XmlDocument();
        document.LoadXml($"<Event><System><EventID>{id}</EventID></System></Event>");
        var readable=document.SelectNodes(EventQueries.Build("Security",cursor,catalog))!.Count>0;
        var provider = Provider(id);
        Assert.Equal(beta,readable && catalog.Contains("Security",provider,id) && AgentEnrollmentService.BetaEventIds().Contains(id));
        Assert.Equal(full,readable && catalog.Contains("Security",provider,id));
        foreach(var (profile,expected) in new[] { ("beta",beta),("full",full) })
        {
            var configuration=new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> { ["Sli:CollectionProfile"]=profile }).Build();
            var assignment=AgentEnrollmentService.DefaultModules(configuration,"domain_controller",Host,"fixture",null)[0]!;
            var config=AdDcConfig.Parse(assignment["config"]!.AsObject(),catalog);
            var sample=new AdDcModule(Host.ToString(),config,new EventSource(id),catalog)
                .Collect(null,new DateTimeOffset(2026,11,13,1,0,0,TimeSpan.Zero),"Security").Sample;
            Assert.Equal(expected?0L:1L,sample!.FilteredCount);
            var envelope=new Envelope(Guid.NewGuid().ToString(),Host.ToString(),sample.SourceInstanceId,
                sample.ModuleId,sample.ModuleVersion,sample.PolicyRevision,sample.Channel,sample.Generation,1,
                sample.CursorBefore,sample.CursorAfter,CollectionPacket.Contract,Packets.Digest(sample.Payload),
                sample.Payload["records"]!.AsArray().Count,CanonicalJson.Length(sample.Payload),
                "2026-11-13T01:00:00+00:00",sample.ContinuityState,sample.FilteredCount,sample.LostCount);
            var rows=AgentAdDcValidator.Validate(envelope,sample.Payload,config.ToJson(),"fixture");
            Assert.Equal(expected?1:0,rows.Count);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")]
    public void Server_rejects_4662_without_replication_rights_even_with_a_consistent_packet(string rights)
    {
        var assignment=AgentEnrollmentService.DefaultModules(new ConfigurationBuilder().Build(),"domain_controller",Host,"fixture",null)[0]!;
        var config=AdDcConfig.Parse(assignment["config"]!.AsObject(),EventCatalog.Load());
        var sample=new AdDcModule(Host.ToString(),config,new EventSource(4662),EventCatalog.Load())
            .Collect(null,new DateTimeOffset(2026,11,13,1,0,0,TimeSpan.Zero),"Security").Sample!;
        var record=sample.Payload["records"]![0]!;
        var xml=record["payload"]!["xml"]!.GetValue<string>().Replace("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",rights,StringComparison.Ordinal);
        record["payload"]=EventXml.Parse(xml,"fixture","fixture","Security");
        var envelope=new Envelope(Guid.NewGuid().ToString(),Host.ToString(),sample.SourceInstanceId,
            sample.ModuleId,sample.ModuleVersion,sample.PolicyRevision,sample.Channel,sample.Generation,1,
            sample.CursorBefore,sample.CursorAfter,CollectionPacket.Contract,Packets.Digest(sample.Payload),
            1,CanonicalJson.Length(sample.Payload),"2026-11-13T01:00:00+00:00",sample.ContinuityState,sample.FilteredCount,sample.LostCount);
        Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(envelope,sample.Payload,config.ToJson(),"fixture"));
    }

    [Fact]
    public void Default_dc_filter_rejects_module_logging_on_the_script_block_channel()
    {
        var catalog = EventCatalog.Load();
        var assignment = AgentEnrollmentService.DefaultModules(new ConfigurationBuilder().Build(),"domain_controller",Host,"fixture",null)[0]!;
        var defaults = AdDcConfig.Parse(assignment["config"]!.AsObject(), catalog);
        Assert.True(defaults.Channels[DcAuditPlan.PowerShell]);
        var filtered = new AdDcModule(Host.ToString(), defaults, new EventSource(4103), catalog)
            .Collect(null, new DateTimeOffset(2026,11,13,1,0,0,TimeSpan.Zero), DcAuditPlan.PowerShell).Sample!;
        Assert.Empty(filtered.Payload["records"]!.AsArray());
        Assert.Equal(1, filtered.FilteredCount);
    }

    [Theory]
    [InlineData(4103)]
    [InlineData(4104)]
    public void Beta_PowerShell_packets_pass_the_same_identity_policy_and_cursor_validation(int id)
    {
        const string channel = "Microsoft-Windows-PowerShell/Operational";
        var catalog = EventCatalog.Load();
        var assignment = AgentEnrollmentService.DefaultModules(new ConfigurationBuilder().Build(),"domain_controller",Host,"fixture",null)[0]!;
        var initial = assignment["config"]!.AsObject();
        var input = id == 4104 ? initial : AgentDcAuditPlanService.Plan(initial, new JsonObject(), JsonSerializer.SerializeToElement(new[] { "powershell" }),
            JsonSerializer.SerializeToElement<object?>(null)).Config!;
        // Make PowerShell the first enabled stream so the real cursor starts there.
        input["channels"] = JsonSerializer.SerializeToNode(DcCursor.Channels.ToDictionary(c => c, c => c == channel));
        var config = AdDcConfig.Parse(input,catalog);
        var sample = new AdDcModule(Host.ToString(),config,new EventSource(id),catalog)
            .Collect(null,new DateTimeOffset(2026,11,13,1,0,0,TimeSpan.Zero)).Sample!;
        Assert.Single(sample.Payload["records"]!.AsArray());
        var envelope = new Envelope(Guid.NewGuid().ToString(),Host.ToString(),sample.SourceInstanceId,
            sample.ModuleId,sample.ModuleVersion,sample.PolicyRevision,sample.Channel,sample.Generation,1,
            sample.CursorBefore,sample.CursorAfter,CollectionPacket.Contract,Packets.Digest(sample.Payload),
            1,CanonicalJson.Length(sample.Payload),"2026-11-13T01:00:00+00:00",sample.ContinuityState,sample.FilteredCount,sample.LostCount);
        Assert.Single(AgentAdDcValidator.Validate(envelope,sample.Payload,config.ToJson(),"fixture"));
        if (id == 4104)
        {
            var xml = sample.Payload["records"]![0]!["payload"]!["xml"]!.GetValue<string>();
            var root = PostCollectionPostgres.Repository();
            var raw = File.ReadAllText(Path.Combine(root, "config/sigma/starter/posh_ps_win_defender_exclusions_added.yml"));
            var rule = SigmaRule.Compile(raw, "DRL-1.1");
            Assert.Equal("matched", rule.Match(SigmaEvent.Map(xml).Fields));
        }
        var wrong = config.ToJson(); wrong["channels"]![channel] = false;
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(envelope,sample.Payload,wrong,"fixture"));
    }

    private static string Provider(int id) => id switch
    {
        1104 => "Microsoft-Windows-Eventlog",
        4103 or 4104 => "Microsoft-Windows-PowerShell",
        _ => "Microsoft-Windows-Security-Auditing"
    };

    private sealed class EventSource(int id) : IEventLogSource
    {
        public SourceBatch Read(string channel,ChannelProgress progress,int limit) => new([
            new EventRow($"""
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System><Provider Name="{Provider(id)}"/><EventID>{id}</EventID>
                    {(id == 4104 ? "<Version>1</Version>" : "")}
                    <TimeCreated SystemTime="2026-11-13T00:00:00.000000Z"/><EventRecordID>1</EventRecordID>
                    <Channel>{channel}</Channel><Computer>fixture.example.test</Computer></System>
                  {(id == 4104 ? "<EventData><Data Name='ScriptBlockText'>Add-MpPreference -ExclusionPath fixture</Data></EventData>"
                      : id == 1104 ? "<UserData><FileIsFull xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'/></UserData>"
                      : "<EventData><Data Name='TargetUserName'>fixture</Data><Data Name='Properties'>1131f6aa-9c07-11d1-f79f-00c04fc2dcd2</Data></EventData>")}
                </Event>
                ""","fixture-bookmark")]);
    }
}
