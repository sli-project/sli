using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Xunit;
namespace Sli.Server.Tests.Agents;
public sealed class AgentClientPolicyTests
{
    [Fact]
    public void CurrentModuleReportDrivesAssignmentAndOlderReportsCannotClearIt()
    {
        var agent = Agent();
        var history = FilePacketQueue.HistoryModuleId;
        agent["assigned_modules"] = new JsonArray(new JsonObject
        {
            ["module_id"] = history, ["enabled"] = true, ["config"] = new JsonObject(),
        });
        var wire = AgentClientPolicy.CheckIn(agent, false);
        var policy = AgentPolicy.Parse(wire, agent["id"]!.GetValue<string>(), EventCatalog.Load());
        var report = policy.Report("paused", reportModules: true);
        var supported = report["supported_modules"]!.AsArray();
        Assert.Contains(supported, item => item?.GetValue<string>() == history);
        Assert.False(report["module_errors"]!.AsObject().ContainsKey(history));
        // Rewrite the report as one from an agent released before the history module existed.
        supported.RemoveAt(Enumerable.Range(0, supported.Count).Single(i => supported[i]?.GetValue<string>() == history));
        report["module_errors"] = new JsonObject { [history] = AgentPolicy.UnsupportedModuleCode };
        var change = AgentClientPolicy.Report(agent, report, Now);
        agent["rights_probe"] = change.Probe;
        agent["applied_policy_revision"] = change.AppliedRevision!.Value;
        Assert.Equal(AgentPolicy.UnsupportedModuleCode, change.Probe["module_errors"]?[history]?.GetValue<string>());
        Assert.Equal(409, Assert.Throws<AgentControlException>(() => AgentModuleAssignmentRules.ValidateCapability(agent, history)).Status);
        AgentModuleAssignmentRules.ValidateCapability(agent, AdDcModule.ModuleId);

        var older = AgentClientPolicy.Report(agent, new JsonObject { ["applied_policy_revision"] = 3, ["collection_state"] = "paused" }, Now);
        Assert.True(JsonNode.DeepEquals(change.Probe["module_errors"], older.Probe["module_errors"]));
        Assert.True(JsonNode.DeepEquals(change.Probe["supported_modules"], older.Probe["supported_modules"]));

        // The first report answered the pending rights probe; a repeated answer is rejected.
        report.Remove("rights_probe");
        report["module_errors"] = new JsonObject();
        report["supported_modules"]!.AsArray().Add(history);
        var supporting = AgentClientPolicy.Report(agent, report, Now);
        agent["rights_probe"] = supporting.Probe;
        Assert.Empty(supporting.Probe["module_errors"]!.AsObject());
        AgentModuleAssignmentRules.ValidateCapability(agent, AdDcModule.ModuleId);
        AgentModuleAssignmentRules.ValidateCapability(agent, history);

        var liveConfig = new JsonObject { ["source_name"] = "dc.example.test", ["connect_address"] = "localhost" };
        var historyConfig = liveConfig.DeepClone().AsObject();
        historyConfig["history_before_utc"] = "2026-11-03T00:00:00+00:00";
        var pair = new JsonArray(
            new JsonObject { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = liveConfig },
            new JsonObject { ["module_id"] = history, ["enabled"] = true, ["config"] = historyConfig });
        AgentModuleAssignmentRules.ValidateChannelOwnership(pair);
    }

    [Fact]
    public void Authenticated_version_report_is_retained_without_losing_security_observations()
    {
        var agent=Agent(); agent["rights_probe"]!["identity_conflict"]=new JsonObject { ["computer"]="dc.example.test" };
        var result=AgentClientPolicy.Report(agent,new JsonObject { ["applied_policy_revision"]=4,["collection_state"]="paused",["agent_version"]="1.2.3" },Now);
        Assert.Equal("1.2.3",(string?)result.Probe["agent_version"]);
        Assert.Equal("dc.example.test",(string?)result.Probe["identity_conflict"]?["computer"]);
        Assert.Throws<AgentControlException>(()=>AgentClientPolicy.Report(agent,new JsonObject { ["applied_policy_revision"]=4,["collection_state"]="paused",["agent_version"]="<invalid>" },Now));
    }

    [Fact]
    public void Windows_product_report_is_bounded_and_survives_legacy_reports()
    {
        var agent = Agent();
        var report = new JsonObject { ["applied_policy_revision"] = 4, ["collection_state"] = "paused",
            ["windows_product"] = new JsonObject { ["name"] = "Windows 11 Pro", ["version"] = "10.0.26100" } };
        var result = AgentClientPolicy.Report(agent, report, Now);
        Assert.True(JsonNode.DeepEquals(report["windows_product"], result.Probe["windows_product"]));
        agent["rights_probe"] = result.Probe;
        report["windows_product"]!["name"] = new string('x', 129);
        Assert.Throws<AgentControlException>(() => AgentClientPolicy.Report(agent, report, Now));
        report.Remove("windows_product");
        Assert.Equal("Windows 11 Pro", AgentClientPolicy.Report(agent, report, Now).Probe["windows_product"]?["name"]?.ToString());
    }

    [Fact]
    public void Workstation_firewall_report_is_validated_stored_and_preserved_across_reports()
    {
        var agent = Agent();
        agent["machine_role"] = "workstation";
        var wire = AgentClientPolicy.CheckIn(agent, false);
        Assert.False(wire.ContainsKey(WorkstationDefender.FirewallRequest));

        var valid = new WorkstationDefender.Firewall(true, true, false, true, false, 5).ToJson();
        var report = new JsonObject
        {
            ["applied_policy_revision"] = 4,
            ["collection_state"] = "paused",
            [WorkstationDefender.FirewallState] = valid.DeepClone(),
        };
        var result = AgentClientPolicy.Report(agent, report, Now);
        var stored = Assert.IsType<JsonObject>(result.Probe[WorkstationDefender.FirewallState]);
        Assert.Equal("2026-11-03T01:02:03+00:00", stored["reported_at"]?.ToString());
        Assert.Equal(4L, stored["revision"]?.GetValue<long>());
        Assert.True(JsonNode.DeepEquals(valid, stored["state"]));
        agent["rights_probe"] = result.Probe;

        void AssertRefused(JsonObject targetAgent, JsonNode? value)
        {
            var bad = new JsonObject
            {
                ["applied_policy_revision"] = 4,
                ["collection_state"] = "paused",
                [WorkstationDefender.FirewallState] = value,
            };
            Assert.Equal("invalid_agent_policy_report",
                Assert.Throws<AgentControlException>(() => AgentClientPolicy.Report(targetAgent, bad, Now)).Message);
        }

        var extra = valid.DeepClone().AsObject();
        extra["extra"] = true;
        AssertRefused(agent, extra);

        var wrongType = valid.DeepClone().AsObject();
        wrongType["public"] = 1;
        AssertRefused(agent, wrongType);

        var badMask = valid.DeepClone().AsObject();
        badMask["active_profiles"] = 8;
        AssertRefused(agent, badMask);

        AssertRefused(agent, null);

        foreach (var role in new[] { "domain_controller", "file_server" })
        {
            var nonWorkstation = agent.DeepClone().AsObject();
            nonWorkstation["machine_role"] = role;
            AssertRefused(nonWorkstation, valid.DeepClone());
        }

        var withoutFirewall = new JsonObject { ["applied_policy_revision"] = 4, ["collection_state"] = "paused" };
        var kept = AgentClientPolicy.Report(agent, withoutFirewall, Now.AddMinutes(2));
        Assert.True(JsonNode.DeepEquals(stored, kept.Probe[WorkstationDefender.FirewallState]));
    }

    private static JsonObject Agent() => JsonNode.Parse("""
        {"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","host_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "assigned_modules":[],"policy_revision":4,"applied_policy_revision":2,"applied_collection_state":"active",
        "collection_policy":{"state":"drain"},"rights_probe":{"pending":{"request_id":"cccccccc-cccc-4ccc-8ccc-cccccccccccc"}}}
        """)!.AsObject();
    private static readonly DateTimeOffset Now = new(2026,11,3,1,2,3,TimeSpan.Zero);
    [Theory]
    [InlineData(3, true)]
    [InlineData(6, true)]
    [InlineData(7, true)]
    [InlineData(7, false)]
    [InlineData(9, true)]
    [InlineData(9, false)]
    public void CheckIn_suspends_only_an_incompatible_DC_shape_and_preserves_handoff(int width, bool enabled)
    {
        var agent = Agent();
        var names = DcCursor.SupportedChannels.Take(width).ToArray();
        var channels = new JsonObject(names.Select(name => KeyValuePair.Create(name, (JsonNode?)JsonValue.Create(
            name == "Security" || enabled && name == names[^1]))));
        var checkpoint = new DcCursor();
        checkpoint.Progress[names[^1]] = new ChannelProgress(42, "saved", "fixture");
        agent["source_host_id"] = agent["host_id"]!.DeepClone();
        agent["runtime_resume"] = new JsonObject { [AdDcModule.ModuleId] =
            new JsonObject { ["generation"] = "fixture", ["cursor_after"] = checkpoint.ToCursor().ToJson() } };
        agent["assigned_modules"] = new JsonArray(
            new JsonObject { ["module_id"] = "sli.heartbeat", ["enabled"] = true },
            new JsonObject { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true,
                ["config"] = new JsonObject { ["channels"] = channels, ["source_name"] = "fixture.test", ["connect_address"] = "localhost" } });
        var before = agent.ToJsonString();
        AgentPolicy Receive(bool compatible)
        {
            var wire = AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: compatible, optionalLogs: compatible);
            var policy = AgentPolicy.Parse(wire, agent["id"]!.ToString(), EventCatalog.Load());
            Assert.Contains(policy.Assignments, row => row!["module_id"]!.ToString() == "sli.heartbeat");
            Assert.Equal(before, agent.ToJsonString());
            return policy;
        }
        var original = Receive(true);
        var sevenOnly = AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: true, optionalLogs: false);
        var prior = AgentPolicy.Parse(sevenOnly, agent["id"]!.ToString(), EventCatalog.Load());
        Assert.Equal(width > 7, prior.AdDc is null);
        Assert.Equal(width > 7, prior.Handoff!.Position(AdDcModule.ModuleId) is null);
        var older = Receive(false);
        Assert.Equal(width > 6, older.AdDc is null);
        Assert.Equal(width > 6, older.Handoff!.Position(AdDcModule.ModuleId) is null);
        var returned = Receive(true);
        Assert.True(JsonNode.DeepEquals(original.AdDc, returned.AdDc));
        Assert.Equal(checkpoint.ToCursor(), returned.Handoff!.Position(AdDcModule.ModuleId)!.CursorAfter);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    public void Manual_ids_in_legacy_channels_respect_catalog_support(int width)
    {
        var agent = Agent();
        var config = new JsonObject {
            ["source_name"] = "legacy.test", ["connect_address"] = "localhost",
            ["channels"] = new JsonObject(DcCursor.Channels.Take(width)
                .Select(name => KeyValuePair.Create(name, (JsonNode?)JsonValue.Create(true)))),
        };
        agent["assigned_modules"] = new JsonArray(new JsonObject {
            ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = config });
        bool Offered(bool plan, bool optional = false) => AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: plan, optionalLogs: optional)
            ["assigned_modules"]!.AsArray().Count == 1;
        foreach (var id in new[] { 1058, 1988, 2042, 2087, 2088, 2095, 2213, 4012, 4930, 6144, 6145 })
        {
            config["allow_event_ids"] = new JsonArray(4624, id);
            Assert.False(Offered(false));
            Assert.True(Offered(true));
        }
        foreach (var id in new[] { 513, 514, 515, 516, 517, 518, 519, 520, 10031, 10043, 10044 })
        {
            config["allow_event_ids"] = new JsonArray(4624, id);
            Assert.False(Offered(true));
            Assert.True(Offered(true, true));
        }
        config["allow_event_ids"] = new JsonArray(104, 4624, 4702, 4794, 5136);
        Assert.True(Offered(false));
        config["allow_event_ids"] = new JsonArray();
        Assert.True(Offered(false));
        config["allow_event_ids"] = null;
        Assert.True(Offered(false));
    }

    [Fact]
    public void CheckInIsClientParsableAndIncludesInheritedHandoffWithoutPrivateProbeState()
    {
        var agent=Agent();agent["source_host_id"]=agent["host_id"]!.DeepClone();agent["runtime_resume"]=new JsonObject();
        agent["rights_probe"]!["private_diagnostic"]=new JsonObject();
        var wire=AgentClientPolicy.CheckIn(agent,true);
        Assert.Equal("drain",wire["collection_policy"]!["state"]!.GetValue<string>());
        Assert.False(wire["collection_policy"]!.AsObject().ContainsKey("manage_windows_audit"));
        Assert.Equal(agent["host_id"]!.GetValue<string>(),wire["runtime_handoff"]!["source_host_id"]!.GetValue<string>());
        Assert.False(wire.ContainsKey("rights_probe"));Assert.True(wire["delivery_diagnostics_supported"]!.GetValue<bool>());
        wire["collection_policy"]!["state"]="paused";Assert.Equal("drain",agent["collection_policy"]!["state"]!.GetValue<string>());
    }
    [Fact]
    public void ActualClientReportSatisfiesDrainRevisionAndCompatibilityConditions()
    {
        var agent=Agent();var wire=AgentClientPolicy.CheckIn(agent,true);
        // Use the production client report producer rather than manually setting acknowledgement fields.
        var policy=AgentPolicy.Parse(wire,agent["id"]!.GetValue<string>(),EventCatalog.Load());
        var result=AgentClientPolicy.Report(agent,policy.Report("paused","allowed"),Now);
        Assert.Equal(4,result.AppliedRevision);Assert.Equal("paused",result.AppliedState);Assert.True(result.Acknowledged);
        Assert.True(result.Probe["runtime_handoff_supported"]!.GetValue<bool>());Assert.False(result.Probe.ContainsKey("pending"));
        Assert.Equal("allowed",result.ProbeResult!["status"]!.GetValue<string>());
    }
    [Theory]
    [InlineData("{\"applied_policy_revision\":true,\"collection_state\":\"paused\"}","invalid_agent_policy_revision")]
    [InlineData("{\"applied_policy_revision\":5,\"collection_state\":\"paused\"}","invalid_agent_policy_revision")]
    [InlineData("{\"applied_policy_revision\":4.0,\"collection_state\":\"paused\"}","invalid_agent_policy_revision")]
    [InlineData("{\"applied_policy_revision\":4,\"collection_state\":\"active\"}","invalid_agent_collection_state")]
    [InlineData("{\"applied_policy_revision\":4}","invalid_agent_collection_state")]
    [InlineData("{\"applied_policy_revision\":4,\"collection_state\":\"paused\",\"runtime_handoff_supported\":false}","invalid_agent_policy_report")]
    [InlineData("{\"agent_id\":\"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\"}","invalid_agent_policy_report")]
    [InlineData("""{"applied_policy_revision":4,"collection_state":"paused","supported_modules":["sli.heartbeat","sli.heartbeat"],"module_errors":{}}""", "invalid_agent_policy_report")]
    [InlineData("""{"applied_policy_revision":4,"collection_state":"paused","supported_modules":["sli.heartbeat"],"module_errors":{"sli.heartbeat":"agent_module_unsupported"}}""", "invalid_agent_policy_report")]
    public void InvalidReportsRetainSourceErrorPrecedence(string json,string code) =>
        Assert.Equal(code,Assert.Throws<AgentControlException>(()=>AgentClientPolicy.Report(Agent(),JsonNode.Parse(json),Now)).Message);
    [Fact]
    public void OlderReportCannotRegressAppliedRevisionOrStateAndDiagnosticsAreNotAcknowledgement()
    {
        var agent=Agent();var old=AgentClientPolicy.Report(agent,JsonNode.Parse("{\"applied_policy_revision\":1,\"collection_state\":\"paused\"}"),Now);
        Assert.Equal(2,old.AppliedRevision);Assert.Null(old.AppliedState);Assert.False(old.Acknowledged);
        var diagnostics=AgentClientPolicy.Report(agent,JsonNode.Parse("{\"delivery_diagnostics\":[]}"),Now);
        Assert.Null(diagnostics.AppliedRevision);Assert.Null(diagnostics.AppliedState);Assert.Single(diagnostics.Output);
    }
    [Fact]
    public void ProbeMismatchAndFutureDiagnosticAreRejectedBeforeAnyMutation()
    {
        var agent=Agent();string original=agent.ToJsonString();
        Assert.Equal("invalid_agent_probe_report",Assert.Throws<AgentControlException>(()=>AgentClientPolicy.Report(agent,
            JsonNode.Parse("{\"applied_policy_revision\":4,\"collection_state\":\"paused\",\"rights_probe\":{\"request_id\":\"wrong\",\"status\":\"allowed\"}}"),Now)).Message);
        Assert.Equal(original,agent.ToJsonString());
        Assert.Equal("invalid_agent_eventlog_diagnostics",Assert.Throws<AgentControlException>(()=>AgentClientPolicy.Report(agent,
            JsonNode.Parse("{\"applied_policy_revision\":4,\"collection_state\":\"paused\",\"eventlog_diagnostics\":[{\"channel\":\"Security\",\"policy_revision\":5,\"observed_at_utc\":\"2026-11-03T00:00:00Z\",\"error\":null}]}"),Now)).Message);
    }
}
