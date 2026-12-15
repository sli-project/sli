using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Storage.Lifecycle;
using Xunit;

namespace Sli.Server.Tests.Agents;

// Continue the same signed workstation stream and the same isolated PostgreSQL cluster.
internal static class WorkstationFirewallFixture
{
    internal static async Task VerifyAsync(NpgsqlConnection db, SqlPostgresFixture fixture, Guid id, HttpClient client,
        string owner, string denied, Func<bool, Task<(AgentPolicy Policy, JsonObject Wire)>> checkIn,
        Func<long, int[], int[], Task<long>> assign, Func<Sample, int, Task> commit, Func<Task<JsonObject>> journal,
        Action<bool> unknownOwner, Sample previous, DateTimeOffset now, string machine, CancellationToken ct)
    {
        async Task<JsonObject> Send(JsonObject body, bool apply = false, HttpStatusCode expected = HttpStatusCode.OK,
            string? token = null, string? path = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path ?? (apply
                ? AgentFirewallAuditPlanService.ApplyPath : AgentFirewallAuditPlanService.PreviewPath))
                { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
            if (token != "") request.Headers.Add("Cookie", "adlog_session=" + (token ?? owner));
            using var response = await client.SendAsync(request, ct);
            string text = await response.Content.ReadAsStringAsync(ct);
            Assert.True(response.StatusCode == expected, $"Expected {expected}, received {response.StatusCode}: {text}");
            return JsonNode.Parse(text)!.AsObject();
        }

        var old = await checkIn(false);
        long revision = old.Policy.Revision;
        JsonObject Request(string action, params string[] groups) => new()
        {
            ["agent_id"] = id.ToString("D"), ["expected_revision"] = revision, ["action"] = action,
            ["groups"] = JsonSerializer.SerializeToNode(groups),
        };
        async Task<JsonObject> Apply(JsonObject request)
        {
            var preview = await Send(request);
            Assert.True(preview["can_apply"]!.GetValue<bool>(), preview.ToJsonString());
            request["plan_sha256"] = preview["plan_sha256"]!.DeepClone();
            var result = await Send(request, apply: true);
            Assert.Equal(++revision, result["policy_revision"]!.GetValue<long>());
            return preview;
        }
        JsonObject Check(JsonObject plan, string name) =>
            plan["checks"]!.AsArray().Single(item => item!["name"]!.ToString() == name)!.AsObject();

        var inspect = Request("inspect");
        await Send(inspect, expected: HttpStatusCode.Unauthorized, token: "");
        await Send(inspect, expected: HttpStatusCode.Forbidden, token: denied);
        await Send(inspect, apply: true, expected: HttpStatusCode.Forbidden, token: denied);
        Assert.Equal("agent_upgrade", (await Send(inspect))["blocking_reason"]!.ToString());
        Assert.Null(old.Wire[FirewallAuditPlan.Capability]);
        var first = await checkIn(true);
        Assert.Null(first.Wire[FirewallAuditPlan.Selection]);
        Assert.True(first.Policy.FirewallAuditPlanSupported);
        Assert.Null(first.Policy.FirewallAuditSelection);
        unknownOwner(true);
        await checkIn(true);
        var unknown = await Send(inspect);
        Assert.Equal("unknown", Check(unknown, FirewallAuditPlan.ChannelSetting)["state"]!.ToString());
        Assert.False(unknown["safe_to_downgrade"]!.GetValue<bool>());
        Assert.False(unknown["settings_restored"]!.GetValue<bool>());
        var blocked = await Send(Request("manage", FirewallAuditPlan.ChannelSetting));
        Assert.Equal("setting_blocked", blocked["blocking_reason"]!.ToString());
        unknownOwner(false);
        await checkIn(true);
        var initial = await Send(inspect);
        Assert.True(initial["safe_to_downgrade"]!.GetValue<bool>());
        Assert.Null(initial["blocking_reason"]);
        Assert.Empty(initial["active_settings"]!.AsArray());
        Assert.All(initial["current_groups"]!.AsArray(), item => Assert.False(item!["selected"]!.GetValue<bool>()));
        Assert.Equal("channel_unverified", (await Send(Request("collect", DcFirewallAudit.Operational)))["blocking_reason"]!.ToString());
        await Send(Request("manage", "arbitrary"), expected: HttpStatusCode.BadRequest);
        await Send(Request("collect", DcFirewallAudit.Blocks, DcFirewallAudit.Blocks), expected: HttpStatusCode.BadRequest);
        await Assert.ThrowsAsync<AgentControlException>(() => assign(revision, [4624, 5157], []));
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var failure = await Assert.ThrowsAsync<AgentControlException>(() =>
                new AgentPolicyService(new AgentControlAudit()).UpdateControlAsync(db, tx, JsonSerializer.SerializeToElement(new
                {
                    agent_id = id, expected_revision = revision, collection_policy = new { firewall_audit_groups = new[] { DcFirewallAudit.Rules.Name } },
                }), "session:1", ct));
            Assert.Equal("invalid_agent_collection_policy", failure.Message);
        }

        // Keep previously verified, unrelated workstation consent when only firewall collection changes.
        var sessionRequest = Request("manage", WorkstationSessions.Group);
        sessionRequest.Remove("action");
        sessionRequest["command_line"] = null;
        sessionRequest["restore"] = false;
        var sessionPlan = await Send(sessionRequest, path: AgentWorkstationAuditPlanService.PreviewPath);
        Assert.True(sessionPlan["can_apply"]!.GetValue<bool>(), sessionPlan.ToJsonString());
        sessionRequest["plan_sha256"] = sessionPlan["plan_sha256"]!.DeepClone();
        await Send(sessionRequest, path: AgentWorkstationAuditPlanService.ApplyPath);
        revision++;
        var selected = await checkIn(true);
        Assert.Contains(WorkstationSessions.Group, selected.Policy.Control.WorkstationAuditGroups!);

        var collect = Request("collect", DcFirewallAudit.Policy, DcFirewallAudit.Blocks);
        var hash = (await Send(collect))["plan_sha256"]!.ToString();
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var foreign = collect.DeepClone().AsObject();
            foreign["plan_sha256"] = hash;
            var change = await Assert.ThrowsAsync<AgentControlException>(() =>
                new AgentFirewallAuditPlanService(new AgentControlAudit()).ExecuteAsync(db, tx,
                    JsonSerializer.SerializeToElement(foreign), "api_key:9001", true, ct));
            Assert.Equal("agent_audit_plan_changed", change.Message);
        }
        var changed = Request("collect", DcFirewallAudit.Blocks);
        changed["plan_sha256"] = hash;
        Assert.Equal("agent_audit_plan_changed", (await Send(changed, true, HttpStatusCode.Conflict))["error"]!.ToString());
        var preview = await Apply(collect);
        Assert.Equal(DcFirewallAudit.SecurityIds, preview["event_ids_after"]!.AsArray().Select(node => node!.GetValue<int>()));
        Assert.Equal("agent_policy_revision_conflict", (await Send(collect, true, HttpStatusCode.Conflict))["error"]!.ToString());
        var legacySecurity = await checkIn(false);
        Assert.NotNull(legacySecurity.Policy.Workstations);
        Assert.Empty(WorkstationFirewall.RequestedIds(legacySecurity.Policy.Workstations));
        Assert.Null(legacySecurity.Policy.Workstations!["rate_limits"]?["5157"]);
        Assert.Contains(WorkstationSessions.Group, legacySecurity.Policy.Control.WorkstationAuditGroups!);

        var security = await checkIn(true);
        Assert.Null(security.Policy.FirewallAuditSelection);
        Assert.Contains(WorkstationSessions.Group, security.Policy.Control.WorkstationAuditGroups!);
        var manage = Request("manage", DcFirewallAudit.Rules.Name, DcFirewallAudit.PolicyErrors.Name,
            DcFirewallAudit.RejectedConnections.Name, FirewallAuditPlan.ChannelSetting);
        var proposal = await Send(manage);
        Assert.Equal("missing", Check(proposal, FirewallAuditPlan.ChannelSetting)["state"]!.ToString());
        Assert.Null((await checkIn(true)).Policy.FirewallAuditSelection);
        await Apply(manage);
        var managed = await checkIn(true);
        Assert.Equal(FirewallAuditPlan.Requirements.Keys, managed.Policy.FirewallAuditSelection!);
        Assert.Null(managed.Wire["collection_policy"]![AgentFirewallAuditConsent.RegistrationKey]);
        Assert.Null(managed.Wire["collection_policy"]![AgentFirewallAuditConsent.ProfileKey]);
        var verified = await Send(Request("inspect"));
        Assert.All(verified["checks"]!.AsArray(), row => Assert.Equal("applied", row!["state"]!.ToString()));
        var all = await Apply(Request("collect", DcFirewallAudit.Policy, DcFirewallAudit.Blocks, DcFirewallAudit.Operational));
        Assert.True(all["older_collection_suspended_after"]!.GetValue<bool>());
        var full = await checkIn(true);
        Assert.Equal(DcFirewallAudit.EventIds, WorkstationFirewall.RequestedIds(full.Policy.Workstations));
        Assert.Contains(WorkstationSessions.Group, full.Policy.Control.WorkstationAuditGroups!);
        Assert.True(WorkstationFirewall.HasOperationalBookmark(full.Policy.Workstations));

        var host = previous.Generation;
        var policy = WorkstationPolicy.Parse(full.Policy.Workstations!);
        var stream = new WorkstationsModule(host, policy, new SyntheticFirewall(machine, now));
        var position = new CapturedPosition(host, previous.CursorAfter);
        int sequence = 1;
        foreach (var channel in new[] { "Security", WorkstationPolicy.Channels[2], DcFirewallAudit.Channel })
        {
            var sample = Assert.IsType<Sample>(stream.Collect(position, now, channel).Sample);
            Assert.Equal(WorkstationFirewall.ModuleVersion, sample.ModuleVersion);
            Assert.Equal(position.CursorAfter, sample.CursorBefore);
            Assert.DoesNotContain(SyntheticFirewall.Sensitive, sample.Payload.ToJsonString());
            if (channel != WorkstationPolicy.Channels[2]) Assert.NotEmpty(sample.Payload["records"]!.AsArray());
            await commit(sample, ++sequence);
            position = new(host, sample.CursorAfter);
        }
        var observed = await journal();
        int[] ids = observed["items"]!.AsArray().Select(row => int.Parse(row!["event_id"]!.ToString())).ToArray();
        Assert.Single(ids, kind => kind == 5157);
        Assert.All(new[] { 4954, 5157, 2004 }, kind => Assert.Contains(kind, ids));
        Assert.DoesNotContain(SyntheticFirewall.Sensitive, observed.ToJsonString());

        var downgrade = await checkIn(false);
        Assert.Null(downgrade.Policy.Workstations);
        Assert.Null(downgrade.Wire[FirewallAuditPlan.Selection]);
        Assert.Null(downgrade.Wire["runtime_handoff"]?["cursors"]?[WorkstationsModule.ModuleId]);
        var current = await checkIn(true);
        Assert.NotNull(current.Policy.Workstations);
        Assert.Equal(FirewallAuditPlan.Requirements.Keys, current.Policy.FirewallAuditSelection!);
        await Apply(Request("restore"));
        var restored = await checkIn(true);
        Assert.Empty(restored.Policy.FirewallAuditSelection!);
        Assert.True(JsonNode.DeepEquals(current.Policy.Workstations, restored.Policy.Workstations));
        var after = await Send(Request("inspect"));
        Assert.True(after["settings_restored"]!.GetValue<bool>());
        Assert.False(after["safe_to_downgrade"]!.GetValue<bool>());
        Assert.All(after["checks"]!.AsArray(), row => Assert.Equal("restored", row!["state"]!.ToString()));
        // Narrow the original group using the numeric editor. A separate explicit
        // expansion is needed to restore every policy event after this point.
        revision = await assign(revision, [4624, 4954], []);
        await checkIn(true);
        var partial = await Apply(Request("collect", DcFirewallAudit.Policy, DcFirewallAudit.Blocks));
        Assert.Equal(new[] { 4954, 5157 }, partial["event_ids_after"]!.AsArray().Select(item => item!.GetValue<int>()));
        Assert.Equal(5157, Assert.Single(partial["added_event_ids"]!.AsArray())!.GetValue<int>());
        Assert.Empty(partial["removed_event_ids"]!.AsArray());
        await checkIn(true);
        var expand = Request("collect", DcFirewallAudit.Policy);
        expand["expand_groups"] = new JsonArray(DcFirewallAudit.Policy);
        var expanded = await Apply(expand);
        Assert.Equal(DcFirewallAudit.PolicyIds.Skip(1), expanded["added_event_ids"]!.AsArray().Select(item => item!.GetValue<int>()));
        Assert.Equal(5157, Assert.Single(expanded["removed_event_ids"]!.AsArray())!.GetValue<int>());
        await checkIn(true);
        await Apply(Request("collect"));
        var deselected = await checkIn(true);
        Assert.Empty(WorkstationFirewall.RequestedIds(deselected.Policy.Workstations));
        Assert.True(WorkstationFirewall.HasOperationalBookmark(deselected.Policy.Workstations));
        Assert.Null((await checkIn(false)).Policy.Workstations);

        var later = await fixture.RollbackAfterAsync(602, ct);
        Assert.Contains(later, path => Path.GetFileName(path) == "603_workstation_firewall_audit.sql");
        Assert.False((await checkIn(true)).Policy.FirewallAuditPlanSupported);
        Assert.Equal("agent_upgrade", (await Send(Request("inspect")))["blocking_reason"]!.ToString());
        await fixture.Pg.ApplyMigrationsAsync(later.Reverse(), ct);
        var resumed = await checkIn(true);
        Assert.True(resumed.Policy.FirewallAuditPlanSupported);
        Assert.True(JsonNode.DeepEquals(deselected.Policy.Workstations, resumed.Policy.Workstations));
        Assert.Equal(ids.Order(), (await journal())["items"]!.AsArray().Select(row => int.Parse(row!["event_id"]!.ToString())).Order());
    }

    private sealed class SyntheticFirewall(string machine, DateTimeOffset now) : IEventLogSource
    {
        internal const string Sensitive = "private-firewall-rule";
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            int[] ids = channel switch { "Security" => [4954, 5157, 5157], DcFirewallAudit.Channel => [2004], _ => [] };
            string provider = channel == "Security" ? DcFirewallAudit.SecurityProvider : DcFirewallAudit.OperationalProvider;
            return new SourceBatch(ids.Select((kind, index) => new EventRow($"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{provider}"/><EventID>{kind}</EventID><Version>0</Version>
                <EventRecordID>{index + 100}</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(now.AddSeconds(-30))}"/>
                <Channel>{channel}</Channel><Computer>{(index == 2 ? "old.example.test" : machine)}</Computer></System><EventData>
                <Data Name="Direction">%%14592</Data><Data Name="Protocol">6</Data><Data Name="RuleName">{Sensitive}</Data>
                <Data Name="Application">{Sensitive}</Data><Data Name="SourceAddress">{Sensitive}</Data></EventData></Event>
                """, $"firewall-book-{index + 100}")).ToArray());
        }
    }
}
