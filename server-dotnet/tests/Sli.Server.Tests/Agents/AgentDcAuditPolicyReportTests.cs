using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Diagnostics;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentDcAuditPolicyReportTests
{
    [Fact]
    public void Only_a_signed_bounded_receipt_is_accepted_and_it_cannot_enable_the_effective_rows()
    {
        var now = DateTimeOffset.Parse("2026-12-15T00:00:00Z");
        var id = Guid.NewGuid().ToString();
        var agent = JsonSerializer.SerializeToNode(new {
            id, machine_role = "domain_controller", policy_revision = 3L, collection_policy = new { },
            rights_probe = new { dc_audit_client_v1 = true },
            assigned_modules = new[] { new { module_id = AdDcModule.ModuleId, enabled = true,
                config = new { source_name = "dc02.example.test", connect_address = "localhost",
                    channels = DcCursor.Channels.ToDictionary(name => name, _ => true), allow_event_ids = new[] { 4624 } } } }
        })!.AsObject();
        var assignment = AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: true);
        Assert.False(assignment.ContainsKey(DcAuditPolicyCommand.Request));
        Assert.False(assignment.ContainsKey(DcAuditPolicyCommand.Capability));
        var policy = AgentPolicy.Parse(assignment, id, EventCatalog.Load());
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var signer = new EcdsaPacketSigner(key);
            var api = new AgentDcAuditPlanIntegrationTests.ObservedWindows();
            var report = new WindowsAuditManager(directory.FullName, new PhysicalDurableFiles(), api).Reconcile(policy, now);
            var saved = AgentWindowsAuditReport.Prepare(agent, report, now).State;
            var signed = report.DeepClone().AsObject();
            var audit = signed["windows_audit"]!.AsObject();
            var owner = new DcAuditOwner(Guid.NewGuid(), 1);
            var written = new DcAuditPolicyResult(Guid.NewGuid(), "written", "verify", owner, Iso8601.Format(now));
            var policyReport = new DcAuditPolicyReport(Guid.NewGuid(), Packets.Digest(new JsonObject()),
                Guid.NewGuid(), Guid.NewGuid(), owner, written);
            audit[DcAuditPolicyCommand.Capability] = DcAuditPolicyCommand.Json(policyReport);
            Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, signed, now, key));
            WindowsAuditManager.SignDcPatchReport(signed, signer);
            var accepted = AgentWindowsAuditReport.Prepare(agent, JsonNode.Parse(signed.ToJsonString()), now, key).State;
            Assert.Equal("written", accepted[DcAuditPolicyCommand.Capability]!["result"]!["outcome"]!.ToString());
            Assert.True(JsonNode.DeepEquals(accepted["families"], saved["families"]));
            foreach (var invalidResult in new[] { written with { Outcome = "enabled" }, written with { Phase = "unknown" },
                written with { Policy = null }, written with { At = Iso8601.Format(now.AddDays(1)) } })
            {
                audit[DcAuditPolicyCommand.Capability] = DcAuditPolicyCommand.Json(policyReport with { Result = invalidResult });
                WindowsAuditManager.SignDcPatchReport(signed, signer);
                Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, signed, now, key));
            }
            audit[DcAuditPolicyCommand.Capability] = DcAuditPolicyCommand.Json(policyReport);
            audit[DcAuditPolicyCommand.Capability]!["extra"] = true;
            WindowsAuditManager.SignDcPatchReport(signed, signer);
            Assert.Throws<AgentControlException>(() => AgentWindowsAuditReport.Prepare(agent, signed, now, key));
        }
        finally { directory.Delete(true); }
    }
}
