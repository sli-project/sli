using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Access;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Reporting;

// T104: the only audited folder has an object closed against inherited audit.
public sealed partial class FileAuditReportTests
{
    private sealed partial class FolderAudit
    {
        public Task Sql(string sql) => PostCollectionPostgres.Sql(owner, sql, ct);

        public async Task<bool> Allowed() =>
            await Text("select public.file_permissions_allowed405(id,null,null,true)::text from public.sli_agents") == "true";

        // The one-folder switch-on, which stores permissions_scope instead of permissions_scopes.
        public async Task Activate(string name)
        {
            JsonObject request;
            await using (var tx = await db.BeginTransactionAsync(ct))
            {
                await Queue(tx, "apply", name, null);
                await using var read = new NpgsqlCommand("select (file_audit->'request')::text from public.sli_agents", db, tx);
                request = JsonNode.Parse((string)(await read.ExecuteScalarAsync(ct))!)!.AsObject();
                await tx.RollbackAsync(ct);
            }
            await using (var tx = await db.BeginTransactionAsync(ct))
            {
                await control.Enqueue(db, tx, new JsonObject { ["agent_id"] = Agent.ToString("D"),
                    ["expected_revision"] = await Revision(), ["config"] = request["config"]!.DeepClone(),
                    ["command"] = request["command"]!.DeepClone(), ["enabled"] = true, ["activate_collection"] = true },
                    new Principal("session", 1, "admin"), new CapabilityDecisionSet(true, new HashSet<string>(),
                        new HashSet<string>(), [], new Dictionary<string, System.Text.Json.JsonElement>()), ct);
                await tx.CommitAsync(ct);
            }
            await QuietCheckIn();
        }
    }

    private static async Task Collects(FolderAudit audit, string name)
    {
        var answer = await audit.Answer();
        Assert.True(answer.Events);
        Assert.True(answer.Activity);
        Assert.Equal((true, true), await audit.Deliver(name));
    }

    private static async Task DoesNotCollect(FolderAudit audit, string name)
    {
        var answer = await audit.Answer();
        Assert.False(answer.Events);
        Assert.False(answer.Activity);
        Assert.False((await audit.Deliver(name)).Accepted);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_only_folder_with_a_closed_subfolder_delivers_its_events(bool single)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var audit = await FolderAudit.Start(ct, "A");
        if (single) await audit.Activate("A");
        else await audit.Change("apply", "A");
        Assert.Equal(single, (await audit.Stored()).ContainsKey("permissions_scope"));
        await audit.Report("A", "partial", "coverage_incomplete");
        await Collects(audit, "A");
        // The incomplete state stays visible.
        Assert.Equal("coverage_incomplete", (await audit.Rows())["A"]["audit_reason"]!.ToString());
    }
}
