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

    [Theory]
    [InlineData("root_refused")]
    [InlineData("no_first_page")]
    [InlineData("first_page_of_older_command")]
    [InlineData("sacl_missing")]
    [InlineData("blocked")]
    [InlineData("sacl_write_failed")]
    public async Task A_folder_without_a_proven_audit_gives_no_events(string kind)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var audit = await FolderAudit.Start(ct, "A", "B");
        await audit.Change("apply", "A");
        if (kind == "root_refused") await audit.Report("A", "partial", "coverage_incomplete", rootMissing: true);
        else if (kind == "no_first_page") await audit.Report("A", "partial", "coverage_incomplete", page: 1);
        else if (kind == "sacl_missing") await audit.Report("A", "partial", "sacl_missing");
        else if (kind == "blocked") await audit.Report("A", "blocked", "policy_blocked");
        else if (kind == "sacl_write_failed") await audit.Report("A", "failed", "sacl_write_failed");
        else
        {
            await audit.Report("A", "partial", "coverage_incomplete");
            Assert.True((await audit.Answer()).Events);
            await audit.Change("apply", "B");
            await audit.Report("A", "partial", "coverage_incomplete", page: 1);
            await audit.Report("B", "blocked", "policy_blocked");
        }
        await DoesNotCollect(audit, "A");
    }

    [Theory]
    [InlineData("partial", "restore_incomplete")]
    [InlineData("failed", "restore_conflict")]
    public async Task An_unfinished_turn_off_is_not_a_working_folder(string state, string reason)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var audit = await FolderAudit.Start(ct, "A", "B");
        await audit.Change("apply", "A");
        await audit.Report("A", "partial", "coverage_incomplete", rootMissing: true);
        await audit.Change("apply", "B");
        await audit.Report("A", "partial", "coverage_incomplete", rootMissing: true);
        await audit.Report("B", "partial", "coverage_incomplete");
        Assert.True((await audit.Answer()).Events);
        await audit.Change("restore", "B");
        await audit.Report("B", state, reason);
        await DoesNotCollect(audit, "A");
    }

    [Fact]
    public async Task A_kept_folder_with_a_closed_subfolder_collects_after_another_is_turned_off()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var audit = await FolderAudit.Start(ct, "A", "B");
        await audit.Change("apply", "A");
        await audit.Report("A");
        await audit.Change("apply", "B");
        await audit.Report("A");
        await audit.Report("B", "partial", "coverage_incomplete");
        await audit.TurnOff("A");
        await Collects(audit, "B");
    }

    [Theory]
    [InlineData("module_off")]
    [InlineData("audit_management_off")]
    [InlineData("agent_disabled")]
    public async Task A_proven_partial_folder_still_obeys_the_module_consent_and_agent_status(string kind)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var audit = await FolderAudit.Start(ct, "A");
        await audit.Change("apply", "A");
        await audit.Report("A", "partial", "coverage_incomplete");
        Assert.True(await audit.Allowed());
        if (kind == "agent_disabled")
        {
            await audit.Sql("update public.sli_agents set status='disabled'");
            Assert.False(await audit.Allowed());
            return;
        }
        if (kind == "audit_management_off") await audit.Consent(false);
        else await audit.Sql("update public.sli_agents set assigned_modules=jsonb_set(assigned_modules,'{0,enabled}','false')");
        Assert.False(await audit.Allowed());
        await DoesNotCollect(audit, "A");
    }

    [Fact]
    public async Task Migration_757_rolls_back_to_the_same_functions_and_applies_again()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 756);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        async Task<string> Functions()
        {
            await using var command = new NpgsqlCommand("""
                select string_agg(proname||pg_get_functiondef(oid)||proowner::regrole::text||proacl::text,'' order by proname)
                from pg_proc where proname in ('file_permissions_allowed405','file_permissions_single457','file_audit_folder_covered757')
                """, owner);
            return (string)(await command.ExecuteScalarAsync(ct))!;
        }
        async Task<bool> Index()
        {
            await using var command = new NpgsqlCommand(
                "select to_regclass('sli_plugin_file_audit.file_audit_first_page757') is not null", owner);
            return (bool)(await command.ExecuteScalarAsync(ct))!;
        }
        var before = await Functions();
        var migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/757_file_audit_partial_folder.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var after = await Functions();
        Assert.Contains("file_audit_folder_covered757", after);
        Assert.True(await Index());
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(before, await Functions());
        Assert.False(await Index());
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(after, await Functions());
        Assert.True(await Index());
    }
}
