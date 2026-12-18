using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access.Administration;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Infrastructure;
using Sli.Server.Auth;
using Sli.Server.Access;
using Sli.Server.InstallationSetup;
using Sli.Server.Semantic;
using Sli.Server.Workspace;
using Sli.Server.Agents.Control;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using System.Text.Json;
using Xunit;

namespace Sli.Server.Tests.Access;

public sealed class ActionJournalTests
{
    private sealed class Connections(string dsn) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = new NpgsqlConnection(dsn);
            await db.OpenAsync(ct);
            return db;
        }
    }

    [Fact]
    public void Journal_requires_an_admin_or_explicit_auditor_and_respects_denies()
    {
        var access = new CapabilityDecisionSet(false, new HashSet<string> { "administrative.activity.view" },
            new HashSet<string>(), [], new Dictionary<string, JsonElement> { ["ad_auditor"] = default });
        Assert.True(ActionJournal.CanRead(new("session", 1, "admin"), access));
        Assert.False(ActionJournal.CanRead(new("session", 2, "operator"), access));
        Assert.False(ActionJournal.CanRead(new("api_key", 3, "admin"), access));
        var viewer = new Principal("session", 4, "viewer");
        Assert.False(ActionJournal.CanRead(viewer, access));
        var auditor = access with { AllowedPackages = new Dictionary<string, JsonElement> { ["action_auditor"] = default } };
        Assert.True(ActionJournal.CanRead(viewer, auditor));
        Assert.False(ActionJournal.CanRead(viewer, auditor with { Policies = [new("administrative.activity.view", "deny", true, true)] }));
    }

    [Fact]
    public void Changes_are_sparse_bounded_and_never_include_credentials()
    {
        var before = JsonNode.Parse("""{"same":true,"days":14,"allow_event_ids":[1,2],"token":"old-secret"}""")!.AsObject();
        var after = JsonNode.Parse("""{"same":true,"days":30,"token":"fake-secret","password":"fake-secret","nested":{"privateKey":"fake-secret"}}""")!.AsObject();
        after["allow_event_ids"] = new JsonArray(Enumerable.Range(2, 151).Select(n => (JsonNode)n).ToArray());
        var changes = ActionJournal.Diff(before, after);
        Assert.DoesNotContain("secret", changes.ToJsonString());
        Assert.DoesNotContain("same", changes.ToJsonString());
        var days = Assert.Single(changes, x => x!["field"]!.ToString() == "days")!;
        Assert.Equal("14", days["before"]!.ToString());
        Assert.Equal("30", days["after"]!.ToString());
        var list = Assert.Single(changes, x => x!["field"]!.ToString() == "allow_event_ids")!;
        Assert.Equal(150, list["added"]!["count"]!.GetValue<int>());
        Assert.Equal(1, list["removed"]!["count"]!.GetValue<int>());
        Assert.Equal(10, list["added"]!["names"]!.AsArray().Count + list["removed"]!["names"]!.AsArray().Count);
        Assert.Empty(ActionJournal.Diff(new() { ["events"] = new JsonArray(1,2) }, new() { ["events"] = new JsonArray(2,1) }));
    }

    [Fact]
    public async Task Upgrade_preserves_history_and_only_the_worker_can_expire_rows()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 672);
        await using var admin = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await admin.OpenAsync(ct);
        await new NpgsqlCommand("""
            insert into access_audit_v4(actor_type,actor_id,action,target_type,target_key,outcome,details_json)
            values('session',1,'setup_domain_add','ad_domain','example.test','ok','{}')
            """, admin).ExecuteNonQueryAsync(ct);
        var migration = MigrationDirectory.Read(673).Single(m => m.Version == 673);
        await fixture.Pg.ApplyMigrationsAsync([migration.Path], ct);
        var connections = new Connections(fixture.Dsn("adlog_user"));
        await using var app = await connections.OpenAsync(ct);
        foreach (string sql in new[] { "update action_journal673 set action='changed'", "delete from action_journal673",
                "truncate action_journal673", "select expire_action_journal673()" })
        {
            var error = await Assert.ThrowsAsync<PostgresException>(() => new NpgsqlCommand(sql, app).ExecuteNonQueryAsync(ct));
            Assert.Equal("42501", error.SqlState);
        }
        await new NpgsqlCommand("""
            insert into action_journal673(occurred_at,actor_kind,actor_name,section,action,object_kind,object_key,object_name,result)
            values(now()-interval '366 days','sli','SLI','storage','expired','backup','manual','SLI','done');
            set role adlog_storage_lifecycle_delete;
            select public.expire_action_journal673();
            reset role;
            insert into sli_agent_restore_epochs(restore_id,captured_at) values(gen_random_uuid(),now()-interval '2 hours');
            """, admin).ExecuteNonQueryAsync(ct);
        Assert.Equal(0L, await new NpgsqlCommand("select count(*) from action_journal673 where action='expired'", app).ExecuteScalarAsync(ct));
        var owner = new Principal("session", 1, "admin", "platform-owner");
        var evaluation = await new AccessReadService(connections).LoadAsync(owner, ct);
        Assert.True(ActionJournal.CanRead(owner, evaluation.Capabilities));
        var navigation = WorkspaceReportCatalog.Navigation(evaluation, [], []);
        Assert.Contains("/action-journal", navigation.ToJsonString());
        var config = new ConfigurationBuilder().Build();
        var setup = new InstallationService(new InstallationDatabase(connections), new InstallationPackages(config), config);
        Task<JsonNode> Save(string path, JsonObject body) =>
            setup.DispatchAsync("POST", "/api/v1/" + path, body, owner, "192.0.2.1", true, ct,
                new AccessFacts(true, "admin", [], [], [], [], [], [], []));
        await Save("setup/domains", new() { ["fqdn"] = "child.example.test", ["netbios_name"] = "CHILD" });
        await Save("setup/domains/child.example.test", new() { ["netbios_name"] = "UPDATED" });
        await Save("setup/domain-controllers", new() { ["hostname"] = "dc01.child.example.test", ["domain"] = "child.example.test" });
        await Save("setup/domain-controllers/dc01", new() { ["enabled"] = false });
        await Save("platform-settings/server.timezone", new() { ["value"] = "UTC" });
        await Save("platform-settings/storage.event_retention_days", new() { ["value"] = "30" });
        var sigma = new SigmaProjection(new SemanticDatabase(connections));
        var rule = (Guid)(await new NpgsqlCommand("select rule_id from sigma_live_list433() limit 1", app).ExecuteScalarAsync(ct))!;
        foreach (bool enabled in new[] { true, false })
        {
            var http = new DefaultHttpContext();
            http.Request.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new { rule_id = rule, enabled }));
            http.Request.ContentType = "application/json";
            http.Request.ContentLength = http.Request.Body.Length;
            await sigma.LiveRulesAsync(http, owner, true, ct);
        }
        foreach (bool plan in new[] { false, true })
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var request = new AgentControlAudit();
            var agent = new JsonObject { ["registration_host_name"] = "dc01.example.test" };
            var id = Guid.NewGuid();
            await AgentControlAudit.AppendSettingsAsync(request, tx, "session:1", id, agent,
                AssignmentAudit.SettingsChanges(new() { ["allow_event_ids"] = new JsonArray(4104, 4662) },
                    new() { ["allow_event_ids"] = new JsonArray(4104, 5136) }, "allow_event_ids"), ct);
            if (plan)
                await AgentControlAudit.AppendSettingsAsync(request, tx, "session:1", id, agent,
                    AssignmentAudit.SettingsChanges(new() { ["enabled"] = false }, new() { ["enabled"] = true }, "enabled"), ct);
            await request.RecordAsync(tx, owner, "192.0.2.1", id, plan, ct);
            await tx.CommitAsync(ct);
        }
        var audit = new AuthAudit(connections);
        foreach (string action in new[] { "user_created:1:example", "user_role_changed:1:example", "user_disabled:1:example",
            "user_enabled:1:example", "user_password_reset:1:example", "user_deleted:1:example", "api_key_issued:1:fake",
            "api_key_revoked:1:fake", "login" })
            await audit.WriteAsync(new("session", 1, action, RemoteAddress: "192.0.2.1"), ct);
        foreach (string user in new[] { "alpha", "beta", "alpha" })
            await audit.WriteAsync(new("anonymous", null, "login", "failed", "192.0.2.2", user), ct);
        await audit.WriteAsync(new("anonymous", null, "login", "failed", "192.0.2.3", "alpha"), ct);
        await new NpgsqlCommand("""
            insert into action_journal673(occurred_at,actor_kind,actor_name,ip,section,action,object_kind,object_key,object_name,result)
            values(now()-interval '6 minutes','user','alpha','192.0.2.2','login','login','sli','','SLI','denied')
            """, app).ExecuteNonQueryAsync(ct);
        var reader = new AccessReadService(connections);
        var data = await reader.JournalAsync(DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddMinutes(1), 0, [], "", "", "", ct);
        var rows = data["items"]!.AsArray();
        Assert.DoesNotContain("fake", rows.ToJsonString());
        foreach (string action in new[] { "audit_plan", "agent_collection_update" })
        {
            var entry = Assert.Single(rows, x => x!["action"]!.ToString() == action)!;
            Assert.Equal("dc01.example.test", entry["object_name"]!.ToString());
            Assert.Equal("5136", entry["changes"]![0]!["added"]!["names"]![0]!.ToString());
            Assert.Equal("4662", entry["changes"]![0]!["removed"]!["names"]![0]!.ToString());
        }
        foreach (var domain in new[] { "example.test", "child.example.test" })
            Assert.Single(rows, x => x!["action"]!.ToString() == "setup_domain_add" && x["object_name"]!.ToString() == domain);
        foreach (var section in new[] { "platform", "storage" })
            Assert.Single(rows, x => x!["action"]!.ToString() == "platform_setting_update" && x["section"]!.ToString() == section);
        foreach (string action in new[] { "setup_domain_update", "setup_dc_add", "setup_dc_update", "sigma_enabled", "sigma_disabled", "restore", "user_created", "user_role_changed", "user_disabled",
            "user_enabled", "user_password_reset", "user_deleted", "api_key_issued", "api_key_revoked" })
            Assert.Single(rows, x => x!["action"]!.ToString() == action);
        Assert.Single(rows, x => x!["action"]!.ToString() == "login" && x["result"]!.ToString() == "done");
        Assert.Single(rows, x => x!["attempts"]?.ToString() == "2");
        Assert.Equal(4, rows.Count(x => x!["result"]!.ToString() == "denied"));
        await fixture.RollbackAfterAsync(672, ct);
    }
}
