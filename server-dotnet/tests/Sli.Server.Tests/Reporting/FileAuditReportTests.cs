using Microsoft.Extensions.DependencyInjection;
using Sli.Server.Access;
using Sli.Server.Reporting.V2;
using Npgsql;
using Xunit;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Server.Semantic;
using Sli.Server.Infrastructure;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.FileAudit;
using Sli.Agent.Protocol;
using Sli.Server.Agents;
using Sli.Server.Agents.Ingress;
using FileAuditPolicy = Sli.Agent.Core.FileAuditPolicy;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Auth;
using Sli.Server.Problems;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;

namespace Sli.Server.Tests.Reporting;

public sealed partial class FileAuditReportTests
{
    [Fact]
    public Task Overview_receipts_preserve_the_page_and_do_not_walk_packet_history() =>
        CheckOverviewReceipts(256, measure: false);

    [Fact(Explicit = true)]
    public Task Overview_receipts_on_a_long_import_history() =>
        CheckOverviewReceipts(30_000, measure: true);

    [Fact]
    public void Mass_rows_merge_overlapping_rules_for_the_same_paths_and_keep_distinct_windows()
    {
        JsonObject Rule(string operation, string stamp) => new()
        {
            ["id"] = operation + stamp, ["agent_id"] = "fixture-agent", ["source_instance_id"] = "fixture-source",
            ["collection_scope_id"] = "fixture-share", ["subject_sid"] = FileServersReportFixture.Subject,
            ["observed_at"] = stamp, ["rule_code"] = "file-audit.mass-" + operation,
            ["details"] = new JsonObject { ["window_start"] = stamp, ["window_end"] = stamp, ["distinct_files"] = 110 },
            ["evidence"] = new JsonArray(Enumerable.Range(1, 110).Select(n => (JsonNode)new JsonObject
            {
                ["action_id"] = operation + n + stamp, ["path"] = $@"C:\Finance\nested\example-{n}.txt",
                ["observed_at"] = stamp, ["operation"] = operation, ["generation"] = "fixture-generation",
            }).ToArray()),
        };
        const string time = "2026-11-28T07:29:30Z";
        var rows = FileAuditReportReader.MassRows([], [Rule("read", time), Rule("write", time),
            Rule("write", "2026-11-28T10:52:49Z")], []);
        Assert.Equal(2, rows.Count);
        var burst = Assert.Single(rows, row => row["mass_result_ids"] is not null);
        Assert.Equal(110, burst["details"]!["distinct_files"]!.GetValue<int>());
        Assert.Equal(110, burst["burst"]!["operation_counts"]!["read"]!.GetValue<int>());
        Assert.Equal(110, burst["burst"]!["operation_counts"]!["write"]!.GetValue<int>());
        Assert.Equal(110, burst["burst"]!["files"]!.AsArray().Count);
    }

    [Fact]
    public async Task Resource_commands_require_bound_consent_and_management_of_every_retained_scope()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        const string source = "22222222-2222-4222-8222-222222222222";
        await PostCollectionPostgres.Sql(owner, """
            insert into public.sli_agents(id,host_id,key_fingerprint,registration_host_name,machine_role,policy_revision,collection_policy)
            values('11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222',
                repeat('a',64),'fs.example.test','domain_controller',1,'{"manage_windows_audit":true}');
            insert into public.sli_file_audit_smb_catalog(agent_id,source_id,supported_until,request_id,expires_at,cached_at,cached_shares)
            select id,host_id::text,now()+interval '15 minutes',id,now()-interval '1 minute',now(),
                '[{"Name":"Projects","Path":"C:\\Projects"}]'::jsonb from public.sli_agents
            where id='11111111-1111-4111-8111-111111111111';
            """, ct);
        var report = new FileAuditReportReader(new SemanticDatabase(new PostgresConnections(fixture)));
        var definition = new ReportDefinitionRegistry().Get("file-audit.audit-state");
        string scope = FileAuditCatalog.ScopeId(source, "Projects", @"C:\Projects");
        var facts = Facts("audit-state", scope: JsonSerializer.Serialize(new
        {
            mode = "restricted", clauses = new[] { new { collection_scope_ids = new[] { scope } } },
        })) with { Role = "admin" };
        var admin = facts with { DirectCapabilities = [
            ..facts.DirectCapabilities,
            ReportFixture.J("""{"capability_key":"access.manage","effect":"allow","scope_json":{"kind":"all"}}"""),
            ReportFixture.J("""{"capability_key":"file-audit.audit.manage","effect":"allow","scope_json":{"kind":"all"}}"""),
        ] };
        await using var app = await ReportFixture.Start(admin, definition, nativeReader: report);
        async Task<JsonObject> Resource()
        {
            using var response = await app.Client.GetAsync("/api/v2/reports/file-audit.audit-state/data?source_kind=server", ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var body = await ReportFixture.Body(response);
            Assert.DoesNotContain("dc_audit_consent_agent_id", body.ToJsonString());
            Assert.DoesNotContain("other-scope", body.ToJsonString());
            return Assert.Single(body["items"]!.AsArray())!.AsObject();
        }

        var legacy = await Resource();
        Assert.Equal("1", legacy["audit_revision"]?.ToString());
        Assert.Equal("1", legacy["check_revision"]?.ToString());
        await PostCollectionPostgres.Sql(owner, """
            update public.sli_agents set collection_policy='{"manage_windows_audit":true,"dc_audit_groups":["logons"],
                "dc_audit_consent_agent_id":"33333333-3333-4333-8333-333333333333"}'
            where id='11111111-1111-4111-8111-111111111111';
            """, ct);
        var foreign = await Resource();
        Assert.Null(foreign["audit_revision"]);
        Assert.True(foreign.Flag("audit_management_disabled"));
        Assert.Equal("1", foreign["check_revision"]?.ToString());
        app.Facts.Value = facts;
        var viewer = await Resource();
        Assert.Null(viewer["audit_management_disabled"]);
        Assert.Null(viewer["audit_revision"]);
        Assert.Null(viewer["check_revision"]);

        app.Facts.Value = admin;
        await PostCollectionPostgres.Sql(owner, """
            update public.sli_agents set collection_policy=collection_policy || jsonb_build_object('dc_audit_consent_agent_id',id::text)
            where id='11111111-1111-4111-8111-111111111111';
            """, ct);
        Assert.Equal("1", (await Resource())["audit_revision"]?.ToString());
        await PostCollectionPostgres.Sql(owner, """
            update public.sli_agents set assigned_modules='[{"module_id":"sli.file-audit","enabled":true,"config":{
                "source_kind":"server","roots":[{"collection_scope_id":"other-scope"}]}}]'
            where id='11111111-1111-4111-8111-111111111111';
            """, ct);
        var restricted = await Resource();
        Assert.Null(restricted["audit_revision"]);
        Assert.Null(restricted["check_revision"]);
        Assert.Null(restricted["audit_management_disabled"]);
    }

    // A at the journal limit and B never carried out used to refuse each other's turn-off.
    [Theory]
    [InlineData("limit_first")]
    [InlineData("unanswered_first")]
    [InlineData("old_agent")]
    public async Task A_folder_that_is_not_verified_does_not_block_turning_folders_off(string order)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var agent = Guid.Parse("11111111-1111-4111-8111-111111111111");
        var host = Guid.Parse("22222222-2222-4222-8222-222222222222");
        var source = host.ToString("D");
        await PostCollectionPostgres.Sql(owner, """
            insert into public.sli_agents(id,host_id,key_fingerprint,registration_host_name,machine_role,policy_revision,collection_policy,rights_probe)
            values('11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222',
                repeat('a',64),'fs.example.test','domain_controller',1,'{"manage_windows_audit":true}','{"windows_product_type":"LanmanNT"}');
            insert into public.sli_file_audit_smb_catalog(agent_id,source_id,supported_until,request_id,expires_at,cached_at,cached_shares)
            select id,host_id::text,now()+interval '15 minutes',id,now()-interval '1 minute',now(),
                '[{"Name":"A","Path":"C:\\A"},{"Name":"B","Path":"C:\\B"},{"Name":"C","Path":"C:\\C"}]'::jsonb
            from public.sli_agents;
            """, ct);
        string Scope(string name) => FileAuditCatalog.ScopeId(source, name, @"C:\" + name);
        string a = Scope("A"), b = Scope("B"), c = Scope("C");

        var definition = new ReportDefinitionRegistry().Get("file-audit.audit-state");
        var reader = new FileAuditReportReader(new SemanticDatabase(new PostgresConnections(fixture)));
        await using var web = await ReportFixture.Start(Facts("audit-state"), definition, nativeReader: reader);
        await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
        var control = new FileAuditControlService(new AgentControlAudit());
        var ingest = new FileAuditIngestService(null!);
        var principal = new Principal("session", 1, "admin");
        var access = new CapabilityDecisionSet(true, new HashSet<string>(), new HashSet<string>(), [],
            new Dictionary<string, System.Text.Json.JsonElement>());
        var identity = new AgentIdentity(agent, host, new string('a', 64), "active");
        long revision = 1;
        var clock = DateTimeOffset.UtcNow;

        async Task Change(string action, string scope)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            await control.ChangeResources(db, tx, new JsonObject { ["agent_id"] = agent.ToString("D"),
                ["source_instance_id"] = source, ["expected_revision"] = revision, ["action"] = action,
                ["collection_scope_ids"] = new JsonArray(scope) }, principal, access, ct);
            await tx.CommitAsync(ct);
            revision++;
        }
        async Task<JsonObject> Stored()
        {
            await using var command = new NpgsqlCommand("select file_audit::text from public.sli_agents", owner);
            return JsonNode.Parse((string)(await command.ExecuteScalarAsync(ct))!)!.AsObject();
        }
        // One agent report per folder, as the agent sends them.
        async Task Report(string scope, string state = "verified")
        {
            var request = (await Stored())["request"]!;
            var command = request["command"]!;
            var config = FileAuditPolicy.Parse(request["config"]!.AsObject());
            var root = config.Value["roots"]!.AsArray().Single(x => x!["collection_scope_id"]!.ToString() == scope)!;
            var one = config.Value.DeepClone().AsObject();
            one["roots"] = new JsonArray(root.DeepClone());
            var masks = state != "verified" ? new JsonObject() : new JsonObject(FileAuditPolicy.Parse(one).RequiredMasks()
                .Select(x => KeyValuePair.Create(x.Key, (JsonNode?)JsonValue.Create(x.Value))));
            string id = command["command_id"]!.ToString(), action = command["action"]!.ToString();
            var observed = Iso8601.Format(clock = clock.AddSeconds(1));
            var snapshot = new JsonObject
            {
                ["contract_id"] = "sli.file-audit.inventory.v1", ["collection_scope_id"] = scope,
                ["policy_revision"] = command["policy_revision"]!.DeepClone(), ["observed_at_utc"] = observed,
                ["scan_id"] = AuthAudit.Uuid5(id + scope + observed).ToString(), ["page_number"] = 0, ["has_more"] = false,
                ["completeness"] = state == "verified" ? "complete" : "partial", ["unread_objects"] = 0,
                ["share"] = new JsonObject { ["name"] = root["share_name"]!.DeepClone(), ["path"] = root["path"]!.DeepClone(),
                    ["dacl"] = "", ["complete"] = true },
                ["local_groups"] = new JsonObject { ["complete"] = true, ["groups"] = new JsonArray() },
                ["objects"] = new JsonArray(new JsonObject { ["path"] = root["path"]!.DeepClone(), ["object_id"] = "fixture",
                    ["object_type"] = "directory", ["owner_sid"] = "S-1-5-18", ["dacl"] = "", ["sacl"] = "",
                    ["sacl_protected"] = false, ["sacl_missing"] = false }),
            };
            var digest = Packets.Digest(snapshot);
            snapshot["snapshot_sha256"] = digest;
            snapshot["snapshot_id"] = AuthAudit.Uuid5(id + digest).ToString();
            var report = new JsonObject
            {
                ["contract_id"] = "sli.file-audit.audit-result.v1", ["command_id"] = id, ["action"] = action,
                ["policy_revision"] = command["policy_revision"]!.DeepClone(), ["observed_at_utc"] = observed,
                ["ownership_remaining"] = action == "apply", ["snapshots"] = new JsonArray(snapshot),
                ["scopes"] = new JsonArray(new JsonObject { ["collection_scope_id"] = scope, ["state"] = state,
                    ["reason_code"] = state == "verified" ? "ok" : "inventory_limit",
                    ["required_masks"] = masks, ["actual_masks"] = masks.DeepClone() }),
            };
            await using var tx = await db.BeginTransactionAsync(ct);
            Assert.Equal("accepted", (await ingest.Ingest(db, tx, identity, report, ct, () => new MemoryStream()))["status"]!.ToString());
            await tx.CommitAsync(ct);
        }
        async Task<Dictionary<string, JsonObject>> Rows()
        {
            using var response = await web.Client.GetAsync("/api/v2/reports/file-audit.audit-state/data?source_kind=server", ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (await ReportFixture.Body(response))["items"]!.AsArray().OfType<JsonObject>()
                .ToDictionary(row => row["share_name"]!.ToString());
        }
        async Task<bool> EventsAccepted()
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            return await AgentPolicyAssignments.FilePermissionsAllowedAsync(db, tx, agent, null, true, ct);
        }
        async Task TurnOff(string scope)
        {
            await Change("restore", scope);
            await Report(scope);
        }

        await Change("apply", c);
        await Report(c);
        await Change("apply", a);
        if (order != "old_agent") { await Report(c); await Report(a, "failed"); }
        await Change("apply", b);
        if (order != "old_agent") { await Report(c); await Report(a, "failed"); }

        var (first, second) = order == "unanswered_first" ? (b, a) : (a, b);
        var (kept, keptName) = order == "unanswered_first" ? (a, "A") : (b, "B");
        await TurnOff(first);
        var state = await Stored();
        Assert.True(state["may_own_audit"]!.GetValue<bool>());
        Assert.Equal("verified", state["permissions_retained"]![c]!["state"]!.ToString());
        bool answered = order == "unanswered_first";
        Assert.Equal(answered ? "failed" : "pending", state["permissions_retained"]![kept]!["state"]!.ToString());
        var rows = await Rows();
        Assert.Equal("error", rows[keptName]["audit_state"]!.ToString());
        Assert.Equal(answered ? "inventory_limit" : null, rows[keptName]["audit_reason"]?.ToString());
        Assert.True(rows[keptName]["audit_can_restore"]!.GetValue<bool>());
        Assert.Equal("enabled", rows["C"]["audit_state"]!.ToString());
        Assert.False(await EventsAccepted());

        await TurnOff(second);
        Assert.True((await Stored())["may_own_audit"]!.GetValue<bool>());
        Assert.Equal("enabled", (await Rows())["C"]["audit_state"]!.ToString());
        Assert.True(await EventsAccepted());

        await TurnOff(c);
        Assert.False((await Stored())["may_own_audit"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Audit_lists_cached_unaudited_shares_and_a_second_apply_keeps_the_first()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 456);
        var migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/457_file_audit_catalog_cache.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var activityMigration = Path.Combine(Path.GetDirectoryName(migration)!, "458_file_audit_activity.sql");
        await fixture.Pg.ApplyFileAsync(activityMigration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var agent = Guid.Parse("11111111-1111-4111-8111-111111111111");
        var source = Guid.Parse("22222222-2222-4222-8222-222222222222").ToString("D");
        await PostCollectionPostgres.Sql(owner, """
            insert into public.sli_agents(id,host_id,key_fingerprint,registration_host_name,machine_role,policy_revision,collection_policy,rights_probe)
            values('11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222',
                repeat('a',64),'fs.example.test','domain_controller',1,'{"manage_windows_audit":true}','{"windows_product_type":"LanmanNT"}'),
                ('33333333-3333-4333-8333-333333333333','44444444-4444-4444-8444-444444444444',
                repeat('b',64),'workstation.example.test','workstation',1,'{}','{"windows_product_type":"WinNT"}');
            insert into public.sli_file_audit_smb_catalog(agent_id,source_id,supported_until,request_id,expires_at,cached_at,cached_shares)
            select id,host_id::text,now()+interval '15 minutes',id,now()-interval '1 minute',now()-interval '6 minutes',
                case when machine_role='workstation' then '[{"Name":"WorkstationShare","Path":"C:\\Users"}]'::jsonb else
                '[{"Name":"LAB-Exchange","Path":"C:\\SLI-Lab-Files\\Обмен"},{"Name":"Projects","Path":"C:\\Projects"},
                  {"Name":"NETLOGON","Path":"C:\\Netlogon"},{"Name":"SYSVOL","Path":"C:\\Sysvol"},
                  {"Name":"SLIFileAuditPilot20261124$","Path":"C:\\Pilot"},
                  {"Name":"ADMIN$","Path":"C:\\Windows"},{"Name":"C$","Path":"C:\\"}]'::jsonb end
            from public.sli_agents where id in ('11111111-1111-4111-8111-111111111111','33333333-3333-4333-8333-333333333333');
            """, ct);

        var report = new FileAuditReportReader(new SemanticDatabase(new PostgresConnections(fixture)));
        var definition = new ReportDefinitionRegistry().Get("file-audit.audit-state");
        await using var app = await ReportFixture.Start(Facts("audit-state"), definition, nativeReader: report);
        const string auditPath = "/api/v2/reports/file-audit.audit-state/data";
        using var response = await app.Client.GetAsync(auditPath, ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await ReportFixture.Body(response);
        var shares = result["items"]!.AsArray().OfType<JsonObject>().ToDictionary(row => row["share_name"]!.GetValue<string>());
        string[] serverShares = ["LAB-Exchange", "NETLOGON", "Projects", "SLIFileAuditPilot20261124$", "SYSVOL"];
        Assert.Equal(serverShares.Append("WorkstationShare"), shares.Keys.Order());
        Assert.All(shares.Values, row => Assert.Equal("disabled", row["audit_state"]!.GetValue<string>()));
        Assert.DoesNotContain(result["filter_options"]!["share"]!.AsArray(), option =>
            option!["label"]!.ToString().Contains("SLIFileAuditPilot", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(shares.Values.Count(row => row["audit_state"]!.ToString() == "enabled"),
            result["coverage"]!["audit_resources"]!["audited"]!.GetValue<int>());
        Assert.Equal(6, result["coverage"]!["audit_resources"]!["shares"]!.GetValue<int>());
        Assert.Equal(1, result["coverage"]!["audit_resources"]!["servers"]!.GetValue<int>());
        Assert.Equal("server_file_activity", result["coverage"]!["supported_collection_mode"]!.GetValue<string>());

        string inventoryPath = auditPath + "?source_kind=server&inventory_only=true&limit=2";
        var inventoryShares = new List<string>();
        string? cursor = null;
        do
        {
            using var inventoryResponse = await app.Client.GetAsync(cursor is null ? inventoryPath
                : inventoryPath + "&cursor=" + Uri.EscapeDataString(cursor), ct);
            var inventory = await ReportFixture.Body(inventoryResponse);
            Assert.True(inventoryResponse.StatusCode == HttpStatusCode.OK,
                $"Inventory request returned {inventoryResponse.StatusCode} ({inventory["error"]}).");
            Assert.Equal(5, inventory["coverage"]!["audit_resources"]!["shares"]!.GetValue<int>());
            Assert.Equal(0, inventory["coverage"]!["audit_resources"]!["audited"]!.GetValue<int>());
            var items = inventory["items"]!.AsArray().OfType<JsonObject>().ToArray();
            Assert.InRange(items.Length, 1, 2);
            foreach (var row in items)
            {
                Assert.Equal("disabled", row["audit_state"]!.GetValue<string>());
                Assert.Null(row["delivery_received_at"]);
                inventoryShares.Add(row["share_name"]!.GetValue<string>());
            }
            var next = inventory["next_cursor"]?.GetValue<string>();
            if (next is not null) Assert.NotEqual(cursor, next);
            if (cursor is null && next is not null)
                await Task.Delay(TimeSpan.FromMilliseconds(1100), ct);
            cursor = next;
        } while (cursor is not null && inventoryShares.Count <= serverShares.Length);
        Assert.Equal(serverShares, inventoryShares.Order());

        using var serverAudit = await app.Client.GetAsync(auditPath + "?source_kind=server", ct);
        Assert.Equal(HttpStatusCode.OK, serverAudit.StatusCode);
        var scoped = await ReportFixture.Body(serverAudit);
        Assert.Equal(serverShares, scoped["items"]!.AsArray()
            .Select(row => row!["share_name"]!.GetValue<string>()).Order());

        await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
        var service = new FileAuditControlService(new AgentControlAudit());
        var principal = new Principal("session", 1, "admin");
        var capabilities = new CapabilityDecisionSet(true, new HashSet<string>(), new HashSet<string>(), [],
            new Dictionary<string, System.Text.Json.JsonElement>());
        var check = new JsonObject
        {
            ["agent_id"] = agent.ToString("D"), ["source_instance_id"] = source, ["expected_revision"] = 1,
            ["collection_scope_id"] = shares["LAB-Exchange"]["collection_scope_id"]?.DeepClone(),
        };
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var queued = await service.CheckResource(db, tx, check, principal, capabilities, ct);
            Assert.Equal("pending", queued.GetProperty("state").GetString());
            await tx.RollbackAsync(ct);
        }
        async Task Enable(string share, long expected)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var command = new JsonObject
            {
                ["agent_id"] = agent.ToString("D"), ["source_instance_id"] = source, ["expected_revision"] = expected,
                ["action"] = "apply", ["collection_scope_ids"] = new JsonArray(shares[share]["collection_scope_id"]?.DeepClone()),
            };
            var queued = await service.ChangeResources(db, tx, command, principal, capabilities, ct);
            Assert.Equal(expected + 1, queued.GetProperty("policy_revision").GetInt64());
            await tx.CommitAsync(ct);
        }
        await Enable("LAB-Exchange", 1);
        await Enable("Projects", 2);
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            check["expected_revision"] = 3;
            await Assert.ThrowsAsync<AgentControlException>(() => service.CheckResource(db, tx, check, principal, capabilities, ct));
            await tx.RollbackAsync(ct);
        }
        await using var read = new NpgsqlCommand("""
            select assigned_modules#>'{0,config,roots}',
                public.file_permissions_allowed405(id,'3',null,false),
                public.file_permissions_allowed405(id,'3',null,true),
                public.file_permissions_allowed405(id,'3','scope:outside',false)
            from public.sli_agents where id=@id
            """, db);
        read.Parameters.AddWithValue("id", agent);
        await using (var rows = await read.ExecuteReaderAsync(ct))
        {
            Assert.True(await rows.ReadAsync(ct));
            var roots = JsonNode.Parse(rows.GetString(0))!.AsArray();
            Assert.Equal(new[] { "LAB-Exchange", "Projects" }, roots.Select(root => root!["share_name"]!.ToString()));
            Assert.True(rows.GetBoolean(1));
            Assert.False(rows.GetBoolean(2));
            Assert.False(rows.GetBoolean(3));
        }
        // The stand had one verified resource alongside unmonitored catalogue rows.
        await PostCollectionPostgres.Sql(owner, """
            update public.sli_agents a set file_audit=jsonb_set(jsonb_set(jsonb_set(a.file_audit, '{state}', '"verified"'),
                '{request,command,collection_scope_ids}',jsonb_build_array(root->>'collection_scope_id')), '{permissions_retained}',
                jsonb_build_object(root->>'collection_scope_id',jsonb_build_object('observed_at_utc','2026-11-28T21:13:00Z')))
            from public.sli_agents b
            cross join lateral jsonb_array_elements(b.assigned_modules#>'{0,config,roots}') root
            where a.id=b.id and a.id='11111111-1111-4111-8111-111111111111' and root->>'share_name'='LAB-Exchange';
            """, ct);
        await using var overview = await ReportFixture.Start(Facts("overview"), new ReportDefinitionRegistry().Get("file-audit.overview"), nativeReader: report);
        const string overviewPath = "/api/v2/reports/file-audit.overview/data?source_kind=server";
        using var defaultOverview = await overview.Client.GetAsync(overviewPath, ct);
        Assert.Equal(HttpStatusCode.OK, defaultOverview.StatusCode);
        var audited = await ReportFixture.Body(defaultOverview);
        Assert.Equal("LAB-Exchange", Assert.Single(audited["items"]!.AsArray())!["share_name"]!.GetValue<string>());
        Assert.Equal(5, audited["coverage"]!["audit_resources"]!["shares"]!.GetValue<int>());
        using var filteredOverview = await overview.Client.GetAsync(overviewPath + "&deviations_only=true", ct);
        await using var rights = await ReportFixture.Start(Facts("permissions"), new ReportDefinitionRegistry().Get("file-audit.permissions"), nativeReader: report);
        using var rightsResponse = await rights.Client.GetAsync("/api/v2/reports/file-audit.permissions/data?source_kind=server", ct);
        Assert.Equal(HttpStatusCode.OK, filteredOverview.StatusCode);
        Assert.Equal(HttpStatusCode.OK, rightsResponse.StatusCode);
        var rightsRows = (await ReportFixture.Body(rightsResponse))["items"]!.AsArray();
        var overviewRows = (await ReportFixture.Body(filteredOverview))["items"]!.AsArray();
        Assert.Equal(rightsRows.Select(row => row!["share_name"]!.ToString()).Distinct().Order(),
            overviewRows.Select(row => row!["share_name"]!.ToString()).Order());
        using var allOverview = await overview.Client.GetAsync(overviewPath + "&show_all_resources=true", ct);
        Assert.Equal(HttpStatusCode.OK, allOverview.StatusCode);
        var all = await ReportFixture.Body(allOverview);
        Assert.Equal(serverShares, all["items"]!.AsArray().Select(row => row!["share_name"]!.GetValue<string>()).Order());
        Assert.All(all["items"]!.AsArray().Where(row => row!["share_name"]!.GetValue<string>() != "LAB-Exchange"),
            row => Assert.Null(row!["top_fact"]));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(activityMigration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
    }

    [Theory] [InlineData("data")] [InlineData("export.csv")]
    public async Task Old_period_restores_archived_agent_evidence_for_data_and_export(string action)
    {
        var ct = TestContext.Current.CancellationToken;
        using var handler = new FileAuditRetentionTests.HistoryHttp(); using var http = new HttpClient(handler);
        var payload = FileAuditRetentionTests.Payload(); var observation = payload["observation"]!;
        var history = new FileAuditHistory(new LifecycleClickHouse(http,new Uri("http://192.0.2.1/")));
        await history.PreserveAsync(payload,ct);
        var root = Root(); root["collection_scope_id"] = "scope:one";
        var item = root.Copy(); item["id"] = new string('b',64); item["action_id"] = new string('b',64);
        item["evidence"] = new JsonArray(new JsonObject { ["reference"] = FileAuditHistory.ReferencePrefix+observation["evidence_key"], ["role"] = "primary" });
        var db = new Database { Roots = new JsonArray(root), Page = new JsonObject { ["service_filter_version"] = 1, ["items"] = new JsonArray(item), ["filtered_count"] = 1, ["has_more"] = false } };
        await using var h = await ReportFixture.Start(Facts("actions"),new ReportDefinitionRegistry().Get("file-audit.actions"),nativeReader:new FileAuditReportReader(db,() => history));
        using var response = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/"+action+"?period=custom&from=2026-10-07T00:00:00Z&to=2026-10-08T00:00:00Z",ct);
        Assert.Equal(HttpStatusCode.OK,response.StatusCode); Assert.Equal(1,db.Commits);
        if (action == "data") {
            var evidence = (await ReportFixture.Body(response))["items"]![0]!["evidence"]![0]!;
            Assert.Equal(observation["core_evidence_ref"]!.ToString(),evidence["reference"]!.ToString());
            Assert.Equal(observation["payload_sha256"]!.ToString(),evidence["payload_sha256"]!.ToString());
            Assert.Equal(observation["normalized"]!["path"]!.ToString(),evidence["path"]!.ToString());
            Assert.Equal(observation["event_id"]!.ToString(),evidence["event_id"]!.ToString());
        } else Assert.Equal("1",response.Headers.GetValues("X-Sli-Export-Rows").Single());
    }
    [Theory] [InlineData("missing")] [InlineData("corrupt")] [InlineData("scope")] [InlineData("link")] [InlineData("unavailable")]
    public async Task Archived_evidence_never_becomes_empty_success_or_crosses_scope(string failure)
    {
        var ct = TestContext.Current.CancellationToken;
        using var handler = new FileAuditRetentionTests.HistoryHttp(); using var http = new HttpClient(handler);
        var payload = FileAuditRetentionTests.Payload(); var observation = payload["observation"]!;
        if (failure == "scope") { observation["collection_scope_id"] = "other"; observation["normalized"]!["scopes"] = new JsonArray(); }
        if (failure == "link") payload["links"]![0]!["action_id"] = new string('c',64);
        if (failure != "missing") handler.Records.Add(FileAuditHistory.Record(payload));
        if (failure == "corrupt") handler.Records[0]["payload_sha256"] = new string('0',64);
        if (failure == "unavailable") handler.Failure = "unavailable";
        var root = Root(); root["collection_scope_id"] = "scope:one";
        var item = root.Copy(); item["id"] = new string('b',64); item["evidence"] = new JsonArray(new JsonObject { ["reference"] = FileAuditHistory.ReferencePrefix+observation["evidence_key"], ["role"] = "primary" });
        var db = new Database { Roots = new JsonArray(root), Page = new JsonObject { ["service_filter_version"] = 1, ["items"] = new JsonArray(item), ["has_more"] = false } };
        await using var h = await ReportFixture.Start(Facts("actions"),new ReportDefinitionRegistry().Get("file-audit.actions"),nativeReader:new FileAuditReportReader(db,() => new FileAuditHistory(new LifecycleClickHouse(http,new Uri("http://192.0.2.1/")))));
        using var response = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/data",ct);
        var body = await ReportFixture.Body(response); Assert.Equal("error",body["state"]!.ToString());
        Assert.Equal("file_audit_history_unavailable",body["coverage"]!["reason"]!.ToString()); Assert.Equal(0,db.Commits);
    }
    internal static readonly string[] Tabs = ["overview", "actions", "mass-operations", "permission-changes", "access-denials", "out-of-hours", "permissions", "audit-state"];
    private sealed class PostgresConnections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    internal static AccessFacts WithProblemGrant(AccessFacts facts) => facts with
            {
                ReportAssignments = [..facts.ReportAssignments, ReportFixture.J("""
                    {"report_key":"security.queue","effect":"allow","allowed_actions":["view"],
                     "field_categories":["security","technical","identity_basic"],"scope_json":{"kind":"all"}}
                    """)],
                Definitions = [..facts.Definitions, ReportFixture.J("""
                    {"report_key":"security.queue","version":1,"dataset_version":1,"actions_json":["view"],
                     "fields_json":[{"category":"security"},{"category":"technical"},{"category":"identity_basic"}],
                     "definition_json":{"actions":["view"]}}
                    """)]
            };

    internal static async Task CheckActivity(SqlPostgresFixture fixture, DateTimeOffset observed, long problem, string root, CancellationToken ct)
    {
        var from = observed.AddMinutes(-1).UtcDateTime.ToString("O",CultureInfo.InvariantCulture);
        var to = observed.AddMinutes(1).UtcDateTime.ToString("O",CultureInfo.InvariantCulture);
        var filter = $"period=custom&from={Uri.EscapeDataString(from)}&to={Uri.EscapeDataString(to)}&source_kind=server";
        var reader = new FileAuditReportReader(new SemanticDatabase(new PostgresConnections(fixture)));
        foreach (string tab in new[] { "actions", "overview" })
        {
            string key = "file-audit." + tab;
            await using var host = await ReportFixture.Start(WithProblemGrant(Facts(tab)),new ReportDefinitionRegistry().Get(key),nativeReader:reader);
            host.Client.DefaultRequestHeaders.AcceptLanguage.ParseAdd("ru");
            using var response = await host.Client.GetAsync($"/api/v2/reports/{key}/data?{filter}&limit=200",ct);
            Assert.Equal(HttpStatusCode.OK,response.StatusCode);
            var body = await ReportFixture.Body(response);
            Assert.Equal("server_file_activity",body["coverage"]!["supported_collection_mode"]!.GetValue<string>());
            if (tab == "actions")
            {
                var items = body["items"]!.AsArray().OfType<JsonObject>().ToArray();
                Assert.Equal(items.Length,body["filtered_count"]!.GetValue<int>());
                var rename = Assert.Single(items, r => r["operation"]?.ToString()=="rename");
                Assert.Equal(root + @"\item-1.txt",rename["old_path"]?.GetValue<string>());
                Assert.Equal(root + @"\item-1.txt.moved",rename["path"]?.GetValue<string>());
                Assert.Equal("Система",rename["subject_name"]?.GetValue<string>());
                Assert.DoesNotContain(items, r => r["operation"]?.ToString()=="delete_right");
                var checks = items.Where(r => r["operation"]?.ToString()=="access_check").ToArray();
                Assert.Equal(2,checks.Length);
                Assert.All(checks, denied => Assert.Equal("failure",denied["outcome"]?.GetValue<string>()));
                var burst = Assert.Single(items,r => r["record_unit"]?.GetValue<string>()=="file_burst");
                Assert.Equal(problem,burst["problem_id"]?.GetValue<long>());
                Assert.Equal(@"example.test\FixtureAdmin",burst["subject_name"]?.GetValue<string>());
                Assert.Equal(110,burst["count"]!.GetValue<int>());
                var paths = burst["burst"]!["files"]!.AsArray().OfType<JsonObject>()
                    .Select(row => row["path"]!.GetValue<string>());
                var expected = Enumerable.Range(0,110).Select(index => $@"{root}\{(index < 70 ? "item" : "new")}-{index}.txt");
                Assert.Equal(expected.Order(StringComparer.Ordinal),paths.Order(StringComparer.Ordinal));
                Assert.Null(rename["problem_id"]);
                var oldPath = Uri.EscapeDataString(root + @"\item-1.txt");
                using var oldName = await host.Client.GetAsync($"/api/v2/reports/{key}/data?{filter}&operation=rename&path={oldPath}",ct);
                var oldNameRows = (await ReportFixture.Body(oldName))["items"]!.AsArray();
                Assert.Equal(rename["id"]!.ToString(),Assert.Single(oldNameRows)!["id"]!.ToString());
            }
            else
            {
                var resource = Assert.Single(body["items"]!.AsArray())!;
                Assert.NotNull(resource["audit_received_at"]);
            }
        }
        var queue = WithProblemGrant(Facts("actions"));
        var decision = new ReportEligibility().Compose(queue,new CapabilityComposer().Compose(queue));
        var access = new ProblemAccess(decision);
        var repository = new ProblemRepository(new PostgresConnections(fixture),TimeProvider.System);
        var responseBody = await repository.FindingsAsync(new FindingQuery(null,null,null,null,null,null,null,[1],50,false)
            { PageQueue=true,QueueView="open",QueueList=true,GroupQueue=true },access,ct);
        var finding = Assert.Single(responseBody["items"]!.AsArray().OfType<JsonObject>(),
            item => item["id"]!.GetValue<long>()==problem);
        var title = ProblemPresentation.RuleMessage(finding,"title","ru",access);
        Assert.Contains("110 файлов за 1 мин",title["text"]!.ToString());
        Assert.Contains(@"example.test\FixtureAdmin",title["text"]!.ToString());
        var action = ProblemPresentation.RuleMessage(finding,"next","ru",access)["text"]!.ToString();
        Assert.Contains(root,action);
        Assert.Contains("отключите его компьютер от сети",action);
    }

    internal static async Task CheckBurst(SqlPostgresFixture fixture, DateTimeOffset observed, string folder, int problems, CancellationToken ct)
    {
        var facts = WithProblemGrant(Facts("actions"));
        var decision = new ReportEligibility().Compose(facts,new CapabilityComposer().Compose(facts));
        var access = new ProblemAccess(decision);
        var repository = new ProblemRepository(new PostgresConnections(fixture),TimeProvider.System);
        var response = await repository.FindingsAsync(new FindingQuery(null,null,null,null,null,null,null,[1],50,false)
            { PageQueue=true,QueueView="open",QueueList=true,GroupQueue=true },access,ct);
        var findings = response["items"]!.AsArray().OfType<JsonObject>()
            .Where(item => item["rule_code"]?.ToString()=="semantic.qw.file-ransom").ToArray();
        Assert.Equal(problems,findings.Length);
        var finding = Assert.Single(findings,item =>
            ProblemPresentation.RuleMessage(item,"next","ru",access)["text"]!.ToString().Contains(folder,StringComparison.Ordinal));
        Assert.Contains("110 файлов за 1 мин",ProblemPresentation.RuleMessage(finding,"title","ru",access)["text"]!.ToString());

        var from = Uri.EscapeDataString(observed.AddMinutes(-1).UtcDateTime.ToString("O",CultureInfo.InvariantCulture));
        var to = Uri.EscapeDataString(observed.AddMinutes(1).UtcDateTime.ToString("O",CultureInfo.InvariantCulture));
        var path = $@"{folder}\doc-001.txt";
        var reader = new FileAuditReportReader(new SemanticDatabase(new PostgresConnections(fixture)));
        await using var host = await ReportFixture.Start(facts,new ReportDefinitionRegistry().Get("file-audit.actions"),nativeReader:reader);
        using var result = await host.Client.GetAsync($"/api/v2/reports/file-audit.actions/data?period=custom&from={from}&to={to}&source_kind=server&path={Uri.EscapeDataString(path)}",ct);
        Assert.Equal(HttpStatusCode.OK,result.StatusCode);
        var rows = (await ReportFixture.Body(result))["items"]!.AsArray();
        var burst = Assert.IsType<JsonObject>(Assert.Single(rows));
        Assert.Equal("file_burst",burst["record_unit"]?.GetValue<string>());
        var files = burst["burst"]!["files"]!.AsArray();
        var rename = Assert.Single(files,row => row!["operation"]?.ToString()=="rename" && row["old_path"]?.ToString()==path)!;
        Assert.Equal(path+".locked",rename["path"]!.ToString());
        Assert.DoesNotContain(files,row => row!["operation"]?.ToString() is "delete_right" or "access_check");
    }

    internal static async Task CheckNativePermissionChanges(SqlPostgresFixture fixture, NpgsqlConnection owner,
        Guid agentId, string sourceId, string rootPath, JsonObject nativeEvent, CancellationToken ct)
    {
        const string legacyId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        await PostCollectionPostgres.Sql(owner, """
            insert into sli_plugin_file_audit.actions(action_id,contract_version,agent_id,source_instance_id,collection_scope_id,
                observed_at,subject_sid,path,operation,outcome,projection_version)
            select repeat('b',64),1,(f.method#>>'{$origin,agent_id}')::uuid,f.method#>>'{$origin,source_instance_id}',
                f.method#>>'{$origin,collection_scope_id}',f.time_created_utc-interval '1 second',f.actor,
                'C:\Files\legacy.txt','permissions','success',1
            from event_cold_facts f where f.event_kind=4670;

            insert into sli_plugin_file_audit.policy_revisions(agent_id,source_instance_id,revision,authored_at,actor_kind,actor_id,policy,policy_sha256)
            select p.agent_id,p.source_instance_id,100,now(),p.actor_kind,p.actor_id,updated.policy,
                encode(sha256(convert_to(updated.policy::text,'UTF8')),'hex')
            from sli_plugin_file_audit.policy_revisions p
            cross join lateral (select jsonb_set(p.policy,'{roots}',p.policy->'roots' ||
                jsonb_build_array(jsonb_set(p.policy#>'{roots,0}','{collection_scope_id}','"scope:other"'))) as policy) updated
            where p.revision=2;
            """,ct);
        var stamp = DateTimeOffset.Parse(nativeEvent["time_created"]!.GetValue<string>(), CultureInfo.InvariantCulture);
        string scope = nativeEvent["collection_scope_id"]!.GetValue<string>();
        var shareKey = FileAuditReportReader.ShareKey(new JsonObject
        {
            ["agent_id"] = agentId.ToString("D"),
            ["source_instance_id"] = sourceId,
            ["collection_scope_id"] = scope
        });
        var window = $"period=custom&from={stamp.AddDays(-1):yyyy-MM-dd}T00:00:00Z&to={stamp.AddDays(1):yyyy-MM-dd}T00:00:00Z";
        var filter = $"source_kind=server&share={Uri.EscapeDataString(shareKey)}&path={Uri.EscapeDataString(rootPath)}&include_nested=true&operation=permissions";
        var reader = new FileAuditReportReader(new SemanticDatabase(new PostgresConnections(fixture)));
        foreach (string tab in new[] { "permission-changes", "actions" })
        {
            var key = "file-audit." + tab;
            var definition = new ReportDefinitionRegistry().Get(key);
            var query = $"/api/v2/reports/{key}/data?{window}&{filter}&limit=1";
            const string allowed = """{"mode":"restricted","clauses":[{"collection_scope_ids":["scope:files"]}]}""";
            await using var host = await ReportFixture.Start(Facts(tab, scope: allowed), definition, nativeReader: reader);
            using var first = await host.Client.GetAsync(query, ct);
            Assert.Equal(HttpStatusCode.OK,first.StatusCode);
            var page = await ReportFixture.Body(first);
            Assert.Equal(2, page["filtered_count"]!.GetValue<int>());
            var row = Assert.Single(page["items"]!.AsArray());
            Assert.NotEqual(legacyId, row!["id"]!.ToString());
            Assert.Equal("permissions",row["operation"]!.ToString());
            Assert.Equal("success",row["outcome"]!.ToString());
            Assert.Equal(agentId.ToString("D"), row["agent_id"]!.GetValue<string>());
            Assert.Equal(sourceId, row["source_instance_id"]!.GetValue<string>());
            Assert.Equal(scope, row["collection_scope_id"]!.GetValue<string>());
            Assert.Equal(nativeEvent["path"]!.GetValue<string>(), row["path"]!.GetValue<string>());
            Assert.Equal(stamp, DateTimeOffset.Parse(row["observed_at"]!.GetValue<string>(), CultureInfo.InvariantCulture));
            var evidence = Assert.Single(row["evidence"]!.AsArray())!;
            Assert.Equal(4670, evidence["event_id"]!.GetValue<int>());
            Assert.Equal(nativeEvent["record_id"]!.ToString(), evidence["record_id"]!.ToString());
            string cursor = page["next_cursor"]!.GetValue<string>();
            using var next = await host.Client.GetAsync(query + "&cursor=" + Uri.EscapeDataString(cursor), ct);
            Assert.Equal(HttpStatusCode.OK,next.StatusCode);
            var last = await ReportFixture.Body(next);
            Assert.Equal(legacyId,Assert.Single(last["items"]!.AsArray())!["id"]!.ToString());
            Assert.False(last["has_more"]!.GetValue<bool>());
        }
        const string other = """{"mode":"restricted","clauses":[{"collection_scope_ids":["scope:other"]}]}""";
        var permissions = new ReportDefinitionRegistry().Get("file-audit.permission-changes");
        await using var denied = await ReportFixture.Start(Facts("permission-changes", scope: other), permissions,nativeReader:reader);
        using var response = await denied.Client.GetAsync($"/api/v2/reports/file-audit.permission-changes/data?{window}&{filter}", ct);
        Assert.Equal(HttpStatusCode.OK,response.StatusCode);
        var result = await ReportFixture.Body(response);
        Assert.Equal(0,result["filtered_count"]!.GetValue<int>());
        Assert.Empty(result["items"]!.AsArray());
        Assert.DoesNotContain("scope:files",result.ToJsonString());
    }

    public static IEnumerable<object[]> Routes() => Tabs.SelectMany(t => new[] { "data", "export.csv", "rows/row-1/detail" }.Select(a => new object[] { t, a }));
    internal static JsonObject Root(string source = "synthetic") => new() { ["agent_id"] = "11111111-1111-1111-1111-111111111111", ["source_instance_id"] = source, ["collection_scope_id"] = "root", ["source_name"] = "server.example.test", ["share_name"] = "share", ["path"] = @"C:\share" };
    internal static AccessFacts Facts(string tab, bool allowed = true, bool export = true, string scope = "{\"kind\":\"all\"}")
    {
        string key = "file-audit." + tab;
        JsonElement J(object value) => JsonSerializer.SerializeToElement(value);
        return new(false, "viewer", [], [], new[] { "file-audit.view", "file-audit.export", "reports.export", "field.identity_basic", "field.privilege", "field.security", "field.technical" }.Where(c => export || c != "file-audit.export").Select(c => J(new { capability_key = c, effect = "allow", scope_json = new { kind = "all" } })).ToArray(), [], [],
            allowed ? [J(new { report_key = key, effect = "allow", allowed_actions = new[] { "view", "export" }, field_categories = new[] { "identity_basic", "privilege", "security", "technical" }, scope_json = JsonDocument.Parse(scope).RootElement })] : [],
            [J(new { report_key = key, version = 1, dataset_version = 1, actions_json = new[] { "view", "export" }, fields_json = new[] { "identity_basic", "privilege", "security", "technical" }.Select(c => new { category = c }).ToArray(), definition_json = new { actions = new[] { "view", "export" } } })]);
    }
    internal sealed class Database : ISemanticDatabase, ISemanticSession
    {
        public JsonArray Roots = [Root()]; public int Opens, Pages, Decisions, Commits;
        public object?[]? Last; public Exception? Failure; public JsonObject? Page;
        public JsonArray OverviewMass = [], OverviewAcl = [], OverviewSeverities = [];
        public JsonArray? BurstActions;
        public bool OutsideHours;
        public int OutsideHoursCalls;
        public JsonArray PublishedMass = [];
        public bool PageOverviewByRoot;
        public Task<ISemanticSession> OpenAsync(bool write, CancellationToken ct) { Assert.False(write); Opens++; return Task.FromResult<ISemanticSession>(this); }
        public Task<JsonArray> QueryAsync(string sql, CancellationToken ct, params object?[] values)
        {
            if (!OutsideHours && Failure is not null) throw Failure;
            if (sql.Contains("report_roots")) return Task.FromResult(new JsonArray(new JsonObject {
                ["roots"] = Roots.DeepClone(), ["file_activity"] = BurstActions is not null, ["action_groups"] = OutsideHours || BurstActions is not null,
                ["outside_hours_candidates"] = OutsideHours,
            }));
            if (OutsideHours && sql.Contains("public.platform_settings")) return Task.FromResult(new JsonArray());
            if (OutsideHours && sql.Contains("public.file_outside_hours720("))
            {
                OutsideHoursCalls++;
                if (Failure is not null) throw Failure;
                return Task.FromResult(new JsonArray(new JsonObject { ["data"] = Page!.DeepClone() }));
            }
            if (sql.Contains("read_file_ransom_details")) { Decisions++; return Task.FromResult(new JsonArray(new JsonObject { ["decisions"] = new JsonObject() })); }
            if (sql.Contains("ids(fingerprint)")) return Task.FromResult(OverviewSeverities.DeepClone().AsArray());
            if (sql.Contains("null,true,null,null,$5"))
            {
                var candidates = (string)values[1]! == "mass-operations" ? OverviewMass : OverviewAcl;
                return Task.FromResult(new JsonArray(new JsonObject { ["data"] = new JsonObject {
                    ["service_filter_version"] = 1, ["items"] = candidates.DeepClone(), ["has_more"] = false,
                } }));
            }
            if (sql.Contains("as r(root)") || sql.Contains("ad_context_entity_aliases")
                || sql.Contains("windows_product_type")) return Task.FromResult(new JsonArray());
            if (BurstActions is not null)
            {
                var items = (string)values[1]! == "actions" ? BurstActions : PublishedMass;
                var offset = (values[8] as JsonObject)?["id"] is null ? 0 : 200;
                var rows = items.Skip(offset).Take(200).Select(row => row?.DeepClone()).ToArray();
                return Task.FromResult(new JsonArray(new JsonObject { ["data"] = new JsonObject {
                    ["service_filter_version"] = 1, ["items"] = new JsonArray(rows),
                    ["has_more"] = offset + rows.Length < items.Count,
                    ["after"] = rows.Length == 0 ? null : new JsonObject { ["id"] = rows[^1]!["id"]?.DeepClone(),
                        ["at"] = rows[^1]!["observed_at"]?.DeepClone() },
                } }));
            }
            Assert.Contains("report_rows($1::jsonb", sql); Pages++; Last = values;
            if (PageOverviewByRoot)
            {
                var root = Assert.Single((JsonArray)values[0]!)!.AsObject().Copy();
                string id = $"{root["agent_id"]}:{root["source_instance_id"]}:{root["collection_scope_id"]}";
                root["id"] = id;
                bool include = ((JsonObject)values[8]!)["id"]?.ToString() != id;
                return Task.FromResult(new JsonArray(new JsonObject { ["data"] = new JsonObject
                {
                    ["service_filter_version"] = 1, ["items"] = include ? new JsonArray(root) : new JsonArray(),
                    ["filtered_count"] = 1L, ["has_more"] = false,
                    ["after"] = include ? new JsonObject { ["id"] = id, ["at"] = "2026-11-28T21:13:00Z" } : null,
                } }));
            }
            var row = ((JsonArray)values[0]!)[0]!.AsObject().Copy(); row["id"] = "row-1"; row["subject_sid"] = "S-1-5-21-100000001-200000002-300000003-1001"; row["rule_code"] = "file-audit.mass-write";
            row["details"] = new JsonObject { ["distinct_files"] = 100, ["window_seconds"] = 300, ["operation"] = "write" }; row["evidence"] = new JsonArray(new JsonObject { ["path"] = @"C:\share\file", ["payload_sha256"] = new string('a',64) });
            return Task.FromResult(new JsonArray(new JsonObject { ["data"] = Page?.DeepClone() ?? new JsonObject { ["service_filter_version"] = 1, ["items"] = new JsonArray(row), ["filtered_count"] = 1, ["has_more"] = false, ["summary"] = new JsonObject { ["write"] = 1 } } }));
        }
        public Task CommitAsync(CancellationToken ct) { Commits++; return Task.CompletedTask; }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task Same_110_path_burst_is_visible_in_actions_and_mass_operations_without_a_stored_rule()
    {
        const string rootPath = @"C:\SLI-Lab-Files\Обмен";
        const string laterFolder = rootPath + @"\burst-20261128-101623";
        const string earlierFolder = rootPath + @"\burst-20261128-065249";
        const string start = "2026-11-28T14:16:23+04:00", end = "2026-11-28T14:16:44+04:00";
        const string earlier = "2026-11-28T10:52:49+04:00";
        var root = Root();
        root["path"] = rootPath;
        root["share_name"] = "LAB-Exchange";
        var actions = new JsonArray();
        var publishedEvidence = new JsonArray();
        JsonObject Action(string id, string path, string operation, string first, string last, long count)
        {
            var row = root.Copy();
            row["id"] = id;
            row["path"] = path;
            row["operation"] = operation;
            row["observed_at"] = last;
            row["first_seen_utc"] = first;
            row["last_seen_utc"] = last;
            row["record_unit"] = "action_group";
            row["count"] = count;
            row["outcome"] = "success";
            row["object_type"] = "unknown";
            row["logon_id"] = "0x10";
            row["server_process_id"] = 4;
            row["subject_sid"] = "S-1-5-21-100000001-200000002-300000003-500";
            row["event_code"] = 4663;
            row["evidence"] = new JsonArray(
                new JsonObject { ["event_id"] = 4663, ["record_id"] = 27774021, ["generation"] = "fixture-generation", ["role"] = "primary" },
                new JsonObject { ["event_id"] = 4656, ["record_id"] = 27774020, ["generation"] = "fixture-generation", ["role"] = "handle_context" });
            return row;
        }
        for (int number = 1; number <= 110; number++)
        {
            string path = $@"{laterFolder}\doc-{number:000}.txt";
            actions.Add(Action("write-" + number, path, "write", start, end, 2));
            actions.Add(Action("right-" + number, path, "delete_right", end, end, 1));
            if (number == 110)
            {
                var rename = Action("rename-110", path + ".locked", "rename", end, end, 1);
                rename["old_path"] = path;
                actions.Add(rename);
            }
            var saved = Action("previous-" + number, $@"{earlierFolder}\doc-{number:000}.txt", "write", earlier, earlier, 1);
            actions.Add(saved);
            var reference = saved.Copy();
            reference["action_id"] = saved["id"]?.DeepClone();
            publishedEvidence.Add(reference);
        }
        var published = Action("earlier-result", earlierFolder, "write", earlier, earlier, 110);
        published["result_id"] = "earlier-result";
        published["rule_code"] = "file-audit.mass-write";
        published["details"] = new JsonObject { ["distinct_files"] = 110, ["window_start"] = earlier,
            ["window_end"] = earlier, ["threshold"] = 100, ["window_seconds"] = 300 };
        published["evidence"] = publishedEvidence;
        // Source pages deliberately split the source file rows before report grouping.
        var database = new Database { Roots = [root], BurstActions = actions,
            PublishedMass = new JsonArray(published) };
        var reader = new FileAuditReportReader(database);
        var registry = new ReportDefinitionRegistry();
        var ct = TestContext.Current.CancellationToken;
        async Task<JsonObject> Read(string tab, string suffix = "")
        {
            var key = "file-audit." + tab;
            await using var host = await ReportFixture.Start(Facts(tab), registry.Get(key), nativeReader: reader);
            using var response = await host.Client.GetAsync($"/api/v2/reports/{key}/data?source_kind=server&period=custom"
                + "&from=2026-11-28T00:00:00Z&to=2026-11-29T00:00:00Z&limit=1" + suffix, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await ReportFixture.Body(response);
        }
        var page = await Read("actions");
        Assert.Equal(2, page["filtered_count"]!.GetValue<int>());
        var burst = Assert.Single(page["items"]!.AsArray())!;
        Assert.Equal(laterFolder, burst["path"]!.ToString());
        Assert.Equal(110, burst["count"]!.GetValue<int>());
        Assert.Equal(109, burst["burst"]!["operation_counts"]!["write"]!.GetValue<int>());
        Assert.Equal(1, burst["burst"]!["operation_counts"]!["rename"]!.GetValue<int>());
        var files = burst["burst"]!["files"]!.AsArray();
        Assert.Equal(110, files.Count);
        var renamed = Assert.Single(files, row => row!["operation"]!.ToString() == "rename")!;
        Assert.Equal(laterFolder + @"\doc-110.txt", renamed["old_path"]!.ToString());
        Assert.Equal(laterFolder + @"\doc-110.txt.locked", renamed["path"]!.ToString());

        var mass = await Read("mass-operations");
        Assert.Equal(2, mass["filtered_count"]!.GetValue<int>());
        var observed = Assert.Single(mass["items"]!.AsArray())!;
        Assert.Equal(burst["id"]!.ToString(), observed["id"]!.ToString());
        Assert.Null(observed["result_id"]);
        Assert.True(JsonNode.DeepEquals(burst["burst"], observed["burst"]));
        var older = await Read("mass-operations", "&cursor=" + Uri.EscapeDataString(mass["next_cursor"]!.ToString()));
        var stored = Assert.Single(older["items"]!.AsArray())!;
        Assert.Equal("earlier-result", stored["id"]!.ToString());
        Assert.Equal(earlierFolder, stored["burst"]!["folder"]!.ToString());
    }

    [Fact]
    public async Task Overview_prioritizes_stored_severity_and_filters_roots_before_paging()
    {
        var root = Root();
        root["source_name"] = "LAB-DC01";
        root["share_name"] = "LAB-Exchange";
        root["path"] = @"C:\SLI-Lab-Files\Обмен";
        var quiet = Root("other");
        quiet["share_name"] = "Projects";
        var mass = root.Copy();
        mass["rule_code"] = "file-audit.mass-write";
        mass["id"] = "mass";
        mass["result_id"] = "mass";
        mass["observed_at"] = "2026-11-28T10:52:49+07:00";
        mass["details"] = new JsonObject { ["distinct_files"] = 110, ["path"] = @"C:\SLI-Lab-Files\Обмен\burst-20261128-065249" };
        var acl = root.Copy();
        acl["rule_code"] = "file-audit.broad-write";
        acl["id"] = "acl";
        acl["result_id"] = "acl";
        acl["observed_at"] = "2026-11-26T09:00:00Z";
        acl["details"] = new JsonObject { ["layer"] = "ntfs" };
        var db = new Database
        {
            Roots = [quiet, root], OverviewMass = [mass], OverviewAcl = [acl], PageOverviewByRoot = true,
            OverviewSeverities = [
                new JsonObject { ["fingerprint"] = "file-audit:mass", ["severity"] = "medium" },
                new JsonObject { ["fingerprint"] = "file-audit:acl", ["severity"] = "low" },
            ],
        };
        var clock = new ReportClock { Now = new DateTimeOffset(2026, 11, 28, 23, 59, 59, TimeSpan.Zero) };
        await using var host = await ReportFixture.Start(Facts("overview"),
            new ReportDefinitionRegistry().Get("file-audit.overview"), nativeReader: new FileAuditReportReader(db), clock: clock);
        using var response = await host.Client.GetAsync("/api/v2/reports/file-audit.overview/data?deviations_only=true",
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await ReportFixture.Body(response);
        var fact = Assert.Single(result["items"]!.AsArray())!["top_fact"]!;
        Assert.Equal("acl", fact["kind"]!.GetValue<string>());
        Assert.Equal("file-audit.broad-write", fact["rule"]!.GetValue<string>());
        Assert.Single((JsonArray)db.Last![0]!);
        Assert.Equal(1, result["filtered_count"]!.GetValue<int>());
        var ct = TestContext.Current.CancellationToken;
        const string firstPageUrl = "/api/v2/reports/file-audit.overview/data?limit=1";
        using var firstPage = await host.Client.GetAsync(firstPageUrl, ct);
        Assert.Equal(HttpStatusCode.OK, firstPage.StatusCode);
        var firstPageBody = await ReportFixture.Body(firstPage);
        Assert.Equal("LAB-Exchange", Assert.Single(firstPageBody["items"]!.AsArray())!["share_name"]!.GetValue<string>());
        var priority = Assert.Single(firstPageBody["items"]!.AsArray())!["top_fact"]!;
        Assert.Equal("mass", priority["kind"]!.GetValue<string>());
        Assert.Equal("medium", priority["severity"]!.GetValue<string>());
        Assert.Equal(110, priority["paths"]!.GetValue<int>());
        Assert.Equal("2026-11-28T10:52:49+07:00", priority["at"]!.GetValue<string>());
        Assert.Equal(2, firstPageBody["filtered_count"]!.GetValue<int>());
        var firstBounds = (From: Assert.IsType<DateTime>(db.Last![2]), To: Assert.IsType<DateTime>(db.Last[3]));
        Assert.Equal(clock.Now.UtcDateTime, firstBounds.To);
        var cursor = firstPageBody["next_cursor"]!.GetValue<string>();
        clock.Now = clock.Now.AddSeconds(2);
        using var secondPage = await host.Client.GetAsync(firstPageUrl + "&cursor=" + Uri.EscapeDataString(cursor), ct);
        var secondPageBody = await ReportFixture.Body(secondPage);
        Assert.True(secondPage.StatusCode == HttpStatusCode.OK, secondPageBody.ToJsonString());
        Assert.Equal("Projects", Assert.Single(secondPageBody["items"]!.AsArray())!["share_name"]!.GetValue<string>());
        Assert.False(secondPageBody["has_more"]!.GetValue<bool>());
        Assert.Equal(firstBounds, (Assert.IsType<DateTime>(db.Last![2]), Assert.IsType<DateTime>(db.Last[3])));
        int opensAfterSecondPage = db.Opens;
        using var changed = await host.Client.GetAsync(firstPageUrl + "&deviations_only=true&cursor=" + Uri.EscapeDataString(cursor), ct);
        Assert.Equal(HttpStatusCode.BadRequest, changed.StatusCode);
        Assert.Equal("invalid_cursor", (await ReportFixture.Body(changed))["error"]!.GetValue<string>());
        Assert.Equal(opensAfterSecondPage, db.Opens);
        root["path"] = @"C:\Shares\FinanceOld";
        Assert.False(FileAuditReportReader.ResourceMatches(root, @"c:/shares/Finance", nested: true));
        Assert.True(FileAuditReportReader.ResourceMatches(root, @"c:/shares", nested: true));
    }

    private sealed class ReportClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; }
        public override DateTimeOffset GetUtcNow() => Now;
    }
    [Theory] [MemberData(nameof(Routes))]
    public async Task Every_file_report_route_obeys_reference_contract(string tab, string action)
    {
        var db = new Database(); var definition = new ReportDefinitionRegistry().Get("file-audit." + tab)!;
        await using var host = await ReportFixture.Start(Facts(tab), definition, nativeReader: new FileAuditReportReader(db));
        using var response = await host.Client.GetAsync($"/api/v2/reports/file-audit.{tab}/{action}", TestContext.Current.CancellationToken);
        if (action.StartsWith("rows/")) { Assert.Equal(HttpStatusCode.NotFound, response.StatusCode); Assert.Equal(tab == "permissions" ? "file_audit_snapshot_not_found" : "report_detail_not_available", (await ReportFixture.Body(response))["error"]!.GetValue<string>()); Assert.Equal(0, db.Opens); return; }
        Assert.Equal(HttpStatusCode.OK, response.StatusCode); Assert.Equal(1, db.Pages); Assert.Equal(1, db.Commits);
        if (action == "data")
        {
            var body = await ReportFixture.Body(response); Assert.Equal("partial", body["state"]!.GetValue<string>()); Assert.Single(body["items"]!.AsArray());
            Assert.Equal(1, body["filtered_count"]!.GetValue<int>()); Assert.Equal("server.example.test · share", body["items"]![0]!["share_label"]!.GetValue<string>());
            if (tab == "mass-operations") { Assert.Equal("denied", body["items"]![0]!["ransom"]!["state"]!.GetValue<string>()); Assert.Equal(0, db.Decisions); }
        }
        else { Assert.Contains("text/csv", response.Content.Headers.ContentType!.ToString()); Assert.Equal("1", response.Headers.GetValues("X-Sli-Export-Rows").Single()); }
    }
    [Theory] [MemberData(nameof(Routes))]
    public async Task Every_route_denies_without_report_assignment(string tab, string action)
    {
        var db = new Database(); await using var h = await ReportFixture.Start(Facts(tab, false), new ReportDefinitionRegistry().Get("file-audit." + tab), nativeReader: new FileAuditReportReader(db));
        using var r = await h.Client.GetAsync($"/api/v2/reports/file-audit.{tab}/{action}", TestContext.Current.CancellationToken); Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode); Assert.Equal(0, db.Opens);
    }
    [Theory] [MemberData(nameof(Routes))]
    public async Task Every_route_rejects_bad_input_or_unavailable_inline_detail(string tab, string action)
    {
        var db = new Database(); await using var h = await ReportFixture.Start(Facts(tab), new ReportDefinitionRegistry().Get("file-audit." + tab), nativeReader: new FileAuditReportReader(db));
        using var r = await h.Client.GetAsync($"/api/v2/reports/file-audit.{tab}/{action}?limit=201", TestContext.Current.CancellationToken);
        Assert.Equal(action.StartsWith("rows/") && tab != "permissions" ? HttpStatusCode.NotFound : HttpStatusCode.BadRequest, r.StatusCode); Assert.Equal(0, db.Opens);
    }
    [Fact] public async Task Resource_denies_and_source_filters_run_before_database_paging()
    {
        var facts = Facts("actions", scope: "{\"mode\":\"restricted\",\"clauses\":[{\"source_instance_ids\":[\"synthetic\"]}]}");
        var db = new Database { Roots = [Root(), Root("other")] };
        await using var h = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("file-audit.actions"), nativeReader: new FileAuditReportReader(db));
        using var r = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/data?show_service=true&include_nested=false&path=%27%3BDROP&operation=write", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode); Assert.Single((JsonArray)db.Last![0]!); Assert.Equal("';DROP", db.Last[4]); Assert.Equal(false, db.Last[5]); Assert.Equal("write", db.Last[7]); Assert.True(((JsonObject)db.Last[8]!)["show_service"]!.GetValue<bool>());
    }
    [Fact] public async Task Export_requires_independent_file_capability()
    {
        var db = new Database(); await using var h = await ReportFixture.Start(Facts("actions", export: false), new ReportDefinitionRegistry().Get("file-audit.actions"), nativeReader: new FileAuditReportReader(db));
        using var r = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/export.csv", TestContext.Current.CancellationToken); Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode); Assert.Equal(0, db.Opens);
    }
    [Fact] public async Task Missing_migration_and_timeout_remain_source_errors()
    {
        var db = new Database { Failure = new Npgsql.PostgresException("private", "ERROR", "ERROR", "57014") };
        await using var h = await ReportFixture.Start(Facts("actions"), new ReportDefinitionRegistry().Get("file-audit.actions"), nativeReader: new FileAuditReportReader(db));
        using var r = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/data", TestContext.Current.CancellationToken); var body = await ReportFixture.Body(r); Assert.Equal("error", body["state"]!.GetValue<string>()); Assert.Equal("source_timeout", body["coverage"]!["reason"]!.GetValue<string>()); Assert.DoesNotContain("private", body.ToJsonString());
        db.Failure = null; db.Page = new JsonObject { ["items"] = new JsonArray(), ["has_more"] = false };
        using var second = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/data", TestContext.Current.CancellationToken); Assert.Equal("source_unreadable", (await ReportFixture.Body(second))["coverage"]!["reason"]!.GetValue<string>());
    }
    [Fact] public async Task Invalid_capability_scope_deny_remains_fail_closed_like_python()
    {
        var facts = Facts("actions"); var deny = JsonSerializer.SerializeToElement(new { capability_key = "file-audit.view", effect = "deny", scope_json = new { mode = "restricted", clauses = new[] { new { source_instance_ids = new[] { "synthetic" } } } } }); facts = facts with { DirectCapabilities = facts.DirectCapabilities.Append(deny).ToArray() };
        var db = new Database { Roots = [Root(),Root("other")] }; await using var h = await ReportFixture.Start(facts,new ReportDefinitionRegistry().Get("file-audit.actions"),nativeReader:new FileAuditReportReader(db));
        using var r = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/data",TestContext.Current.CancellationToken); Assert.Equal(HttpStatusCode.Forbidden,r.StatusCode); Assert.Equal(0,db.Opens);
    }
    [Fact] public async Task No_roots_is_not_collected_and_cannot_export()
    {
        var db = new Database { Roots = [] }; await using var h = await ReportFixture.Start(Facts("actions"),new ReportDefinitionRegistry().Get("file-audit.actions"),nativeReader:new FileAuditReportReader(db));
        using var r = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/data",TestContext.Current.CancellationToken); var body = await ReportFixture.Body(r);
        Assert.Equal("not_collected",body["state"]!.GetValue<string>()); Assert.Null(body["filtered_count"]); Assert.Equal(0,db.Pages);
        using var export = await h.Client.GetAsync("/api/v2/reports/file-audit.actions/export.csv",TestContext.Current.CancellationToken); Assert.Equal(HttpStatusCode.BadRequest,export.StatusCode); Assert.Equal("report_export_unavailable",(await ReportFixture.Body(export))["error"]!.GetValue<string>());
    }
    [Fact] public async Task Native_cursor_is_bound_by_engine_and_passed_without_display_flags()
    {
        var db = new Database { Page = JsonNode.Parse("""{"service_filter_version":1,"items":[],"filtered_count":2,"has_more":true,"after":{"at":"2026-01-01T00:00:00Z","id":"row-1"}}""")!.AsObject() };
        await using var h = await ReportFixture.Start(Facts("actions"),new ReportDefinitionRegistry().Get("file-audit.actions"),nativeReader:new FileAuditReportReader(db));
        string path = "/api/v2/reports/file-audit.actions/data?period=custom&from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z";
        using var r = await h.Client.GetAsync(path,TestContext.Current.CancellationToken); string cursor = (await ReportFixture.Body(r))["next_cursor"]!.GetValue<string>(); Assert.DoesNotContain("row-1",cursor);
        int pagesBeforeNext = db.Pages;
        using var next = await h.Client.GetAsync(path + "&cursor=" + Uri.EscapeDataString(cursor), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
        Assert.Equal(pagesBeforeNext + 1, db.Pages);
        Assert.Equal("row-1", ((JsonObject)db.Last![8]!)["id"]!.GetValue<string>());

        int opensBeforeAltered = db.Opens;
        using var altered = await h.Client.GetAsync(path + "&operation=write&cursor=" + Uri.EscapeDataString(cursor), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, altered.StatusCode);
        Assert.Equal("invalid_cursor", (await ReportFixture.Body(altered))["error"]!.GetValue<string>());
        Assert.Equal(opensBeforeAltered, db.Opens);
        Assert.Equal(pagesBeforeNext + 1, db.Pages);
    }
    [Fact] public void Permission_group_inventory_preserves_unknown_masks_and_employee_filter()
    {
        var root = Root(); root["share_label"] = "synthetic"; root["share_dacl"] = "D:(A;;FR;;;WD)"; root["root_dacl"] = "D:(A;;FW;;;WD)"; root["share_complete"] = false;
        var groups = FileAuditReportReader.Groups(new JsonArray(root),"S-1-1-0"); Assert.Single(groups); Assert.Null(groups[0]!["smb_mask"]); Assert.Equal(0x120116u,groups[0]!["ntfs_mask"]!.GetValue<uint>());
    }
    [Fact]
    public void Engine_registers_native_file_audit_reader()
    {
        var services = new ServiceCollection(); services.AddLogging(); services.AddReportV2Engine();
        Assert.Contains(services, s => s.ServiceType == typeof(IReportV2Reader) && s.ImplementationType?.Name == "FileAuditReportReader");
    }

    [Fact]
    public void File_audit_definitions_provide_english_column_and_value_labels()
    {
        var reports = new ReportDefinitionRegistry().RegisteredReports()
            .Where(report => report.Key.StartsWith("file-audit.", StringComparison.Ordinal))
            .ToArray();
        Assert.NotEmpty(reports);
        foreach (var report in reports)
        {
            var columns = report.Columns
                .Concat(report.Views.SelectMany(view => (view["columns"] as JsonArray)?.OfType<JsonObject>() ?? []))
                .Concat((report.Detail?["columns"] as JsonArray)?.OfType<JsonObject>() ?? []);
            foreach (var column in columns)
            {
                string context = $"{report.Key}:{column["key"]}";
                string? labelEn = column["label_en"]?.GetValue<string>();
                Assert.True(!string.IsNullOrWhiteSpace(labelEn), $"{context} missing label_en");
                Assert.False(labelEn!.Any(c => c is >= '\u0400' and <= '\u04FF'), $"{context} label_en has Cyrillic: {labelEn}");
                if (column["labels"] is JsonObject labels)
                {
                    var labelsEn = Assert.IsType<JsonObject>(column["labels_en"]);
                    Assert.Equal(labels.Select(p => p.Key).Order(StringComparer.Ordinal),
                        labelsEn.Select(p => p.Key).Order(StringComparer.Ordinal));
                    foreach (var pair in labelsEn)
                    {
                        string? value = pair.Value?.GetValue<string>();
                        Assert.True(!string.IsNullOrWhiteSpace(value), $"{context}.{pair.Key} missing labels_en value");
                        Assert.False(value!.Any(c => c is >= '\u0400' and <= '\u04FF'), $"{context}.{pair.Key} labels_en has Cyrillic: {value}");
                    }
                }
            }
        }
    }

    [Fact]
    public async Task Actions_csv_uses_english_headings_and_operations_while_keeping_russian()
    {
        var ct = TestContext.Current.CancellationToken;
        var row = Root();
        row["id"] = "row-en";
        row["journal"] = "Security";
        row["event_code"] = 4663;
        row["outcome"] = "success";
        row["observed_at"] = "2026-11-28T10:00:00Z";
        row["employee"] = "fixture-user";
        row["client_ip"] = "192.0.2.10";
        row["path"] = @"C:\share\file.txt";
        row["operation"] = "rename";
        row["record_unit"] = "normalized_action";
        row["count"] = 1;
        row["aggregate"] = new JsonObject { ["boundary"] = "inside", ["count_min"] = 1, ["count_max"] = 1 };
        var db = new Database
        {
            Page = new JsonObject { ["service_filter_version"] = 1, ["items"] = new JsonArray(row), ["filtered_count"] = 1, ["has_more"] = false }
        };
        var definition = new ReportDefinitionRegistry().Get("file-audit.actions")!;
        await using var host = await ReportFixture.Start(Facts("actions"), definition, nativeReader: new FileAuditReportReader(db));

        async Task<string[]> Export(string language)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v2/reports/file-audit.actions/export.csv");
            request.Headers.AcceptLanguage.ParseAdd(language);
            using var response = await host.Client.SendAsync(request, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (await response.Content.ReadAsStringAsync(ct)).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        }

        var enLines = await Export("en");
        Assert.StartsWith("Log;Event ID;Outcome;Time;Employee;Client;Object;Action;", enLines[0]);
        Assert.False(enLines[0].Any(c => c is >= '\u0400' and <= '\u04FF'), enLines[0]);
        Assert.Contains(";Success;", enLines[1]);
        Assert.Contains(";Rename;", enLines[1]);
        Assert.Contains(";Action;", enLines[1]);
        Assert.Contains(";In period;", enLines[1]);

        var ruLines = await Export("ru");
        Assert.StartsWith("Журнал;Код события;Результат;Время;Сотрудник;Клиент;Объект;Действие;", ruLines[0]);
        Assert.Contains(";Успешно;", ruLines[1]);
        Assert.Contains(";Переименование;", ruLines[1]);
        Assert.Contains(";Действие;", ruLines[1]);
        Assert.Contains(";В периоде;", ruLines[1]);
    }
}
