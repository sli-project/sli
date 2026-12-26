using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using Sli.Server.Access;
using Sli.Server.Agents;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Reporting;
using Sli.Server.Workstations;
using Xunit;
using AgentIdentity = Sli.Server.Agents.AgentIdentity;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationsV2ControlsPostgresTests
{
    private const string ControlsRoute = "/api/v2/reports/workstations.overview/controls";
    private const string CategoriesRoute = "/api/v2/reports/workstations.overview/unwanted-software/categories";
    private const string ExceptionsRoute = "/api/v2/reports/workstations.overview/unwanted-software/exceptions";
    private const string FolderAuditsRoute = "/api/v2/reports/workstations.overview/folder-audits";

    private sealed class Connections : IPostgresConnectionFactory, IAsyncDisposable
    {
        private readonly NpgsqlDataSource pool;
        private readonly Guid ownerId;

        private Connections(NpgsqlDataSource pool, Guid ownerId)
        {
            this.pool = pool;
            this.ownerId = ownerId;
        }

        public static async Task<Connections> CreateAsync(SqlPostgresFixture fixture, NpgsqlConnection owner, CancellationToken ct)
        {
            var id = Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct));
            var pool = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(fixture.Pg.ConnectionString)
                { Pooling = true, NoResetOnClose = true }.ConnectionString);
            return new Connections(pool, id);
        }

        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = await pool.OpenConnectionAsync(ct);
            try
            {
                await Ws.Exec(db, "reset role", ct);
                Assert.Equal(ownerId, await Ws.Scalar(db, "select id from sli_p04_test_owner", ct));
                await Ws.Exec(db, "set role adlog_user", ct);
                return db;
            }
            catch { await db.DisposeAsync(); throw; }
        }

        public ValueTask DisposeAsync() => pool.DisposeAsync();
    }

    private static AccessFacts AdminFacts(string role = "admin")
    {
        var baseFacts = WorkstationWorkspaceTests.AuthorizedFacts();
        return baseFacts with { Role = role };
    }

    [Fact]
    public async Task Firewall_folder_targets_match_delivery_ownership_and_order()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        var id = Guid.NewGuid();
        string key = Guid.NewGuid().ToString("D");
        const string host = "desk.example.test";
        await using var cmd = new NpgsqlCommand($"""
            insert into public.workstation_folder_audit_targets625(agent_id,station_key,local_path,created_by,created_at)
            select owner_id,station_key,'C:\' || label,'test',now() + pos * interval '1 second'
            from (values
                (@agent_id,'other','bound',1),
                (null,@agent_id_text,'id',2),
                (null,@agent_key,'key',3),
                (null,' DESK.example.test ','full',4),
                (null,'DESK','short',5),
                (null,'desk.other.example.test','foreign',0),
                (gen_random_uuid(),'desk','foreign-bound',0)
            ) v(owner_id,station_key,label,pos);
            insert into public.workstation_folder_audit_targets625(agent_id,station_key,local_path,created_by,created_at)
            select @agent_id,@agent_key,'C:\later' || n,'test',now() + interval '1 minute'
            from generate_series(1,16) n;

            with agents as (
                select @agent_id_text as transport_agent_id,@agent_key as agent_key,
                       @host as registration_host_name,@host as computer,@host as host_name
            )
            {WorkstationControlsReader.FolderTargetScope}
            select {WorkstationControlsReader.FolderTargets}::text,
                   array(select t.target_id from public.workstation_folder_audit_targets625 t
                         where t.revoked_at is null and {WorkstationFolderAuditControl.AgentOwnershipPredicate}
                         order by t.created_at,t.target_id limit 16)
            from agents a
            cross join (select @agent_id as id,@host as registration_host_name) sa
            cross join agents fa
            {WorkstationControlsReader.FolderTargetJoin}
            """, db, tx);
        cmd.Parameters.AddWithValue("host", host);
        await WorkstationFolderAuditControl.BindAgentOwnershipAsync(db, tx, cmd, id,
            new JsonObject { ["registration_host_name"] = host, ["source_agent_id"] = key }, ct);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        Assert.True(await reader.ReadAsync(ct));
        var targets = JsonNode.Parse(reader.GetString(0))!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Equal(reader.GetFieldValue<Guid[]>(1), targets.Select(t => Guid.Parse(t.Text("target_id")!)));
        Assert.Equal(new[] { @"C:\bound", @"C:\id", @"C:\key", @"C:\full", @"C:\short" },
            targets.Take(5).Select(t => t.Text("path")));
    }


    [Theory]
    [InlineData(60, 900)]
    [InlineData(400, 1200)]
    [InlineData(1800, 3600)]
    public void Firewall_uses_signed_time_and_current_admission(int interval, int age)
    {
        var now = DateTimeOffset.Parse("2026-12-23T12:00:00Z");
        var id = Guid.NewGuid();
        var source = Guid.NewGuid().ToString();
        var facts = AdminFacts() with { IsOwner = true };
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var agent = new JsonObject
        {
            ["policy_revision"] = 1L, ["applied_policy_revision"] = 1L, ["last_seen"] = Iso8601.Format(now),
            ["rights_probe"] = new JsonObject { ["windows_product_type"] = "WinNT", [WorkstationDefender.Capability] = true },
            ["collection_policy"] = new JsonObject { ["interval_seconds"] = interval, ["state"] = "active" },
            ["config"] = new JsonObject(),
        };
        var scope = new WorkstationJournalScope(1, 2, "", "", new(), false);
        var racing = agent.DeepClone().AsObject();
        racing["last_seen"] = now.AddMilliseconds(20).ToString("O");
        Assert.Null(WorkstationDefenderControl.EvaluateTarget(racing, id, source, scope, now).Blocker);
        racing["last_seen"] = now.AddSeconds(age + 1).ToString("O");
        Assert.Equal("offline", WorkstationDefenderControl.EvaluateTarget(racing, id, source, scope, now).Blocker);
        agent["binding"] = WorkstationDefenderControl.EvaluateTarget(agent, id, source, scope, now).Binding;
        var observation = new JsonObject { ["revision"] = 1L, ["firewall"] = new WorkstationDefender.Firewall(true,true,true,true,false,3).ToJson() };
        var station = new JsonObject
        {
            ["fw_context"] = agent, ["server_id"] = 1L, ["domain_id"] = 2L, ["transport_agent_id"] = id.ToString(),
            ["source_instance_id"] = source, ["df_observation"] = observation, ["df_received_at"] = Iso8601.Format(now),
        };
        void Check(string state, int millis = 0)
        {
            observation["observed_at"] = Iso8601.Format(now.AddMilliseconds(millis));
            var result = WorkstationControlsReader.EvaluateFirewall(station, now, access, new("session",7,"admin"));
            Assert.Equal(state, result.State);
            if (state == "unknown")
            {
                Assert.Null(result.Profiles);
                Assert.Null(result.Mask);
                Assert.Null(result.Running);
            }
            else Assert.Equal(3, result.Mask);
        }
        Check("ok");
        Check("unknown", 1);
        Check("ok", -1);
        Check("ok", 1 - age * 1000);
        Check("unknown", -age * 1000);
        Check("unknown", -1 - age * 1000);
        observation["revision"] = 2L;
        Check("unknown");
        observation["revision"] = 1L;
        agent["collection_policy"]!["state"] = "paused";
        Check("unknown");
        agent["collection_policy"]!["state"] = "active";
        agent["rights_probe"]![WorkstationDefender.Capability] = false;
        Check("unknown");
        agent["rights_probe"]![WorkstationDefender.Capability] = true;
        agent["config"]!["families"] = new JsonObject { ["protection"] = false };
        Check("unknown");
        agent["config"] = new JsonObject();
        Check("ok");
        station["fw_context"] = null;
        Check("unknown");
    }

    private static StringContent JsonBody(object value) =>
        new(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json");

    [Fact]
    public async Task Defender_counts_only_authorized_disablement_and_limits_only_samples()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 635);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var now = DateTime.UtcNow.AddMinutes(-2);
        var domain = (long)(await Ws.Scalar(db, "select id from domains where fqdn='example.test'", ct))!;
        await Ws.Exec(db, """
            update plugin_installations_v1 set desired_activation='enabled_manual', component_runtime='running'
                where plugin_id='sli.workstations';
            select create_event_storage_partitions(@p0::date-1,@p0::date);
            """, ct, now);

        async Task<(long Server, Guid Agent, JsonObject Method)> Station(string name, string fingerprint)
        {
            var agent = Guid.NewGuid();
            var source = Guid.NewGuid();
            var server = (long)(await Ws.Scalar(db, """
                insert into servers(domain_id,hostname,fqdn,role) values(@p0,@p1,@p1,'workstation') returning id
                """, ct, domain, name))!;
            var policy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);
            await Ws.Exec(db, """
                insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,machine_role,status,
                    policy_revision,applied_policy_revision,applied_collection_state,assigned_modules,last_seen,rights_probe)
                values(@p0,@p1,repeat(@p2,64),@p3,'workstation','active',1,1,'active',
                    jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@p4)),
                    @p5,'{"windows_product_type":"WinNT","workstation_audit_client_v1":true}');
                select set_workstation_journal_grant412(@p0,true);
                """, ct, agent, source, fingerprint, name, policy, now);
            return (server, agent, new JsonObject
            {
                ["$server_id"] = server.ToString(),
                ["$channel"] = WorkstationDefender.Channel,
                ["$provider"] = WorkstationDefender.Provider,
                ["$origin"] = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = source.ToString() }
            });
        }

        var first = await Station("first.example.test", "a");
        var second = await Station("second.example.test", "b");
        var facts = AdminFacts("viewer");
        await using var connections = await Connections.CreateAsync(fixture, db, ct);
        await using var host = await ReportFixture.Start(facts, workstationRoutes: true, connections: connections);
        async Task<JsonObject> Read(int count, int stations)
        {
            using var response = await host.Client.GetAsync($"{ControlsRoute}?domain={domain}&period=24h", ct);
            response.EnsureSuccessStatusCode();
            var body = await ReportFixture.Body(response);
            var signal = body["promoted_signals"]!.AsArray().OfType<JsonObject>().Single(s => s.Text("signal_key") == "defender_tampered");
            Assert.Equal(count, body["posture_summary"]!.Number("promoted_signals_count"));
            Assert.Equal(count, signal.Number("count"));
            Assert.Equal(stations, signal.Number("stations_affected"));
            Assert.Equal(Math.Min(count, 10), signal["sample_events"]!.AsArray().Count);
            Assert.Equal("[5001,5007,5010,5012]", signal["event_ids"]!.ToJsonString());
            foreach (var sql in new[] { WorkstationControlsReader.EventSql, WorkstationControlsReader.RecentEventSql })
            {
                var predicates = Regex.Matches(sql, @"Defender'\s+and h\.event_kind\s*=\s*any\(array\[([\d,\s]+)\]\)");
                Assert.NotEmpty(predicates);
                foreach (Match predicate in predicates)
                    Assert.Equal(signal["event_ids"]!.Deserialize<int[]>(), predicate.Groups[1].Value.Split(',').Select(int.Parse).ToArray());
            }
            Assert.Equal("critical", signal.Text("severity"));
            return signal;
        }

        // Sanitized 5007 fields from the installed build. All positive cases below are constructed.
        await Ws.Exec(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 700000+n,@p0-n*interval '1 second',5007,@p1,'first.example.test',@p2,'{}',
                case n%3
                when 0 then '{"NewValue": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\UX Configuration\\ToastOrSsoTrigger = 0x1", "OldValue": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\UX Configuration\\ToastOrSsoTrigger = 0x0"}'::jsonb
                when 1 then '{"NewValue": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\CoreService\\WdConfigHash = 0x14D026AC", "OldValue": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\CoreService\\WdConfigHash = 0x74881920"}'::jsonb
                else '{"NewValue": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Diagnostics\\InitializingComponentProgress = ServiceStartedSuccessfully", "OldValue": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Diagnostics\\InitializingComponentProgress = LoadingEngine"}'::jsonb end
            from generate_series(1,501) n
            """, ct, now, domain, first.Method);
        Assert.Null((await Read(0, 0))["latest_at_utc"]);
        Assert.Equal(501L, await Ws.Scalar(db, "select count(*) from event_cold_facts where event_kind=5007", ct));

        await Ws.Exec(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 710000+n,@p0-n*interval '1 second',5001,@p1,'first.example.test',m,'{}','{}'
            from (values (1,@p2::jsonb-'$channel'),(2,@p2::jsonb-'$provider'),
                (3,@p2::jsonb || '{"$channel":"Security"}'),(4,@p2::jsonb || '{"$provider":"other"}'),
                (5,jsonb_set(@p2::jsonb,'{$origin,source_instance_id}',to_jsonb(gen_random_uuid())))) bad(n,m);
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 720000+n,@p0-n*interval '1 second',5001,@p1,'second.example.test',@p3,'{}','{}' from generate_series(1,500) n;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            values(730001,@p0-interval '1 hour',5012,@p1,'first.example.test',@p2,'{}','{}');
            """, ct, now, domain, first.Method, second.Method);
        JsonElement Grant(object scope) => JsonSerializer.SerializeToElement(new
        {
            report_key = "events.explorer", effect = "allow", field_categories = new[] { "identity_basic", "technical", "security", "raw_evidence" },
            allowed_actions = new[] { "view" }, scope_json = scope
        });
        host.Facts.Value = facts with
        {
            ReportAssignments = [facts.ReportAssignments[0], Grant(new { kind = "channel", values = new[] { "Security" } }),
                Grant(new { kind = "server", ids = new[] { first.Server } })]
        };
        var access = new ReportEligibility().Compose(host.Facts.Value, new CapabilityComposer().Compose(host.Facts.Value));
        var restricted = new JsonObject { ["server_id"] = second.Server, ["domain_id"] = domain };
        Assert.True(WorkstationWorkspaceReader.CanReadChannel(access, restricted, "Security"));
        Assert.False(WorkstationWorkspaceReader.CanReadChannel(access, restricted, WorkstationDefender.Channel));
        var allowed = await Read(1, 1);
        Assert.Equal("730001", allowed["sample_events"]![0]!.Text("event_id"));
        Assert.Equal(now.AddHours(-1).ToString("s"), DateTimeOffset.Parse(allowed.Text("latest_at_utc")!).UtcDateTime.ToString("s"));
        host.Facts.Value = WorkstationWorkspaceTests.AuthorizedFacts(
            JsonSerializer.Serialize(new { kind = "agent", ids = new[] { first.Agent.ToString() } }));
        await Read(1, 1);
        host.Facts.Value = facts;
        await Read(501, 2);

        await Ws.Exec(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 740000+n,@p0+n*interval '1 second',5007,@p1,'first.example.test',@p2,'{}',jsonb_build_object('NewValue',value)
            from (values (1,'HKLM\DisableX = 1'),(2,'HKLM\dIsAbLeY = 0x10'),(3,'DisableZ'),
                (4,'DisableX = '),(5,'DisableX = unknown'),(6,'DisableX = 0x000'),(7,'DisableY = 0'),
                (8,'HKLM\DisableX\Other = 1'),(9,null)) changes(n,value)
            """, ct, now, domain, first.Method);
        var mixed = await Read(506, 2);
        Assert.Equal(["740005","740004","740003","740002","740001"],
            mixed["sample_events"]!.AsArray().Take(5).Select(s => s!.Text("event_id")));
        Assert.Equal(mixed["sample_events"]![0]!.Text("observed_at_utc"), mixed.Text("latest_at_utc"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Migration_625_seeds_seven_categories_and_survives_rollback_and_reapply()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 625);
        await using var db = await fixture.Pg.OpenAsync(ct);

        async Task AssertSchemaAndGrantsAsync(bool expectedPresent)
        {
            await using var check = new NpgsqlCommand("""
                select to_regclass('public.workstation_unwanted_software_categories625') is not null
                   and to_regclass('public.workstation_unwanted_software_exceptions625') is not null
                   and to_regclass('public.workstation_folder_audit_targets625') is not null
                """, db);
            Assert.Equal(expectedPresent, await check.ExecuteScalarAsync(ct));

            if (!expectedPresent) return;

            await using var grants = new NpgsqlCommand("""
                select bool_and(
                    has_table_privilege('adlog_user', t, 'SELECT')
                    and has_table_privilege('adlog_user', t, 'INSERT')
                    and has_table_privilege('adlog_user', t, 'UPDATE')
                    and has_table_privilege('adlog_user', t, 'DELETE'))
                from unnest(array[
                    'public.workstation_unwanted_software_categories625',
                    'public.workstation_unwanted_software_exceptions625',
                    'public.workstation_folder_audit_targets625'
                ]) as t
                """, db);
            Assert.Equal(true, await grants.ExecuteScalarAsync(ct));

            await using var catCount = new NpgsqlCommand("""
                select array_agg(category_id order by sort_order)
                from public.workstation_unwanted_software_categories625
                """, db);
            var ids = (string[])(await catCount.ExecuteScalarAsync(ct))!;
            Assert.Equal(["rmm", "tunnels", "offensive", "ai", "cloud", "p2p", "unsigned_user"], ids);
        }

        await AssertSchemaAndGrantsAsync(true);

        string migration = MigrationDirectory.Read(625).Single(m => m.Version == 625).Path;
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);

        await using (var ver = new NpgsqlCommand("select max(version) from public.schema_migrations", db))
            Assert.Equal(624, Convert.ToInt32(await ver.ExecuteScalarAsync(ct)));
        await AssertSchemaAndGrantsAsync(false);

        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using (var ver = new NpgsqlCommand("select max(version) from public.schema_migrations", db))
            Assert.Equal(625, Convert.ToInt32(await ver.ExecuteScalarAsync(ct)));
        await AssertSchemaAndGrantsAsync(true);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(@"C:\")]
    [InlineData(@"C:\Windows\System32")]
    [InlineData(@"C:\Program Files\App")]
    [InlineData(@"C:\Program Files (x86)\App")]
    [InlineData(@"C:\ProgramData\Vendor")]
    [InlineData(@"C:\System Volume Information\Logs")]
    [InlineData(@"C:\$Recycle.Bin\S-1-5-21")]
    [InlineData(@"\\server\share")]
    [InlineData(@"C:\Finance\..\Windows")]
    [InlineData(@"C:\Finance\.\Bank")]
    [InlineData(@"C:\Users")]
    [InlineData(@"C:\Finance\*")]
    [InlineData(@"C:/Finance/Bank")]
    public void Path_validator_rejects_unsafe_or_system_paths(string rawPath)
    {
        var ex = Assert.Throws<WorkstationException>(() => WorkstationFolderAuditPathValidator.ValidateAndNormalize(rawPath));
        Assert.Equal(400, ex.Status);
    }

    [Theory]
    [InlineData(@"c:\Data\", @"C:\Data")]
    [InlineData(@"C:\Users\alice", @"C:\Users\alice")]
    [InlineData(@"C:\Finance\Bank", @"C:\Finance\Bank")]
    [InlineData(@"c:\Finance\Bank\", @"C:\Finance\Bank")]
    [InlineData(@"C:\Users\alice\Documents\", @"C:\Users\alice\Documents")]
    public void Path_validator_accepts_and_normalizes_safe_paths(string rawPath, string expected)
    {
        string normalized = WorkstationFolderAuditPathValidator.ValidateAndNormalize(rawPath);
        Assert.Equal(expected, normalized);
    }

    [Fact]
    public void Unwanted_software_matcher_detects_shadow_ai_and_avoids_false_positives()
    {
        string[] aiPatterns = ["ChatGPT Desktop", "Claude Desktop", "Ollama", "LM Studio", "Cursor", "Windsurf", "Jan", "GPT4All", "DeepSeek Desktop"];
        Assert.Equal("Ollama", WorkstationUnwantedSoftwareMatcher.FindMatch(aiPatterns, "Ollama 0.4.1", @"C:\Users\alice\AppData\Local\Programs\Ollama\ollama.exe"));
        Assert.Equal("ChatGPT Desktop", WorkstationUnwantedSoftwareMatcher.FindMatch(aiPatterns, "ChatGPT Desktop", @"C:\Program Files\ChatGPT\ChatGPT.exe"));
        Assert.Equal("Cursor", WorkstationUnwantedSoftwareMatcher.FindMatch(aiPatterns, "Cursor", @"C:\Users\alice\AppData\Local\Programs\cursor\Cursor.exe"));
        Assert.Equal("Jan", WorkstationUnwantedSoftwareMatcher.FindMatch(aiPatterns, "Jan", @"C:\Users\alice\AppData\Local\Jan\Jan.exe"));
        Assert.Null(WorkstationUnwantedSoftwareMatcher.FindMatch(aiPatterns, "Trojan Remover", @"C:\Program Files\TrojanRemover\tr.exe"));

        string[] unsignedPatterns = [@"*\AppData\*", @"*\Temp\*.exe"];
        Assert.Equal(@"*\AppData\*", WorkstationUnwantedSoftwareMatcher.FindMatch(unsignedPatterns, "tool.exe", @"C:\Users\alice\AppData\Roaming\tool\tool.exe"));
        Assert.Equal(@"*\Temp\*.exe", WorkstationUnwantedSoftwareMatcher.FindMatch(unsignedPatterns, "drop.exe", @"C:\Users\alice\Temp\drop.exe"));
    }

    private static async Task<(long Server, Guid Agent, Guid Source)> CategoryStation(
        NpgsqlConnection db, long domain, string name, string fingerprint, CancellationToken ct)
    {
        var agent = Guid.NewGuid();
        var source = Guid.NewGuid();
        var server = (long)(await Ws.Scalar(db, """
            insert into servers(domain_id,hostname,fqdn,role) values(@p0,@p1,@p1,'workstation') returning id
            """, ct, domain, name))!;
        var policy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);
        await Ws.Exec(db, """
            update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running'
                where plugin_id='sli.workstations';
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,machine_role,status,
                policy_revision,applied_policy_revision,applied_collection_state,assigned_modules,last_seen,rights_probe)
            values(@p0,@p1,repeat(@p2,64),@p3,'workstation','active',1,1,'active',
                jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@p4)),
                now(),'{"windows_product_type":"WinNT","workstation_audit_client_v1":true}');
            select set_workstation_journal_grant412(@p0,true);
            """, ct, agent, source, fingerprint, name, policy);
        return (server, agent, source);
    }

    private static async Task<JsonObject> Controls(ReportFixture.Host host, CancellationToken ct)
    {
        using var response = await host.Client.GetAsync(ControlsRoute, ct);
        response.EnsureSuccessStatusCode();
        return await ReportFixture.Body(response);
    }

    [Fact]
    public async Task Profile_severity_survives_760_upgrade_for_inventory_and_repeated_launches()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 760);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var domain = (long)(await Ws.Scalar(db, "select id from domains where fqdn='example.test'", ct))!;
        const string name = "profile.example.test";
        var station = await CategoryStation(db, domain, name, "a", ct);
        await Ws.Exec(db, """
            insert into workstation_software_entries566(server_id,domain_id,source_id,scope,entry_id,entry)
            values(@p0,@p1,@p2,'machine','helper','{"name":"helper.exe","location":"C:\\Users\\alice\\AppData\\Local\\helper.exe"}');
            select create_event_storage_partitions(@p3::date-1,@p3::date);
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select id,@p3 - age * interval '1 second',4688,@p1,@p4,
                jsonb_build_object('$server_id',@p0::text,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@p2::text)),
                '{}',jsonb_build_object('NewProcessName','C:\Users\alice\AppData\Local\' || file,'ProcessSignatureStatus',sig)
            from (values (76101,1,'repeat.exe','signed'),(76102,2,'repeat.exe','unsigned'),
                         (76103,3,'single.exe','unsigned')) launches(id,age,file,sig)
            """, ct, station.Server, domain, station.Source, DateTime.UtcNow.AddMinutes(-2), name);
        await using var connections = await Connections.CreateAsync(fixture, db, ct);
        await using var admin = await ReportFixture.Start(AdminFacts(), workstationRoutes: true, connections: connections);
        admin.Auth.Role = "admin";
        var before = await Controls(admin, ct);
        async Task Check(string category, string unsigned, bool chosen)
        {
            var result = await Controls(admin, ct);
            var profile = Assert.Single(result["unwanted_categories"]!.AsArray().OfType<JsonObject>(),
                c => c.Text("category_id") == "unsigned_user");
            var hits = result["fleet_software"]!.AsArray().OfType<JsonObject>()
                .Where(h => h.Text("category_id") == "unsigned_user").ToList();
            string? Severity(string file, string source) =>
                Assert.Single(hits, h => h.Text("name") == file && h.Text("source_type") == source).Text("severity");
            Assert.Equal((category, category, unsigned, unsigned),
                (profile.Text("severity"), Severity("helper.exe", "inventory"),
                 Severity("single.exe", "process"), Severity("repeat.exe", "process")));
            Assert.Equal(chosen, profile["severity_chosen"]!.GetValue<bool>());
        }
        async Task Edit(object change)
        {
            using var response = await admin.Client.PutAsync($"{CategoriesRoute}/unsigned_user", JsonBody(change), ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        var migration = MigrationDirectory.Read(761).Single(m => m.Version == 761).Path;
        foreach (string severity in new[] { "low", "medium", "critical", "high" })
        {
            // Reproduce the legacy PUT state. An actor was also recorded for enabled/pattern edits.
            await Ws.Exec(db, """
                update workstation_unwanted_software_categories625
                set severity=@p0,updated_by='operator',updated_at=statement_timestamp() where category_id='unsigned_user'
                """, ct, severity);
            await fixture.Pg.ApplyFileAsync(migration, null, ct);
            bool chosen = severity != "high";
            await Check(chosen ? severity : "medium", severity, chosen);
            await Edit(new { enabled = true });
            await Check(chosen ? severity : "medium", severity, chosen);
            if (chosen)
            {
                var rollback = Path.ChangeExtension(migration, ".rollback.sql");
                await fixture.Pg.ApplyFileAsync(rollback, null, ct);
                Assert.Equal(severity, await Ws.Scalar(db, """
                    select severity from workstation_unwanted_software_categories625 where category_id='unsigned_user'
                    """, ct));
                await fixture.Pg.ApplyFileAsync(migration, null, ct);
                await Check(severity, severity, true);
                await fixture.Pg.ApplyFileAsync(rollback, null, ct);
            }
        }
        await Edit(new { severity = "high" });
        await Edit(new { patterns = new[] { @"*\AppData\*", @"*\Temp\*.exe" } });
        await Check("high", "high", true);
        Assert.All(before["unwanted_categories"]!.AsArray().OfType<JsonObject>(), c => Assert.False(c.ContainsKey("version")));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task Profile_rollback_rejects_explicit_high_and_reapplies_automatic_high(bool explicitHigh, bool patternsOnlyEdit)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 760);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var domain = (long)(await Ws.Scalar(db, "select id from domains where fqdn='example.test'", ct))!;
        const string name = "profile.example.test";
        var station = await CategoryStation(db, domain, name, "a", ct);
        await Ws.Exec(db, """
            insert into workstation_software_entries566(server_id,domain_id,source_id,scope,entry_id,entry)
            values(@p0,@p1,@p2,'machine','helper','{"name":"helper.exe","signature_status":"signed","location":"C:\\Users\\alice\\AppData\\Local\\helper.exe"}');
            select create_event_storage_partitions(@p3::date-1,@p3::date);
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select id,@p3 - age * interval '1 second',4688,@p1,@p4,
                jsonb_build_object('$server_id',@p0::text,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@p2::text)),
                '{}',jsonb_build_object('NewProcessName','C:\Users\alice\AppData\Local\' || file,'ProcessSignatureStatus',sig)
            from (values (76101,1,'repeat.exe','signed'),(76102,2,'repeat.exe','unsigned'),
                         (76103,3,'single.exe','signed'),(76104,4,'twice.exe','signed'),(76105,5,'twice.exe','signed')) launches(id,age,file,sig)
            """, ct, station.Server, domain, station.Source, DateTime.UtcNow.AddMinutes(-2), name);
        await using var connections = await Connections.CreateAsync(fixture, db, ct);
        await using var admin = await ReportFixture.Start(AdminFacts(), workstationRoutes: true, connections: connections);
        admin.Auth.Role = "admin";
        var migration = MigrationDirectory.Read(761).Single(m => m.Version == 761).Path;
        const string state = """
            select (to_jsonb(c) - 'updated_at')::text from workstation_unwanted_software_categories625 c
            where category_id='unsigned_user'
            """;
        async Task Check(bool fixedHigh)
        {
            var result = await Controls(admin, ct);
            var profile = Assert.Single(result["unwanted_categories"]!.AsArray().OfType<JsonObject>(),
                c => c.Text("category_id") == "unsigned_user");
            var hits = result["fleet_software"]!.AsArray().OfType<JsonObject>()
                .Where(h => h.Text("category_id") == "unsigned_user").ToList();
            string? Severity(string file, string source) =>
                Assert.Single(hits, h => h.Text("name") == file && h.Text("source_type") == source).Text("severity");
            string level = fixedHigh ? "high" : "medium";
            Assert.Equal((fixedHigh, level, level, level, level, "high"),
                (profile["severity_chosen"]!.GetValue<bool>(), profile.Text("severity"), Severity("helper.exe", "inventory"),
                 Severity("single.exe", "process"), Severity("twice.exe", "process"), Severity("repeat.exe", "process")));
        }
        async Task Edit(object change)
        {
            using var response = await admin.Client.PutAsync($"{CategoriesRoute}/unsigned_user", JsonBody(change), ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await Check(false);
        if (explicitHigh)
        {
            await Edit(new { severity = "high" });
            await Check(true);
        }
        if (patternsOnlyEdit)
        {
            await Edit(new { patterns = new[] { @"*\AppData\*", @"*\Temp\*.exe", "local-extra.exe" } });
            await Check(explicitHigh);
        }
        var selected = JsonNode.Parse((string)(await Ws.Scalar(db, state, ct))!)!.AsObject();
        Assert.Equal(explicitHigh, selected["severity_chosen"]!.GetValue<bool>());
        Assert.Equal("high", selected.Text("severity"));
        Assert.Equal(1L + (explicitHigh ? 1 : 0) + (patternsOnlyEdit ? 1 : 0), selected["version"]!.GetValue<long>());
        var rollback = Path.ChangeExtension(migration, ".rollback.sql");
        if (explicitHigh)
        {
            const string snapshot = """
                select jsonb_build_object(
                    'schema', (select jsonb_agg(m order by version) from schema_migrations m where version>=760),
                    'categories', (select jsonb_agg(c order by category_id) from workstation_unwanted_software_categories625 c),
                    'originals', (select jsonb_agg(o order by category_id) from workstation_software_originals761 o),
                    'restore', (select jsonb_agg(r order by category_id) from workstation_software_names_restore761 r),
                    'access', (select jsonb_agg(jsonb_build_array(t.oid,t.relowner,t.relacl,a.attname,a.attacl)
                                                order by t.oid,a.attnum)
                        from pg_class t join pg_attribute a on a.attrelid=t.oid
                        where t.oid in ('public.workstation_unwanted_software_categories625'::regclass,
                                        'public.workstation_software_originals761'::regclass,
                                        'public.workstation_software_names_restore761'::regclass)
                          and a.attnum>0 and not a.attisdropped))::text
                """;
            var before = Assert.IsType<string>(await Ws.Scalar(db, snapshot, ct));
            await fixture.AssertNoSqlErrorsAsync(ct);
            await using (var attempt = await fixture.Pg.OpenAsync(ct))
            {
                var sql = await File.ReadAllTextAsync(rollback, ct);
                var error = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(attempt, sql, ct));
                Assert.Equal("55000", error.SqlState);
                Assert.Equal("workstation_software_categories761_rollback_explicit_high", error.MessageText);
                await PostCollectionPostgres.Sql(attempt, "rollback", ct);
            }
            await using (var fresh = await fixture.Pg.OpenAsync(ct))
            {
                await using var tx = await fresh.BeginTransactionAsync(ct);
                Assert.Equal(before, await Ws.Scalar(fresh, snapshot, ct));
                Assert.Equal(true, await Ws.Scalar(fresh, """
                    select (select max(version) from schema_migrations)=761
                        and exists(select from schema_migrations where version=761 and name='workstation_software_categories')
                        and has_column_privilege('adlog_user','public.workstation_software_originals761','deleted_at','UPDATE')
                        and not has_column_privilege('adlog_user','public.workstation_software_originals761','patterns','UPDATE')
                        and not has_table_privilege('adlog_user','public.workstation_software_names_restore761','SELECT')
                    """, ct));
                await tx.CommitAsync(ct);
            }
            await Check(true);
            return;
        }
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        var legacy = JsonNode.Parse((string)(await Ws.Scalar(db, state, ct))!)!.AsObject();
        Assert.Equal("high", legacy.Text("severity"));
        Assert.False(legacy.ContainsKey("severity_chosen"));
        Assert.False(legacy.ContainsKey("version"));
        Assert.True(JsonNode.DeepEquals(selected["patterns"], legacy["patterns"]));
        await Check(false);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await Check(false);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Exception_in_another_domain_advances_only_the_stored_category_version()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var domain = (long)(await Ws.Scalar(db, "select id from domains where fqdn='example.test'", ct))!;
        var other = (long)(await Ws.Scalar(db, """
            insert into domains(forest_id,fqdn) select forest_id,'other.example.test' from domains where id=@p0 returning id
            """, ct, domain))!;
        var visible = await CategoryStation(db, domain, "first.example.test", "a", ct);
        var hidden = await CategoryStation(db, other, "second.other.example.test", "b", ct);
        var facts = WorkstationWorkspaceTests.AuthorizedFacts(
            JsonSerializer.Serialize(new { kind = "domain", ids = new[] { domain } }), journal: false);
        await using var connections = await Connections.CreateAsync(fixture, db, ct);
        await using var reader = await ReportFixture.Start(facts, workstationRoutes: true, connections: connections);
        await using var admin = await ReportFixture.Start(AdminFacts(), workstationRoutes: true, connections: connections);
        admin.Auth.Role = "admin";

        async Task<long> Version() => (long)(await Ws.Scalar(db, """
            select version from workstation_unwanted_software_categories625 where category_id='ai'
            """, ct))!;
        async Task<JsonArray> Categories()
        {
            // No domain filter: the viewer's actual grant must hide the second station.
            var report = await Controls(reader, ct);
            var row = Assert.Single(report["fleet_posture"]!.AsArray())!;
            Assert.Equal(visible.Server, row["server_id"]!.GetValue<long>());
            var categories = report["unwanted_categories"]!.AsArray();
            var ai = Assert.Single(categories.OfType<JsonObject>(), c => c.Text("category_id") == "ai");
            Assert.Empty(ai["exceptions"]!.AsArray());
            return categories;
        }

        var before = await Categories();
        long version = await Version();
        using var added = await admin.Client.PostAsync(ExceptionsRoute, JsonBody(new
        {
            station_key = hidden.Agent.ToString("D"), category_id = "ai", pattern = "Cursor", reason = "Approved IDE"
        }), ct);
        Assert.Equal(HttpStatusCode.Created, added.StatusCode);
        string id = (await ReportFixture.Body(added)).Text("exception_id")!;
        Assert.Equal(version + 1, await Version());
        var during = await Categories();
        using var removed = await admin.Client.DeleteAsync($"{ExceptionsRoute}/{id}", ct);
        Assert.Equal(HttpStatusCode.OK, removed.StatusCode);
        Assert.Equal(version + 2, await Version());
        var after = await Categories();
        Assert.Equal(before.ToJsonString(), during.ToJsonString());
        Assert.Equal(before.ToJsonString(), after.ToJsonString());
        Assert.All(before.OfType<JsonObject>(), c => Assert.False(c.ContainsKey("version")));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Controls_api_enforces_rbac_folder_limits_policy_delivery_and_aggregates_posture()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        var agentId = Guid.Parse("62500000-0000-4000-8000-000000000001");
        var sourceId = Guid.Parse("62500000-0000-4000-8000-000000000002");
        const string hostName = "ws2-finance-01.example.test";
        const string userSid = "S-1-5-21-100000001-200000002-300000003-1055";
        var now = DateTimeOffset.UtcNow;
        var wsPolicy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);

        long domainId = (long)(await Ws.Scalar(owner, "select id from public.domains where fqdn='example.test'", ct))!;
        long serverId = (long)(await Ws.Scalar(owner,
            "insert into public.servers(domain_id,hostname,fqdn,role) values(@p0,@p1,@p1,'workstation') returning id",
            ct, domainId, hostName))!;

        await using (var seed = new NpgsqlCommand("""
            update public.plugin_installations_v1
            set desired_activation='enabled_manual', component_runtime='running'
            where plugin_id='sli.workstations';

            insert into public.sli_agents(id, host_id, key_fingerprint, registration_host_name, machine_role, status,
                policy_revision, applied_policy_revision, applied_collection_state, assigned_modules, last_seen,
                rights_probe, windows_audit)
            values(@agent, @source, repeat('a',64), @host, 'workstation', 'active',
                1, 1, 'active',
                jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@ws_policy)),
                @now,
                '{"windows_product_type":"WinNT","agent_version":"2.4.0","workstation_audit_client_v1":true}'::jsonb,
                jsonb_build_object('policy_revision',1,'management_state','applied','command_line_enabled',true,
                    'firewall_audit',jsonb_build_object('checks',jsonb_build_array(
                        jsonb_build_object('name','mpssvc_rule_level_policy_change','mask',3,'state','applied','owned',true)
                    ))));

            select public.set_workstation_journal_grant412(@agent, true);

            insert into public.workstation_hardware_latest465(server_id, domain_id, source_id, observed_at, digest, inventory)
            values(@server, @domain, @source, @now, repeat('b',64), jsonb_build_object(
                'computer', jsonb_build_array(jsonb_build_object('id','computer','manufacturer','Dell','model','Latitude 7440','serial','SN123')),
                'security', jsonb_build_array(jsonb_build_object('id','security','secure_boot',true,'tpm_enabled',true,'tpm_version','2.0')),
                'volume', jsonb_build_array(jsonb_build_object('id',repeat('c',64),'mount','C:','bitlocker','on','system',true))
            ));

            insert into public.workstation_hardware_changes465(server_id, domain_id, source_id, observed_at, packet_id, ordinal, change)
            values(@server, @domain, @source, @now - interval '1 hour', @hw_packet, 0,
                '{"section":"disk","component_id":"disk-1","component":"NVMe SSD","kind":"added","severity":"medium"}'::jsonb);

            insert into public.sli_workstation_defender597(agent_id, binding_sha256, enabled, generation, challenge, changed_at, received_at, observation)
            values(@agent, repeat('d',64), true, 1, gen_random_uuid(), @now - interval '10 minutes', @now - interval '2 minutes',
                jsonb_build_object('observed_at', @now_iso, 'engine_version', '1.1.24090.11',
                    'snapshot', jsonb_build_object('state','available','components', jsonb_build_object(
                        'antivirus_enabled',true,'real_time_protection_enabled',true,'behavior_monitor_enabled',true,
                        'ioav_protection_enabled',true,'nis_enabled',true,'tamper_protected',false
                    ))));

            insert into public.sli_workstation_app_control604(agent_id, log_key, binding_sha256, generation, subscribed, event_ids, changed_at, received_at, observation)
            values(@agent, 'script', repeat('e',64), 1, true, array[4104], @now - interval '10 minutes', @now - interval '2 minutes', '{"count":1}'::jsonb);

            insert into public.workstation_software_checks566(server_id, domain_id, source_id, checked_at, received_at)
            values(@server, @domain, @source, @now - interval '5 minutes', @now - interval '4 minutes');

            insert into public.workstation_software_scopes566(server_id, domain_id, source_id, scope, status, attempted_at, successful_at)
            values(@server, @domain, @source, 'user:' || @user_sid, 'complete', @now - interval '5 minutes', @now - interval '4 minutes');

            insert into public.workstation_software_changes566
                (server_id,domain_id,source_id,scope,entry_id,kind,before_entry,after_entry,previous_at,checked_at)
            select @server,@domain,@source,'user:' || @user_sid,id,kind,old_entry,new_entry,@now - interval '1 hour',@now - interval '5 minutes'
            from (values
                ('agent-old','not_found','{"name":"SLI Agent .NET"}'::jsonb,null::jsonb),
                ('agent-new','appeared',null,'{"name":"SLI Agent .NET"}'::jsonb),
                ('other','appeared',null,'{"name":"Other Agent"}'::jsonb)
            ) changes(id,kind,old_entry,new_entry);

            insert into public.workstation_software_entries566(server_id, domain_id, source_id, scope, entry_id, entry)
            values
                (@server, @domain, @source, 'user:' || @user_sid, 'ollama-1', '{"name":"Ollama","version":"0.4.1","publisher":"Ollama","location":"C:\\Program Files\\Ollama\\ollama.exe"}'::jsonb),
                (@server, @domain, @source, 'user:' || @user_sid, 'cursor-1', '{"name":"Cursor","version":"0.42.0","publisher":"Anysphere","location":"C:\\Program Files\\Cursor\\cursor.exe"}'::jsonb),
                (@server, @domain, @source, 'user:' || @user_sid, 'appdata-1', '{"name":"helper.exe","version":"1.0.0","publisher":"","location":"C:\\Users\\alice\\AppData\\Roaming\\helper\\helper.exe"}'::jsonb);

            insert into public.storage_v2_entity_type(value) values('ad_user'),('ad_group') on conflict(value) do nothing;
            insert into public.entities_v2(id, entity_type_id, natural_key, display_name, domain_id, first_seen_utc, last_seen_utc, source_core_sha256)
            select 62501, t.id, 'alice.admin', 'Alice Admin', @domain, @now, @now, sha256('alice'::bytea)
            from public.storage_v2_entity_type t where t.value='ad_user';
            insert into public.entities_v2(id, entity_type_id, natural_key, display_name, domain_id, first_seen_utc, last_seen_utc, source_core_sha256)
            select 62502, t.id, 'domain-admins', 'Domain Admins', @domain, @now, @now, sha256('da'::bytea)
            from public.storage_v2_entity_type t where t.value='ad_group';

            insert into public.ad_context_runs(run_id, source_pack_id, source_pack_version, domain_id, mode, observed_at_utc, bundle_sha256, status, completed_at)
            values('62500000-0000-4000-8000-000000000099', 'sli.ad', '1', @domain, 'full', @now, sha256('bundle'::bytea), 'completed', @now);

            insert into public.ad_context_entity_aliases(entity_id, domain_id, alias_type, alias_value, normalized_value, first_seen_utc, last_seen_utc, source_run_id)
            values(62501, @domain, 'object_sid', @user_sid, lower(@user_sid), @now, @now, '62500000-0000-4000-8000-000000000099');

            insert into public.ad_context_entity_versions(entity_id, source_section, valid_from_utc, last_observed_at_utc, content_sha256, attributes_json, source_run_id)
            values(62501, 'directory_accounts', @now, @now, sha256('alice-v'::bytea),
                '{"identity":{"kind":"ad_user"},"attributes":{"enabled":true,"sam_account_name":"alice.admin"}}'::jsonb,
                '62500000-0000-4000-8000-000000000099');

            insert into public.ad_context_relation_versions(relation_key, source_entity_id, target_entity_id, domain_id, relation_kind, source_section, valid_from_utc, last_observed_at_utc, content_sha256, attributes_json, source_run_id)
            values('member_of:62501:62502', 62501, 62502, @domain, 'member_of', 'privileged_membership', @now, @now, sha256('rel'::bytea), '{}'::jsonb, '62500000-0000-4000-8000-000000000099');
            """, owner))
        {
            seed.Parameters.AddWithValue("agent", agentId);
            seed.Parameters.AddWithValue("source", sourceId);
            seed.Parameters.AddWithValue("host", hostName);
            seed.Parameters.AddWithValue("ws_policy", NpgsqlDbType.Jsonb, wsPolicy.ToJsonString());
            seed.Parameters.AddWithValue("now", now.UtcDateTime);
            seed.Parameters.AddWithValue("now_iso", now.UtcDateTime.ToString("O"));
            seed.Parameters.AddWithValue("server", serverId);
            seed.Parameters.AddWithValue("domain", domainId);
            seed.Parameters.AddWithValue("hw_packet", Guid.NewGuid());
            seed.Parameters.AddWithValue("user_sid", userSid);
            await seed.ExecuteNonQueryAsync(ct);
        }

        // Seed retained individual facts in event_cold_facts (direct event_hot SQL inserts strip $origin in the admission trigger).
        var hotMethodSecurity = new JsonObject
        {
            ["$server_id"] = serverId.ToString(),
            ["$channel"] = "Security",
            ["$provider"] = "Microsoft-Windows-Security-Auditing",
            ["$origin"] = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = sourceId.ToString("D") },
            ["$principals"] = new JsonObject { ["TargetUserName"] = "alice.admin", ["TargetUserSid"] = userSid, ["IpAddress"] = "10.10.1.50" },
        }.ToJsonString();
        var hotMethodDefender = new JsonObject
        {
            ["$server_id"] = serverId.ToString(),
            ["$channel"] = WorkstationDefender.Channel,
            ["$provider"] = WorkstationDefender.Provider,
            ["$origin"] = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = sourceId.ToString("D") },
        }.ToJsonString();
        var hotMethodSystem = new JsonObject
        {
            ["$server_id"] = serverId.ToString(),
            ["$channel"] = "System",
            ["$provider"] = "Service Control Manager",
            ["$origin"] = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = sourceId.ToString("D") },
        }.ToJsonString();

        await using (var insertEvents = new NpgsqlCommand("""
            select create_event_storage_partitions((@t1 - interval '1 day')::date, @t7::date);
            insert into public.event_cold_facts(event_id, time_created_utc, event_kind, domain_id, computer, actor, target, source, method, outcome, fields)
            values
                (625091, @t1 + interval '1 second', 4624, @domain, @host, 'SYSTEM', 'CodexSandboxOnline', null, @sec::jsonb, '{"LogonType":"2"}', '{}'),
                (625092, @t1 + interval '2 seconds', 4624, @domain, @host, 'SYSTEM', 'batch', null, @sec::jsonb, '{"LogonType":"4"}', '{}'),
                (625093, @t1 + interval '3 seconds', 4624, @domain, @host, 'SYSTEM', 'virtual', null, @sec::jsonb, '{"LogonType":"11"}', '{"VirtualAccount":"%%1842"}'),
                (625001, @t1, 4624, @domain, @host, 'alice.admin', 'alice.admin', '10.10.1.50', @sec::jsonb, '{"LogonType":"10"}'::jsonb, jsonb_build_object('LogonType','10','TargetUserSid',@sid)),
                (625002, @t2, 4688, @domain, @host, 'alice.admin', null, null, @sec::jsonb, '{}'::jsonb, '{"NewProcessName":"C:\\Windows\\System32\\wsmprovhost.exe","ProcessSignatureStatus":"signed"}'::jsonb),
                (625003, @t3, 4663, @domain, @host, 'alice.admin', 'C:\Finance\Bank\ledger.xlsx', null, @sec::jsonb, '{"Status":"0x0"}'::jsonb, '{"ObjectName":"C:\\Finance\\Bank\\ledger.xlsx","AccessMask":"0x2","ProcessName":"C:\\Windows\\explorer.exe"}'::jsonb),
                (625004, @t4, 6416, @domain, @host, null, 'USBSTOR\\DISK', null, @sec::jsonb, '{}'::jsonb, '{"DeviceId":"USBSTOR\\DISK\\123","DeviceDescription":"SanDisk Ultra","ClassName":"DiskDrive","ClassId":"{4d36e967}"}'::jsonb),
                (625005, @t5, 4826, @domain, @host, 'SYSTEM', null, null, @sec::jsonb, '{}'::jsonb, '{"LoadOptions":"TESTSIGNING"}'::jsonb),
                (625006, @t6, 5001, @domain, @host, 'alice.admin', null, null, @def::jsonb, '{}'::jsonb, '{}'::jsonb),
                (625007, @t7, 7045, @domain, @host, 'SYSTEM', 'AnyDeskSvc', null, @sys::jsonb, '{}'::jsonb, '{"ServiceName":"AnyDeskSvc"}'::jsonb);
            """, owner))
        {
            insertEvents.Parameters.AddWithValue("domain", domainId);
            insertEvents.Parameters.AddWithValue("host", hostName);
            insertEvents.Parameters.AddWithValue("sec", hotMethodSecurity);
            insertEvents.Parameters.AddWithValue("def", hotMethodDefender);
            insertEvents.Parameters.AddWithValue("sys", hotMethodSystem);
            insertEvents.Parameters.AddWithValue("sid", userSid);
            for (int i = 1; i <= 7; i++)
                insertEvents.Parameters.AddWithValue($"t{i}", now.AddMinutes(-10 + i).UtcDateTime);
            await insertEvents.ExecuteNonQueryAsync(ct);
        }

        await using var connections = await Connections.CreateAsync(fixture, owner, ct);
        await using var host = await ReportFixture.Start(AdminFacts("viewer"), workstationRoutes: true, connections: connections);
        string stationKey = agentId.ToString("D");

        // 1. Reader (viewer) gets 403 on all mutations
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Client.PutAsync($"{CategoriesRoute}/ai",
            JsonBody(new { enabled = true, severity = "critical", patterns = new[] { "Ollama" } }), ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Client.PostAsync(ExceptionsRoute,
            JsonBody(new { station_key = stationKey, category_id = "ai", pattern = "Cursor", reason = "test" }), ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Client.PostAsync(FolderAuditsRoute,
            JsonBody(new { station_key = stationKey, local_path = @"C:\Finance\Bank" }), ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Client.DeleteAsync($"{ExceptionsRoute}/{Guid.NewGuid():D}", ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Client.DeleteAsync($"{FolderAuditsRoute}/{Guid.NewGuid():D}", ct)).StatusCode);

        // 2. Switch to admin -> mutations succeed
        host.Auth.Role = "admin";
        host.Facts.Value = AdminFacts("admin");

        foreach (var path in new[] { @"C:\", @"C:\Windows", @"C:\Windows\System32", @"C:\Program Files",
                     @"C:\Program Files (x86)", @"C:\ProgramData", @"C:\Users" })
        {
            using var badPathResp = await host.Client.PostAsync(FolderAuditsRoute,
                JsonBody(new { station_key = stationKey, local_path = path }), ct);
            Assert.Equal(HttpStatusCode.BadRequest, badPathResp.StatusCode);
            var error = await ReportFixture.Body(badPathResp);
            Assert.Equal(path == @"C:\" ? "folder_audit_path_root_forbidden" : "folder_audit_path_system_forbidden", error.Text("error"));
            Assert.Contains(path, error.Text("message"));
        }

        // Add primary folder audit target
        using var createFolderResp = await host.Client.PostAsync(FolderAuditsRoute,
            JsonBody(new { station_key = stationKey, local_path = @"C:\Finance\", recursive = true, audit_read = true, audit_write_delete = true, audit_permissions = true, audit_denials = true }), ct);
        Assert.Equal(HttpStatusCode.Created, createFolderResp.StatusCode);
        var createdFolder = await ReportFixture.Body(createFolderResp);
        string primaryTargetId = createdFolder.Text("target_id")!;
        Assert.Equal(@"C:\Finance", createdFolder.Text("local_path"));

        // Verify AgentClientControlService / AgentClientPolicy.CheckIn delivers folder_audit_targets
        async Task<JsonObject?> CheckInWorkstationConfigAsync()
        {
            await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
            await using var tx = await db.BeginTransactionAsync(ct);
            var control = new AgentClientControlService(new AgentControlAudit(), TimeProvider.System);
            var wire = await control.CheckInAsync(db, tx, new AgentIdentity(agentId, sourceId, new string('a', 64), "active"), ct,
                workstationAuditClientV1: true);
            await tx.CommitAsync(ct);
            return wire["assigned_modules"]!.AsArray().OfType<JsonObject>()
                .Single(m => m.Text("module_id") == WorkstationsModule.ModuleId)["config"] as JsonObject;
        }

        var configWithTarget = await CheckInWorkstationConfigAsync();
        var deliveredTargets = Assert.IsType<JsonArray>(configWithTarget?["folder_audit_targets"]);
        var delivered = Assert.Single(deliveredTargets)!.AsObject();
        Assert.Equal(primaryTargetId, delivered.Text("target_id"));
        Assert.Equal(@"C:\Finance", delivered.Text("path"));
        Assert.True(delivered["recursive"]!.GetValue<bool>());
        Assert.True(delivered["audit_read"]!.GetValue<bool>());
        Assert.True(delivered["audit_write_delete"]!.GetValue<bool>());
        Assert.True(delivered["audit_permissions"]!.GetValue<bool>());
        Assert.True(delivered["audit_denials"]!.GetValue<bool>());

        // Also test direct AgentClientPolicy.CheckIn injection
        await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var rawAgent = JsonNode.Parse((string)(await Ws.Scalar(db, "select to_jsonb(a)::text from sli_agents a where id=@p0", ct, agentId))!)!.AsObject();
            var directWire = AgentClientPolicy.CheckIn(rawAgent, false, folderAuditTargets: deliveredTargets);
            var directWs = directWire["assigned_modules"]!.AsArray().OfType<JsonObject>()
                .Single(m => m.Text("module_id") == WorkstationsModule.ModuleId)["config"]!["folder_audit_targets"]!.AsArray();
            Assert.Single(directWs);
        }

        // Enforce 16-target limit per station (already have 1, add 15 more -> 17th fails with 400)
        var extraTargetIds = new List<string>();
        for (int i = 2; i <= 16; i++)
        {
            using var r = await host.Client.PostAsync(FolderAuditsRoute,
                JsonBody(new { station_key = stationKey, local_path = $@"C:\Data\Share{i}" }), ct);
            Assert.Equal(HttpStatusCode.Created, r.StatusCode);
            extraTargetIds.Add((await ReportFixture.Body(r)).Text("target_id")!);
        }
        using var overLimitResp = await host.Client.PostAsync(FolderAuditsRoute,
            JsonBody(new { station_key = stationKey, local_path = @"C:\Data\Share17" }), ct);
        Assert.Equal(HttpStatusCode.BadRequest, overLimitResp.StatusCode);
        Assert.Equal("folder_audit_target_limit_exceeded", (await ReportFixture.Body(overLimitResp)).Text("error"));

        // Add exception for Cursor in AI category, then update AI category severity
        using var addExResp = await host.Client.PostAsync(ExceptionsRoute,
            JsonBody(new { station_key = stationKey, category_id = "ai", pattern = "Cursor", reason = "Approved engineering IDE" }), ct);
        Assert.Equal(HttpStatusCode.Created, addExResp.StatusCode);
        string exceptionId = (await ReportFixture.Body(addExResp)).Text("exception_id")!;

        using var updateCatResp = await host.Client.PutAsync($"{CategoriesRoute}/ai",
            JsonBody(new { enabled = true, severity = "critical", patterns = new[] { "ChatGPT Desktop", "Ollama", "Cursor" } }), ct);
        Assert.Equal(HttpStatusCode.OK, updateCatResp.StatusCode);
        Assert.Equal("critical", (await ReportFixture.Body(updateCatResp)).Text("severity"));

        // 3. Call unified GET /controls and verify every section
        using var getResp = await host.Client.GetAsync($"{ControlsRoute}?domain={domainId}&period=24h", ct);
        string getRaw = await getResp.Content.ReadAsStringAsync(ct);
        Assert.True(getResp.StatusCode == HttpStatusCode.OK, getRaw);
        var controls = JsonNode.Parse(getRaw)!.AsObject();
        Assert.Equal("ok", controls.Text("state"));

        var posture = Assert.Single(controls["fleet_posture"]!.AsArray())!.AsObject();
        Assert.Equal("alice.admin", posture.Text("last_user"));
        var summary = controls["posture_summary"]!;
        Assert.Equal(1, summary.Number("bitlocker_ok"));
        Assert.Equal(1, summary.Number("defender_degraded"));
        Assert.Equal("ok", posture.Text("bl"));
        Assert.Equal("degraded", posture.Text("df")); // tamper_protected = false
        Assert.Equal("ok", posture.Text("sb"));
        Assert.Equal("unknown", posture.Text("fw"));
        Assert.Equal("ok", posture.Text("ac"));
        Assert.False(posture["defender_flags"]!["tamper_protected"]!.GetValue<bool>());
        Assert.True(posture["defender_flags"]!["real_time_protection_enabled"]!.GetValue<bool>());
        Assert.Single(posture["bitlocker_volumes"]!.AsArray());
        Assert.Equal("alice.admin", posture["ad_privileged_user"]!.Text("sam_account_name"));
        Assert.Contains("Domain Admins", posture["ad_privileged_user"]!["groups"]!.AsArray().Select(g => g!.GetValue<string>()));
        Assert.Equal(16, posture.Number("audited_folders_count"));
        Assert.Equal(2, posture.Number("unwanted_software_count")); // Ollama (ai) + helper.exe (unsigned_user); Cursor excepted!
        Assert.Equal("2.4.0", posture.Text("agent_version"));
        Assert.Equal("applied", posture.Text("audit_status"));
        Assert.False(posture["gpo_conflict"]!.GetValue<bool>());

        // Audit configuration can affect GPO conflicts but never firewall protection.
        (string? Check, string? Management, bool Conflict)[] auditCases =
        [
            ("missing", "applied", false), ("conflict", "applied", true), ("restore_required", "applied", true),
            ("restored", "applied", false), ("ok", "applied", false), ("ok", "blocked", true),
            (null, null, false), ("applied", "applied", false)
        ];
        foreach (var (check, management, conflict) in auditCases)
        {
            var audit = check is null ? new JsonObject() : JsonSerializer.SerializeToNode(new
            {
                management_state = management,
                firewall_audit = new { checks = new[] { new { state = check } } }
            })!.AsObject();
            await Ws.Exec(owner, "update public.sli_agents set windows_audit=@p0 where id=@p1", ct, audit, agentId);
            using var response = await host.Client.GetAsync($"{ControlsRoute}?domain={domainId}&period=24h", ct);
            response.EnsureSuccessStatusCode();
            var body = await ReportFixture.Body(response);
            var row = Assert.Single(body["fleet_posture"]!.AsArray())!.AsObject();
            Assert.Equal("unknown", row.Text("fw"));
            Assert.Equal(management ?? "unknown", row.Text("audit_status"));
            Assert.Equal(conflict, row["gpo_conflict"]!.GetValue<bool>());
            var counts = body["posture_summary"]!;
            Assert.Equal(1, counts.Number("firewall_unknown"));
            Assert.Equal(0, counts.Number("firewall_ok"));
            Assert.Equal(0, counts.Number("firewall_conflict"));
            Assert.Equal(0, counts.Number("firewall_off"));
            Assert.Equal(conflict ? 1 : 0, counts.Number("gpo_conflict_stations"));
        }
        await Ws.Exec(owner, """
            update public.sli_agents set rights_probe=rights_probe || '{"workstation_defender_v1":true}'::jsonb,
                applied_policy_revision=policy_revision, applied_collection_state='active',last_seen=now()
            where id=@p0
            """, ct, agentId);
        await using (var tx = await owner.BeginTransactionAsync(ct))
        {
            var scope = Assert.IsType<WorkstationJournalScope>(await WorkstationJournalAdmission.ReadAsync(owner,tx,agentId,sourceId.ToString(),null,ct));
            var raw = JsonNode.Parse((string)(await Ws.Scalar(owner,"select to_jsonb(a)::text from sli_agents a where id=@p0",ct,agentId))!)!.AsObject();
            var target = WorkstationDefenderControl.EvaluateTarget(raw,agentId,sourceId.ToString(),scope,DateTimeOffset.UtcNow);
            Assert.Null(target.Blocker);
            await Ws.Exec(owner, """
                update public.sli_workstation_defender597 set binding_sha256=@p0,
                    observation=observation || jsonb_build_object('revision',@p1) where agent_id=@p2
                """,ct,target.Binding,target.Revision,agentId);
            await tx.CommitAsync(ct);
        }
        async Task<JsonObject> ReadControls()
        {
            using var response = await host.Client.GetAsync($"{ControlsRoute}?domain={domainId}&period=24h", ct);
            string raw = await response.Content.ReadAsStringAsync(ct);
            Assert.True(response.IsSuccessStatusCode, $"HTTP {(int)response.StatusCode}: {raw}");
            return JsonNode.Parse(raw)!.AsObject();
        }

        // A report reader without Defender access must see the same posture as before collection.
        var absent = await ReadControls();
        var disabledProfile = new WorkstationDefender.Firewall(true, false, true, true, false, 3);
        await Ws.Exec(owner, """
            update public.sli_workstation_defender597 set observation=observation || jsonb_build_object('firewall',@p0)
            where agent_id=@p1
            """, ct, disabledProfile.ToJson(), agentId);
        var hidden = await ReadControls();
        var hiddenRow = Assert.Single(hidden["fleet_posture"]!.AsArray())!.AsObject();
        Assert.Equal("unknown", hiddenRow.Text("fw"));
        Assert.Null(hiddenRow["firewall_profiles"]);
        Assert.Null(hiddenRow["firewall_service_running"]);
        Assert.Null(hiddenRow["firewall_active_profiles"]);
        Assert.True(JsonNode.DeepEquals(absent["fleet_posture"], hidden["fleet_posture"]));
        // The rolling 24-hour window advances between requests.
        foreach (var body in new[] { absent, hidden })
        {
            body["posture_summary"]!.AsObject().Remove("from_utc");
            body["posture_summary"]!.AsObject().Remove("to_utc");
        }
        Assert.True(JsonNode.DeepEquals(absent["posture_summary"], hidden["posture_summary"]));

        host.Facts.Value = AdminFacts() with { IsOwner = true };
        var visible = await ReadControls();
        var visibleRow = Assert.Single(visible["fleet_posture"]!.AsArray())!.AsObject();
        Assert.Equal(hiddenRow.Text("station_id"), visibleRow.Text("station_id"));
        Assert.Equal("off", visibleRow.Text("fw"));
        Assert.False(visibleRow["firewall_profiles"]!["private"]!.GetValue<bool>());
        Assert.True(visibleRow["firewall_service_running"]!.GetValue<bool>());
        Assert.Equal(3, visibleRow.Number("firewall_active_profiles"));
        Assert.Equal(1, visible["posture_summary"]!.Number("firewall_off"));

        (WorkstationDefender.Firewall Value,string Expected)[] measurements =
        [
            (new(false,null,null,true,false,1),"off"), (new(true,null,null,true,false,1),"unknown"),
            (new(true,true,true,true,false,3),"ok"), (new(false,true,true,null,false,3),"off"),
            (new(true,false,true,true,false,3),"off"), (new(true,true,false,true,false,3),"off"),
            (new(false,false,false,false,false,7),"off"), (new(true,true,true,false,false,0),"off"),
            (new(true,null,true,true,false,1),"unknown"), (new(true,true,true,null,false,1),"unknown"),
            (new(false,true,true,false,true,1),"unknown"), (new(false,true,true,false,null,1),"unknown")
        ];
        foreach (var (value, expected) in measurements)
        {
            await Ws.Exec(owner, """
                update public.sli_workstation_defender597 set observation=observation || jsonb_build_object('firewall',@p0)
                where agent_id=@p1
                """,ct,value.ToJson(),agentId);
            foreach (var (check,management,conflict) in auditCases)
            {
                var audit = check is null ? new JsonObject() : JsonSerializer.SerializeToNode(new
                {
                    management_state = management, firewall_audit = new { checks = new[] { new { state = check } } }
                })!.AsObject();
                await Ws.Exec(owner,"update public.sli_agents set windows_audit=@p0 where id=@p1",ct,audit,agentId);
                var body = await ReadControls();
                var row = Assert.Single(body["fleet_posture"]!.AsArray())!.AsObject();
                Assert.Equal(expected,row.Text("fw"));
                Assert.Equal(1,body["posture_summary"]!.Number("firewall_"+expected));
                Assert.Equal(conflict,row["gpo_conflict"]!.GetValue<bool>());
                Assert.Equal(management ?? "unknown",row.Text("audit_status"));
                Assert.Equal(value.ThirdParty == false ? value.ActiveProfiles : null,row["firewall_active_profiles"]?.GetValue<int>());
            }
        }
        host.Facts.Value = AdminFacts();
        Assert.True(posture["remote_sessions_active"]!.GetValue<int>() >= 2, controls.ToJsonString()); // 4624 T10 + wsmprovhost

        var sessions = controls["remote_sessions"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Contains(sessions, s => s.Text("kind") == "rdp" && s.Number("event_id") == 4624);
        Assert.Contains(sessions, s => s.Text("kind") == "winrm" && s.Number("event_id") == 4688);

        Assert.Equal("Other Agent", Assert.Single(controls["software_changes"]!.AsArray())!.Text("name"));
        var software = controls["fleet_software"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Contains(software, s => s.Text("category_id") == "unsigned_user" && s.Text("severity") == "medium");
        using var disabled = await host.Client.GetAsync($"{ControlsRoute}?domain={domainId}&collection=disabled", ct);
        var empty = JsonNode.Parse(await disabled.Content.ReadAsStringAsync(ct))!.AsObject();
        Assert.Empty(empty["fleet_posture"]!.AsArray());
        Assert.Equal(0, empty["posture_summary"]!.Number("promoted_signals_count"));
        Assert.Contains(software, s => s.Text("name") == "Ollama" && s["excepted"]!.GetValue<bool>() == false && s.Text("severity") == "critical");
        Assert.Contains(software, s => s.Text("name") == "Cursor" && s["excepted"]!.GetValue<bool>() == true);

        var categories = controls["unwanted_categories"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Equal(7, categories.Length);
        var aiCat = categories.Single(c => c.Text("category_id") == "ai");
        Assert.Equal("AI programs", aiCat.Text("display_name_en"));
        Assert.False(aiCat.ContainsKey("version"));
        Assert.Equal(3L, await Ws.Scalar(owner, """
            select version from public.workstation_unwanted_software_categories625 where category_id='ai'
            """, ct));
        Assert.True(aiCat["severity_chosen"]!.GetValue<bool>());
        Assert.True(aiCat["built_in"]!.GetValue<bool>());
        Assert.Equal(1, aiCat.Number("hit_count"));
        var unsignedCat = categories.Single(c => c.Text("category_id") == "unsigned_user");
        Assert.Equal("Programs in user folders", unsignedCat.Text("display_name_en"));
        Assert.Equal("medium", unsignedCat.Text("severity"));
        Assert.False(unsignedCat["severity_chosen"]!.GetValue<bool>());
        Assert.Equal(1, unsignedCat.Number("hit_count"));

        var folderAudits = controls["folder_audits"]!.AsObject();
        Assert.Equal(16, folderAudits["targets"]!.AsArray().Count);
        var matched4663 = Assert.Single(folderAudits["events"]!.AsArray())!.AsObject();
        Assert.Equal(4663, matched4663.Number("event_kind"));
        Assert.Equal(primaryTargetId, matched4663.Text("target_id"));

        var hwUsb = controls["hardware_usb"]!.AsObject();
        Assert.Single(hwUsb["hardware_changes"]!.AsArray());
        Assert.Single(hwUsb["usb_events"]!.AsArray());

        var signals = controls["promoted_signals"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Equal(signals.Sum(signal => signal.Number("count")), summary.Number("promoted_signals_count"));
        Assert.Equal(10, signals.Length);
        Assert.All(signals, sig => Assert.False(string.IsNullOrWhiteSpace(sig.Text("powershell_command"))));
        Assert.Equal(1, signals.Single(s => s.Text("signal_key") == "boot_config_changed").Number("count"));
        Assert.Equal(1, signals.Single(s => s.Text("signal_key") == "defender_tampered").Number("count"));
        Assert.Equal(1, signals.Single(s => s.Text("signal_key") == "service_installed").Number("count"));

        // 4. Delete exception & revoke all folder audit targets -> verify removal from CheckIn policy + audit log
        Assert.Equal(HttpStatusCode.OK, (await host.Client.DeleteAsync($"{ExceptionsRoute}/{exceptionId}", ct)).StatusCode);
        Assert.Equal(4L, await Ws.Scalar(owner, """
            select version from public.workstation_unwanted_software_categories625 where category_id='ai'
            """, ct));

        await Ws.Exec(owner, """
            insert into public.event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,actor,method,outcome,fields)
            select id,@p0 - age * interval '1 second',4688,@p1,@p2,'alice.admin',@p3::jsonb,'{}',
                jsonb_build_object('NewProcessName','C:\Users\alice\AppData\Local\launch.exe','ProcessSignatureStatus',signature)
            from (values (625094,1,'signed'),(625095,2,'unsigned')) as launches(id,age,signature)
            """, ct, now.AddMinutes(-2).UtcDateTime, domainId, hostName, hotMethodSecurity);
        var automatic = await ReadControls();
        Assert.Contains(automatic["fleet_software"]!.AsArray().OfType<JsonObject>(),
            h => h.Text("name") == "launch.exe" && h.Text("severity") == "high");
        using var choose = await host.Client.PutAsync($"{CategoriesRoute}/unsigned_user", JsonBody(new { severity = "low" }), ct);
        Assert.Equal(HttpStatusCode.OK, choose.StatusCode);
        using var toggle = await host.Client.PutAsync($"{CategoriesRoute}/unsigned_user", JsonBody(new { enabled = true }), ct);
        Assert.Equal(HttpStatusCode.OK, toggle.StatusCode);
        var chosen = await ReadControls();
        var profile = Assert.Single(chosen["unwanted_categories"]!.AsArray().OfType<JsonObject>(),
            c => c.Text("category_id") == "unsigned_user");
        Assert.True(profile["severity_chosen"]!.GetValue<bool>());
        Assert.Equal("low", profile.Text("severity"));
        var profileHits = chosen["fleet_software"]!.AsArray().OfType<JsonObject>()
            .Where(h => h.Text("category_id") == "unsigned_user").ToList();
        Assert.Contains(profileHits, h => h.Text("name") == "helper.exe");
        Assert.Single(profileHits, h => h.Text("name") == "launch.exe");
        Assert.All(profileHits, h => Assert.Equal("low", h.Text("severity")));

        await Ws.Exec(owner, """
            insert into public.workstation_unwanted_software_categories625
                (category_id,display_name_en,display_name_ru,severity,patterns,sort_order)
            values ('local','Local','Локальные','high','["helper.exe","launch.exe"]',8)
            """, ct);
        var specific = await ReadControls();
        Assert.Contains(specific["unwanted_categories"]!.AsArray().OfType<JsonObject>(),
            c => c.Text("category_id") == "local" && !c["built_in"]!.GetValue<bool>());
        Assert.Contains(specific["software_inventory"]!.AsArray().OfType<JsonObject>(),
            r => r.Text("name") == "helper.exe" && r.Text("category_id") == "local");
        foreach (string name in new[] { "helper.exe", "launch.exe" })
            Assert.Equal("local", Assert.Single(specific["fleet_software"]!.AsArray().OfType<JsonObject>(),
                h => h.Text("name") == name).Text("category_id"));

        await Ws.Exec(owner, "delete from public.workstation_unwanted_software_categories625", ct);
        var withoutCategories = await ReadControls();
        Assert.Empty(withoutCategories["unwanted_categories"]!.AsArray());
        Assert.Empty(withoutCategories["fleet_software"]!.AsArray());
        Assert.NotEmpty(withoutCategories["software_inventory"]!.AsArray());

        var primaryId = Guid.Parse(primaryTargetId);
        await Ws.Exec(owner, """
            update public.workstation_folder_audit_targets625
            set status = 'error', status_detail = 'depth_below_minimum' where target_id = @p0
            """, ct, primaryId);
        string[] allTargets = [primaryTargetId, .. extraTargetIds];
        foreach (string id in allTargets)
            Assert.Equal(HttpStatusCode.OK, (await host.Client.DeleteAsync($"{FolderAuditsRoute}/{id}", ct)).StatusCode);

        Assert.Equal("revoked|", await Ws.Scalar(owner, """
            select status || '|' || status_detail from public.workstation_folder_audit_targets625 where target_id = @p0
            """, ct, primaryId));
        var configAfterRevoke = await CheckInWorkstationConfigAsync();
        Assert.False(configAfterRevoke?.ContainsKey("folder_audit_targets") == true);

        await using (var auditCheck = new NpgsqlCommand("""
            select count(distinct action) from public.access_audit_v4
            where action in (
                'workstation_unwanted_category_updated',
                'workstation_unwanted_exception_created',
                'workstation_unwanted_exception_deleted',
                'workstation_folder_audit_created',
                'workstation_folder_audit_revoked'
            )
            """, owner))
        {
            Assert.Equal(5L, await auditCheck.ExecuteScalarAsync(ct));
        }

        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Firewall_state_reports_with_defender_check_off_and_keeps_legacy_fallback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        var agentId = Guid.Parse("63800000-0000-4000-8000-000000000001");
        var sourceId = Guid.Parse("63800000-0000-4000-8000-000000000002");
        const string hostName = "ws-fw-always-01.example.test";
        var now = DateTimeOffset.UtcNow;
        var wsPolicy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);

        long domainId = (long)(await Ws.Scalar(owner, "select id from public.domains where fqdn='example.test'", ct))!;
        await Ws.Scalar(owner,
            "insert into public.servers(domain_id,hostname,fqdn,role) values(@p0,@p1,@p1,'workstation') returning id",
            ct, domainId, hostName);

        await using (var seed = new NpgsqlCommand("""
            update public.plugin_installations_v1
            set desired_activation='enabled_manual', component_runtime='running'
            where plugin_id='sli.workstations';

            insert into public.sli_agents(id, host_id, key_fingerprint, registration_host_name, machine_role, status,
                policy_revision, applied_policy_revision, applied_collection_state, collection_policy, assigned_modules, last_seen,
                rights_probe, windows_audit)
            values(@agent, @source, repeat('f',64), @host, 'workstation', 'active',
                2, 2, 'active', '{"state":"active","interval_seconds":60}'::jsonb,
                jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@ws_policy)),
                @now,
                '{"windows_product_type":"WinNT","workstation_audit_client_v1":true}'::jsonb,
                '{}'::jsonb);

            select public.set_workstation_journal_grant412(@agent, true);
            """, owner))
        {
            seed.Parameters.AddWithValue("agent", agentId);
            seed.Parameters.AddWithValue("source", sourceId);
            seed.Parameters.AddWithValue("host", hostName);
            seed.Parameters.AddWithValue("ws_policy", NpgsqlDbType.Jsonb, wsPolicy.ToJsonString());
            seed.Parameters.AddWithValue("now", now.UtcDateTime);
            await seed.ExecuteNonQueryAsync(ct);
        }

        await using var connections = await Connections.CreateAsync(fixture, owner, ct);
        await using var host = await ReportFixture.Start(AdminFacts() with { IsOwner = true }, workstationRoutes: true, connections: connections);

        await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var control = new AgentClientControlService(new AgentControlAudit(), TimeProvider.System);
            var identity = new AgentIdentity(agentId, sourceId, new string('f', 64), "active");
            var withHeader = await control.CheckInAsync(db, tx, identity, ct, workstationAuditClientV1: true, firewallReport: true);
            Assert.True(withHeader[WorkstationDefender.FirewallRequest]?.GetValue<bool>());
            var withoutHeader = await control.CheckInAsync(db, tx, identity, ct, workstationAuditClientV1: true, firewallReport: false);
            Assert.False(withoutHeader.ContainsKey(WorkstationDefender.FirewallRequest));
            await tx.CommitAsync(ct);
        }

        async Task StoreFirewallAsync(WorkstationDefender.Firewall fw, DateTimeOffset reportedAt, long revision = 2)
        {
            var raw = JsonNode.Parse((string)(await Ws.Scalar(owner,
                "select to_jsonb(a)::text from public.sli_agents a where id=@p0", ct, agentId))!)!.AsObject();
            var change = AgentClientPolicy.Report(raw, new JsonObject
            {
                ["applied_policy_revision"] = revision,
                ["collection_state"] = "active",
                [WorkstationDefender.FirewallState] = fw.ToJson(),
            }, reportedAt);
            await Ws.Exec(owner, "update public.sli_agents set rights_probe=@p0 where id=@p1", ct, change.Probe, agentId);
        }

        async Task<(JsonObject Row, JsonObject Summary)> ReadAsync()
        {
            using var response = await host.Client.GetAsync($"{ControlsRoute}?domain={domainId}&period=24h", ct);
            response.EnsureSuccessStatusCode();
            var body = await ReportFixture.Body(response);
            var row = Assert.Single(body["fleet_posture"]!.AsArray())!.AsObject();
            return (row, body["posture_summary"]!.AsObject());
        }

        // 1. All three profiles on with Defender check OFF (no Defender row) and audit setting missing -> ok.
        await StoreFirewallAsync(new(true, true, true, true, false, 3), DateTimeOffset.UtcNow.AddSeconds(-5));
        var (okRow, okSummary) = await ReadAsync();
        Assert.Equal("ok", okRow.Text("fw"));
        Assert.True(okRow["firewall_profiles"]!["domain"]!.GetValue<bool>());
        Assert.True(okRow["firewall_profiles"]!["private"]!.GetValue<bool>());
        Assert.True(okRow["firewall_profiles"]!["public"]!.GetValue<bool>());
        Assert.True(okRow["firewall_service_running"]!.GetValue<bool>());
        Assert.Equal(3, okRow.Number("firewall_active_profiles"));
        Assert.Equal(1, okSummary.Number("firewall_ok"));

        // 2. Public profile off with Defender check OFF -> off and public profile named.
        await StoreFirewallAsync(new(true, true, false, true, false, 7), DateTimeOffset.UtcNow.AddSeconds(-5));
        var (publicOffRow, publicOffSummary) = await ReadAsync();
        Assert.Equal("off", publicOffRow.Text("fw"));
        Assert.False(publicOffRow["firewall_profiles"]!["public"]!.GetValue<bool>());
        Assert.True(publicOffRow["firewall_profiles"]!["domain"]!.GetValue<bool>());
        Assert.True(publicOffRow["firewall_profiles"]!["private"]!.GetValue<bool>());
        Assert.Equal(1, publicOffSummary.Number("firewall_off"));

        // 3. Service stopped -> off.
        await StoreFirewallAsync(new(true, true, true, false, false, 0), DateTimeOffset.UtcNow.AddSeconds(-5));
        var (stoppedRow, _) = await ReadAsync();
        Assert.Equal("off", stoppedRow.Text("fw"));
        Assert.False(stoppedRow["firewall_service_running"]!.GetValue<bool>());

        // 4. Third-party firewall -> unknown.
        await StoreFirewallAsync(new(false, false, false, false, true, 1), DateTimeOffset.UtcNow.AddSeconds(-5));
        var (thirdPartyRow, _) = await ReadAsync();
        Assert.Equal("unknown", thirdPartyRow.Text("fw"));
        Assert.Null(thirdPartyRow["firewall_profiles"]);

        // 5. Report older than MaxAge (900s for 60s interval) -> unknown.
        await StoreFirewallAsync(new(true, true, true, true, false, 3), DateTimeOffset.UtcNow.AddSeconds(-905));
        var (staleRow, _) = await ReadAsync();
        Assert.Equal("unknown", staleRow.Text("fw"));
        Assert.Null(staleRow["firewall_profiles"]);

        // 6. Older policy revision -> unknown.
        await StoreFirewallAsync(new(true, true, true, true, false, 3), DateTimeOffset.UtcNow.AddSeconds(-5), revision: 1);
        var (oldRevRow, _) = await ReadAsync();
        Assert.Equal("unknown", oldRevRow.Text("fw"));
        Assert.Null(oldRevRow["firewall_profiles"]);

        // 7. Reader without the right -> unknown and no profiles.
        await StoreFirewallAsync(new(true, true, false, true, false, 3), DateTimeOffset.UtcNow.AddSeconds(-5));
        host.Facts.Value = AdminFacts("viewer");
        var (deniedRow, deniedSummary) = await ReadAsync();
        Assert.Equal("unknown", deniedRow.Text("fw"));
        Assert.Null(deniedRow["firewall_profiles"]);
        Assert.Null(deniedRow["firewall_service_running"]);
        Assert.Null(deniedRow["firewall_active_profiles"]);
        Assert.Equal(1, deniedSummary.Number("firewall_unknown"));
        host.Facts.Value = AdminFacts() with { IsOwner = true };

        // 8. Audit setting missing with the firewall on (and Defender explicitly disabled) -> still ok.
        await Ws.Exec(owner, """
            update public.sli_agents
            set windows_audit = '{"management_state":"applied","firewall_audit":{"checks":[{"state":"missing"}]}}'::jsonb
            where id = @p0;
            insert into public.sli_workstation_defender597(agent_id, binding_sha256, enabled, generation, challenge, changed_at)
            values(@p0, repeat('d',64), false, 1, gen_random_uuid(), now() - interval '10 minutes');
            """, ct, agentId);
        await StoreFirewallAsync(new(true, true, true, true, false, 3), DateTimeOffset.UtcNow.AddSeconds(-5));
        var (missingAuditRow, _) = await ReadAsync();
        Assert.Equal("ok", missingAuditRow.Text("fw"));

        // 9. Legacy fallback through Defender observation still works when new state is absent.
        await Ws.Exec(owner, """
            update public.sli_agents
            set rights_probe = (rights_probe - 'workstation_firewall') || '{"workstation_defender_v1":true}'::jsonb,
                last_seen = now()
            where id = @p0
            """, ct, agentId);
        await using (var tx = await owner.BeginTransactionAsync(ct))
        {
            var scope = Assert.IsType<WorkstationJournalScope>(await WorkstationJournalAdmission.ReadAsync(owner, tx, agentId, sourceId.ToString(), null, ct));
            var raw = JsonNode.Parse((string)(await Ws.Scalar(owner, "select to_jsonb(a)::text from public.sli_agents a where id=@p0", ct, agentId))!)!.AsObject();
            var target = WorkstationDefenderControl.EvaluateTarget(raw, agentId, sourceId.ToString(), scope, DateTimeOffset.UtcNow);
            Assert.Null(target.Blocker);
            var observation = new JsonObject
            {
                ["observed_at"] = Iso8601.Format(DateTimeOffset.UtcNow.AddSeconds(-5)),
                ["revision"] = target.Revision,
                ["firewall"] = new WorkstationDefender.Firewall(true, true, true, true, false, 3).ToJson(),
            };
            await Ws.Exec(owner, """
                update public.sli_workstation_defender597
                set enabled = true, binding_sha256 = @p0, received_at = now(), observation = @p1
                where agent_id = @p2
                """, ct, target.Binding, observation, agentId);
            await tx.CommitAsync(ct);
        }
        var (legacyRow, _) = await ReadAsync();
        Assert.Equal("ok", legacyRow.Text("fw"));
        Assert.True(legacyRow["firewall_profiles"]!["public"]!.GetValue<bool>());
        Assert.Equal(3, legacyRow.Number("firewall_active_profiles"));

        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
