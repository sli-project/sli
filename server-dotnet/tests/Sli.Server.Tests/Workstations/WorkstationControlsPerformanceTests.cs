using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Agents.Control;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Reporting;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationControlsPerformanceTests(ITestOutputHelper output)
{
    private const string Agent = "62500000-0000-4000-8000-000000000001";
    private const string Source = "62500000-0000-4000-8000-000000000002";
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    [Fact]
    public Task Controls_preserve_both_event_windows() => CheckAsync(2500);

    [Fact(Explicit = true)]
    public Task Controls_at_weekly_launch_volume() => CheckAsync(250000);

    [Fact]
    public async Task Legacy_fact_index_installs_rolls_back_and_reapplies()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 629);
        string path = MigrationDirectory.Read(632).Single(m => m.Version == 632).Path;
        await using var db = await fixture.Pg.OpenAsync(ct);
        async Task AssertInstalled(bool installed)
        {
            Assert.Equal(installed, await Ws.Scalar(db, """
                select exists(select 1 from pg_index where indexrelid=to_regclass('public.ws_controls_legacy632')
                    and indisvalid and indisready)
                """, ct));
            Assert.Equal(installed, await Ws.Scalar(db, """
                select to_regprocedure('public.ws_controls_has_hot632(bigint,timestamptz)') is not null
                """, ct));
        }
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await AssertInstalled(true);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        await AssertInstalled(false);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await AssertInstalled(true);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    private async Task CheckAsync(int launches)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var now = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        var domain = (long)(await Ws.Scalar(owner, "select id from domains where fqdn='example.test'", ct))!;
        var server = (long)(await Ws.Scalar(owner, """
            insert into servers(domain_id, hostname, fqdn, role)
            values(@p0, 'ws.example.test', 'ws.example.test', 'workstation') returning id
            """, ct, domain))!;
        await SeedAsync(owner, domain, server, now.UtcDateTime, launches, ct);

        if (launches == 2500)
        {
            // Cover a retired hot day, a legacy duplicate and a cold-only
            // record without a channel on a still-active day.
            await Ws.Exec(owner, """
                select public.advance_hot_processing_retention548(@p0-interval '6 days');
                select * from public.expire_short_storage_partitions342(@p0-interval '6 days',
                    @p0-interval '365 days',@p0-interval '365 days');
                update event_cold_facts set source_sha256=null where event_id=1002500;
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select 9900001,@p0-interval '1 second',4688,domain_id,computer,method-'$channel',outcome,
                    '{"NewProcessName":"C:\\Windows\\System32\\wsmprovhost.exe"}'
                from event_cold_facts where event_id=1002500;
                """, ct, now.UtcDateTime);
        }

        var facts = WorkstationWorkspaceTests.AuthorizedFacts();
        await using var host = await ReportFixture.Start(facts, workstationRoutes: true,
            connections: new Connections(fixture), clock: new Clock(now));
        foreach (string period in new[] { "24h", "7d" })
        {
            var from = now.AddDays(period == "24h" ? -1 : -7);
            var boundary = now.AddDays(-14);
            var scopes = new JsonArray(new JsonObject {
                ["station_id"] = Agent, ["domain_id"] = domain, ["server_id"] = server.ToString(CultureInfo.InvariantCulture),
                ["source_id"] = Source
            });
            await using var db = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(fixture.Dsn("adlog_user")) { CommandTimeout = 0 }.ConnectionString);
            await db.OpenAsync(ct);
            await using var tx = await db.BeginTransactionAsync(ct);
            await Ws.Exec(db, "set local jit=off; set local constraint_exclusion=off; set local time zone 'UTC'", ct);
            async Task<string> Explain()
            {
                await using var cmd = new NpgsqlCommand("explain (analyze, buffers, timing off) " + WorkstationControlsReader.EventSql, db, tx);
                cmd.CommandTimeout = 0;
                cmd.Parameters.AddWithValue("scopes", NpgsqlTypes.NpgsqlDbType.Jsonb, scopes.ToJsonString());
                cmd.Parameters.AddWithValue("from", from.UtcDateTime);
                cmd.Parameters.AddWithValue("to", now.UtcDateTime);
                cmd.Parameters.AddWithValue("boundary", boundary.UtcDateTime);
                await using var reader = await cmd.ExecuteReaderAsync(ct);
                var lines = new List<string>();
                while (await reader.ReadAsync(ct)) lines.Add(reader.GetString(0));
                return string.Join('\n', lines);
            }
            var plan = await Explain();
            output.WriteLine($"{period} {string.Join(" | ", plan.Split('\n').TakeLast(2))}");
            Assert.DoesNotContain("Seq Scan on event_hot", plan);
            Assert.Contains("Index Scan Backward", plan);
            var timer = new Stopwatch();
            var url = $"/api/v2/reports/workstations.overview/controls?period={period}";
            async Task<JsonObject> ReadControlsAsync()
            {
                timer.Restart();
                using var response = await host.Client.GetAsync(url, ct);
                var result = await ReportFixture.Body(response);
                timer.Stop();
                output.WriteLine($"{period} HTTP {response.StatusCode} {timer.Elapsed.TotalMilliseconds:F1} ms");
                response.EnsureSuccessStatusCode();
                return result;
            }
            var body = await ReadControlsAsync();
            if (launches == 250000)
            {
                // Report the initial request and subsequent calls separately.
                for (int repeat = 0; repeat < 3; repeat++)
                    Assert.True(JsonNode.DeepEquals(body, await ReadControlsAsync()));
            }
            Assert.NotEmpty(body["remote_sessions"]!.AsArray());

            var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
            timer.Restart();
            var expected = await WorkstationControlsReader.ReadAsync(db, tx, facts, access, null, period,
                from, now, boundary, now, ct, LegacyEventSql());
            output.WriteLine($"{period} original reader {timer.Elapsed.TotalMilliseconds:F1} ms");
            Assert.True(JsonNode.DeepEquals(expected, body));
        }
    }

    // The original four global limits, independent of the optimized selection.
    private static string LegacyEventSql()
    {
        static string EventQuery(string table, string kindsPredicate, bool cold) => $$"""
            select s.station_id, h.event_id, h.time_created_utc, h.event_kind, h.domain_id,
                   h.actor, h.target, h.source, h.method, h.outcome, h.fields
            from scopes s
            join {{table}} h
              on h.domain_id = s.domain_id
             and h.method->>'$server_id' = s.server_id
             and h.method#>>'{$origin,source_instance_id}' = s.source_id
             and h.method#>>'{$origin,plugin_id}' = 'sli.workstations'
            where {{kindsPredicate}}
              and h.time_created_utc >= @from and h.time_created_utc < @to
              {{(cold ? "and (h.time_created_utc < @boundary or not exists (select 1 from event_hot hot where hot.event_id = h.event_id and hot.time_created_utc >= @boundary))" : "and h.time_created_utc >= @boundary")}}
            order by h.time_created_utc desc, h.event_id desc
            limit 500
            """;

        const string primaryKinds = "h.event_kind in (4624,4778,4779,5140,5145,4663,4670,6416,6423,6424,4826,5038,4020,4021,31017,5001,5007,4732,7045)";
        const string processKinds = "h.event_kind = 4688";

        return $$"""
            with scopes as materialized (
                select * from jsonb_to_recordset(@scopes::jsonb)
                    as s(station_id text, domain_id bigint, server_id text, source_id text)
            ), combined as (
                ({{EventQuery("event_hot", primaryKinds, cold: false)}})
                union all
                ({{EventQuery("event_cold_facts", primaryKinds, cold: true)}})
                union all
                ({{EventQuery("event_hot", processKinds, cold: false)}})
                union all
                ({{EventQuery("event_cold_facts", processKinds, cold: true)}})
            )
            select to_jsonb(c)::text from combined c
            order by c.time_created_utc desc, c.event_id desc
            """;
    }

    private static async Task SeedAsync(NpgsqlConnection db, long domain, long server, DateTime now, int launches, CancellationToken ct)
    {
        var policy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);
        await Ws.Exec(db, """
            update plugin_installations_v1 set desired_activation='enabled_manual', component_runtime='running'
                where plugin_id='sli.workstations';
            insert into sli_agents(id, host_id, key_fingerprint, registration_host_name, machine_role, status,
                policy_revision, applied_policy_revision, applied_collection_state, assigned_modules, last_seen, rights_probe)
            values(@p0, @p1, repeat('a',64), 'ws.example.test', 'workstation', 'active', 1, 1, 'active',
                jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@p2)),
                @p3, '{"windows_product_type":"WinNT","workstation_audit_client_v1":true}');
            select public.set_workstation_journal_grant412(@p0, true);
            insert into workstation_software_entries566(server_id, domain_id, source_id, scope, entry_id, entry)
            values(@p4, @p5, @p1, 'machine', 'ollama', '{"name":"Ollama"}');
            """, ct, Guid.Parse(Agent), Guid.Parse(Source), policy, now, server, domain);

        for (int day = 1; day <= 7; day++)
        {
            var date = now.AddDays(-day);
            var lower = date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var upper = date.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string table = "event_hot_d" + date.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            await using var cmd = Ws.Command(db, $$"""
                select create_event_storage_partitions(@p0::date,@p0::date);
                drop table {{table}};
                create table {{table}} (like event_hot including defaults including constraints);
                insert into {{table}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
                select @p1*1000000+k.offset_id+n, @p0 + (n-0.5)*interval '1 day'/k.total,
                    k.kind, @p2, 'ws.example.test',
                    jsonb_build_object('$server_id',@p3,'$channel',case when kind=7045 then 'System' else 'Security' end,
                        '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@p4)),
                    '{}', case when kind=4688 then jsonb_build_object('NewProcessName',
                        case when n%29=0 then 'C:\Windows\System32\wsmprovhost.exe' else 'C:\Tools\app.exe' end,
                        'ProcessSignatureStatus','signed') else '{"LogonType":"10"}'::jsonb end, sha256(n::text::bytea)
                from (values (4688,@p5,0),(4624,2506,300000),(4625,19,310000),(7045,9,320000),
                             (6416,7,330000),(4698,6,340000)) k(kind,total,offset_id)
                cross join lateral generate_series(1,k.total) n;
                alter table {{table}} owner to adlog_storage_owner;
                alter table event_hot attach partition {{table}} for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
                select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256 from {{table}};
                analyze {{table}};
                """, date, day, domain, server, Source, launches);
            cmd.CommandTimeout = 0;
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await Ws.Exec(db, "analyze event_hot; analyze event_cold_facts", ct);
    }
}

