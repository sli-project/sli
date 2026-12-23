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
    public async Task Older_devices_survive_a_full_logon_window()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 635);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var now = new DateTimeOffset(DateTime.UtcNow.Date.AddHours(14), TimeSpan.Zero);
        var domain = (long)(await Ws.Scalar(db, "select id from domains where fqdn='example.test'", ct))!;
        var server = (long)(await Ws.Scalar(db, """
            insert into servers(domain_id, hostname, fqdn, role)
            values(@p0, 'ws.example.test', 'ws.example.test', 'workstation') returning id
            """, ct, domain))!;
        await SeedStationAsync(db, domain, server, now.UtcDateTime, ct);
        // Direct hot inserts lose origin metadata at admission. Use retained workstation facts here.
        Task Insert(int kind, int count, DateTime end) => Ws.Exec(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select @p0*10000+n, @p1::timestamptz-n*interval '1 second', @p0, @p2, 'ws.example.test',
                jsonb_build_object('$server_id',@p3,'$channel','Security',
                    '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@p4)),
                '{}', case when @p0=4624 then '{"LogonType":"10"}'::jsonb
                    else jsonb_build_object('DeviceId',case when n<=10 then 'SWD\' else 'USBSTOR\' end || n) end, null
            from generate_series(1,@p5) n
            """, ct, kind, end, domain, server, Source, count);
        await Insert(4624, 1500, now.UtcDateTime);
        await using var host = await ReportFixture.Start(WorkstationWorkspaceTests.AuthorizedFacts(),
            workstationRoutes: true, connections: new Connections(fixture), clock: new Clock(now));
        async Task<JsonObject> Read()
        {
            using var response = await host.Client.GetAsync("/api/v2/reports/workstations.overview/controls?period=7d", ct);
            response.EnsureSuccessStatusCode();
            return await ReportFixture.Body(response);
        }

        var before = await Read();
        Assert.Equal(250, before["remote_sessions"]!.AsArray().Count);
        await Insert(6416, 30, now.UtcDateTime.AddDays(-2));
        var after = await Read();
        Assert.True(JsonNode.DeepEquals(before["remote_sessions"], after["remote_sessions"]));
        var hardware = after["hardware_usb"]!;
        var devices = hardware["usb_events"]!.AsArray();
        Assert.Equal(30, devices.Count);
        Assert.Equal(20, devices.Count(row => !row!["is_virtual"]!.GetValue<bool>()));
        // The page total also includes hardware changes and unencrypted volumes.
        Assert.Empty(hardware["hardware_changes"]!.AsArray());
        Assert.DoesNotContain(after["fleet_posture"]!.AsArray(), row => row?.Text("bl") == "off");
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public Task Controls_preserve_both_event_windows() => CheckAsync(full: false);

    [Fact(Explicit = true)]
    public Task Controls_at_weekly_launch_volume() => CheckAsync(full: true);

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

    private async Task CheckAsync(bool full)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 634);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var now = new DateTimeOffset(DateTime.UtcNow.Date.AddHours(14).AddMinutes(21), TimeSpan.Zero);
        var domain = (long)(await Ws.Scalar(owner, "select id from domains where fqdn='example.test'", ct))!;
        var server = (long)(await Ws.Scalar(owner, """
            insert into servers(domain_id, hostname, fqdn, role)
            values(@p0, 'ws.example.test', 'ws.example.test', 'workstation') returning id
            """, ct, domain))!;
        await Ws.Exec(owner, "alter database postgres set work_mem='8MB'", ct);
        await SeedAsync(owner, domain, server, now.UtcDateTime, full, ct);
        string migration = MigrationDirectory.Read(635).Single(m => m.Version == 635).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(8L, await Ws.Scalar(owner, """
            select count(*) from ws_controls_days635 where complete and hot<>0
            and day between @p0::date-7 and @p0::date
            """, ct, now.UtcDateTime));
        Assert.Equal(0L, await Ws.Scalar(owner, "select count(*) from ws_controls_exceptions635", ct));

        if (!full)
        {
            var sample = WorkstationWorkspaceTests.AuthorizedFacts();
            var permission = new ReportEligibility().Compose(sample, new CapabilityComposer().Compose(sample));
            await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
            await using (var tx = await db.BeginTransactionAsync(ct))
            {
                await Ws.Exec(db, "set local jit=off; set local constraint_exclusion=off; set local time zone 'UTC'", ct);
                Task<JsonObject> Read(string sql) => WorkstationControlsReader.ReadAsync(db, tx, sample, permission,
                    null, "7d", now.AddDays(-7), now, now.AddDays(-14), now, ct, sql);
                var controls = await Read(WorkstationControlsReader.EventSql);
                Assert.Equal(8, controls["promoted_signals"]!.AsArray().Single(s => s!.Text("signal_key") == "defender_tampered")!.Number("count"));
                Assert.Equal(80, controls["hardware_usb"]!["usb_events"]!.AsArray().Count);
                Assert.True(JsonNode.DeepEquals(await Read(LegacyEventSql()), controls));
            }
            // Move the hot twin out of scope, then bring it back while the exception key remains.
            async Task CheckTwin(int hours)
            {
                await Ws.Exec(owner, "update event_hot set time_created_utc=time_created_utc+@p0*interval '1 hour' where event_id=450001", ct, hours);
                Assert.Equal(true, await Ws.Scalar(owner, "select exists(select from ws_controls_exceptions635 where event_id=450001)", ct));
                await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
                await using var tx = await db.BeginTransactionAsync(ct);
                await Ws.Exec(db, "set local jit=off; set local time zone 'UTC'", ct);
                Task<JsonObject> Read(string sql) => WorkstationControlsReader.ReadAsync(db, tx, sample, permission,
                    null, "7d", now.AddDays(-7), now, now.AddDays(-14), now, ct, sql);
                var controls = await Read(WorkstationControlsReader.EventSql);
                Assert.Equal(8, controls["promoted_signals"]!.AsArray().Single(s => s!.Text("signal_key") == "defender_tampered")!.Number("count"));
                Assert.True(JsonNode.DeepEquals(await Read(LegacyEventSql()), controls));
            }
            await AddExceptionsAsync(owner, now.UtcDateTime, ct);
            Assert.Equal(2L, await Ws.Scalar(owner, "select count(*) from ws_controls_exceptions635", ct));
            await CheckTwin(15);
            await CheckTwin(-15);
            Assert.Equal(true, await Ws.Scalar(owner, "select exists(select from event_cold_facts where event_id=400001)", ct));
        }

        var facts = WorkstationWorkspaceTests.AuthorizedFacts();
        await using var host = await ReportFixture.Start(facts, workstationRoutes: true,
            connections: new Connections(fixture), clock: new Clock(now));
        foreach (string period in full ? new[] { "7d" } : new[] { "7d", "24h" })
        {
            var from = now.AddDays(period == "24h" ? -1 : -7);
            var boundary = new DateTimeOffset(now.UtcDateTime.Date.AddDays(-14), TimeSpan.Zero);
            var scopes = new JsonArray(new JsonObject {
                ["station_id"] = Agent, ["domain_id"] = domain, ["server_id"] = server.ToString(CultureInfo.InvariantCulture),
                ["source_id"] = Source, ["defender_allowed"] = true
            });
            await using var db = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(fixture.Dsn("adlog_user")) { CommandTimeout = 0 }.ConnectionString);
            await db.OpenAsync(ct);
            await using var tx = await db.BeginTransactionAsync(ct);
            await Ws.Exec(db, "set local work_mem='8MB'; set local jit=off; set local constraint_exclusion=off; set local time zone 'UTC'", ct);
            async Task<JsonObject> Explain()
            {
                await using var cmd = new NpgsqlCommand("explain (analyze, buffers, timing off, format json) " + (full ? WorkstationControlsReader.RecentEventSql : WorkstationControlsReader.EventSql), db, tx);
                cmd.CommandTimeout = 0;
                if (full) cmd.Parameters.AddWithValue("recent", now.UtcDateTime.Date);
                cmd.Parameters.AddWithValue("scopes", NpgsqlTypes.NpgsqlDbType.Jsonb, scopes.ToJsonString());
                cmd.Parameters.AddWithValue("from", from.UtcDateTime);
                cmd.Parameters.AddWithValue("to", now.UtcDateTime);
                cmd.Parameters.AddWithValue("boundary", boundary.UtcDateTime);
                return JsonNode.Parse((string)(await cmd.ExecuteScalarAsync(ct))!)![0]!.AsObject();
            }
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
            if (full)
                Assert.True(JsonNode.DeepEquals(body, await ReadControlsAsync()));
            Assert.NotEmpty(body["remote_sessions"]!.AsArray());
            Assert.Contains(body["fleet_software"]!.AsArray(), entry => entry?.Text("name") == "Ollama");
            Assert.Equal(2, body["fleet_posture"]!.AsArray().Count);
            var plan = await Explain();
            var scans = Nodes(plan["Plan"]!.AsObject()).Where(n => n.Number("Actual Loops") > 0).ToArray();
            var cold = scans.Where(n => n.Text("Relation Name")?.StartsWith("event_cold_facts", StringComparison.Ordinal) == true).ToArray();
            output.WriteLine($"{period} plan {plan["Planning Time"]} ms, execution {plan["Execution Time"]} ms, cold scans {cold.Length}");
            Assert.DoesNotContain(scans, n => n.Text("Node Type") == "Seq Scan"
                && n.Text("Relation Name")?.StartsWith("event_hot", StringComparison.Ordinal) == true);
            // No cold rows other than the two late keys may be visited.
            if (full)
            {
                Assert.Empty(cold);
                Assert.True(plan["Plan"]!["Actual Rows"]!.GetValue<double>() > 1000);
                Assert.Equal(80, body["hardware_usb"]!["usb_events"]!.AsArray().Count);
            }
            else
            {
                Assert.All(cold, n => Assert.Contains("event_id =", n.Text("Index Cond")));
                Assert.Contains(body["remote_sessions"]!.AsArray(), r => r?["process_name"]?.ToString() == "late-wsmprovhost.exe");
                Assert.Contains(body["remote_sessions"]!.AsArray(), r => r?["process_name"]?.ToString() == "hashed-winrshost.exe");
            }
            if (full) continue;

            var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
            timer.Restart();
            var expected = await WorkstationControlsReader.ReadAsync(db, tx, facts, access, null, period,
                from, now, boundary, now, ct, LegacyEventSql());
            output.WriteLine($"{period} original reader {timer.Elapsed.TotalMilliseconds:F1} ms");
            Assert.True(JsonNode.DeepEquals(expected, body));
        }
        if (full) return;

        await using (var restricted = await ReportFixture.Start(WorkstationWorkspaceTests.AuthorizedFacts(journal: false),
            workstationRoutes: true, connections: new Connections(fixture), clock: new Clock(now)))
        {
            using var response = await restricted.Client.GetAsync("/api/v2/reports/workstations.overview/controls?period=7d", ct);
            response.EnsureSuccessStatusCode();
            Assert.Empty((await ReportFixture.Body(response))["remote_sessions"]!.AsArray());
        }

        // Replace today's leaf with a partial copy under the same name. Drop
        // yesterday's leaf entirely. Both days must return the missing facts.
        var today = now.UtcDateTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var yesterday = now.UtcDateTime.AddDays(-1).ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        await Ws.Exec(owner, $$"""
            alter table event_hot detach partition event_hot_d{{today}};
            alter table event_hot_d{{today}} rename to prior_hot;
            drop table event_hot_d{{yesterday}};
            create table event_hot_d{{today}} (like event_hot including defaults including constraints);
            insert into event_hot_d{{today}} select * from prior_hot where event_id%2=0;
            alter table event_hot_d{{today}} owner to adlog_storage_owner;
            alter table event_hot attach partition event_hot_d{{today}}
              for values from ('{{now:yyyy-MM-dd}} 00:00+00') to ('{{now.AddDays(1):yyyy-MM-dd}} 00:00+00');
            analyze event_hot_d{{today}};
            """, ct);
        await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            await Ws.Exec(db, "set local work_mem='8MB'; set local jit=off; set local constraint_exclusion=off; set local time zone 'UTC'", ct);
            var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
            foreach (var boundary in new[] { now.Date.AddDays(-14), now.Date.AddDays(1) })
            {
                var cut = new DateTimeOffset(boundary, TimeSpan.Zero);
                Task<JsonObject> Read(string sql) => WorkstationControlsReader.ReadAsync(db, tx, facts, access,
                    null, "7d", now.AddDays(-7), now, cut, now, ct, sql);
                var controls = await Read(WorkstationControlsReader.EventSql);
                Assert.Equal(80, controls["hardware_usb"]!["usb_events"]!.AsArray().Count);
                Assert.True(JsonNode.DeepEquals(await Read(LegacyEventSql()), controls));
            }
        }
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(true, await Ws.Scalar(owner, "select to_regclass('public.ws_controls_days635') is null", ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(true, await Ws.Scalar(owner, "select exists(select from ws_controls_exceptions635 where event_id=9900001)", ct));
        // Simulate loss of the migration session between two batch commits.
        // A key beyond the saved cursor must be reconciled on restart.
        await Ws.Exec(owner, """
            delete from schema_migrations where version=635;
            delete from ws_controls_exceptions635 where event_id=9900001;
            update ws_controls_days635 set complete=false, last_time=@p0-interval '3 seconds',last_id=0
            where day=@p0::date;
            """, ct, now.UtcDateTime);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(true, await Ws.Scalar(owner, "select exists(select from ws_controls_exceptions635 where event_id=9900001)", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    private static IEnumerable<JsonObject> Nodes(JsonObject node)
    {
        yield return node;
        foreach (var child in node["Plans"]?.AsArray() ?? [])
            foreach (var nested in Nodes(child!.AsObject())) yield return nested;
    }

    private static Task AddExceptionsAsync(NpgsqlConnection db, DateTime now, CancellationToken ct) =>
        Ws.Exec(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select 9900000+n,@p0-n*interval '1 second',4688,domain_id,computer,method-'$channel',outcome,
                jsonb_build_object('NewProcessName',case when n=1 then 'late-wsmprovhost.exe' else 'hashed-winrshost.exe' end),
                case when n=2 then sha256('fixture'::bytea) end
            from event_cold_facts cross join generate_series(1,2) n where event_id=1002500;
            -- A newly admitted duplicate must not enter the exception list.
            insert into event_cold_facts select * from event_hot where event_id=400001;
            """, ct, now);

    // Reference scan with independent hot and cold limits per group.
    private static string LegacyEventSql()
    {
        static string EventQuery(string table, string kindsPredicate, bool cold, bool defender) => $$"""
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
              {{(cold ? "and (h.time_created_utc < @boundary or not exists (select 1 from event_hot hot where hot.event_id = h.event_id and hot.time_created_utc = h.time_created_utc and hot.time_created_utc >= @boundary))" : "and h.time_created_utc >= @boundary")}}
            order by h.time_created_utc desc, h.event_id desc
            {{(defender ? "" : "limit 500")}}
            """;

        string[] groups = [
            "4624,4625", "4688", "4634", "4778,4779", "5140,5145", "4776", "4660,4663,4670",
            "6416,6419,6420,6421,6422,6424", "6423", "4826", "5038", "4020,4021", "31017",
            "5001,5007,5010,5012", "4732", "7045"
        ];
        var queries = groups.SelectMany(group =>
        {
            string predicate = $"h.event_kind in ({group})";
            bool defender = group.StartsWith("5001", StringComparison.Ordinal);
            if (defender)
                predicate += """
                     and s.defender_allowed
                     and h.method->>'$channel' = 'Microsoft-Windows-Windows Defender/Operational'
                     and h.method->>'$provider' = 'Microsoft-Windows-Windows Defender'
                     and (h.event_kind != 5007 or (
                         lower(trim(reverse(split_part(reverse(split_part(h.fields->>'NewValue', '=', 1)), '\', 1)))) like 'disable%'
                         and coalesce(substring(h.fields->>'NewValue' from '=(.*)$'), '') !~* '^\s*[+-]?(0x0+|0+(\.0*)?|\.0+)\s*$'))
                    """;
            return new[] { EventQuery("event_hot", predicate, false, defender), EventQuery("event_cold_facts", predicate, true, defender) };
        });

        return $$"""
            with scopes as materialized (
                select * from jsonb_to_recordset(@scopes::jsonb)
                    as s(station_id text, domain_id bigint, server_id text, source_id text, defender_allowed boolean)
            ), combined as (
                ({{string.Join(") union all (", queries)}})
            )
            select to_jsonb(c)::text from combined c
            order by c.time_created_utc desc, c.event_id desc
            """;
    }

    private static async Task SeedStationAsync(NpgsqlConnection db, long domain, long server, DateTime now, CancellationToken ct)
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
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,machine_role,status,rights_probe)
            values(gen_random_uuid(),gen_random_uuid(),repeat('b',64),'unbound.example.test','workstation','active',
                   '{"windows_product_type":"WinNT"}');
            insert into workstation_software_entries566(server_id,domain_id,source_id,scope,entry_id,entry)
            select @p4,@p5,@p1,'machine',n::text,jsonb_build_object('name',case when n=1 then 'Ollama' else 'App '||n end)
            from generate_series(1,242) n;
            insert into workstation_software_scopes566(server_id,domain_id,source_id,scope,status,attempted_at)
            select @p4,@p5,@p1,'user:S-1-5-21-100000001-200000002-300000003-'||n,'complete',@p3
            from generate_series(1001,1003) n;
            select create_event_storage_partitions(@p3::date-14,@p3::date+4);
            """, ct, Guid.Parse(Agent), Guid.Parse(Source), policy, now, server, domain);
    }

    private async Task SeedAsync(NpgsqlConnection db, long domain, long server, DateTime now, bool full, CancellationToken ct)
    {
        await SeedStationAsync(db, domain, server, now, ct);

        // Keep exactly the daily horizon of the stand and two monthly leaves.
        var start = now.Date.AddDays(-14);
        var end = now.Date.AddDays(4);
        var firstMonth = new DateTime(start.Year, start.Month, 1, 0, 0, 0, DateTimeKind.Utc);
        if (firstMonth.Month == end.Month) firstMonth = firstMonth.AddMonths(-1);
        await Ws.Exec(db, """
            select create_event_storage_partitions(@p0::date,@p0::date);
            """, ct, firstMonth);
        await Ws.Exec(db, $$"""
            do $$
            declare leaf record;
            begin
                for leaf in select inhrelid::regclass as child from pg_inherits
                    where (inhparent='event_hot'::regclass and right(inhrelid::regclass::text,8)
                        not between '{{start:yyyyMMdd}}' and '{{end:yyyyMMdd}}')
                    or (inhparent in ('event_cold_facts'::regclass,'event_cold_daily'::regclass)
                        and right(inhrelid::regclass::text,6) not between '{{firstMonth:yyyyMM}}' and '{{end:yyyyMM}}')
                loop execute format('drop table %s',leaf.child); end loop;
            end $$;
            """, ct);
        int[] counts = [26476,166716,167069,210584,316157,190256,84986,291204];
        for (int day = 7; day >= 0; day--)
        {
            var date = now.Date.AddDays(-day);
            if (full) output.WriteLine($"Loading {date:yyyy-MM-dd}: {counts[7 - day]} launches");
            var from = day == 7 ? now.AddDays(-7) : date;
            var to = day == 0 ? now : date.AddDays(1);
            var lower = date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var upper = date.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string table = "event_hot_d" + date.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            await using var cmd = Ws.Command(db, $$"""
                select create_event_storage_partitions(@p0::date,@p0::date);
                drop table {{table}};
                create table {{table}} (like event_hot including defaults including constraints);
                insert into {{table}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
                select @p1*1000000+k.offset_id+n, @p6::timestamptz + (n-0.5)*(@p7::timestamptz-@p6::timestamptz)/k.total,
                    k.kind, @p2, 'ws.example.test',
                    jsonb_build_object('$server_id',@p3,'$channel',case when kind=7045 then 'System' else 'Security' end,
                        '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@p4)),
                    '{}', case when kind=4688 then jsonb_build_object('NewProcessName',
                        case when n%29=0 then 'C:\Windows\System32\wsmprovhost.exe' else 'C:\Tools\app.exe' end,
                        'ProcessSignatureStatus','signed') else '{"LogonType":"10"}'::jsonb end, null
                from (values (4688,@p5,0),(4624,3336+(@p1=0)::int,400000),
                             (4625,51+(@p1<3)::int,410000),(7045,6+(@p1<4)::int,420000),
                             (6416,10,430000),(4698,2+(@p1<6)::int,440000)) k(kind,total,offset_id)
                cross join lateral generate_series(1,k.total) n;
                insert into {{table}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
                select @p1*1000000+450000+n, @p6::timestamptz + n*interval '1 second',
                    case when n=1 and @p1%2=0 then 5010 else 5007 end, @p2, 'ws.example.test',
                    jsonb_build_object('$server_id',@p3,'$channel','Microsoft-Windows-Windows Defender/Operational',
                        '$provider','Microsoft-Windows-Windows Defender',
                        '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@p4)),
                    '{}', jsonb_build_object('NewValue',case when n=1 then 'HKLM\DisableRealtimeMonitoring = 0x1'
                        else 'HKLM\UX Configuration\ToastOrSsoTrigger = 0x1' end), sha256((@p1::text || '-' || n)::bytea)
                from generate_series(1,502) n;
                alter table {{table}} owner to adlog_storage_owner;
                alter table event_hot attach partition {{table}} for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
                select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256 from {{table}}
                where event_kind not in (4624,4625);
                analyze {{table}};
                """, date, day, domain, server, Source, full ? counts[7 - day] : 2500, from, to);
            cmd.CommandTimeout = 0;
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await Ws.Exec(db, "analyze event_hot; analyze event_cold_facts", ct);
    }
}

