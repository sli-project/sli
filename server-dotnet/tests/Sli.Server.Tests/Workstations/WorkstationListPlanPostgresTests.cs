using System.Diagnostics;
using System.Net;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting;
using Sli.Server.Reporting.V2;
using SemanticDatabase = Sli.Server.Semantic.SemanticDatabase;
using Sli.Server.Tests.Reporting;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationListPlanPostgresTests(ITestOutputHelper output)
{
    private sealed class Connections(Func<CancellationToken, ValueTask<NpgsqlConnection>> open, Guid ownerId,
        List<JsonNode> plans, ITestOutputHelper output) : IPostgresConnectionFactory
    {
        internal Connections(NpgsqlDataSource dataSource, Guid ownerId, List<JsonNode> plans, ITestOutputHelper output)
            : this(dataSource.OpenConnectionAsync, ownerId, plans, output) { }

        internal bool Measure { get; init; }
        internal int Pid { get; private set; }
        internal string? Exclusion { get; private set; }
        internal bool CapturePlans { get; set; } = true;

        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = await open(ct);
            try
            {
                Assert.Equal(ownerId, await Ws.Scalar(db, "select id from sli_p04_test_owner", ct));
                if (Measure)
                {
                    Assert.Equal("on", await Ws.Scalar(db, "show enable_partition_pruning", ct));
                    Pid = db.ProcessID;
                    Exclusion = (string?)await Ws.Scalar(db, "show constraint_exclusion", ct);
                }
                if (CapturePlans)
                {
                    db.Notice += (_, args) =>
                    {
                        var message = args.Notice.MessageText;
                        int start = message.IndexOf("plan:\n{", StringComparison.Ordinal);
                        if (start < 0) return;
                        var plan = JsonNode.Parse(message[(start + 6)..])!;
                        if (!IsReportPlan(plan)) return;
                        plans.Add(plan);
                        string kind = plan.Text("Query Text") is { } query && query.Contains("window_event", StringComparison.Ordinal)
                            ? "seek" : "read";
                        output.WriteLine($"{kind} {message[..start].TrimEnd()}, {Blocks(plan["Plan"]!)} blocks");
                    };
                    await Ws.Exec(db, """
                        load 'auto_explain';
                        set auto_explain.log_format='json';
                        set auto_explain.log_analyze=on;
                        set auto_explain.log_buffers=on;
                        set auto_explain.log_timing=off;
                        set auto_explain.log_level='notice';
                        set auto_explain.log_min_duration=0;
                        """, ct);
                }
                await Ws.Exec(db, "set role adlog_user", ct);
                return db;
            }
            catch { await db.DisposeAsync(); throw; }
        }
    }

    [Fact]
    public async Task Fleet_and_controls_on_fresh_and_reused_backends_with_retained_partitions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var to = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-2), TimeSpan.Zero);
        var from = to.AddDays(-7);
        JsonObject sample;
        await using (var seed = await fixture.Pg.OpenAsync(ct))
        {
            sample = await NativeWorkstationsReportFixture.SeedAsync(seed, ct, count: 53);
            await SeedHistory(seed, sample, from, ct);
            // Keep six launch days hot and the oldest day only in cold facts.
            await Ws.Exec(seed, """
                select create_event_storage_partitions((@p0-interval '9 days')::date,(@p0-interval '2 days')::date);
                do $$
                declare child regclass;
                begin
                    for child in select relid from pg_partition_tree('event_hot')
                        where isleaf and relid::text like 'event_hot_d%' order by relid::text offset 9
                    loop
                        execute format('alter table event_hot detach partition %s',child);
                    end loop;
                end $$;
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                    select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields from ws29_hot_6
                    where event_id=20060001;
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                    select 30000001,@p0-interval '1 day',event_kind,domain_id,computer,method,outcome,fields
                    from ws29_hot_0 where event_id=20000001;
                alter table event_hot detach partition ws29_hot_0;
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                    select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields from ws29_hot_0;
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                    select 30000002,@p0+interval '1 hour',4625,s.domain_id,s.fqdn,
                        jsonb_set(jsonb_set(h.method,'{$server_id}',to_jsonb(s.id)),
                            '{$origin,source_instance_id}',to_jsonb(a.host_id::text)),'{}','{"LogonType":"3"}'
                    from ws29_hot_0 h join servers s on s.hostname='WS-WORKSPACE-002.example.test'
                    join sli_agents a on a.registration_host_name=s.hostname where h.event_id=20000001;
                analyze event_cold_facts;
                insert into workstation_hardware_latest465(server_id,domain_id,source_id,observed_at,digest,inventory)
                    values(@p1,@p2,@p3,@p0,repeat('b',64),'{"computer":[{"id":"computer","model":"Fixture"}]}');
                insert into workstation_hardware_changes465(server_id,domain_id,source_id,observed_at,packet_id,ordinal,change)
                    values(@p1,@p2,@p3,@p0,gen_random_uuid(),0,
                        '{"section":"disk","component_id":"disk-1","component":"SSD","kind":"added","severity":"medium"}');
                insert into sli_plugin_workstations.station_inventory(station_id,ad_computer_id,domain_id,ad_snapshot_metadata)
                    values('ws:ad:701',701,@p2,'{"display_name":"Directory","dns_host_name":"directory.example.test"}');
                insert into domains(forest_id,fqdn) select forest_id,'other.example.test' from domains where id=@p2;
                insert into sli_plugin_workstations.station_inventory(station_id,ad_computer_id,domain_id,ad_snapshot_metadata)
                    select 'ws:ad:702',702,id,'{"display_name":"Outside","dns_host_name":"outside.other.example.test"}'
                    from domains where fqdn='other.example.test';
                """, ct, from, sample.Number("server_id"), sample.Number("domain_id"), NativeWorkstationsReportFixture.Source);
            Assert.Equal(60000L, await Ws.Scalar(seed, """
                select count(distinct event_id) from (
                    select event_id from event_hot union all select event_id from event_cold_facts
                ) launches where event_id between 20000001 and 20069999
                """, ct));
            Assert.Equal(15L, await Ws.Scalar(seed, "select count(*) from pg_partition_tree('event_hot') where isleaf", ct));
            await Ws.Exec(seed, "alter system set shared_preload_libraries='pg_stat_statements'", ct);
            await Ws.Exec(seed, "alter system set pg_stat_statements.track_planning=on", ct);
        }
        await fixture.Pg.RestartExistingAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Ws.Exec(owner, "create extension pg_stat_statements", ct);
        var ownerId = Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct));
        const string denied = "ws:ad:702";
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts(
            stationScope: $$"""{"kind":"domain","ids":[{{sample.Number("domain_id")}}]}"""));
        string query = "?period=custom&from=" + Uri.EscapeDataString(from.ToString("O"))
            + "&to=" + Uri.EscapeDataString(to.ToString("O")) + "&limit=50";
        var context = WorkstationWorkspaceTests.Context(query, facts.Value);
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Sli:Storage:HotRetentionDays"] = "14" }).Build();
        var pids = new HashSet<int>();
        JsonNode? expected = null, expectedControls = null, firstPage = null;
        foreach (bool controls in new[] { false, true })
        foreach (string mode in new[] { "warm", "partition", "off", "idle" })
        {
            string exclusion = mode == "off" ? "off" : "partition";
            // One physical slot per reader keeps the plan pair on one backend.
            // Only the idle case accelerates the pool's normal pruning cycle.
            var options = new NpgsqlConnectionStringBuilder(fixture.Pg.ConnectionString)
            {
                Pooling = true, MaxPoolSize = 1, Options = "-c constraint_exclusion=" + exclusion,
                ApplicationName = $"fleet-{ownerId:N}-{controls}-{mode}"
            };
            if (mode == "idle") options.ConnectionIdleLifetime = options.ConnectionPruningInterval = 1;
            var factory = new PostgresConnectionFactory(new ConfigurationBuilder().AddInMemoryCollection(
                new Dictionary<string, string?> { ["ConnectionStrings:Sli"] = options.ConnectionString }).Build());
            var connections = new Connections(token => new ValueTask<NpgsqlConnection>(factory.OpenAsync(token)), ownerId, [], output)
                { CapturePlans = false, Measure = true };
            var runner = new ReportRunner(new ReportDatabase(connections), settings);
            var database = new SemanticDatabase(connections);
            var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
            var reader = new WorkstationWorkspaceReader(connections, facts, journal, new ReportDefinitionRegistry());
            int pid = 0;
            if (mode is "warm" or "idle")
            {
                var watch = Stopwatch.StartNew();
                await JournalWarmupService.WarmFleetAsync(connections, to, journal.ShortRetentionBoundary, ct);
                pid = connections.Pid;
                Assert.True(pids.Add(pid));
                output.WriteLine($"Startup {watch.Elapsed.TotalMilliseconds:F1} ms");
                if (mode == "idle") await Task.Delay(TimeSpan.FromSeconds(3), ct);
            }
            foreach (string run in new[] { "fresh", "reuse" })
            {
                await Ws.Exec(owner, "select pg_stat_statements_reset()", ct);
                JsonObject result;
                if (controls)
                {
                    await using var db = await connections.OpenAsync(ct);
                    await using var tx = await db.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, ct);
                    await Ws.Exec(db, """
                        set transaction read only; set local statement_timeout='5000ms'; set local constraint_exclusion=off;
                        set local time zone 'UTC'; set local jit=off
                        """, ct);
                    Assert.Equal("off", await Ws.Scalar(db, "show constraint_exclusion", ct));
                    result = await WorkstationControlsReader.ReadAsync(db, tx, facts.Value, context.Access, null,
                        "7d", from, to, journal.ShortRetentionBoundary, to, ct);
                    await tx.CommitAsync(ct);
                }
                else result = await reader.QueryAsync(context, ct);
                Assert.Equal(exclusion, connections.Exclusion);
                if (pid == 0) Assert.True(pids.Add(pid = connections.Pid));
                Assert.Equal(pid, connections.Pid);
                output.WriteLine($"{(controls ? "controls" : "fleet")} {mode} {run} pid={pid}");
                await PrintStatements(owner, ct);
                Assert.DoesNotContain(denied, result.ToJsonString());
                if (controls)
                {
                    Assert.NotNull(result["posture_summary"]);
                    expectedControls ??= result;
                    Assert.True(JsonNode.DeepEquals(expectedControls, result));
                    continue;
                }
                Assert.True(result.Text("state") == "ok", result["coverage"]?.ToJsonString());
                var rows = result["items"]!.AsArray();
                Assert.Equal(50, rows.Count);
                Assert.Equal(1, rows[0]!["high_count"]!.GetValue<int>());
                Assert.Equal(0, rows[1]!["high_count"]!.GetValue<int>());
                Assert.All(rows.Skip(2), row => Assert.Null(row!["high_count"]));
                Assert.True(rows[0]!["hardware_changed"]!.GetValue<bool>());
                Assert.Equal(Ws.Time(sample.Text("group_last_seen_utc")), Ws.Time(rows[0].Text("last_logon_utc")));
                firstPage ??= rows;
                Assert.True(JsonNode.DeepEquals(firstPage, rows));
                if (run == "fresh") continue;
                var next = await reader.QueryAsync(WorkstationWorkspaceTests.Context(query + "&cursor="
                    + Uri.EscapeDataString(result.Text("next_cursor")!), facts.Value), ct);
                Assert.False(next["has_more"]!.GetValue<bool>());
                var all = new JsonArray(rows.Concat(next["items"]!.AsArray()).Select(r => r!.DeepClone()).ToArray());
                Assert.Equal(54, all.Count);
                Assert.Equal(54, all.Select(r => r.Text("station_id")).Distinct().Count());
                Assert.DoesNotContain(denied, all.ToJsonString());
                Assert.Equal("ws:ad:701", all[^1].Text("station_id"));
                Assert.Null(all[^1]!["high_count"]);
                expected ??= all;
                Assert.True(JsonNode.DeepEquals(expected, all));
            }
            if (!controls && mode == "partition")
            {
                // Cancel a blocked read in this fixture only. An explicit next request
                // must use a new transaction with the normal reader settings.
                await using (var blocker = await owner.BeginTransactionAsync(ct))
                {
                    await Ws.Exec(owner, "lock table sli_agents in access exclusive mode", ct);
                    var blocked = reader.QueryAsync(context, ct);
                    while (!blocked.IsCompleted)
                    {
                        if (await Ws.Scalar(owner, """
                            select pg_cancel_backend(pid) from pg_locks
                            where pid=@p0 and relation='sli_agents'::regclass and not granted
                            """, ct, pid) is true) break;
                        await Task.Delay(10, ct);
                    }
                    var cancelled = await blocked;
                    Assert.Equal("error", cancelled.Text("state"));
                    Assert.Equal("source_timeout", cancelled["coverage"].Text("reason"));
                    await blocker.RollbackAsync(ct);
                }
                Assert.True(JsonNode.DeepEquals(firstPage, (await reader.QueryAsync(context, ct))["items"]));

                var grant = JsonNode.Parse(facts.Value.ReportAssignments[1].GetRawText())!.AsObject();
                grant["scope_json"] = new JsonObject { ["kind"] = "channel", ["values"] = new JsonArray("System") };
                var restricted = new ReportFixture.FactsRepo(facts.Value with
                {
                    ReportAssignments = [facts.Value.ReportAssignments[0], System.Text.Json.JsonSerializer.SerializeToElement(grant)]
                });
                var limited = new WorkstationWorkspaceReader(connections, restricted, journal, new ReportDefinitionRegistry());
                var filtered = await limited.QueryAsync(WorkstationWorkspaceTests.Context(query, restricted.Value), ct);
                Assert.Equal("ok", filtered.Text("state"));
                Assert.All(filtered["items"]!.AsArray(), row => Assert.Null(row!["high_count"]));
            }
            await using var cleanup = await factory.OpenAsync(ct);
            NpgsqlConnection.ClearPool(cleanup);
        }
    }

    private async Task PrintStatements(NpgsqlConnection owner, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            select calls,total_plan_time,total_exec_time,case
                when query like '%ranked as materialized%' then 'ranked page'
                when query like '%workstation_row%' then 'bound candidates'
                when query like '%to_jsonb(ws_row)%' then 'unsigned programs'
                when query like '%kinds.high_ids%' then 'High observations and presence'
                else left(regexp_replace(query,'\s+',' ','g'),95) end
            from pg_stat_statements where userid='adlog_user'::regrole and toplevel and plans>0
            order by total_plan_time+total_exec_time desc
            """, owner);
        await using var rows = await cmd.ExecuteReaderAsync(ct);
        double planning = 0, execution = 0;
        Assert.True(rows.HasRows);
        while (await rows.ReadAsync(ct))
        {
            planning += rows.GetDouble(1);
            execution += rows.GetDouble(2);
            output.WriteLine($"{rows.GetInt64(0)}x plan={rows.GetDouble(1):F3} exec={rows.GetDouble(2):F3} {rows.GetString(3)}");
        }
        output.WriteLine($"Total plan={planning:F3} exec={execution:F3} ms");
    }


    [Fact]
    public async Task Fleet_count_reads_bounded_indexes_with_sixty_thousand_process_starts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        const int version = 492;
        var migrations = MigrationDirectory.Read();
        var migration = migrations.Single(item => item.Version == version);
        await fixture.StartAsync(ct, throughVersion: migrations.Last(item => item.Version < version).Version);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 2);
        var to = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-2), TimeSpan.Zero);
        var from = to.AddDays(-7);
        await SeedHistory(owner, sample, from, ct);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);

        var plans = new List<JsonNode>();
        // The server reuses connections. Keep the pool private to this fixture.
        await using var dataSource = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(fixture.Pg.ConnectionString)
            { Pooling = true, MaxPoolSize = 1 }.ConnectionString);
        var ownerId = Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct));
        var connections = new Connections(dataSource, ownerId, plans, output);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Sli:Storage:HotRetentionDays"] = "14" }).Build();
        var runner = new ReportRunner(new ReportDatabase(connections), settings);
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        async Task<JsonObject> Read(DateTimeOffset start, DateTimeOffset end)
        {
            var watch = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync("/api/v2/reports/workstations.overview/data?period=custom&from="
                + Uri.EscapeDataString(start.ToString("O")) + "&to=" + Uri.EscapeDataString(end.ToString("O")) + "&limit=50", ct);
            output.WriteLine($"Fleet request ({(end - start).TotalDays} days): {watch.Elapsed.TotalMilliseconds:F1} ms");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var result = await ReportFixture.Body(response);
            if (result.Text("state") == "error")
            {
                string log = await fixture.Pg.DiagnosticsAsync(ct);
                output.WriteLine(string.Join('\n', log.Split('\n').Where(line => line.Contains("ERROR:", StringComparison.Ordinal)).TakeLast(4)));
            }
            Assert.True(result.Text("state") == "ok", result.ToJsonString());
            return result;
        }
        var body = await Read(from, to);
        var rows = body["items"]!.AsArray();
        Assert.Equal(2, rows.Count);
        Assert.Equal(1, rows[0]!["high_count"]!.GetValue<int>());
        Assert.Null(rows[1]!["high_count"]);

        Assert.NotEmpty(plans);
        var nodes = plans.SelectMany(plan => Nodes(plan["Plan"]!)).ToArray();
        long buffers = plans.Sum(plan => Blocks(plan["Plan"]!));
        foreach (var plan in plans)
        {
            var root = plan["Plan"]!;
            output.WriteLine($"{root.Text("Node Type")}, buffers={Blocks(root)}");
            foreach (var node in Nodes(root).Where(node => Examined(node) > 0 && (node.Text("Relation Name") == "sli_agent_audit"
                || node.Text("Relation Name")?.StartsWith("ws29_hot_", StringComparison.Ordinal) == true)))
                output.WriteLine($"  {node.Text("Node Type")} {node.Text("Relation Name")} {node.Text("Index Name")} rows={Examined(node)} buffers={Blocks(node)}");
        }
        Assert.True(buffers < 1500, $"Report read {buffers} buffer blocks.");
        Assert.Contains(nodes, node => node.Text("Relation Name")?.StartsWith("ws29_hot_", StringComparison.Ordinal) == true
            && node["Index Name"] is not null);
        Assert.Contains(nodes, node => node.Text("Relation Name") == "sli_agent_audit" && node["Index Name"] is not null);
        Assert.True(nodes.Where(node => node.Text("Relation Name")?.StartsWith("ws29_hot_", StringComparison.Ordinal) == true).Sum(Examined) < 1500);
        Assert.True(nodes.Where(node => node.Text("Relation Name") == "sli_agent_audit").Sum(Examined) < 100);

        connections.CapturePlans = false;
        var repeated = (await Read(from, to))["items"]!.AsArray();
        Assert.Equal(1, repeated[0]!["high_count"]!.GetValue<int>());
        var latest = (await Read(to.AddDays(-1), to))["items"]!.AsArray();
        Assert.Equal(1, latest[0]!["high_count"]!.GetValue<int>());
        var noCandidates = (await Read(from.AddDays(1), from.AddDays(2)))["items"]!.AsArray();
        Assert.Equal(0, noCandidates[0]!["high_count"]!.GetValue<int>());
        Assert.Null(noCandidates[1]!["high_count"]);
        var earliest = new DateTimeOffset(1, 1, 1, 0, 0, 1, TimeSpan.Zero);
        var noHistory = (await Read(earliest, earliest.AddHours(1)))["items"]!.AsArray();
        Assert.All(noHistory, row => Assert.Null(row!["high_count"]));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(60000L, await Ws.Scalar(owner, "select count(*) from event_hot where time_created_utc>=@p0 and time_created_utc<@p1", ct, from, to));
    }

    [Fact]
    public async Task Fleet_first_launch_seeks_program_buckets_on_busy_daily_partitions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 1);
        var to = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-2), TimeSpan.Zero);
        var from = to.AddDays(-7);
        var method = new JsonObject
        {
            ["$origin"] = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = sample.Text("source_instance_id") },
            ["$server_id"] = sample.Number("server_id"), ["$channel"] = "Security",
            ["$provider"] = "Microsoft-Windows-Security-Auditing"
        };
        for (int day = 0; day < 7; day++)
        {
            string partition = $"ws11_hot_{day}";
            var start = from.AddDays(day);
            string lower = FormattableString.Invariant($"{start:yyyy-MM-dd} 00:00:00+00");
            string upper = FormattableString.Invariant($"{start.AddDays(1):yyyy-MM-dd} 00:00:00+00");
            int count = day is 2 or 4 or 6 ? 100_000 : 500;
            // Other bindings make the station predicates look selective when the planner
            // estimates them independently, even though this station dominates the busy days.
            int backgroundCount = count == 100_000 ? 2_000 : 0;
            await Ws.Exec(owner, $$"""
                create table {{partition}} (like event_hot including defaults including constraints);
                insert into {{partition}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select 32000000+@p0*200000+n,@p1+n*interval '0.8 seconds',4688,@p2,@p3,
                    case when n<=@p5 then @p4 else jsonb_set(jsonb_set(@p4,'{$origin,source_instance_id}',
                        to_jsonb('fixture-background-'||n)),'{$server_id}',to_jsonb(1000000+n)) end,'{}',
                    jsonb_build_object('NewProcessName','C:\Program Files\Example\ordinary-'||(n%12)||'\ordinary.exe',
                        'ProcessSignatureStatus','signed')
                from generate_series(1,@p5+@p6) n;
                insert into {{partition}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select id,@p1+age,4688,@p2,@p3,@p4,'{}',
                    jsonb_build_object('NewProcessName',path,'ProcessSignatureStatus',signature)
                from (values
                    (0,1,interval '1 minute','D:\Temp\old.exe','signed'),
                    (6,2,interval '10 minutes','D:\Temp\new.exe','signed'),
                    (6,3,interval '11 minutes','D:\Temp\new.exe','unsigned'),
                    (6,4,interval '23 hours','D:\Temp\new.exe','unsigned'),
                    (6,5,interval '23 hours','D:\Temp\old.exe','unsigned')
                ) launch(day,id,age,path,signature) where day=@p0;
                alter table {{partition}} owner to adlog_storage_owner;
                alter table event_hot attach partition {{partition}} for values from ('{{lower}}') to ('{{upper}}');
                analyze {{partition}};
                """, ct, day, start, sample.Number("domain_id"), sample.Text("host_name"), method, count, backgroundCount);
        }

        var plans = new List<JsonNode>();
        await using var dataSource = NpgsqlDataSource.Create(fixture.Pg.ConnectionString);
        var ownerId = Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct));
        var connections = new Connections(dataSource, ownerId, plans, output);
        await using var db = await connections.OpenAsync(ct);
        string query = "?period=custom&from=" + Uri.EscapeDataString(from.ToString("O"))
            + "&to=" + Uri.EscapeDataString(to.ToString("O"));
        var activity = await WorkstationActivityReader.ReadPageAsync(db, WorkstationWorkspaceTests.Context(query), [sample], from, ct, highOnly: true);
        var station = activity[sample.Text("station_id")!];
        var finding = Assert.Single(station.Notable);
        Assert.Equal(("writable_program", "high", @"D:\Temp\new.exe", to.AddDays(-1).AddMinutes(11), to.AddHours(-1), 2L),
            (finding.Fact, finding.Severity, finding.Object, finding.First, finding.Last, finding.Count));
        Assert.Equal("low", station.Importance(2, null));
        Assert.Equal("high", station.Importance(3, null));
        Assert.Equal("high", station.Importance(4, null));
        Assert.Null(station.Importance(5, null));

        var fleet = Assert.Single(plans.Select(plan => plan["Plan"]!),
            root => Nodes(root).Any(node => node.Text("Subplan Name") == "CTE programs"));
        var first = Assert.Single(Nodes(fleet), node => node.Text("Subplan Name") == "CTE programs");
        output.WriteLine($"FleetSource shared hit={fleet.Number("Shared Hit Blocks")}, shared read={fleet.Number("Shared Read Blocks")}; "
            + $"first launch shared hit={first.Number("Shared Hit Blocks")}, shared read={first.Number("Shared Read Blocks")}");
        var scans = Nodes(first).Where(IsVolumeScan).ToArray();
        foreach (var node in scans)
            output.WriteLine($"  {node.Text("Relation Name")} {node.Text("Index Name")}, filtered={node["Rows Removed by Filter"] ?? JsonValue.Create(0)}, "
                + $"shared hit={node.Number("Shared Hit Blocks")}, shared read={node.Number("Shared Read Blocks")}");
        var launches = Assert.Single(Nodes(fleet), node => node.Text("Subplan Name") == "CTE launches");
        var periodScans = Nodes(launches).Where(node => IsVolumeScan(node) && node.Number("Actual Loops") > 0).ToArray();
        foreach (var node in periodScans)
            output.WriteLine($"  Period {node.Text("Relation Name")} {node.Text("Index Name")}, filtered={node["Rows Removed by Filter"] ?? JsonValue.Create(0)}");
        for (int day = 0; day < 7; day++)
            Assert.Contains(scans, node => node.Text("Relation Name") == $"ws11_hot_{day}");
        Assert.All(scans, AssertBucketSeek);
        Assert.NotEmpty(periodScans);
        Assert.All(periodScans, AssertBucketSeek);
        Assert.True(Blocks(first) < 500, $"First-launch lookup used {Blocks(first)} shared blocks.");
        Assert.True(Blocks(fleet) < 1000, $"FleetSource used {Blocks(fleet)} shared blocks.");

        static bool IsVolumeScan(JsonNode node) => node.Text("Relation Name")?.StartsWith("ws11_hot_", StringComparison.Ordinal) == true;
    }

    [Fact]
    public async Task Fleet_ranks_shared_buckets_and_bounds_two_hundred_thousand_copied_launches()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 2);
        var to = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-2), TimeSpan.Zero);
        var reportTo = to.AddHours(1);
        var from = to.AddDays(-7);
        var historyStart = to.AddDays(-10);
        var boundary = to.AddDays(-2);
        var method = new JsonObject
        {
            ["$origin"] = new JsonObject
            {
                ["plugin_id"] = "sli.workstations",
                ["source_instance_id"] = sample.Text("source_instance_id")
            },
            ["$server_id"] = sample.Number("server_id"),
            ["$channel"] = "Security",
            ["$provider"] = "Microsoft-Windows-Security-Auditing"
        };
        string lower = historyStart.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        string upper = to.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        await Ws.Exec(owner, $$"""
            select create_event_storage_partitions((@p0-interval '1 day')::date,(@p0-interval '1 day')::date);
            select create_event_storage_partitions(@p1::date,@p1::date);
            create table ws_fleet_history_hot (like event_hot including defaults including constraints);
            insert into ws_fleet_history_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select id,@p1+age,4688,@p2,@p3,@p4,'{}',
                jsonb_build_object('NewProcessName',path,'ProcessSignatureStatus',signature)
            from (values
                (1,interval '-2 hours','D:\Temp\v1.1\example.exe','signed'),
                (2,interval '-110 minutes','D:\Temp\v1.2\example.exe','unsigned'),
                (3,interval '-100 minutes','D:\Temp\v1.3\example.exe','unsigned'),
                (4,interval '-90 minutes','D:\Temp\v1.2\example.exe','unsigned'),
                (5,interval '-80 minutes','D:\Temp\v1.3\example.exe',null),
                (6,interval '-3 days','D:\Temp\old\example.exe','signed'),
                (7,interval '-10 minutes','D:\Temp\old\example.exe','unsigned'),
                (8,interval '15 minutes','D:\Temp\other\example.exe','unsigned'),
                (9,interval '-23 hours','D:\Temp\edge.exe','unsigned'),
                (10,interval '-15 minutes','D:\Temp\edge.exe','unsigned'),
                (11,interval '-1 hour','D:\Temp\signed\example.exe','signed')
            ) launch(id,age,path,signature);
            insert into ws_fleet_history_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 30000000+n,@p0+n*interval '4.32 seconds',4688,@p2,@p3,@p4,'{}',
                '{"NewProcessName":"D:\\Temp\\volume.exe","ProcessSignatureStatus":"unsigned"}'
            from generate_series(0,199999) n;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields
                from ws_fleet_history_hot where event_id not in (1,4);
            delete from ws_fleet_history_hot where event_id=8;
            alter table ws_fleet_history_hot owner to adlog_storage_owner;
            alter table event_hot attach partition ws_fleet_history_hot for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
            analyze ws_fleet_history_hot (time_created_utc,domain_id,event_kind,method);
            analyze event_cold_facts (time_created_utc,domain_id,event_kind,method);
            """, ct, historyStart, to, sample.Number("domain_id"), sample.Text("host_name"), method);

        string query = "?period=custom&from=" + Uri.EscapeDataString(from.ToString("O"))
            + "&to=" + Uri.EscapeDataString(reportTo.ToString("O")) + "&limit=50";
        var context = WorkstationWorkspaceTests.Context(query);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        {
            await Ws.Exec(db, "set role adlog_user", ct);
            var results = await WorkstationActivityReader.ReadPageAsync(db, context, [sample], boundary, ct, highOnly: true);
            var high = results[sample.Text("station_id")!].Notable.Where(fact => fact.Severity == "high")
                .OrderBy(fact => fact.First).ToArray();
            Assert.Collection(high, fact =>
            {
                Assert.Equal("writable_program", fact.Fact);
                Assert.Equal(@"D:\Temp\v1.2\example.exe", fact.Object);
                Assert.Equal(to.AddMinutes(-110), fact.First);
                Assert.Equal(to.AddMinutes(-80), fact.Last);
                Assert.Equal(4L, fact.Count);
                Assert.Equal([@"D:\Temp\v1.2\example.exe", @"D:\Temp\v1.3\example.exe"], Assert.IsType<string[]>(fact.Programs));
            }, fact =>
            {
                Assert.Equal("writable_program", fact.Fact);
                Assert.Equal(@"D:\Temp\other\example.exe", fact.Object);
                Assert.Equal(to.AddMinutes(15), fact.First);
                Assert.Equal(to.AddMinutes(15), fact.Last);
                Assert.Equal(1L, fact.Count);
            });
        }

        var plans = new List<JsonNode>();
        await using var dataSource = NpgsqlDataSource.Create(fixture.Pg.ConnectionString);
        var ownerId = Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct));
        var connections = new Connections(dataSource, ownerId, plans, output);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Sli:Storage:HotRetentionDays"] = "4" }).Build();
        var runner = new ReportRunner(new ReportDatabase(connections), settings);
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        var watch = Stopwatch.StartNew();
        using var response = await host.Client.GetAsync("/api/v2/reports/workstations.overview/data" + query, ct);
        output.WriteLine($"200,000-launch fleet request: {watch.Elapsed.TotalMilliseconds:F1} ms");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await ReportFixture.Body(response);
        Assert.True(result.Text("state") == "ok", result.ToJsonString());
        var rows = result["items"]!.AsArray();
        Assert.Equal(2, rows.Count);
        Assert.Equal(sample.Text("station_id"), rows[0].Text("station_id"));
        Assert.Equal(2L, rows[0].Number("high_count"));
        Assert.Null(rows[1]!["high_count"]);

        var fleet = Assert.Single(plans.Select(plan => plan["Plan"]!),
            root => Nodes(root).Any(node => node.Text("Subplan Name") == "CTE observations"));
        var observations = Assert.Single(Nodes(fleet), node => node.Text("Subplan Name") == "CTE observations");
        double sourceRows = observations["Actual Rows"]!.GetValue<double>();
        output.WriteLine($"Fleet EXPLAIN (ANALYZE, BUFFERS): returned={fleet["Actual Rows"]}, "
            + $"observations={sourceRows}, "
            + $"shared hit={fleet.Number("Shared Hit Blocks")}, shared read={fleet.Number("Shared Read Blocks")}");
        foreach (var node in Nodes(fleet).Where(node => node.Text("Index Name") is not null && Examined(node) > 0))
            output.WriteLine($"  {node.Text("Node Type")} {node.Text("Index Name")} rows={Examined(node)} buffers={Blocks(node)}");
        Assert.InRange(sourceRows, 1, 10);

        foreach (string subplan in new[] { "CTE programs", "CTE launches" })
        {
            var root = Assert.Single(Nodes(fleet), node => node.Text("Subplan Name") == subplan);
            var hot = Assert.Single(Nodes(root), node => node.Text("Relation Name") == "ws_fleet_history_hot");
            AssertBucketSeek(hot);
            Assert.True(Blocks(hot) < 1000, $"{subplan} used {Blocks(hot)} shared blocks in the hot partition.");
        }
    }

    [Fact]
    public async Task Fleet_ranking_keeps_the_cold_first_launch_with_fifty_five_thousand_copied_launches()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 2);
        // Span a month boundary with copied launches on both sides, so the cold
        // partition containing the first launch also has substantial history.
        var now = DateTimeOffset.UtcNow;
        var to = new DateTimeOffset(now.Year, now.Month, 4, 0, 0, 0, TimeSpan.Zero).AddMonths(-1);
        var from = to.AddDays(-7);
        var boundary = from.AddDays(-1);
        var method = new JsonObject
        {
            ["$origin"] = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = sample.Text("source_instance_id") },
            ["$server_id"] = sample.Number("server_id"), ["$channel"] = "Security",
            ["$provider"] = "Microsoft-Windows-Security-Auditing"
        };
        string lower = from.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        string upper = to.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        await Ws.Exec(owner, $$"""
            select create_event_storage_partitions((@p0-interval '4 days')::date,(@p0-interval '4 days')::date);
            select create_event_storage_partitions(@p1::date,@p1::date);
            create table ws_fleet_volume_hot (like event_hot including defaults including constraints);
            insert into ws_fleet_volume_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 31000000+n,case when n>=54997 then @p1-(55000-n)*interval '1 minute' else @p0+n*interval '10 seconds' end,
                4688,@p2,@p3,@p4,'{}',jsonb_build_object('NewProcessName',case when n>=54998 then 'D:\Temp\new.exe'
                    when n=54997 then 'D:\Temp\old.exe' else 'C:\Program Files\Example\volume.exe' end,'ProcessSignatureStatus','unsigned')
            from generate_series(0,54999) n;
            alter table ws_fleet_volume_hot owner to adlog_storage_owner;
            alter table event_hot attach partition ws_fleet_volume_hot for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields from ws_fleet_volume_hot;
            -- Keep the historical lookup selective even when its day lands in a separate cold month.
            -- A time-only scan on this station would walk these unrelated launches before finding old.exe.
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select 30000000+n,@p0-interval '4 days'+n*interval '1 second',4688,@p2,@p3,@p4,'{}',
                    jsonb_build_object('NewProcessName','C:\Program Files\Example\background.exe','ProcessSignatureStatus','signed')
                from generate_series(1,4096) n;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                values(1,@p0-interval '4 days'+interval '2 hours',4688,@p2,@p3,@p4,'{}',
                    jsonb_build_object('NewProcessName','D:\Temp\old.exe','ProcessSignatureStatus','signed'));
            select public.advance_hot_processing_retention548(@p0-interval '1 day');
            select * from public.expire_short_storage_partitions342(@p0-interval '1 day',
                @p0-interval '365 days',@p0-interval '365 days');
            analyze event_hot;
            analyze event_cold_facts;
            """, ct, from, to, sample.Number("domain_id"), sample.Text("host_name"), method);

        string query = "?period=custom&from=" + Uri.EscapeDataString(from.ToString("O"))
            + "&to=" + Uri.EscapeDataString(to.ToString("O")) + "&limit=50";
        var plans = new List<JsonNode>();
        await using var dataSource = NpgsqlDataSource.Create(fixture.Pg.ConnectionString);
        var ownerId = Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct));
        var connections = new Connections(dataSource, ownerId, plans, output);
        await using var db = await connections.OpenAsync(ct);
        foreach (var configuredBoundary in new[] { boundary, boundary.AddDays(-4) })
        {
            plans.Clear();
            // Extending retention can move the boundary before an already retired day.
            var result = await WorkstationActivityReader.ReadPageAsync(db, WorkstationWorkspaceTests.Context(query), [sample],
                configuredBoundary, ct, highOnly: true);
            var station = Assert.Single(result);
            Assert.Equal(sample.Text("station_id"), station.Key);
            var finding = Assert.Single(station.Value.Notable);
            Assert.Equal(("writable_program", "high", @"D:\Temp\new.exe", to.AddMinutes(-2), to.AddMinutes(-1), 2L),
                (finding.Fact, finding.Severity, finding.Object, finding.First, finding.Last, finding.Count));
            var coldFirstLookups = plans.SelectMany(plan => Nodes(plan["Plan"]!))
                .Where(node => node.Text("Subplan Name") == "CTE programs").SelectMany(Nodes)
                .Where(node => node.Text("Relation Name")?.StartsWith("event_cold_facts", StringComparison.Ordinal) == true
                    && (node["Actual Rows"]?.GetValue<double>() ?? 0) > 0).ToArray();
            Assert.NotEmpty(coldFirstLookups);
            Assert.All(coldFirstLookups, node =>
            {
                output.WriteLine($"First launch at boundary {configuredBoundary:O}: {node.Text("Node Type")} "
                    + $"{node.Text("Relation Name")} rows={Examined(node)} blocks={Blocks(node)} condition={node.Text("Index Cond")}");
                AssertBucketSeek(node);
            });
        }

        // Explain the production candidate SQL with the full seven-day fixture window.
        var scopes = new JsonArray(new JsonObject
        {
            ["station_key"] = sample.Text("station_id"), ["domain_id"] = sample.Number("domain_id"),
            ["server_id"] = sample.Number("server_id").ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["source_id"] = sample.Text("source_instance_id"), ["channel"] = "Security", ["identities"] = false
        });
        var explain = Assert.IsType<string>(await Ws.Scalar(db, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + WorkstationActivityReader.FleetCandidates,
            ct, scopes, from, to, boundary));
        var execution = JsonNode.Parse(explain)![0]!;
        var plan = execution["Plan"]!;
        var coldScans = Nodes(plan).Where(node => node.Text("Relation Name")?.StartsWith("event_cold_facts", StringComparison.Ordinal) == true).ToArray();
        output.WriteLine($"FleetCandidates EXPLAIN (ANALYZE, BUFFERS): {execution["Execution Time"]} ms, rows={plan["Actual Rows"]}, "
            + $"shared hit={plan.Number("Shared Hit Blocks")}, shared read={plan.Number("Shared Read Blocks")}, cold rows={coldScans.Sum(Examined)}");
        foreach (var node in coldScans)
            output.WriteLine($"{node.Text("Node Type")} {node.Text("Relation Name")} rows={Examined(node)} loops={node["Actual Loops"]} blocks={Blocks(node)}");
        Assert.Equal(3d, plan["Actual Rows"]!.GetValue<double>());
        Assert.Equal(0d, coldScans.Sum(Examined));
        Assert.Equal(0L, coldScans.Sum(Blocks));

        // Retire a day, then widen the configured hot retention over that day.
        var retiredLaunch = to.AddMinutes(15);
        string retiredPartition = "event_hot_d" + to.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
        string retiredEnd = to.AddDays(1).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        await Ws.Exec(owner, $$"""
            drop table {{retiredPartition}};
            create table {{retiredPartition}} (like event_hot including defaults including constraints);
            insert into {{retiredPartition}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                values(32000000,@p0,4688,@p1,@p2,@p3,'{}',
                    jsonb_build_object('NewProcessName','D:\Temp\retired.exe','ProcessSignatureStatus','unsigned'));
            alter table {{retiredPartition}} owner to adlog_storage_owner;
            alter table event_hot attach partition {{retiredPartition}} for values from ('{{upper}} 00:00:00+00') to ('{{retiredEnd}} 00:00:00+00');
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields from {{retiredPartition}};
            drop table {{retiredPartition}};
            """, ct, retiredLaunch, sample.Number("domain_id"), sample.Text("host_name"), method);
        Assert.Equal(false, await Ws.Scalar(owner, "select exists (select 1 from event_hot where time_created_utc>=@p0 and time_created_utc<@p1)", ct, to, to.AddDays(1)));

        string mixedQuery = query.Replace(Uri.EscapeDataString(to.ToString("O")), Uri.EscapeDataString(to.AddHours(1).ToString("O")), StringComparison.Ordinal);
        var mixed = await WorkstationActivityReader.ReadPageAsync(db, WorkstationWorkspaceTests.Context(mixedQuery), [sample],
            boundary.AddDays(-4), ct, highOnly: true);
        Assert.Equal(new (string Fact, string Severity, string? Object, DateTimeOffset First, DateTimeOffset Last, long Count)[]
        {
            ("writable_program", "high", @"D:\Temp\retired.exe", retiredLaunch, retiredLaunch, 1L),
            ("writable_program", "high", @"D:\Temp\new.exe", to.AddMinutes(-2), to.AddMinutes(-1), 2L)
        }, Assert.Single(mixed).Value.Notable.Select(finding =>
            (finding.Fact, finding.Severity, finding.Object, finding.First, finding.Last, finding.Count)));
    }

    [Fact]
    public async Task Station_event_pages_bound_reads_for_thirty_days_of_process_starts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 2);
        var to = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-25), TimeSpan.Zero);
        var from = to.AddDays(-30);
        await SeedHistory(owner, sample, from, ct, days: 30);

        var plans = new List<JsonNode>();
        await using var dataSource = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(fixture.Pg.ConnectionString)
            { Pooling = true, MaxPoolSize = 1 }.ConnectionString);
        var ownerId = Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct));
        var connections = new Connections(dataSource, ownerId, plans, output);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Sli:Storage:HotRetentionDays"] = "60" }).Build();
        var runner = new ReportRunner(new ReportDatabase(connections), settings);
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        string detail = $"/api/v2/reports/workstations.overview/rows/{sample.Text("station_id")}/detail?period=custom";

        async Task<JsonNode> Read(string label, string query, long bufferBudget, double rowBudget, DateTimeOffset? start = null)
        {
            plans.Clear();
            var watch = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync(detail + "&from=" + Uri.EscapeDataString((start ?? from).ToString("O"))
                + "&to=" + Uri.EscapeDataString(to.ToString("O")) + query, ct);
            var result = await ReportFixture.Body(response);
            Assert.True(response.StatusCode == HttpStatusCode.OK && result.Text("state") == "ok", result.ToJsonString());
            var detailResult = result["detail"]!;
            Assert.True(detailResult["events"].Text("state") is "ok" or "empty",
                $"Station request took {watch.Elapsed.TotalMilliseconds:F0} ms. {detailResult["events"]!.ToJsonString()}");
            var relevant = plans.Where(plan => Nodes(plan["Plan"]!).Any(node =>
                node.Text("Relation Name")?.StartsWith("ws29_hot_", StringComparison.Ordinal) == true)).ToArray();
            Assert.NotEmpty(relevant);
            long blocks = relevant.Sum(plan => Blocks(plan["Plan"]!));
            double rows = relevant.SelectMany(plan => Nodes(plan["Plan"]!))
                .Where(node => node.Text("Relation Name")?.StartsWith("ws29_hot_", StringComparison.Ordinal) == true).Sum(Examined);
            output.WriteLine($"{label}: {watch.Elapsed.TotalMilliseconds:F0} ms, {blocks} blocks, {rows:F0} rows");
            Assert.True(blocks < bufferBudget && rows < rowBudget, $"Workstation event request used {blocks} blocks and read {rows:F0} rows.");
            return detailResult;
        }

        var grouped = (await Read("Grouped program events", "&detail_part=events&event_limit=25&program=repeat.exe", 2500, 600))["events"]!;
        var paths = grouped["items"]!.AsArray().Select(row => row!["workstation_event"].Text("image_path")).ToArray();
        Assert.Equal(3, paths.Length);
        Assert.Contains(@"D:\Tools\repeat.exe", paths);
        Assert.Contains(@"D:\Temp\repeat.exe", paths);

        var activity = await Read("Station activity", "&detail_part=activity", 65000, 300000);
        Assert.Equal(270000L, activity["activity"]!["programs"]!.AsArray().Sum(row => row!.Number("count")));
        Assert.Equal(1, activity["station"]!.Number("high_count"));

        // The oldest launch is outside the seven-day request's raw fallback.
        // Project the retained day so that its first launch is still visible.
        var oldestDay = DateOnly.FromDateTime(from.UtcDateTime);
        await Ws.Exec(owner, "select public.register_short_event_partition524(@p0,'public.ws29_hot_0'::regclass)", ct, oldestDay);
        bool completed = false;
        for (int slice = 0; slice < 10 && !completed; slice++)
        {
            Assert.Equal(true, await Ws.Scalar(owner, "select public.backfill_workstation_program_day562(60)=@p0", ct, oldestDay));
            completed = await Ws.Scalar(owner,
                "select exists(select 1 from public.workstation_program_coverage562 where day=@p0)", ct, oldestDay) is true;
        }
        Assert.True(completed, "The oldest fixture day was not projected.");

        var recent = await Read("Seven days of activity with 23 prior days", "&detail_part=activity", 22000, 75000, to.AddDays(-7));
        var repeat = Assert.Single(recent["activity"]!["programs"]!.AsArray(), row => row.Text("name") == "repeat.exe")!;
        Assert.Equal(2, repeat["paths"]!.AsArray().Count);
        Assert.Equal(2, repeat.Number("count"));
        Assert.Equal(from.AddSeconds(8), Ws.Time(repeat.Text("first")));

        string byProgram = "&detail_part=events&event_limit=1&program=" + Uri.EscapeDataString(@"D:\Temp\repeat.exe");
        var filtered = (await Read("First program event page", byProgram, 2500, 600))["events"]!;
        Assert.Equal(@"D:\Temp\repeat.exe", Assert.Single(filtered["items"]!.AsArray())!["workstation_event"].Text("image_path"));
        Assert.True(filtered["has_more"]!.GetValue<bool>());
        var last = (await Read("Next program event page", byProgram + "&event_cursor=" + Uri.EscapeDataString(filtered.Text("next_cursor")!), 2500, 600))["events"]!;
        Assert.Single(last["items"]!.AsArray());
        Assert.False(last["has_more"]!.GetValue<bool>());

        // The initial seek may scan one daily partition. A cursor near a
        // date boundary may touch two while retaining the same buffer budget.
        var first = (await Read("First event page", "&detail_part=events&event_limit=25", 2500, 10000))["events"]!;
        Assert.Equal(25, first["items"]!.AsArray().Count);
        Assert.Null(first["filtered_count"]);
        Assert.True(first["has_more"]!.GetValue<bool>());
        string cursor = Uri.EscapeDataString(first.Text("next_cursor")!);
        var second = (await Read("Next event page", "&detail_part=events&event_limit=25&event_cursor=" + cursor, 2500, 19000))["events"]!;
        Assert.Equal(25, second["items"]!.AsArray().Count);
        var firstIds = first["items"]!.AsArray().Select(row => row.Number("id")).ToArray();
        var secondIds = second["items"]!.AsArray().Select(row => row.Number("id")).ToArray();
        Assert.All(firstIds.Concat(secondIds), id => Assert.True(id > 0));
        Assert.Empty(firstIds.Intersect(secondIds));
    }

    private static async Task SeedHistory(NpgsqlConnection db, JsonObject sample, DateTimeOffset from, CancellationToken ct, int days = 7)
    {
        var origin = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = sample.Text("source_instance_id") };
        var method = new JsonObject { ["$origin"] = origin, ["$server_id"] = sample.Number("server_id"),
            ["$channel"] = "Security", ["$provider"] = "Microsoft-Windows-Security-Auditing" };
        for (int day = 0; day < days; day++)
        {
            string table = "ws29_hot_" + day;
            var start = from.AddDays(day);
            string lower = start.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            string upper = start.AddDays(1).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            // Seed already-stored events before attaching the fixture partition.
            await Ws.Exec(db, $$"""
                create table {{table}} (like event_hot including defaults including constraints);
                insert into {{table}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select 20000000+@p0*10000+n,@p1+n*interval '8 seconds',4688,@p2,@p3,@p4,'{}',
                    jsonb_build_object('NewProcessName',case when @p0=@p5 and n=1 then 'D:\Temp\new.exe'
                        when @p0=0 and n=1 or @p0=@p5 and n=2 then 'D:\Temp\repeat.exe'
                        when @p5=29 and @p0=@p5 and n=3 then 'D:\Tools\repeat.exe'
                        else 'C:\Program Files\Example\ordinary.exe' end,
                        'ProcessSignatureStatus',case when @p0=@p5 and n in (1,2) or n%10=0 then 'unsigned' else 'signed' end,
                        'TargetUserName',case when @p5=29 then 'example-'||(n%40) end)
                from generate_series(1,case when @p0=6 and @p5=6 then 6000 else 9000 end) n;
                alter table {{table}} owner to adlog_storage_owner;
                alter table event_hot attach partition {{table}} for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
                analyze {{table}};
                """, ct, day, start, sample.Number("domain_id"), sample.Text("host_name"), method, days - 1);
        }
        await Ws.Exec(db, """
            insert into sli_agent_audit(action,actor,target)
                select 'agent_list','fixture','fixture-'||n from generate_series(1,60000) n;
            insert into sli_agent_audit(action,actor,target,details)
                select 'issue','enrollment:'||id::text,id::text,'{"agent_version":"1.0"}' from sli_agents;
            analyze sli_agent_audit;
            """, ct);
    }

    private static IEnumerable<JsonNode> Nodes(JsonNode root)
    {
        yield return root;
        foreach (var child in root["Plans"]?.AsArray() ?? [])
            foreach (var node in Nodes(child!)) yield return node;
    }

    private static bool IsReportPlan(JsonNode plan) => plan.Text("Query Text") is { } query
        && (query.Contains("workstation_row", StringComparison.Ordinal) || query.Contains("station_key", StringComparison.Ordinal)
            || query.Contains("window_event", StringComparison.Ordinal) || query.Contains("with short_events", StringComparison.Ordinal));

    private static long Blocks(JsonNode node) => node.Number("Shared Hit Blocks") + node.Number("Shared Read Blocks");
    private static void AssertBucketSeek(JsonNode node)
    {
        // EXPLAIN must put the bucket and time together in the index bounds.
        Assert.Matches(@"ROW\((?:public\.)?workstation_program_bucket492\(.*\), (?:\w+\.)?time_created_utc\)",
            node.Text("Index Cond") ?? "");
        Assert.True((node["Rows Removed by Filter"]?.GetValue<double>() ?? 0) < 100, node.ToJsonString());
    }

    private static double Examined(JsonNode node)
    {
        double Read(string key) => node[key]?.GetValue<double>() ?? 0;
        return (Read("Actual Rows") + Read("Rows Removed by Filter")) * Read("Actual Loops");
    }
}
