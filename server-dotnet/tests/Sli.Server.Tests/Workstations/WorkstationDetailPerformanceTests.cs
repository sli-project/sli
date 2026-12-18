using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Infrastructure;
using CoreJobs = global::Sli.Server.Jobs;
using Sli.Server.Reporting;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Reporting;
using Sli.Server.Workstations;
using Xunit;
using SemanticDatabase = Sli.Server.Semantic.SemanticDatabase;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationDetailPerformanceTests(ITestOutputHelper output)
{
    private const string Route = "/api/v2/reports/workstations.overview";
    private sealed class Connections(SqlPostgresFixture fixture, ITestOutputHelper output, bool captureBindings = false,
        NpgsqlDataSource? pool = null, Guid? ownerId = null) : IPostgresConnectionFactory
    {
        internal bool CapturePlans { get; set; } = true;
        internal List<JsonNode> Plans { get; } = [];
        internal List<(string Tab, double Bind, string Sql, string Parameters)> Planning { get; } = [];
        internal int Statements { get; private set; }

        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = pool is null ? await fixture.Pg.OpenAsync(ct, includeErrorDetail: captureBindings)
                : await pool.OpenConnectionAsync(ct);
            try
            {
                if (pool is not null)
                {
                    Assert.Equal(ownerId, Assert.IsType<Guid>(await Ws.Scalar(db, "select id from sli_p04_test_owner", ct)));
                    await Ws.Exec(db, "set work_mem='8MB'", ct);
                }
                if (!CapturePlans)
                {
                    await Ws.Exec(db, "set session authorization adlog_user", ct);
                    return db;
                }
                await Ws.Exec(db, """
                    load 'auto_explain';
                    set auto_explain.log_format='json';
                    set auto_explain.log_analyze=on;
                    set auto_explain.log_buffers=on;
                    set auto_explain.log_timing=off;
                    set auto_explain.log_level='notice';
                    set auto_explain.log_min_duration=0;
                    set client_min_messages=log;
                    set log_parameter_max_length=0;
                    set log_min_duration_statement=0;
                    set session authorization adlog_user;
                    """, ct);
                if (captureBindings)
                {
                    await Ws.Exec(db, "reset session authorization; set log_parameter_max_length=-1; set session authorization adlog_user", ct);
                }
                db.Notice += (_, args) =>
                {
                    string message = args.Notice.MessageText;
                    const string marker = "plan:\n";
                    int start = message.IndexOf(marker, StringComparison.Ordinal);
                    if (message.StartsWith("duration:", StringComparison.Ordinal) && start >= 0)
                    {
                        var parsed = JsonNode.Parse(message[(start + marker.Length)..])!;
                        var plan = parsed is JsonArray array ? array.Single()! : parsed;
                        Plans.Add(plan);
                        var node = plan["Plan"]!;
                        output.WriteLine($"{message[..start].TrimEnd()} | {Label(plan.Text("Query Text")!)} | " +
                            $"{node.Number("Shared Hit Blocks")} hit | {node.Number("Shared Read Blocks")} read | " +
                            $"{node.Number("Temp Read Blocks")} temp read | {node.Number("Temp Written Blocks")} temp written");
                    }
                    else if (message.StartsWith("duration:", StringComparison.Ordinal))
                    {
                        int ms = message.IndexOf(" ms", StringComparison.Ordinal);
                        var command = message[(ms + 3)..].TrimStart();
                        if (command.StartsWith("bind ", StringComparison.Ordinal))
                        {
                            string sql = command[(command.IndexOf(':') + 1)..];
                            string label = Label(sql);
                            if (captureBindings)
                                Planning.Add((label, double.Parse(message.AsSpan(10, ms - 10), CultureInfo.InvariantCulture), sql, args.Notice.Detail ?? ""));
                            output.WriteLine($"{message[..ms]} ms | Plan {label}");
                        }
                        if (!command.StartsWith("execute ", StringComparison.Ordinal) && !command.StartsWith("statement:", StringComparison.Ordinal)) return;
                        Statements++;
                        output.WriteLine($"{message[..ms]} ms | {Label(command[(command.IndexOf(':') + 1)..])}");
                    }
                };
                return db;
            }
            catch { await db.DisposeAsync(); throw; }
        }

        private static string Label(string sql)
        {
            if (sql.Contains("from detail_cold_probes", StringComparison.Ordinal)) return "Find cold days";
            if (sql.Contains("first_launch as materialized", StringComparison.Ordinal)
                || sql.Contains("workstation_program_daily562", StringComparison.Ordinal)) return "Programs";
            if (sql.Contains("h.event_kind in (6416)", StringComparison.Ordinal)) return "Devices";
            if (sql.Contains("h.event_kind in (4624,4625)", StringComparison.Ordinal)) return "Logons";
            if (sql.Contains("h.event_kind in (1102,4719,4720,4732,7045)", StringComparison.Ordinal)) return "Important";
            return string.Join(' ', sql.Trim().Split('\n')[0].Split(' ', StringSplitOptions.RemoveEmptyEntries)).TrimEnd('\r');
        }
    }

    [Fact]
    public async Task Activity_groups_match_the_combined_reader_with_network_logon_names()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 1);
        await Ws.Exec(owner, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 65000000+n,e.time_created_utc+n*interval '10 milliseconds',4624,e.domain_id,e.computer,
                e.method-'$principals','{}',jsonb_strip_nulls(jsonb_build_object(
                    'LogonType',case when n<=2 then '10' when n=3 then ' 11 ' else '3' end,
                    'TargetLogonId',n::text,'TargetUserName',case when n>3 then 'operator' end,
                    'TargetDomainName','EXAMPLE','TargetUserSid','S-1-5-21-100000001-200000002-300000003-1120'))
            from event_cold_facts e cross join generate_series(1,80) n where e.event_id=@p0
            """, ct, NativeWorkstationsReportFixture.ExactEvent + 1);
        string query = "?period=custom&from=" + Uri.EscapeDataString(sample.Text("from_utc")!)
            + "&to=" + Uri.EscapeDataString(sample.Text("to_utc")!);
        var context = WorkstationWorkspaceTests.Context(query);
        var boundary = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-15), TimeSpan.Zero);
        await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await using var tx = await db.BeginTransactionAsync(ct);
        await Ws.Exec(db, "set local work_mem='8MB'; set local jit=off; set local constraint_exclusion=off", ct);
        var combined = await WorkstationActivityReader.ReadAsync(db, context, sample, boundary, ct);
        var detail = await WorkstationActivityReader.ReadDetailAsync(db, context, sample, boundary, (_, read) => read(), ct);
        Assert.Contains(detail.Logons, row => row.Account == @"EXAMPLE\operator" && row.Type == "10" && row.Count == 1);
        Assert.True(JsonNode.DeepEquals(combined.ToJson(), detail.ToJson()));
    }

    [Fact(Explicit = true)]
    public async Task Activity_with_logon_peaks_and_nine_uncovered_program_days()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 1);
        var to = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        var from = to.AddDays(-9);
        int[] logons = [1480, 1480, 1480, 1480, 6714, 9926, 1480, 1480, 1480];
        string key = FormattableString.Invariant($"{sample.Number("domain_id")}:{sample.Number("server_id")}:{sample.Text("source_instance_id")}");
        for (int day = 0; day < logons.Length; day++)
        {
            var start = from.AddDays(day);
            string lower = start.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string upper = start.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string table = $"ws_peak_{day}";
            // Two interactive tokens per day, ten failures on the last day. The network
            // logons supply the only name for the SID on the interactive events.
            await Ws.Exec(owner, $$"""
                select create_event_storage_partitions('{{lower}}','{{lower}}');
                drop table event_hot_d{{lower.Replace("-", "", StringComparison.Ordinal)}};
                create table {{table}} (like event_hot including defaults including constraints);
                insert into {{table}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select 60000000+@p0*30000+n,@p1+n*interval '0.5 seconds',
                    case when n>@p2 then 4688 when @p0=8 and n between 3 and 12 then 4625 else 4624 end,
                    @p3,@p4,jsonb_build_object('$server_id',@p5::bigint,'$channel','Security',
                        '$provider','Microsoft-Windows-Security-Auditing',
                        '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@p6::text)),
                    '{}',case when n>@p2 then jsonb_build_object(
                        'NewProcessName','C:/Tools/app-'||(n%428)||'.exe','ProcessSignatureStatus','signed',
                        'SubjectUserName','user-'||(@p0%6),'CommandLine',repeat('x',640))
                    else jsonb_strip_nulls(jsonb_build_object('LogonType',case when n<=2 then '10' else '3' end,
                        'TargetLogonId',n::text,'TargetLinkedLogonId',case when n<=2 then (3-n)::text end,
                        'TargetUserSid','S-1-5-21-100000001-200000002-300000003-1120',
                        'TargetUserName',case when n>12 then 'operator' end,'TargetDomainName','EXAMPLE',
                        'IpAddress','192.0.2.51','WorkstationName','EXAMPLE-CLIENT','Status','0xc000006d')) end
                from generate_series(1,@p2+10001) n;
                alter table {{table}} owner to adlog_storage_owner;
                alter table event_hot attach partition {{table}} for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
                analyze {{table}};
                insert into workstation_program_daily562
                select @p7,'{{lower}}',workstation_program_key562(path),workstation_program_bucket492(path),
                    first_at,last_at,launch_count,jsonb_build_array(jsonb_build_object(
                        'id',id,'first_at',first_at,'last_at',last_at,'launch_count',launch_count,
                        'dimensions',jsonb_build_object('path',path,'subject_name',username,'signature','signed')))
                from (select fields->>'NewProcessName' as path,fields->>'SubjectUserName' as username,
                    min(event_id) as id,min(time_created_utc) as first_at,max(time_created_utc) as last_at,count(*) as launch_count
                    from {{table}} where event_kind=4688 group by 1,2) variants;
                """, ct, day, start, logons[day], sample.Number("domain_id"), sample.Text("host_name"),
                sample.Number("server_id"), sample.Text("source_instance_id"), key);
        }
        await Ws.Exec(owner, """
            insert into workstation_program_daily562
            select station_key,day-2,program_key,bucket,first_at-interval '2 days',last_at-interval '2 days',launch_count,
                jsonb_set(jsonb_set(variants,'{0,first_at}',to_jsonb(first_at-interval '2 days')),
                    '{0,last_at}',to_jsonb(last_at-interval '2 days'))
            from workstation_program_daily562 where day=(@p0 at time zone 'UTC')::date;
            analyze event_hot;
            analyze workstation_program_daily562;
            """, ct, from);
        Assert.Equal(0L, await Ws.Scalar(owner, "select count(*) from workstation_program_coverage562", ct));

        await using var pool = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(fixture.Pg.ConnectionString)
            { Pooling = true, MaxPoolSize = 1 }.ConnectionString);
        var ownerId = Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct));
        var connections = new Connections(fixture, output, pool: pool, ownerId: ownerId);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Sli:Storage:HotRetentionDays"] = "15" }).Build();
        var runner = new ReportRunner(new ReportDatabase(connections), settings);
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        string url = Route + "/rows/" + sample.Text("station_id") + "/detail?detail_part=activity&period=custom";
        async Task<JsonNode> Read(string paging, int shift = 0)
        {
            using var response = await host.Client.GetAsync(url + paging
                + "&from=" + Uri.EscapeDataString(from.AddDays(shift).ToString("O"))
                + "&to=" + Uri.EscapeDataString(to.AddDays(shift).ToString("O")), ct);
            var body = await ReportFixture.Body(response);
            Assert.Equal("ok", body.Text("state"));
            Assert.Null(body["detail"]!["failed_parts"]);
            return body["detail"]!;
        }

        connections.CapturePlans = false;
        const string firstPage = "&activity_page=0&activity_limit=50";
        // Start the HTTP pipeline on the preceding nine days (history only).
        await Read(firstPage, shift: -9);
        var clock = Stopwatch.StartNew();
        var page = await Read(firstPage);
        clock.Stop();
        output.WriteLine($"First activity page: {clock.Elapsed.TotalMilliseconds:F0} ms.");
        Assert.NotEmpty(page["activity"]!["notable"]!.AsArray());
        var warm = Stopwatch.StartNew();
        var repeat = await Read(firstPage);
        warm.Stop();
        output.WriteLine($"Repeated activity page: {warm.Elapsed.TotalMilliseconds:F0} ms.");
        Assert.True(JsonNode.DeepEquals(page["activity"], repeat["activity"]));
        connections.CapturePlans = true;
        var full = (await Read(""))["activity"]!;
        var programs = full["programs"]!.AsArray();
        Assert.Equal(90009L, programs.Sum(row => row.Number("count")));
        Assert.All(programs, row => Assert.True(Ws.Time(row.Text("first")) < from));
        var paired = Assert.Single(full["logons"]!.AsArray(), row => row.Text("type") == "10");
        Assert.Equal(@"EXAMPLE\operator", paired.Text("account"));
        Assert.Equal(9L, paired.Number("count"));
        Assert.Equal(10L, full["logons"]!.AsArray().Sum(row => row.Number("failures")));
        Assert.Equal(programs.Count, page["activity_totals"].Number("programs"));
        full["programs"] = Ws.Array(programs.OfType<JsonObject>().Take(50));
        Assert.True(JsonNode.DeepEquals(full, page["activity"]));
        Assert.All(connections.Plans, plan => Assert.Equal(0L, plan["Plan"].Number("Temp Written Blocks")));
        Assert.True(clock.Elapsed.TotalMilliseconds < 1000, $"First activity page took {clock.Elapsed.TotalMilliseconds:F0} ms.");
    }

    [Fact(Explicit = true)]
    public async Task Activity_detail_prunes_partitions_and_reads_seven_busy_days_within_budget()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 2);
        var to = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        var from = to.AddDays(-7);
        await SeedAsync(owner, sample, from, ct);
        while (await Ws.Scalar(owner, "select public.backfill_workstation_program_day562(90)::text", ct) is string) { }

        var connections = new Connections(fixture, output, captureBindings: true);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Sli:Storage:HotRetentionDays"] = "15" }).Build();
        var runner = new ReportRunner(new ReportDatabase(connections), settings);
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        string filter = "period=custom&from=" + Uri.EscapeDataString(from.ToString("O"))
            + "&to=" + Uri.EscapeDataString(to.ToString("O")) + "&domain=" + sample.Number("domain_id");
        string url = Route + "/rows/" + sample.Text("station_id") + "/detail?" + filter;
        var clock = Stopwatch.StartNew();
        using var response = await host.Client.GetAsync(url + "&detail_part=activity", ct);
        var body = await ReportFixture.Body(response);
        clock.Stop();
        TimeSpan activityElapsed = clock.Elapsed;
        int activityStatements = connections.Statements;
        var activityPlans = connections.Planning.ToArray();
        var nodes = connections.Plans.SelectMany(plan => Nodes(plan["Plan"]!)).ToArray();
        output.WriteLine($"Activity request: {activityElapsed.TotalMilliseconds:F0} ms, {activityStatements} statements.");
        if (body["detail"]?["failed_parts"] is not null) await WriteSqlErrorsAsync(fixture, ct);

        var scans = nodes.Where(node => node.Text("Relation Name") is not null).ToArray();
        var periodScans = scans.Where(node => node.Text("Relation Name")!.StartsWith("ws12_hot_", StringComparison.Ordinal)
            && node.Number("Actual Loops") > 0).ToArray();
        var coldScans = scans.Where(node => node.Text("Relation Name")!.StartsWith("event_cold_facts", StringComparison.Ordinal)
            && node.Number("Actual Loops") > 0).ToArray();
        long coldBuffers = coldScans.Sum(node => node.Number("Shared Hit Blocks") + node.Number("Shared Read Blocks"));
        output.WriteLine($"Hot partitions scanned: {string.Join(", ", periodScans.Select(node => node.Text("Relation Name")).Distinct())}.");
        double coldRows = coldScans.Sum(node => (node["Actual Rows"]?.GetValue<double>() ?? 0) * node.Number("Actual Loops"));
        output.WriteLine($"Cold fact scans used {coldBuffers} buffer accesses and returned {coldRows} rows.");
        foreach (var gather in nodes.Where(node => node.Text("Node Type") == "Gather"))
            output.WriteLine($"Parallel workers: {gather.Number("Workers Launched")} of {gather.Number("Workers Planned")}.");

        clock.Restart();
        using var eventsResponse = await host.Client.GetAsync(url + "&detail_part=events&event_limit=50", ct);
        var events = (await ReportFixture.Body(eventsResponse))["detail"]?["events"];
        clock.Stop();
        output.WriteLine($"All Events request: {clock.Elapsed.TotalMilliseconds:F0} ms, {connections.Statements - activityStatements} statements.");

        Assert.True(body.Text("state") == "ok" && body["detail"]?["activity"] is not null, body.ToJsonString());
        Assert.Null(body["detail"]!["failed_parts"]);
        Assert.Equal(839160L, body["detail"]!["activity"]!["programs"]!.AsArray().Sum(row => row.Number("count")));
        Assert.True(activityElapsed < TimeSpan.FromSeconds(3), $"Activity detail took {activityElapsed.TotalMilliseconds:F0} ms.");
        Assert.InRange(activityStatements, 1, 23);
        foreach (string tab in new[] { "Find cold days", "Important", "Logons", "Devices", "Programs" })
        {
            var plans = activityPlans.Where(plan => plan.Tab == tab).ToArray();
            if (tab == "Find cold days") Assert.NotEmpty(plans);
            else Assert.Single(plans);
            foreach (var plan in plans)
            {
                double milliseconds = await ExplainPlanningAsync(owner, plan.Sql, plan.Parameters, ct);
                output.WriteLine($"{tab}: EXPLAIN planning {milliseconds:F3} ms, request bind {plan.Bind:F3} ms.");
                Assert.True(milliseconds <= 150, $"{tab} planned in {milliseconds:F1} ms.");
            }
        }
        Assert.NotEmpty(periodScans);
        Assert.DoesNotContain(periodScans, node => node.Text("Relation Name") == "ws12_hot_8");
        Assert.Equal(0, coldRows);
        Assert.InRange(coldBuffers, 0, 900);
        Assert.Equal("ok", events.Text("state"));
        Assert.Equal(50, events!["items"]!.AsArray().Count);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(3), $"All Events took {clock.Elapsed.TotalMilliseconds:F0} ms.");

        await Ws.Exec(owner, "delete from public.workstation_program_days562 where day=@p0", ct,
            DateOnly.FromDateTime(from.UtcDateTime).AddDays(3));
        using var incomplete = await host.Client.GetAsync(url + "&detail_part=activity", ct);
        var partial = (await ReportFixture.Body(incomplete))["detail"]!;
        Assert.Null(partial["failed_parts"]);
        Assert.True(JsonNode.DeepEquals(body["detail"]!["activity"], partial["activity"]));
    }

    [Fact]
    public Task Programs_reads_completed_days_without_accessing_their_raw_partitions() =>
        ProgramsBackfillAsync(days: 1, launchesPerDay: 10500, assertTimings: false);

    [Fact(Explicit = true)]
    public Task Programs_backfills_seven_busy_workgroup_days_through_the_projection_worker() =>
        ProgramsBackfillAsync(days: 7, launchesPerDay: 105000, assertTimings: true);

    private async Task ProgramsBackfillAsync(int days, int launchesPerDay, bool assertTimings)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 1, workgroup: true);
        var to = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(1), TimeSpan.Zero);
        var from = to.AddDays(-days);
        await Ws.Exec(owner, """
            select create_event_storage_partitions((@p0 at time zone 'UTC')::date,
                (@p1 at time zone 'UTC')::date-1);
            alter role sli_job_dispatcher_light login;
            alter role sli_job_publisher_light login;
            alter role sli_job_publisher_light set log_min_duration_statement=0;
            alter role sli_job_publisher_light set log_parameter_max_length=0;
            alter role sli_job_publisher_light set client_min_messages=log;
            """, ct, from, to);
        for (int day = 0; day < days; day++)
        {
            var start = from.AddDays(day);
            string partition = "event_hot_d" + start.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            string lower = start.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string upper = start.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            // Populate the fixture before attaching it, as with retained data
            // that was already present before the program capture trigger.
            await Ws.Exec(owner, $$"""
                drop table {{partition}};
                create table {{partition}} (like event_hot including defaults including constraints);
                insert into {{partition}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select @p0+n,@p1+n*interval '0.8 seconds',4688,@p2,@p3,
                    jsonb_build_object('$server_id',@p4::bigint,'$channel','Security',
                        '$provider','Microsoft-Windows-Security-Auditing',
                        '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@p5::text)),
                    '{}',jsonb_build_object('NewProcessName','C:/Program Files/Example/volume-'||(n%139)||'.exe',
                        'ProcessSignatureStatus','signed','SubjectUserName','example-user')
                from generate_series(1,@p6) n;
                alter table {{partition}} owner to adlog_storage_owner;
                alter table event_hot attach partition {{partition}}
                    for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
                analyze {{partition}};
                """, ct, 50000000L+day*launchesPerDay, start, sample.Number("domain_id"),
                sample.Text("host_name"), sample.Number("server_id"), sample.Text("source_instance_id"), launchesPerDay);
        }

        var connections = new Connections(fixture, output);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Sli:Storage:HotRetentionDays"] = "15" }).Build();
        var runner = new ReportRunner(new ReportDatabase(connections), settings);
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        async Task<JsonArray> ReadPrograms(int window, string state, DateTimeOffset end)
        {
            string url = Route + "/rows/" + sample.Text("station_id") + "/detail?detail_part=activity&period=custom"
                + "&from=" + Uri.EscapeDataString(end.AddDays(-window).ToString("O"))
                + "&to=" + Uri.EscapeDataString(end.ToString("O"));
            var clock = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync(url, ct);
            var body = await ReportFixture.Body(response);
            clock.Stop();
            output.WriteLine($"{window}-day program card ({state}): {clock.Elapsed.TotalMilliseconds:F0} ms.");
            Assert.True(body.Text("state") == "ok" && body["detail"]?["failed_parts"] is null, body.ToJsonString());
            if (assertTimings) Assert.True(clock.Elapsed.TotalMilliseconds <= 2100, $"Card took {clock.Elapsed.TotalMilliseconds:F0} ms.");
            return body["detail"]!["activity"]!["programs"]!.AsArray();
        }
        Assert.DoesNotContain(await ReadPrograms(7, "before backfill", to),
            row => row.Text("name")?.StartsWith("volume-", StringComparison.Ordinal) == true);
        var incompletePlan = connections.Plans.Last(plan => plan.Text("Query Text")!.Contains("raw_program_groups", StringComparison.Ordinal));
        Assert.DoesNotContain(Nodes(incompletePlan["Plan"]!), node => node.Text("Node Type") == "WindowAgg"
            && node["Actual Rows"]?.GetValue<double>() > 10000);
        Assert.Contains(Nodes(incompletePlan["Plan"]!), node => node.Number("Actual Loops") > 0
            && node.Text("Node Type") == "Index Scan"
            && node.Text("Relation Name")?.StartsWith("event_hot_d", StringComparison.Ordinal) == true);
        Assert.DoesNotContain(await ReadPrograms(30, "before backfill", to),
            row => row.Text("name")?.StartsWith("volume-", StringComparison.Ordinal) == true);

        double longest = await RunProjectionSlicesAsync(fixture, owner, from, to, days, launchesPerDay, assertTimings, ct);
        output.WriteLine($"Longest PostgreSQL program backfill slice: {longest:F0} ms.");
        DateTimeOffset[] ends = assertTimings ? [to, to.AddHours(-12), to.AddHours(12)] : [to];
        foreach (var end in ends)
        foreach (int window in new[] { 7, 30 })
        {
            var start = end.AddDays(-window);
            var actual = (await ReadPrograms(window, end == to ? "after backfill" : "rolling after backfill", end))
                .Where(row => row.Text("name")?.StartsWith("volume-", StringComparison.Ordinal) == true)
                .OrderBy(row => row.Text("name"), StringComparer.Ordinal);
            var expected = await Ws.Rows(owner, """
                select split_part(fields->>'NewProcessName','/',4) as name,count(*) as count
                from event_hot where domain_id=@p0 and event_kind=4688 and time_created_utc>=@p1 and time_created_utc<@p2
                    and method->>'$server_id'=@p3 and fields->>'NewProcessName' like 'C:/Program Files/Example/volume-%'
                group by 1 order by 1
                """, ct, sample.Number("domain_id"), start, end, sample.Number("server_id").ToString(CultureInfo.InvariantCulture));
            if (end == to) Assert.Equal((long)days*launchesPerDay, expected.Sum(row => row.Number("count")));
            Assert.Equal(expected.Select(row => (row.Text("name"), row.Number("count"))),
                actual.Select(row => (row.Text("name")!, row.Number("count"))));
            var plan = connections.Plans.Last(p => p.Text("Query Text")!.Contains("raw_program_groups", StringComparison.Ordinal));
            var partitions = Enumerable.Range(0, days).Select(offset => from.AddDays(offset))
                .Where(day => day >= start && day.AddDays(1) <= end)
                .Select(day => "event_hot_d" + day.ToString("yyyyMMdd", CultureInfo.InvariantCulture));
            Assert.DoesNotContain(Nodes(plan["Plan"]!), node => node.Number("Actual Loops") > 0
                && partitions.Contains(node.Text("Relation Name")));
        }
    }

    private static async Task<double> RunProjectionSlicesAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
        DateTimeOffset from, DateTimeOffset to, int days, int launchesPerDay, bool assertTimings, CancellationToken ct)
    {
        await using var dispatcher = new NpgsqlConnection(fixture.Dsn("sli_job_dispatcher_light"));
        await using var publisher = new NpgsqlConnection(fixture.Dsn("sli_job_publisher_light"));
        await dispatcher.OpenAsync(ct);
        await publisher.OpenAsync(ct);
        var sliceTimings = new List<double>();
        publisher.Notice += (_, args) =>
        {
            string message = args.Notice.MessageText;
            const string prefix = "duration: ";
            if (message.StartsWith(prefix, StringComparison.Ordinal)
                && message.Contains("execute ", StringComparison.Ordinal)
                && message.EndsWith("select public.backfill_workstation_program_day562($1)", StringComparison.Ordinal))
            {
                int end = message.IndexOf(" ms", StringComparison.Ordinal);
                sliceTimings.Add(double.Parse(message.AsSpan(prefix.Length, end-prefix.Length), CultureInfo.InvariantCulture));
            }
        };
        var catalog = CoreJobs.CoreJobPluginCatalog.Compiled();
        var registry = catalog.Registry(null);
        var queue = new CoreJobs.CoreJobQueue(new CoreJobs.PostgresCoreJobSession(dispatcher));
        var publishing = new CoreJobs.CoreJobQueue(new CoreJobs.PostgresCoreJobSession(publisher));
        var source = JsonNode.Parse((string)(await Ws.Scalar(dispatcher,
            "select read_workstation_projection_job_source_v1()::text", ct))!)!.AsObject();
        var now = DateTimeOffset.UtcNow.AddSeconds(-1);
        for (int call = 0; call < days*(launchesPerDay/1024+2)+8; call++)
        {
            source["projection_progress"] = call.ToString(CultureInfo.InvariantCulture);
            var spec = CoreJobs.CoreJobScheduler.Create(registry, "light", source, now, WorkstationJobPlugin.Pin)
                .Single(spec => spec.Text("handler_id") == "workstations.overview-project");
            spec["schedule_key"] = CoreJobs.CoreJobJson.Digest(new JsonArray(spec["schedule_key"]!.DeepClone(), source["projection_progress"]!.DeepClone()));
            await queue.EnqueueAsync(spec, ct);
            var job = await queue.ClaimAsync("light", "synthetic-program-backfill", registry.Identities("light"), ct);
            Assert.NotNull(job);
            var handler = catalog.Resolve(job);
            var batch = await handler.Stage(publisher, job, ct);
            var result = await WorkstationJobPlugin.DrainAsync(publisher, publishing, job, batch, ct);
            Assert.Equal("committed", result.Text("status"));
            Assert.Equal(call+1, sliceTimings.Count);
            if (assertTimings) Assert.True(sliceTimings[^1] <= 700, $"Program backfill slice took {sliceTimings[^1]:F0} ms.");
            long completed = (long)(await Ws.Scalar(owner, """
                select count(*) from workstation_program_days562
                where day>=(@p0 at time zone 'UTC')::date and day<(@p1 at time zone 'UTC')::date
                """, ct, from, to))!;
            if (completed == days) return sliceTimings.Max();
        }
        throw new InvalidOperationException("The projection worker did not complete every program day.");
    }

    private static async Task<double> ExplainPlanningAsync(NpgsqlConnection owner, string sql, string parameters, CancellationToken ct)
    {
        // Bindings are generated by PostgreSQL for the synthetic fixture.
        var values = Regex.Matches(parameters, @"\$\d+ = '((?:''|[^'])*)'").Select(match => match.Groups[1].Value).ToArray();
        Assert.InRange(values.Length, 1, 5);
        string types = string.Join(',', values.Select(value => value.StartsWith("{\"", StringComparison.Ordinal)
            ? "jsonb" : value.StartsWith('{') ? "date[]" : "timestamptz"));
        string literals = string.Join(',', values.Select(value => "'" + value + "'"));
        await using var tx = await owner.BeginTransactionAsync(ct);
        await Ws.Exec(owner, "set local role adlog_user; set local jit=off; set local constraint_exclusion=off", ct);
        await Ws.Exec(owner, $"prepare ws12_plan ({types}) as {sql}", ct);
        var explained = (string)(await Ws.Scalar(owner, $"explain (summary, format json) execute ws12_plan ({literals})", ct))!;
        await Ws.Exec(owner, "deallocate ws12_plan", ct);
        await tx.CommitAsync(ct);
        return JsonNode.Parse(explained)![0]!["Planning Time"]!.GetValue<double>();
    }

    private static IEnumerable<JsonNode> Nodes(JsonNode root)
    {
        yield return root;
        foreach (var child in root["Plans"]?.AsArray() ?? [])
            foreach (var node in Nodes(child!)) yield return node;
    }

    [Fact]
    public async Task A_hardware_read_failure_keeps_the_workstation_activity()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 1);
        await Ws.Exec(owner, """
            alter table public.workstation_hardware_changes465 rename to ws12_unavailable_hardware_changes
            """, ct);
        var connections = new Connections(fixture, output);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var runner = new ReportRunner(new ReportDatabase(connections));
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        using var response = await host.Client.GetAsync(Route + "/rows/" + sample.Text("station_id") + "/detail?"
            + "period=custom&from=" + Uri.EscapeDataString(sample.Text("from_utc")!)
            + "&to=" + Uri.EscapeDataString(sample.Text("to_utc")!) + "&detail_part=activity", ct);
        var body = await ReportFixture.Body(response);
        Assert.True(body.Text("state") == "ok", body.ToJsonString());
        var detail = body["detail"]!;
        if (detail["failed_parts"]?.AsArray().Count != 1) await WriteSqlErrorsAsync(fixture, ct);
        Assert.Equal("hardware", Assert.Single(detail["failed_parts"]!.AsArray())!.GetValue<string>());
        Assert.Null(detail["hardware"]);
        Assert.NotEmpty(detail["activity"]!["programs"]!.AsArray());
        Assert.NotEmpty(detail["activity"]!["logons"]!.AsArray());
        Assert.NotEmpty(detail["activity"]!["devices"]!.AsArray());
    }

    private async Task WriteSqlErrorsAsync(SqlPostgresFixture fixture, CancellationToken ct) =>
        output.WriteLine(string.Join('\n', (await fixture.Pg.DiagnosticsAsync(ct)).Split('\n')
            .Where(line => line.Contains("ERROR:", StringComparison.Ordinal))));

    private static async Task SeedAsync(NpgsqlConnection db, JsonObject sample, DateTimeOffset from, CancellationToken ct)
    {
        var method = new JsonObject
        {
            ["$origin"] = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = sample.Text("source_instance_id") },
            ["$server_id"] = sample.Number("server_id"), ["$channel"] = "Security",
            ["$provider"] = "Microsoft-Windows-Security-Auditing"
        };
        for (int day = 0; day < 9; day++)
        {
            string table = $"ws12_hot_{day}";
            var start = from.AddDays(day - 1);
            string lower = start.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string upper = start.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            // Insert stored rows before attaching so ingest provenance triggers do not run on fixture data.
            await using var command = Ws.Command(db, $$"""
                select create_event_storage_partitions((@p1 at time zone 'UTC')::date,(@p1 at time zone 'UTC')::date);
                drop table if exists event_hot_d{{lower.Replace("-", "", StringComparison.Ordinal)}};
                create table {{table}} (like event_hot including defaults including constraints);
                insert into {{table}}(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select 40000000+@p0*200000+n,@p1+n*interval '0.65 seconds',
                    case when n%1000=0 then 4624 else 4688 end,@p2,@p3,
                    case when n<=120000 then @p4::jsonb
                         else jsonb_set(@p4::jsonb,'{$origin,source_instance_id}', '"41800000-0000-4000-8000-000000000002"') end,
                    '{}',jsonb_build_object('NewProcessName',
                        (case when n%7=0 then 'D:/Tools/' else 'C:/Program Files/Example/' end)||'app-'||(n%271)||'.exe',
                        'ProcessSignatureStatus',case when n%25=0 then 'unsigned' else 'signed' end,
                        'ProcessDriveType',case when n%35=0 then 'removable' else 'fixed' end,
                        'SubjectUserName','example-'||(n%5),'TargetUserName','example-user','LogonType','2')
                from generate_series(1,case when @p0 between 1 and 7 then 132000 else 60 end) n;
                alter table {{table}} owner to adlog_storage_owner;
                alter table event_hot attach partition {{table}} for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                    select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields from {{table}};
                analyze {{table}};
                """, [day, start, sample.Number("domain_id"), sample.Text("host_name"), method]);
            command.CommandTimeout = 0;
            await command.ExecuteNonQueryAsync(ct);
        }
        await Ws.Exec(db, "analyze event_hot; analyze event_cold_facts", ct);
    }
}
