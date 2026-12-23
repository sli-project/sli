using System.Net;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using AdJobPlugin = Sli.Server.Ad.AdJobPlugin;
using Sli.Server.Agents.SnapshotPublication;
using Sli.Server.Infrastructure;
using Sli.Server.InstallationSetup;
using Sli.Server.Reporting;
using Sli.Server.Reporting.V2;
using SemanticDatabase = Sli.Server.Semantic.SemanticDatabase;
using Sli.Server.Tests.Ad;
using Sli.Server.Tests.Reporting;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

// Measure the activity request without concurrent database imports on the same runner.
[CollectionDefinition("Workstation report performance", DisableParallelization = true)]
public sealed class WorkstationReportPerformanceCollection;

[Collection("Workstation report performance")]
public sealed class NativeWorkstationsReportPostgresTests
{
    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    [Fact]
    public async Task Linked_workstation_logons_keep_readable_details_and_fleet_severity()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 2);
        var start = new DateTimeOffset((DateTime)(await Ws.Scalar(owner, """
            select time_created_utc + interval '10 seconds' from event_cold_facts where event_id=@p0
            """, ct, NativeWorkstationsReportFixture.ExactEvent + 1))!);
        await Ws.Exec(owner, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select e.event_id+v.ordinal,@p0+v.ordinal*interval '10 milliseconds',v.kind,e.domain_id,e.computer,
                jsonb_set(e.method,'{$principals}',jsonb_build_object('TargetUserName',v.account,
                    'TargetDomainName','EXAMPLE','WorkstationName','EXAMPLE-CLIENT','IpAddress','192.0.2.52')),
                '{}'::jsonb,jsonb_strip_nulls(jsonb_build_object('LogonType','10','TargetLogonId',v.token,
                    'TargetLinkedLogonId',v.linked,'Status',v.status,'SubStatus',v.substatus))
            from event_cold_facts e cross join (values
                (30,4624,'paired-user','0x11','0x12',null,null),
                (31,4624,'paired-user','0x12','0x11',null,null),
                (32,4625,'failed-user',null,null,'0xc000006d','0xc000006a'),
                (33,4719,null,null,null,null,null)
            ) v(ordinal,kind,account,token,linked,status,substatus) where e.event_id=@p1
            """, ct, start, NativeWorkstationsReportFixture.ExactEvent + 1);

        var connections = new Connections(fixture);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var runner = new ReportRunner(new ReportDatabase(connections));
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        host.Client.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en");
        string filter = $"period=custom&from={Uri.EscapeDataString(start.ToString("O"))}"
            + $"&to={Uri.EscapeDataString(start.AddSeconds(1).ToString("O"))}&domain={sample["domain_id"]}";
        const string route = "/api/v2/reports/workstations.overview";
        string detailUrl = $"{route}/rows/{sample["station_id"]}/detail?{filter}";
        async Task<JsonNode> Get(string url)
        {
            using var response = await host.Client.GetAsync(url, ct);
            var body = await ReportFixture.Body(response);
            Assert.True(response.IsSuccessStatusCode && body.Text("state") == "ok", body.ToJsonString());
            return body;
        }

        // The full card reads the combined layout. The activity card uses the dedicated logons query.
        foreach (string part in new[] { "", "&detail_part=activity" })
        {
            var detail = (await Get(detailUrl + part))["detail"]!;
            Assert.Null(detail["failed_parts"]);
            var logons = detail["activity"]!["logons"]!.AsArray();
            var paired = Assert.Single(logons, row => row.Text("account") == @"EXAMPLE\paired-user");
            Assert.Equal(1L, paired!.Number("count"));
            var failed = Assert.Single(logons, row => row.Text("account") == @"EXAMPLE\failed-user");
            Assert.Equal(1L, failed!.Number("failures"));
        }

        foreach (string view in new[] { "all", "authentication" })
        {
            var events = (await Get(detailUrl + "&detail_part=events&view=" + view))["detail"]!["events"]!;
            Assert.Equal("ok", events.Text("state"));
            var rows = events["items"]!.AsArray();
            var success = Assert.Single(rows, row => row.Number("event_id") == 4624)!;
            Assert.Equal("EXAMPLE-CLIENT", success.Text("journal_workstation"));
            Assert.Equal("192.0.2.52", success["station_event"].Text("source"));
            var failure = Assert.Single(rows, row => row.Number("event_id") == 4625)!;
            Assert.Equal("incorrect password", failure["station_event"].Text("failure_reason"));
        }

        var fleet = (await Get(route + "/data?" + filter))["items"]!.AsArray();
        var station = Assert.Single(fleet, row => row.Text("station_id") == sample.Text("station_id"));
        Assert.Equal(1, station!["high_count"]!.GetValue<int>());
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Workstation_detail_at_daily_process_volume_and_fleet_rank_across_pages()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct);
        await using var seed = new NpgsqlCommand("""
            select create_event_storage_partitions((@at-interval '7 days')::date,@at::date);
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            select 9200000+n,@at-n*interval '9.5 seconds',4688,domain_id,
                'WS-WORKSPACE-001\alex',hostname,
                jsonb_build_object('$server_id',id,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@source)),
                '{}'::jsonb,
                jsonb_build_object('NewProcessName',
                    (case when n%7=0 then 'C:/Users/example/AppData/Local/Temp/' else 'C:/Program Files/Example/' end)||'app-'||(n % 271)||'.exe',
                    'SubjectUserName','alex','SubjectDomainName','WS-WORKSPACE-001','ProcessSignatureStatus','signed')
            from servers cross join generate_series(1,63000) n where hostname=@host;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 9270000+n,case when n=44 then @at-interval '1290 seconds'+interval '21 microseconds'
                                 else @at-n*interval '30 seconds' end,
                case when n<=42 then 4625 else 4624 end,domain_id,hostname,
                jsonb_build_object('$server_id',id,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$origin',jsonb_build_object('plugin_id','sli.workstations','source_instance_id',@source),
                    '$principals',jsonb_build_object('TargetUserName','-'))
                    || case when n=1 then '{"TargetUserName":"alex"}'::jsonb else '{}'::jsonb end,
                '{}'::jsonb,jsonb_build_object('TargetUserName',case when n=1 then null when n%3=0 then 'sam' else 'alex' end,
                    'TargetDomainName','WS-WORKSPACE-001','LogonType','2',
                    'TargetLogonId',case n when 43 then '0x11' when 44 then '0x12' when 46 then '0x21' when 47 then '0x22' end,
                    'TargetLinkedLogonId',case n when 46 then '0x22' when 47 then '0x21' end)
            from servers cross join generate_series(1,2406) n where hostname=@host;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 9290001,@at-interval '3 minutes',7045,domain_id,hostname,
                jsonb_build_object('$server_id',id,'$channel','System','$provider','Service Control Manager',
                    '$origin',jsonb_build_object('plugin_id','sli.workstations',
                    'source_instance_id','41800000-0000-4000-8000-000000000205')),
                '{}'::jsonb,'{"ServiceName":"Example Custom Service","ImagePath":"C:/Users/example/Downloads/custom.exe"}'::jsonb
            from servers where hostname='WS-WORKSPACE-205.example.test';
            analyze event_cold_facts;
            alter role postgres set log_min_duration_statement=50;
            """, owner) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("at", DateTimeOffset.Parse(sample.Text("to_utc")!).UtcDateTime);
        seed.Parameters.AddWithValue("source", sample.Text("source_instance_id")!);
        seed.Parameters.AddWithValue("host", NativeWorkstationsReportFixture.Host);
        await seed.ExecuteNonQueryAsync(ct);
        var connections = new Connections(fixture);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var runner = new ReportRunner(new ReportDatabase(connections));
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        var from = DateTimeOffset.Parse(sample.Text("to_utc")!).AddDays(-7);
        string filter = "period=custom&from=" + Uri.EscapeDataString(from.ToString("O"))
            + "&to=" + Uri.EscapeDataString(sample.Text("to_utc")!) + "&domain=" + sample["domain_id"]
            + "&search=" + sample.Text("search");
        const string route = "/api/v2/reports/workstations.overview";
        var watch = System.Diagnostics.Stopwatch.StartNew();
        using var list = await host.Client.GetAsync(route + "/data?" + filter + "&limit=25", ct);
        var fleet = await ReportFixture.Body(list);
        TestContext.Current.TestOutputHelper!.WriteLine($"Ranked fleet, 205 stations: {watch.Elapsed.TotalMilliseconds:F0} ms");
        watch.Restart();
        using var response = await host.Client.GetAsync(route + "/rows/" + sample.Text("station_id") + "/detail?"
            + filter + "&detail_part=activity", ct);
        var card = await ReportFixture.Body(response);
        watch.Stop();
        TestContext.Current.TestOutputHelper!.WriteLine($"Workstation activity detail, 63,000 process events: {watch.Elapsed.TotalMilliseconds:F0} ms");
        string log = await fixture.Pg.DiagnosticsAsync(ct);
        var reads = System.Text.RegularExpressions.Regex.Matches(log,
            @"duration: (\d+(?:\.\d+)?) ms\s+execute [^:]+: with (?:source|cold_days) as");
        foreach (var read in reads.Cast<System.Text.RegularExpressions.Match>().TakeLast(5))
            TestContext.Current.TestOutputHelper.WriteLine($"PostgreSQL workstation activity query: {read.Groups[1].Value} ms");
        Assert.True(response.StatusCode == HttpStatusCode.OK, card.ToJsonString());
        Assert.Equal("ok", card.Text("state"));
        Assert.Null(card["detail"]!["failed_parts"]);
        Assert.Equal(63000L, card["detail"]!["activity"]!["programs"]!.AsArray()
            .Where(row => row.Text("name")!.StartsWith("app-", StringComparison.Ordinal))
            .Sum(row => row!["count"]!.GetValue<long>()));
        var program = Assert.Single(card["detail"]!["activity"]!["programs"]!.AsArray(), row => row.Text("name") == "app-0.exe")!;
        Assert.Equal(2, program["paths"]!.AsArray().Count);
        Assert.Null(program.Text("severity"));
        var logons = card["detail"]!["activity"]!["logons"]!.AsArray().Where(row => row.Text("type") == "2").ToArray();
        Assert.Equal(new[] { @"WS-WORKSPACE-001\alex", @"WS-WORKSPACE-001\sam" }, logons.Select(row => row.Text("account")).Order());
        Assert.Equal(2404L, logons.Sum(row => row!["count"]!.GetValue<long>()));
        Assert.Equal(42L, logons.Sum(row => row!["failures"]!.GetValue<long>()));
        Assert.True(fleet.Text("state") == "ok", fleet.ToJsonString());
        Assert.Equal("WS-WORKSPACE-205.example.test", fleet["items"]![0].Text("display_name"));
        Assert.Equal(1, fleet["items"]![0]!["high_count"]!.GetValue<int>());
        string pagedRoute = route + "/rows/" + sample.Text("station_id") + "/detail?" + filter + "&detail_part=activity&activity_limit=100";
        using var firstPageResponse = await host.Client.GetAsync(pagedRoute + "&activity_page=0", ct);
        using var nextPageResponse = await host.Client.GetAsync(pagedRoute + "&activity_page=programs:100", ct);
        var firstPage = (await ReportFixture.Body(firstPageResponse))["detail"]!;
        var nextPage = (await ReportFixture.Body(nextPageResponse))["detail"]!;
        var rankedPrograms = card["detail"]!["activity"]!["programs"]!.AsArray();
        Assert.Equal(rankedPrograms.Count, firstPage["activity_totals"].Number("programs"));
        Assert.Equal(rankedPrograms.Take(100).Select(row => row.Text("name")),
            firstPage["activity"]!["programs"]!.AsArray().Select(row => row.Text("name")));
        Assert.Equal(rankedPrograms.Skip(100).Take(100).Select(row => row.Text("name")),
            nextPage["activity"]!["programs"]!.AsArray().Select(row => row.Text("name")));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), $"Activity detail took {watch.Elapsed.TotalMilliseconds:F0} ms.");
    }

    [Fact]
    public async Task Published_ad_inventory_advances_once_and_enriches_the_same_row_after_registration()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        const int version = 448;
        var migrations = MigrationDirectory.Read();
        int predecessor = migrations.Last(item => item.Version < version).Version;
        await fixture.StartAsync(ct, throughVersion: predecessor);
        string migration = migrations.Single(item => item.Version == version).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var slot = DateTimeOffset.Parse("2026-11-25T11:00:00Z");
        var observed = slot.AddMinutes(5);
        var sample = await NewLogonPairsNativeFixture.SeedAsync(fixture.Pg, observed, 4, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Ws.Exec(owner, """
            update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running'
            where plugin_id='sli.workstations'
            """, ct);
        var snapshot = NewLogonPairsNativeFixture.SyntheticSnapshot(observed, 4);
        var dc = snapshot["objects"]![3]!;
        dc["userAccountControl"] = 8192;
        dc["name"] = "SYNTHETIC-DC";
        // The DC bit must win even if its OS happens to look like a client.
        await NewLogonPairsNativeFixture.StoreComputersAsync(owner, sample.DomainId, observed, snapshot, ct);
        var manifest = Sli.Server.Ad.AdSnapshotPublisher.Manifest(sample.DomainId,
            "S-1-5-21-100000001-200000002-300000003", "example.test", slot, observed, AdCoordinatorCycle.Schedule,
            [Sli.Server.Ad.AdSnapshotPublisher.Member("computers_v6", "sli.ad-computers.snapshot/2.0",
                snapshot["metadata"]!.Text("snapshot_id")!, observed, "complete", AdJobPlugin.Digest(snapshot))]);
        await using (var tx = await owner.BeginTransactionAsync(ct))
        {
            await AdSnapshotManifest.PublishAsync(owner, tx, manifest, ct);
            await tx.CommitAsync(ct);
        }

        var worker = new SnapshotCycleConsumer();
        var batch = await worker.RunOnceAsync(fixture.Dsn("sli_context_login"), ct);
        Assert.Equal(sample.DomainId, Ws.Number(batch.Cursor, "workstation_inventory_domain_id"));
        Assert.Equal(3L, await Ws.Scalar(owner, "select count(*) from sli_plugin_workstations.station_inventory", ct));
        async Task<string> InventoryVersions() => (string)(await Ws.Scalar(owner, """
            select jsonb_build_array(
                (select jsonb_agg(jsonb_build_array(i.xmin::text,to_jsonb(i)) order by station_id) from sli_plugin_workstations.station_inventory i),
                (select jsonb_agg(jsonb_build_array(c.xmin::text,to_jsonb(c)) order by domain_id) from sli_plugin_workstations.ad_inventory_checkpoints436 c),
                (select count(*) from sli_plugin_workstations.projection_work))::text
            """, ct))!;
        string first = await InventoryVersions();
        Assert.Null((await worker.RunOnceAsync(fixture.Dsn("sli_context_login"), ct)).Cursor);
        Assert.Equal(first, await InventoryVersions());

        var connections = new Connections(fixture);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts(stationScope: $$"""{"kind":"domain","ids":[{{sample.DomainId}}]}"""));
        var reader = new WorkstationWorkspaceReader(connections, facts, null!, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        const string path = "/api/v2/reports/workstations.overview";
        async Task<JsonObject> Read(string suffix)
        {
            using var response = await host.Client.GetAsync(path + suffix, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var result = await ReportFixture.Body(response);
            Assert.Equal("ok", result.Text("state"));
            return result;
        }

        var rows = (await Read("/data?period=7d"))["items"]!.AsArray();
        Assert.Equal(new[] { "PC-0", "PC-1", "PC-2" }, rows.Select(row => row.Text("display_name")).Order());
        Assert.All(rows, row =>
        {
            Assert.Equal("Windows 11 Pro", row.Text("operating_system"));
            Assert.Null(row!["last_logon_utc"]);
            Assert.Null(row!["agent_key"]);
            Assert.Null(row["agent_version"]);
        });
        var station = rows.Single(row => row.Text("display_name") == "PC-0")!;
        string stationId = station.Text("station_id")!;
        long computer = long.Parse(stationId.AsSpan("ws:ad:".Length), System.Globalization.CultureInfo.InvariantCulture);
        var (agent, _) = await WorkstationInventoryJobPostgresTests.Device(owner, computer);
        await Ws.Exec(owner, """update sli_agents set rights_probe='{"agent_version":"1.2.3"}'::jsonb where id=@p0""", ct, agent);
        rows = (await Read("/data?period=7d"))["items"]!.AsArray();
        Assert.Equal(3, rows.Count);
        var linked = Assert.Single(rows, row => row.Text("station_id") == stationId);
        Assert.Equal("1.2.3", linked.Text("agent_version"));
        Assert.Equal(agent.ToString("D"), linked.Text("agent_key"));
        var pluginSources = await new InstallationService(new InstallationDatabase(connections), null!)
            .WorkstationStatusSourcesAsync(facts.Value, ct);
        var source = Assert.Single(Assert.IsType<JsonArray>(pluginSources));
        Assert.Equal(linked.Text("transport_agent_id"), source.Text("agent_id"));
        Assert.Equal(linked.Text("display_name"), source.Text("source_name"));
        Assert.False(source!["collects"]!.GetValue<bool>());
        var detail = (await Read("/rows/" + stationId + "/detail?period=7d"))["detail"]!;
        Assert.Equal("not_collected", detail["events"].Text("state"));
        Assert.False(detail["station"]!["journal_available"]!.GetValue<bool>());
        Assert.Equal(0L, await Ws.Scalar(owner, "select count(*) from public.workstation_journal_grants412", ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(3L, await Ws.Scalar(owner, "select count(*) from sli_plugin_workstations.station_inventory", ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.NotNull((await worker.RunOnceAsync(fixture.Dsn("sli_context_login"), ct)).Cursor);
        Assert.Equal(3L, await Ws.Scalar(owner, "select count(*) from sli_plugin_workstations.station_inventory", ct));
    }

    [Fact]
    public async Task Current_bindings_pages_and_retained_events_keep_independent_permissions_and_exact_source()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct);
        var connections = new Connections(fixture);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(WorkstationWorkspaceTests.AuthorizedFacts());
        var runner = new ReportRunner(new ReportDatabase(connections));
        var database = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, database, new BuiltinReportExports(runner, facts, null!, database));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get("workstations.overview"),
            nativeReader: reader, workstationRoutes: true);
        string filter = "period=custom&from=" + Uri.EscapeDataString(sample["from_utc"]!.ToString())
            + "&to=" + Uri.EscapeDataString(sample["to_utc"]!.ToString())
            + "&domain=" + sample["domain_id"] + "&search=" + sample["search"];
        string detailPath = "/api/v2/reports/workstations.overview/rows/" + sample["station_id"] + "/detail?" + filter;
        async Task<JsonObject> Get(string path, HttpStatusCode status = HttpStatusCode.OK)
        {
            using var response = await host.Client.GetAsync(path, ct);
            var body = await ReportFixture.Body(response);
            Assert.True(response.StatusCode == status, body.ToJsonString());
            return body;
        }
        void Authorize(AccessFacts value) { facts.Value = value; host.Facts.Value = value; }

        JsonObject? twoHundred = null;
        foreach (int limit in new[] { 25, 50, 100, 200 })
        {
            var page = await Get("/api/v2/reports/workstations.overview/data?" + filter + "&limit=" + limit);
            if (page.Text("state") != "ok")
                TestContext.Current.TestOutputHelper!.WriteLine(string.Join('\n', (await fixture.Pg.DiagnosticsAsync(ct)).Split('\n')
                    .Where(line => line.Contains("ERROR:", StringComparison.Ordinal)).TakeLast(3)));
            Assert.True(page.Text("state") == "ok", page.ToJsonString());
            Assert.Equal(limit, page["items"]!.AsArray().Count);
            Assert.Equal(NativeWorkstationsReportFixture.Count, page["filtered_count"]!.GetValue<int>());
            Assert.True(page["has_more"]!.GetValue<bool>());
            Assert.Equal(1, page["collections"]!["paging"]![0]!["start"]!.GetValue<int>());
            var fleet = page["items"]!.AsArray();
            var reporting = Assert.Single(fleet, row => row.Text("station_id") == sample.Text("station_id"));
            Assert.Equal("Windows 11 Pro", reporting.Text("operating_system"));
            Assert.Equal("10.0.26100", reporting.Text("operating_system_version"));
            Assert.Equal(0, reporting!["high_count"]!.GetValue<int>());
            Assert.Equal(DateTimeOffset.Parse(sample.Text("group_last_seen_utc")!), DateTimeOffset.Parse(reporting.Text("last_logon_utc")!));
            Assert.All(fleet.Where(row => row.Text("station_id") != sample.Text("station_id")), row => Assert.Null(row!["last_logon_utc"]));
            if (limit == 200) twoHundred = page;
        }
        var last = await Get("/api/v2/reports/workstations.overview/data?" + filter + "&limit=200&cursor="
            + Uri.EscapeDataString(twoHundred!["next_cursor"]!.ToString()));
        Assert.True(last.Text("state") == "ok", last.ToJsonString());
        Assert.Equal(5, last["items"]!.AsArray().Count);
        Assert.Equal(201, last["collections"]!["paging"]![0]!["start"]!.GetValue<int>());
        Assert.True(last["collections"]!["paging"]![0]!["has_previous"]!.GetValue<bool>());
        Assert.Null(last["collections"]!["paging"]![0]!["previous_cursor"]);
        Assert.False(last["has_more"]!.GetValue<bool>());
        await Get("/api/v2/reports/workstations.overview/data?" + filter + "&limit=100&cursor="
            + Uri.EscapeDataString(twoHundred["next_cursor"]!.ToString()), HttpStatusCode.BadRequest);

        var signIn = DateTimeOffset.Parse(sample.Text("group_first_seen_utc")!);
        string signInWindow = $"period=custom&from={Uri.EscapeDataString(signIn.ToString("O"))}"
            + $"&to={Uri.EscapeDataString(signIn.AddHours(1).ToString("O"))}";
        var signInOnly = await Get("/api/v2/reports/workstations.overview/data?" + signInWindow + "&limit=25");
        var signInRows = signInOnly["items"]!.AsArray();
        Assert.Equal(sample.Text("station_id"), signInRows[0].Text("station_id"));
        Assert.Equal(0, signInRows[0]!["high_count"]!.GetValue<int>());
        Assert.Null(signInRows[1]!["high_count"]);

        var body = await Get(detailPath + "&event_limit=200");
        if (body["detail"] is null)
            TestContext.Current.TestOutputHelper!.WriteLine(string.Join('\n', (await fixture.Pg.DiagnosticsAsync(ct)).Split('\n')
                .Where(line => line.Contains("ERROR:", StringComparison.Ordinal)).TakeLast(3)));
        Assert.True(body["detail"] is JsonObject, body.ToJsonString());
        var station = body["detail"]!["station"]!;
        Assert.Equal(sample["station_id"]!.ToString(), station["station_id"]!.ToString());
        Assert.Equal(sample["source_instance_id"]!.ToString(), station["source_instance_id"]!.ToString());
        Assert.Equal("Windows 11 Pro", station["operating_system"]!.ToString());
        Assert.Equal(2, station["policy_revision"]!.GetValue<int>());
        Assert.Equal(1, station["applied_policy_revision"]!.GetValue<int>());
        Assert.Equal("enabled", station["collection_state"]!.ToString());
        Assert.Equal("supported", station["profile"]!["state"]!.ToString());
        Assert.NotNull(station["last_seen"]);
        foreach (string unavailable in new[] { "online", "defender_state", "process_count", "usb_count", "ip_address" })
            Assert.Null(station[unavailable]);
        var events = body["detail"]!["events"]!;
        if (events.Text("state") != "ok")
            TestContext.Current.TestOutputHelper!.WriteLine(string.Join('\n', (await fixture.Pg.DiagnosticsAsync(ct)).Split('\n')
                .Where(line => line.Contains("ERROR:", StringComparison.Ordinal)).TakeLast(3)));
        Assert.True(events.Text("state") == "ok", events.ToJsonString());
        Assert.Equal(46L, events["journal_event_count"]!.GetValue<long>());
        var rows = events["items"]!.AsArray();
        Assert.Equal(8, rows.Count);
        Assert.Equal(46L, rows.Sum(row => row!["event_count"]!.GetValue<long>()));
        Assert.DoesNotContain("OTHER-SOURCE", events.ToJsonString());
        var exact = Assert.Single(rows, row => row!["id"]?.ToString() == sample["exact_event_id"]!.ToString())!;
        Assert.True(exact["journal_evidence_available"]!.GetValue<bool>());
        var daily = Assert.Single(rows, row => row!["summary_key"]?.ToString() == sample["group_summary_key"]!.ToString())!;
        Assert.Null(daily["id"]);
        Assert.Equal(37L, daily["event_count"]!.GetValue<long>());
        Assert.Equal(DateTimeOffset.Parse(sample["group_first_seen_utc"]!.ToString()), DateTimeOffset.Parse(daily["first_seen_utc"]!.ToString()));
        Assert.Equal(DateTimeOffset.Parse(sample["group_last_seen_utc"]!.ToString()), DateTimeOffset.Parse(daily["last_seen_utc"]!.ToString()));
        Assert.False(daily["journal_evidence_available"]!.GetValue<bool>());
        var repeated = Assert.Single(rows, row => row!["event_id"]!.GetValue<int>() == 4625 && row["journal_expandable"]?.GetValue<bool>() == true)!;
        Assert.Equal(2L, repeated["event_count"]!.GetValue<long>());
        Assert.False(repeated["journal_evidence_available"]!.GetValue<bool>());
        var repeatedDetails = repeated["station_event"]!;
        Assert.Equal(@"EXAMPLE\user", repeatedDetails.Text("account"));
        Assert.Equal("192.0.2.41", repeatedDetails.Text("source"));
        Assert.Equal("3", repeatedDetails.Text("logon_type"));
        Assert.Equal("неверный пароль", repeatedDetails.Text("failure_reason"));
        Assert.Equal("success", daily.Text("journal_result"));
        var processes = rows.Where(row => row!["event_id"]!.GetValue<int>() == 4688).ToArray();
        Assert.Equal(4, processes.Length);
        var starts = Assert.Single(processes, row => row!["journal_expandable"]!.GetValue<bool>())!;
        Assert.Equal(2L, starts["event_count"]!.GetValue<long>());
        Assert.Equal(11, (DateTimeOffset.Parse(starts.Text("last_seen_utc")!) - DateTimeOffset.Parse(starts.Text("first_seen_utc")!)).TotalSeconds);
        var process = starts["workstation_event"]!;
        Assert.Equal(@"C:\Users\example\AppData\Local\Editor\bin\abcdef12\editor.exe", process.Text("image_path"));
        Assert.Equal(@"C:\Windows\explorer.exe", process.Text("parent_image_path"));
        Assert.Equal(@"WS-WORKSPACE-001\user", process.Text("account"));
        Assert.Equal("editor.exe draft.txt", process.Text("command_line"));
        Assert.Single(processes, row => row!["workstation_event"]!["command_line"] is null);
        var resolved = Assert.Single(processes, row => row!["id"]!.GetValue<long>() == NativeWorkstationsReportFixture.ExactEvent + 9);
        Assert.EndsWith(@"\directory-user", resolved!["workstation_event"].Text("account"), StringComparison.Ordinal);
        Assert.Equal(@"WS-WORKSPACE-001\user", resolved["station_event"].Text("account"));
        Assert.Null(resolved["station_event"]!["logon_type"]);
        Assert.Equal(@"WS-WORKSPACE-001\user", resolved["workstation_event"].Text("initiator"));
        var device = Assert.Single(rows, row => row!["event_id"]!.GetValue<int>() == 6416)!["workstation_event"]!;
        Assert.Equal("DiskDrive", device.Text("device_class"));
        Assert.Equal("Example USB drive", device.Text("device_name"));
        Assert.All(rows, row => Assert.Null(row!["journal_finding_id"])); // No security.queue grant is borrowed.

        var activity = body["detail"]!["activity"]!;
        var firstPaint = (await Get(detailPath + "&detail_part=activity"))["detail"]!;
        Assert.True(JsonNode.DeepEquals(activity, firstPaint["activity"]));
        Assert.Empty(firstPaint["events"]!["items"]!.AsArray());
        var allEvents = (await Get(detailPath + "&detail_part=events&event_limit=200"))["detail"]!;
        Assert.Null(allEvents["activity"]);
        Assert.Null(allEvents["events"]!["journal_event_count"]);
        Assert.Equal(46L, allEvents["events"]!["items"]!.AsArray().Sum(row => row!.Number("event_count")));
        var program = Assert.Single(activity["programs"]!.AsArray())!;
        Assert.Equal(@"C:\Users\example\AppData\Local\Editor\bin\987654fa\editor.exe", program.Text("path"));
        Assert.Null(program.Text("severity"));
        Assert.Equal(2, program["paths"]!.AsArray().Count);
        Assert.Equal(5L, program["count"]!.GetValue<long>());
        Assert.Contains(@"WS-WORKSPACE-001\user", program["users"]!.AsArray().Select(user => user!.ToString()));
        var logons = activity["logons"]!.AsArray();
        var remote = Assert.Single(logons, logon => logon.Text("type") == "10")!;
        var failed = Assert.Single(logons, logon => logon.Text("type") == "3")!;
        Assert.Equal(37L, remote["count"]!.GetValue<long>());
        Assert.Equal(@"EXAMPLE\user", remote.Text("account"));
        Assert.Equal("192.0.2.41", Assert.Single(failed["sources"]!.AsArray())!.GetValue<string>());
        Assert.Equal(2L, failed["failures"]!.GetValue<long>());
        Assert.Equal("Example USB drive", Assert.Single(activity["devices"]!.AsArray()).Text("name"));
        Assert.Equal(new[] { "new_usb_storage", "remote_logon", "service_installed" },
            activity["notable"]!.AsArray().Select(row => row.Text("fact")));
        Assert.Equal("low", exact.Text("station_importance"));
        Assert.Equal("medium", daily.Text("station_importance"));
        Assert.Equal("medium", Assert.Single(rows, row => row!["event_id"]!.GetValue<int>() == 6416).Text("station_importance"));
        var importantLogon = Assert.Single(activity["notable"]!.AsArray(), row => row.Text("fact") == "remote_logon")!["logon"]!;
        Assert.Equal("192.0.2.41", importantLogon.Text("source"));
        Assert.Equal("10", importantLogon.Text("logon_type"));
        Assert.Equal("success", importantLogon.Text("result"));
        Assert.DoesNotContain("OTHER-SOURCE", activity.ToJsonString());

        var programPage = await Get(detailPath + "&event_limit=2&program="
            + Uri.EscapeDataString(@"c:/users/example/AppData/Local/Editor/bin/abcdef12/EDITOR.exe"));
        var filteredEvents = programPage["detail"]!["events"]!;
        Assert.Equal(5L, filteredEvents["journal_event_count"]!.GetValue<long>());
        Assert.Equal(2, filteredEvents["items"]!.AsArray().Count);
        Assert.All(filteredEvents["items"]!.AsArray(), row => Assert.Equal(4688, row!["event_id"]!.GetValue<int>()));
        string nextEvents = Uri.EscapeDataString(filteredEvents["next_cursor"]!.ToString());
        await Get(detailPath + "&event_limit=2&event_cursor=" + nextEvents, HttpStatusCode.BadRequest);
        Assert.Equal(5L, Assert.Single(programPage["detail"]!["activity"]!["programs"]!.AsArray())!["count"]!.GetValue<long>());

        // The public journal link uses the same source/window selection. The
        // trusted native server ID is an additional constraint inside detail.
        var parameters = body["detail"]!["related"]!["journal"]!["params"]!.AsObject();
        Assert.Equal(sample["source_instance_id"]!.ToString(), parameters["source_instance_id"]!.ToString());
        Assert.Equal("sli.workstations", parameters["source_plugin"]!.ToString());
        string linkQuery = string.Join('&', parameters.Select(pair => Uri.EscapeDataString(pair.Key) + "=" + Uri.EscapeDataString(pair.Value!.ToString())));
        await using (var journalHost = await ReportFixture.Start(facts.Value, definitions.Get("events.journal"), nativeReader: journal))
        {
            using var response = await journalHost.Client.GetAsync("/api/v2/reports/events.journal/data?" + linkQuery, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var linked = await ReportFixture.Body(response);
            Assert.Equal(46L, linked["journal_event_count"]!.GetValue<long>());
            Assert.DoesNotContain("OTHER-SOURCE", linked.ToJsonString());

        }
        var failures = await Get(detailPath + "&detail_part=events&view=authentication&failed_logons=" + failed.Text("failure_key"));
        Assert.Equal(2L, failures["detail"]!["events"]!["items"]!.AsArray().Sum(row => row!.Number("event_count")));
        Assert.All(failures["detail"]!["events"]!["items"]!.AsArray(), row => Assert.Equal(4625, row!["event_id"]!.GetValue<int>()));
        var authentication = await Get(detailPath + "&view=authentication");
        Assert.Equal(39L, authentication["detail"]!["events"]!["journal_event_count"]!.GetValue<long>());
        Assert.All(authentication["detail"]!["events"]!["items"]!.AsArray(), row => Assert.Contains(row!["event_id"]!.GetValue<int>(), new[] { 4624, 4625 }));
        await Get("/api/v2/reports/workstations.overview/export.csv?" + filter, HttpStatusCode.NotFound);

        Authorize(WorkstationWorkspaceTests.AuthorizedFacts(exact: false));
        var noEvidence = await Get(detailPath);
        Assert.Equal(46L, noEvidence["detail"]!["events"]!["journal_event_count"]!.GetValue<long>());
        var noEvidenceRows = noEvidence["detail"]!["events"]!["items"]!.AsArray();
        Assert.All(noEvidenceRows, row => Assert.False(row!["journal_evidence_available"]!.GetValue<bool>()));
        Assert.DoesNotContain("directory-user", noEvidenceRows.ToJsonString());
        Assert.DoesNotContain("stored_account", noEvidenceRows.ToJsonString());
        Assert.All(noEvidence["detail"]!["events"]!["items"]!.AsArray().Where(row => row!["event_id"]!.GetValue<int>() == 4688),
            row =>
            {
                Assert.EndsWith(@"\editor.exe", row!["workstation_event"].Text("image_path"), StringComparison.Ordinal);
                Assert.Null(row["workstation_event"]!["command_line"]);
            });

        // The compact events route reads the same principal/fields shape as the retained hot rows.
        await using (var addLogons = new NpgsqlCommand("""
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select e.event_id+v.ordinal,e.time_created_utc+v.ordinal*interval '1 second',v.kind,
                e.domain_id,'S-1-0-0',null,null,e.computer,
                jsonb_set(e.method,'{$principals}',jsonb_build_object('TargetUserSid',v.sid,'TargetUserName',v.name,
                    'TargetDomainName','example-ПК','SubjectUserName','operator','WorkstationName',split_part(e.computer,'.',1),'IpAddress',null)),
                '{}'::jsonb,jsonb_strip_nulls(jsonb_build_object('LogonType','2','Status','0xc000006d','SubStatus',v.substatus,
                    'AuthenticationPackageName','Negotiate'))
            from event_cold_facts e cross join (values
                (20,4625,'S-1-0-0','example-user','0xc000006a'),
                (21,4625,'S-1-0-0','disabled-user','0xc0000072'),
                (22,4624,'S-1-0-0','example-user',null),
                (23,4625,'S-1-5-21-100000001-200000002-300000003-4040',null,'0xc0000022')
            ) v(ordinal,kind,sid,name,substatus) where e.event_id=@base_event
            """, owner))
        {
            addLogons.Parameters.AddWithValue("base_event", NativeWorkstationsReportFixture.ExactEvent + 1);
            Assert.Equal(4, await addLogons.ExecuteNonQueryAsync(ct));
        }
        var readable = (await Get(detailPath + "&detail_part=events&event_limit=200"))["detail"]!["events"]!["items"]!.AsArray()
            .OfType<JsonObject>().ToArray();
        JsonNode Readable(string account, int code = 4625)
        {
            var matches = readable.Where(row => row.Number("event_id") == code && row["station_event"].Text("account") == account).ToArray();
            if (matches.Length != 1)
                Assert.Fail($"Expected one {code} for {account}. Observed "
                    + string.Join(", ", readable.Select(row => $"{row["event_id"]}/{row["station_event"].Text("account")}")));
            return matches[0];
        }
        var local = Readable(@"example-ПК\example-user")["station_event"]!;
        Assert.Equal(@"example-ПК\example-user", local.Text("account"));
        Assert.True(local["source_local"]!.GetValue<bool>());
        Assert.Equal("2", local.Text("logon_type"));
        Assert.Equal("неверный пароль", local.Text("failure_reason"));
        Assert.Equal("учётная запись отключена", Readable(@"example-ПК\disabled-user")["station_event"].Text("failure_reason"));
        Assert.Equal("success", Readable(@"example-ПК\example-user", 4624).Text("journal_result"));
        var sidOnly = Readable("S-1-5-21-100000001-200000002-300000003-4040")["station_event"]!;
        Assert.Equal("S-1-5-21-100000001-200000002-300000003-4040", sidOnly.Text("account"));
        Assert.Equal("0xC0000022", sidOnly.Text("failure_status"));
        Assert.Null(sidOnly["failure_reason"]);
        host.Client.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en");
        var english = (await Get(detailPath + "&detail_part=events&event_limit=200"))["detail"]!["events"]!["items"]!.AsArray();
        Assert.Contains(english, row => row!["station_event"].Text("failure_reason") == "incorrect password");
        host.Client.DefaultRequestHeaders.AcceptLanguage.Clear();

        Authorize(WorkstationWorkspaceTests.AuthorizedFacts(journal: false));
        var stationOnly = await Get(detailPath);
        Assert.Equal("denied", stationOnly["detail"]!["events"]!["state"]!.ToString());
        Assert.Null(stationOnly["detail"]!["activity"]);
        Assert.Null(stationOnly["detail"]!["events"]!["filtered_count"]);
        Assert.Empty(stationOnly["detail"]!["events"]!["items"]!.AsArray());
        Assert.False(stationOnly["detail"]!["related"]!["journal"]!["allowed"]!.GetValue<bool>());

        string sourceScope = "{\"mode\":\"restricted\",\"clauses\":[{\"source_instance_ids\":[\"" + sample["source_instance_id"] + "\"]}]}";
        Authorize(WorkstationWorkspaceTests.AuthorizedFacts(stationScope: sourceScope));
        var one = await Get("/api/v2/reports/workstations.overview/data?" + filter);
        Assert.True(one.Text("state") == "ok", one.ToJsonString());
        Assert.Equal(sample["station_id"]!.ToString(), Assert.Single(one["items"]!.AsArray())!["station_id"]!.ToString());
        Assert.Equal(1, one["filtered_count"]!.GetValue<int>());
        await Get(detailPath.Replace(sample["station_id"]!.ToString(), "41700000-0000-4000-8000-000000000002"), HttpStatusCode.NotFound);
        Authorize(WorkstationWorkspaceTests.AuthorizedFacts(stationScope: sourceScope, deniedAgent: sample["agent_id"]!.ToString()));
        var denied = await Get("/api/v2/reports/workstations.overview/data?" + filter);
        Assert.Empty(denied["items"]!.AsArray()); Assert.Equal(0, denied["filtered_count"]!.GetValue<int>());
        await Get(detailPath, HttpStatusCode.NotFound);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
