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
    private sealed class Connections(NpgsqlDataSource dataSource, Guid ownerId, List<JsonNode> plans, ITestOutputHelper output) : IPostgresConnectionFactory
    {
        internal bool CapturePlans { get; set; } = true;

        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = await dataSource.OpenConnectionAsync(ct);
            try
            {
                Assert.Equal(ownerId, await Ws.Scalar(db, "select id from sli_p04_test_owner", ct));
                if (CapturePlans)
                {
                    db.Notice += (_, args) =>
                    {
                        var message = args.Notice.MessageText;
                        int start = message.IndexOf("plan:\n{", StringComparison.Ordinal);
                        if (start < 0) return;
                        var plan = JsonNode.Parse(message[(start + 6)..])!;
                        if (!IsListPlan(plan)) return;
                        plans.Add(plan);
                        output.WriteLine(message[..start].TrimEnd());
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

    private static async Task SeedHistory(NpgsqlConnection db, JsonObject sample, DateTimeOffset from, CancellationToken ct)
    {
        var origin = new JsonObject { ["plugin_id"] = "sli.workstations", ["source_instance_id"] = sample.Text("source_instance_id") };
        var method = new JsonObject { ["$origin"] = origin, ["$server_id"] = sample.Number("server_id"),
            ["$channel"] = "Security", ["$provider"] = "Microsoft-Windows-Security-Auditing" };
        for (int day = 0; day < 7; day++)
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
                    jsonb_build_object('NewProcessName',case when @p0=6 and n=1 then 'D:\Temp\new.exe'
                        when @p0=0 and n=1 or @p0=6 and n=2 then 'D:\Temp\repeat.exe'
                        else 'C:\Program Files\Example\ordinary.exe' end,
                        'ProcessSignatureStatus',case when @p0=6 and n in (1,2) or n%10=0 then 'unsigned' else 'signed' end)
                from generate_series(1,case when @p0=6 then 6000 else 9000 end) n;
                alter table {{table}} owner to adlog_storage_owner;
                alter table event_hot attach partition {{table}} for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
                analyze {{table}};
                """, ct, day, start, sample.Number("domain_id"), sample.Text("host_name"), method);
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

    private static bool IsListPlan(JsonNode plan) => plan.Text("Query Text") is { } query
        && (query.Contains("workstation_row", StringComparison.Ordinal) || query.Contains("station_key", StringComparison.Ordinal));

    private static long Blocks(JsonNode node) => node.Number("Shared Hit Blocks") + node.Number("Shared Read Blocks");
    private static double Examined(JsonNode node)
    {
        double Read(string key) => node[key]?.GetValue<double>() ?? 0;
        return (Read("Actual Rows") + Read("Rows Removed by Filter")) * Read("Actual Loops");
    }
}
