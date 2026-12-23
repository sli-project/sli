using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting;
using Sli.Server.Reporting.V2;
using SemanticDatabase = Sli.Server.Semantic.SemanticDatabase;
using Sli.Server.Tests.Reporting;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationWorkspaceTests(ITestOutputHelper output)
{
    const string Key = "workstations.overview";
    internal static AccessFacts Facts() => new(true, "viewer", [], [], [], [], [], [],
        [JsonSerializer.SerializeToElement(new
        {
            report_key = Key, version = 1, dataset_version = 1,
            fields_json = WorkstationReportContract.Fields.Select(category => new { category }),
            actions_json = new[] { "view" },
            definition_json = new { field_categories = WorkstationReportContract.Fields, actions = new[] { "view" } }
        })]);

    internal static AccessFacts AuthorizedFacts(string stationScope = "{\"kind\":\"all\"}",
        bool journal = true, bool exact = true, string? deniedAgent = null)
    {
        JsonElement J(object value) => JsonSerializer.SerializeToElement(value);
        string[] eventFields = ["technical", "security", "raw_evidence"];
        var capabilities = WorkstationReportContract.Fields.Select(field => "field." + field)
            .Concat(exact ? ["workstations.read", "field.raw_evidence", "evidence.exact"] : ["workstations.read"])
            .Select(capability => J(new { capability_key = capability, effect = "allow", scope_json = new { kind = "all" } })).ToList();
        if (deniedAgent is not null) capabilities.Add(J(new
        {
            capability_key = "workstations.read", effect = "deny", scope_json = new { kind = "agent", ids = new[] { deniedAgent } }
        }));
        JsonElement Grant(string key, string[] fields, string scope) => J(new
        {
            report_key = key, effect = "allow", field_categories = fields, allowed_actions = new[] { "view" }, scope_json = JsonNode.Parse(scope)
        });
        JsonElement Definition(string key, string[] fields) => J(new
        {
            report_key = key, version = 1, dataset_version = 1,
            fields_json = fields.Select(category => new { category }), actions_json = new[] { "view" },
            definition_json = new { field_categories = fields, actions = new[] { "view" } }
        });
        var grants = new List<JsonElement> { Grant(Key, WorkstationReportContract.Fields, stationScope) };
        if (journal) grants.Add(Grant("events.explorer", eventFields, "{\"kind\":\"all\"}"));
        return new(false, "viewer", [], [], capabilities, [], [], grants,
            [Definition(Key, WorkstationReportContract.Fields), Definition("events.explorer", eventFields)]);
    }

    static AccessDecision Access(AccessFacts facts) => new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
    internal static ReportQueryContext Context(string query = "", AccessFacts? facts = null)
    {
        var definition = new ReportDefinitionRegistry().Get(Key)!;
        var access = Access(facts ?? AuthorizedFacts());
        var (parameters, paging) = ReportParameters.Parse(definition, new QueryCollection(QueryHelpers.ParseQuery(query)),
            DateTimeOffset.Parse("2026-10-01T12:00:00Z"));
        return new(definition, access, new Principal("session", 7, "viewer"), parameters, paging,
            ReportScope.None, null, "view", _ => true, access.Reports.Single(report => report.ReportKey == Key).Grants);
    }

    static JsonObject Station() => new()
    {
        ["station_id"] = NativeWorkstationsReportFixture.Agent.ToString("D"),
        ["source_instance_id"] = NativeWorkstationsReportFixture.Source.ToString("D"), ["server_id"] = 12, ["domain_id"] = 7
    };

    [Theory]
    [InlineData("")]
    [InlineData("/data")]
    [InlineData("/rows/00000000-0000-4000-8000-000000000001/detail")]
    public async Task Native_overview_is_not_intercepted_by_frozen_family_routes(string action)
    {
        var definition = new ReportDefinitionRegistry().Get(Key)!;
        var reader = new ReportFixture.Reader { OwnerId = "sli.workstations", ReportKey = Key };
        await using var host = await ReportFixture.Start(Facts(), definition, suppliedReader: reader, workstationRoutes: true);
        using var response = await host.Client.GetAsync("/api/v2/reports/" + Key + action, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(action.Length == 0 ? 0 : 1, reader.Calls);
    }

    [Theory]
    [InlineData(25)]
    [InlineData(50)]
    [InlineData(100)]
    [InlineData(200)]
    public void Declared_workspace_admits_real_page_sizes(int limit)
    {
        var definition = new ReportDefinitionRegistry().Get(Key)!;
        var parsed = ReportParameters.Parse(definition, new QueryCollection(QueryHelpers.ParseQuery("limit=" + limit)));
        Assert.Equal(limit, parsed.Paging.Limit);
    }

    [Fact]
    public void Collection_profile_reports_only_the_effective_admitted_configuration()
    {
        var policy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);
        var profile = WorkstationWorkspaceReader.Profile(policy);
        Assert.Equal("supported", profile["state"]!.ToString());
        Assert.Equal(WorkstationJournalAdmission.EventIds, profile["event_ids"]!.AsArray().Select(id => id!.GetValue<int>()));
        Assert.Equal(new[] { "Security", "System", "Microsoft-Windows-Windows Defender/Operational" },
            profile["channels"]!.AsArray().Select(channel => channel!.ToString()));
        policy["deny_event_ids"] = new JsonArray(4624);
        policy["families"]!["local_admins"] = false;
        policy["family_filters"]!["protection"] = new JsonObject { ["deny_event_ids"] = new JsonArray(7045) };
        var limited = WorkstationWorkspaceReader.Profile(policy)["event_ids"]!.AsArray().Select(id => id!.GetValue<int>()).ToArray();
        Assert.DoesNotContain(4624, limited); Assert.DoesNotContain(4732, limited); Assert.DoesNotContain(4733, limited);
        Assert.DoesNotContain(7045, limited); Assert.Contains(5001, limited);
        var legacy = WorkstationWorkspaceReader.Profile(new JsonObject { ["allow_event_ids"] = new JsonArray(4104) });
        Assert.Equal("unsupported", legacy["state"]!.ToString()); Assert.Empty(legacy["event_ids"]!.AsArray());
        Assert.Equal("unbound", WorkstationWorkspaceReader.Profile(null)["state"]!.ToString());
    }

    [Fact]
    public void Event_admission_does_not_borrow_overview_or_separate_field_grants()
    {
        Assert.True(WorkstationWorkspaceReader.CanReadLocalAccounts(Access(AuthorizedFacts()), Station()));
        Assert.False(WorkstationWorkspaceReader.CanReadLocalAccounts(Access(AuthorizedFacts(exact: false)), Station()));
        Assert.False(WorkstationWorkspaceReader.CanReadLocalAccounts(Access(AuthorizedFacts(journal: false)), Station()));
        Assert.True(WorkstationWorkspaceReader.CanReadEvents(Access(AuthorizedFacts(exact: false)), Station()));
        Assert.False(WorkstationWorkspaceReader.CanReadEvents(Access(AuthorizedFacts(journal: false)), Station()));
        var facts = AuthorizedFacts();
        var eventGrant = JsonNode.Parse(facts.ReportAssignments[1].GetRawText())!.AsObject();
        JsonElement Partial(string field)
        {
            var grant = eventGrant.DeepClone().AsObject(); grant["field_categories"] = new JsonArray(field);
            return JsonSerializer.SerializeToElement(grant);
        }
        facts = facts with { ReportAssignments = [facts.ReportAssignments[0], Partial("security"), Partial("technical")] };
        Assert.False(WorkstationWorkspaceReader.CanReadLocalAccounts(Access(facts), Station()));
        Assert.False(WorkstationWorkspaceReader.CanReadEvents(Access(facts), Station()));
        var withoutBinding = Station(); withoutBinding["server_id"] = null;
        Assert.False(WorkstationWorkspaceReader.CanReadEvents(Access(AuthorizedFacts()), withoutBinding));
    }

    [Fact]
    public void Station_and_event_cursors_bind_principal_policy_window_and_selection()
    {
        var c = Context("search=WS&limit=200&event_limit=25");
        string cursor = ReportCursor.Encode(WorkstationWorkspaceReader.Binding(c, "stations"), NativeWorkstationsReportFixture.Agent.ToString("D"));
        Assert.Equal(NativeWorkstationsReportFixture.Agent.ToString("D"), ReportCursor.Decode(cursor, WorkstationWorkspaceReader.Binding(c, "stations")));
        foreach (var changed in new[]
        {
            Context("search=other&limit=200&event_limit=25"), Context("search=WS&limit=100&event_limit=25"),
            Context("search=WS&limit=200&period=24h&event_limit=25"),
            c with { Principal = new Principal("session", 8, "viewer") },
            c with { Access = Access(AuthorizedFacts(deniedAgent: NativeWorkstationsReportFixture.Agent.ToString("D"))) }
        }) Assert.Throws<ReportRequestException>(() => ReportCursor.Decode(cursor, WorkstationWorkspaceReader.Binding(changed, "stations")));

        var station = Station();
        string events = ReportCursor.Encode(WorkstationWorkspaceReader.Binding(c, "events", station), "journal-position");
        foreach (string changed in new[] { "search=WS&limit=200&event_limit=50", "search=WS&limit=200&event_limit=25&view=authentication", "search=WS&limit=200&event_limit=25&period=24h" })
            Assert.Throws<ReportRequestException>(() => ReportCursor.Decode(events, WorkstationWorkspaceReader.Binding(Context(changed), "events", station)));
        station["source_instance_id"] = Guid.NewGuid().ToString("D");
        Assert.Throws<ReportRequestException>(() => ReportCursor.Decode(events, WorkstationWorkspaceReader.Binding(c, "events", station)));
    }

    private sealed class Connections(NpgsqlDataSource pool, Guid ownerId) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = await pool.OpenConnectionAsync(ct);
            try
            {
                Assert.Equal(ownerId, await Ws.Scalar(db, "select id from sli_p04_test_owner", ct));
                await Ws.Exec(db, "set role adlog_user", ct);
                return db;
            }
            catch { await db.DisposeAsync(); throw; }
        }
    }

    // Capture the real seek and its bounds for EXPLAIN outside the timed HTTP request.
    private sealed class EventReads(IReportDatabase database, ITestOutputHelper output) : IReportDatabase
    {
        internal readonly List<(string Sql, object?[] Args)> Seeks = [];

        public async Task<IReportSession> OpenAsync(bool write, CancellationToken ct) =>
            new Session(await database.OpenAsync(write, ct), this, output);

        private sealed class Session(IReportSession inner, EventReads reads, ITestOutputHelper output) : IReportSession
        {
            public async Task<IReadOnlyList<JsonObject>> QueryAsync(string sql, IReadOnlyList<object?> values, CancellationToken ct)
            {
                var clock = Stopwatch.StartNew();
                var rows = await inner.QueryAsync(sql, values, ct);
                if (rows.Count == 1 && rows[0].ContainsKey("window_event"))
                    reads.Seeks.Add((sql, values.ToArray()));
                if (rows.Count == 1 && rows[0].ContainsKey("items"))
                    output.WriteLine($"Journal window: {clock.Elapsed.TotalMilliseconds:F1} ms");
                return rows;
            }

            public Task CommitAsync(CancellationToken ct) => inner.CommitAsync(ct);
            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }

    [Fact]
    public Task Events_page_seeks_only_authorized_channels_and_preserves_the_cursor() => EventsPageAsync(false);

    [Fact(Explicit = true)]
    public Task Events_page_at_stand_volume() => EventsPageAsync(true);

    private async Task EventsPageAsync(bool volume)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var migrations = await fixture.RollbackAfterAsync(640, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await NativeWorkstationsReportFixture.SeedAsync(owner, ct, count: 1);
        var end = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        int day = volume ? 350000 : 6000, week = volume ? 1340000 : 18000;
        await Ws.Exec(owner, """
            select create_event_storage_partitions(@p0::date-7,@p0::date-1);
            with channels as materialized (
                select e.*,k.kind,row_number() over(order by k.kind) as slot
                from event_cold_facts e cross join lateral unnest(case when e.event_id=@p3
                    then array[7040,7045] else array[1102,4698,4719,4720,4726,4732,4733,6416] end) k(kind)
                where e.event_id in (@p3,@p3+8)
            )
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 80000000-n,@p0 - case when n<@p1 then interval '1 minute'+interval '1439 minutes'*n/@p1
                else interval '1 day'+interval '6 days'*(n-@p1+1)/(@p2-@p1) end,
                kind,domain_id,computer,method,'{}',jsonb_build_object('Record',n)
            from generate_series(0,@p2-1) n join channels on slot=1+n%10;
            -- Neither a channel outside the grant nor another source can advance the window.
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 81000000+event_id,@p0-interval '1 second',event_kind,domain_id,computer,
                case when event_id=@p3 then method||'{"$channel":"Application"}' else method end,'{}','{}'
            from event_cold_facts where event_id in (@p3,@p3+3);
            analyze event_cold_facts;
            """, ct, end, day, week, NativeWorkstationsReportFixture.ExactEvent);

        await using var pool = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(fixture.Pg.ConnectionString)
            { Pooling = true, CommandTimeout = 0 }.ConnectionString);
        var connections = new Connections(pool, Assert.IsType<Guid>(await Ws.Scalar(owner, "select id from sli_p04_test_owner", ct)));
        var db = new ReportDatabase(connections);
        async Task<JsonNode> Explain(string sql, object?[] args)
        {
            await using var session = await db.OpenAsync(false, ct);
            var result = await session.QueryAsync("explain (analyze,buffers,timing off,format json) " + sql, args, ct);
            return result.Single()["QUERY PLAN"]![0]!;
        }
        if (volume)
        {
            // Original all-channel statement on the previous schema, over both sweep intervals.
            static string Last(string table) => $$"""
                (select time_created_utc from {{table}} h where time_created_utc>=@p0 and time_created_utc<@p1
                    and h.domain_id=@p2 and h.method->>'$server_id'=@p3
                    and h.method#>>'{$origin,source_instance_id}'=@p4 and h.method#>>'{$origin,plugin_id}'='sli.workstations'
                    and h.method->>'$channel'=any(@p5) order by time_created_utc desc limit 1)
                """;
            foreach (int days in new[] { 1, 7 })
            {
                var before = await Explain($"select greatest({Last("event_hot")},{Last("event_cold_facts")}) as window_event",
                    [end.AddDays(-days), end, sample.Number("domain_id"), sample["server_id"]!.ToString(),
                     sample.Text("source_instance_id"), WorkstationWorkspaceReader.JournalChannels]);
                output.WriteLine($"Before, {days}d: {before["Execution Time"]} ms");
            }
        }
        await fixture.Pg.ApplyMigrationsAsync(migrations.Order(), ct);
        var reads = new EventReads(db, output);
        var definitions = new ReportDefinitionRegistry();
        var facts = new ReportFixture.FactsRepo(AuthorizedFacts());
        var runner = new ReportRunner(reads);
        var semantic = new SemanticDatabase(connections);
        var journal = new EventsJournalReader(runner, facts, semantic, new BuiltinReportExports(runner, facts, null!, semantic));
        var reader = new WorkstationWorkspaceReader(connections, facts, journal, definitions);
        await using var host = await ReportFixture.Start(facts.Value, definitions.Get(Key), nativeReader: reader, workstationRoutes: true);

        var elapsed = new List<TimeSpan>();
        async Task<JsonNode> Page(int days, string? cursor = null, bool denySecurity = false)
        {
            reads.Seeks.Clear();
            string url = $"/api/v2/reports/{Key}/rows/{sample["station_id"]}/detail?detail_part=events&event_limit=50"
                + $"&domain={sample["domain_id"]}&period=custom&from={Uri.EscapeDataString(end.AddDays(-days).ToString("O"))}"
                + $"&to={Uri.EscapeDataString(end.ToString("O"))}"
                + (cursor is null ? "" : "&event_cursor=" + Uri.EscapeDataString(cursor));
            var clock = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync(url, ct);
            var body = await ReportFixture.Body(response);
            clock.Stop();
            output.WriteLine($"Events {days}d, cursor={cursor is not null}: {clock.Elapsed.TotalMilliseconds:F1} ms");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Null(body["detail"]!["failed_parts"]);
            var events = body["detail"]!["events"]!;
            Assert.True(events.Text("state") == "ok", events.ToJsonString());
            Assert.True(events["has_more"]!.GetValue<bool>());
            var expected = Enumerable.Range(0, 500).Where(n => !denySecurity || n % 10 >= 8);
            Assert.Equal(expected.Skip(cursor is null ? 0 : 50).Take(50).Select(n => 80000000L - n),
                events["items"]!.AsArray().Select(row => row.Number("id")));
            if (!denySecurity) elapsed.Add(clock.Elapsed);
            return events;
        }

        static IEnumerable<JsonNode> Nodes(JsonNode node)
        {
            yield return node;
            if (node["Plans"] is JsonArray children)
                foreach (var child in children)
                    foreach (var descendant in Nodes(child!)) yield return descendant;
        }
        async Task CheckSeek(bool hot)
        {
            var seek = Assert.Single(reads.Seeks);
            foreach (int days in new[] { 1, 7 })
            {
                seek.Args[0] = end.AddDays(-days);
                var plan = await Explain(seek.Sql, seek.Args);
                var limits = Nodes(plan["Plan"]!).Where(node => node.Text("Node Type") == "Limit").ToArray();
                Assert.NotEmpty(limits);
                var scans = limits.SelectMany(Nodes).Where(node => node["Relation Name"] is not null && node.Number("Actual Loops") > 0).ToArray();
                Assert.Contains(scans, node => node.Text("Relation Name")!.StartsWith("event_cold_facts", StringComparison.Ordinal));
                if (hot) Assert.Contains(scans, node => node.Text("Relation Name")!.StartsWith("event_hot", StringComparison.Ordinal));
                double rows = scans.Sum(node => node.Number("Actual Loops") * (node["Actual Rows"]!.GetValue<double>()
                    + (node["Rows Removed by Filter"]?.GetValue<double>() ?? 0)));
                output.WriteLine($"After, {days}d, hot={hot}: {plan["Execution Time"]} ms, {rows:F0} rows below LIMIT");
                Assert.True(rows <= 2 * WorkstationWorkspaceReader.JournalChannels.Length, $"Read {rows} rows");
            }
        }

        // Exercise a real channel denial and warm the HTTP and journal code before timing all channels.
        var all = facts.Value;
        host.Facts.Value = facts.Value = all with
        {
            DirectCapabilities = [.. all.DirectCapabilities, ReportFixture.J("""
                {"capability_key":"field.security","effect":"deny","scope_json":{"kind":"channel","values":["Security"]}}
                """)]
        };
        await Page(1, denySecurity: true);
        host.Facts.Value = facts.Value = all;
        var cold = await Page(7);
        await CheckSeek(false);
        var next = await Page(7, cold.Text("next_cursor"));
        // Attach stored hot copies as in WorkstationDetailPerformanceTests. Keep the newest row cold-only.
        string lower = end.AddDays(-1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        string upper = end.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        await Ws.Exec(owner, $$"""
            alter table event_hot detach partition event_hot_d{{lower.Replace("-", "")}};
            create table event_hot_fixture (like event_hot including defaults including constraints);
            insert into event_hot_fixture(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields
                from event_cold_facts where event_id between 79999800 and 79999999 or event_id>81000000;
            alter table event_hot_fixture owner to adlog_storage_owner;
            alter table event_hot attach partition event_hot_fixture for values from ('{{lower}} 00:00:00+00') to ('{{upper}} 00:00:00+00');
            analyze event_hot_fixture;
            """, ct);
        var mixed = await Page(7);
        await CheckSeek(true);
        Assert.True(JsonNode.DeepEquals(cold, mixed));
        Assert.True(JsonNode.DeepEquals(next, await Page(7, mixed.Text("next_cursor"))));
        await Page(1);
        if (volume) Assert.All(elapsed, time => Assert.True(time <= TimeSpan.FromSeconds(1), time.ToString()));
    }

    [Theory]
    [InlineData("source_instance_id=not-a-source")]
    [InlineData("domain=1&domain_id=2")]
    [InlineData("domain=999999999999999999999999")]
    [InlineData("event_limit=201")]
    public void Invalid_native_selection_is_rejected_before_querying(string query)
        => Assert.Throws<ReportRequestException>(() => WorkstationWorkspaceReader.Validate(Context(query), null));

    [Fact]
    public void CanReadChannel_resolves_identity_basic_from_workstations_report_not_events_explorer()
    {
        JsonElement J(object value) => JsonSerializer.SerializeToElement(value);
        // Real baseline.sql:9176 events.explorer definition does not declare identity_basic.
        string[] realExplorerFields = ["security", "technical", "raw_evidence"];
        JsonElement Definition(string key, string[] fields) => J(new
        {
            report_key = key, version = 1, dataset_version = 1,
            fields_json = fields.Select(category => new { category }), actions_json = new[] { "view" },
            definition_json = new { field_categories = fields, actions = new[] { "view" } }
        });
        JsonElement Grant(string key, string[] fields) => J(new
        {
            report_key = key, effect = "allow", field_categories = fields,
            allowed_actions = new[] { "view" }, scope_json = new { kind = "all" }
        });
        AccessDecision Compose(bool owner, bool hasIdentityCap, bool wsHasIdentityField, bool hasExplorer)
        {
            var caps = new List<string> { "field.security", "field.technical" };
            if (hasIdentityCap) caps.Add("field.identity_basic");
            var grants = new List<JsonElement>
            {
                Grant(Key, wsHasIdentityField ? WorkstationReportContract.Fields : ["technical", "security", "privilege"])
            };
            if (hasExplorer) grants.Add(Grant("events.explorer", realExplorerFields));
            var facts = new AccessFacts(owner, owner ? "admin" : "viewer", [], [],
                caps.Select(c => J(new { capability_key = c, effect = "allow", scope_json = new { kind = "all" } })).ToArray(),
                [], [], grants,
                [Definition(Key, WorkstationReportContract.Fields), Definition("events.explorer", realExplorerFields)]);
            return Access(facts);
        }

        var station = Station();
        // Authorized owner and non-owner with real baseline definitions must see identities.
        Assert.True(WorkstationWorkspaceReader.CanReadChannel(Compose(owner: true, true, true, true), station, "Security", identities: true));
        Assert.True(WorkstationWorkspaceReader.CanReadChannel(Compose(owner: false, true, true, true), station, "Security", identities: true));
        // Users missing field.identity_basic, missing identity_basic on workstations.overview, or missing events.explorer must NOT see identities.
        Assert.False(WorkstationWorkspaceReader.CanReadChannel(Compose(owner: false, hasIdentityCap: false, true, true), station, "Security", identities: true));
        Assert.True(WorkstationWorkspaceReader.CanReadChannel(Compose(owner: false, hasIdentityCap: false, true, true), station, "Security", identities: false));
        Assert.False(WorkstationWorkspaceReader.CanReadChannel(Compose(owner: false, true, wsHasIdentityField: false, true), station, "Security", identities: true));
        Assert.True(WorkstationWorkspaceReader.CanReadChannel(Compose(owner: false, true, wsHasIdentityField: false, true), station, "Security", identities: false));
        Assert.False(WorkstationWorkspaceReader.CanReadChannel(Compose(owner: false, true, true, hasExplorer: false), station, "Security", identities: true));
    }
}
