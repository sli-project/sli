using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Gpo;
using Sli.Server.Infrastructure;
using Sli.Server.Storage.Direct;
using Sli.Server.Storage.EventReports;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Gpo;

public sealed class GpoPolicyEventTests(ITestOutputHelper output)
{
    private const string Key = "{8AB9311A-E5FB-4A5A-8FB7-027D1B877D6D}";
    private const string Different = "{6AC1786C-016F-11D2-945F-00C04FBBEAA1}";
    private const string Audit = "Microsoft-Windows-Security-Auditing";
    private static XElement Data(params (string Name, string Value)[] fields)
    {
        XNamespace ns = EventXml.Namespace;
        return new XElement(ns + "Event", new XElement(ns + "EventData", fields.Select(field =>
            new XElement(ns + "Data", new XAttribute("Name", field.Name), field.Value))));
    }

    [Theory]
    [InlineData(6144, "Security", Audit, "0")]
    [InlineData(6145, "Security", Audit, "5")]
    [InlineData(1058, "System", "Microsoft-Windows-GroupPolicy", "5")]
    public void Processing_events_are_admitted_and_retain_the_exact_short_evidence(int id, string channel, string provider, string code)
    {
        const string privateText = "private-policy-label";
        var evidence = id == 1058
            ? ("FilePath", @"\\dc.example.test\SYSVOL\example.test\Policies\" + Key + @"\gpt.ini")
            : ("GPOList", Key + " " + privateText);
        XNamespace ns = EventXml.Namespace;
        JsonObject Native(string log, string publisher)
        {
            var root = Data(evidence, ("ErrorCode", code));
            root.AddFirst(new XElement(ns + "System",
                new XElement(ns + "Provider", new XAttribute("Name", publisher)), new XElement(ns + "EventID", id),
                new XElement(ns + "EventRecordID", 24), new XElement(ns + "TimeCreated", new XAttribute("SystemTime", "2026-12-12T08:00:00Z")),
                new XElement(ns + "Channel", log), new XElement(ns + "Computer", "dc.example.test")));
            return EventXml.Parse(root.ToString(SaveOptions.DisableFormatting), "dc.example.test", "dc.example.test", log);
        }

        var catalog = EventCatalog.Load();
        var native = Native(channel, provider);
        Assert.True(catalog.AcceptsPayload(native));
        var row = Assert.IsType<ShortEventRow>(ShortEventRow.Create(24, 1, native, Direct4624Projection.Create(native), 2));
        Assert.Equal("fact", row.Layer);
        Assert.Equal(code, row.Fields["ErrorCode"]);
        var link = JsonNode.Parse(row.Method)!["$gpo"]!;
        Assert.Equal(Guid.Parse(Key).ToString("D"), Assert.Single(link["ids"]!.AsArray())!.ToString());
        Assert.DoesNotContain(privateText, link.ToJsonString());
        Assert.DoesNotContain("gpt.ini", link.ToJsonString());
        foreach (var invalid in new[] { Native(channel, "Microsoft-Windows-Eventlog"), Native(channel == "Security" ? "System" : "Security", provider) })
        {
            Assert.False(catalog.AcceptsPayload(invalid));
            Assert.Null(ShortEventRow.Create(24, 1, invalid, Direct4624Projection.Create(invalid), 2));
        }
    }

    [Theory]
    [InlineData(5136)]
    [InlineData(5137)]
    [InlineData(5141)]
    public void The_policy_dn_is_exact_and_the_author_requires_a_unique_subject(int id)
    {
        var dn = ("ObjectDN", $"CN={Key},CN=Policies,CN=System,DC=Example,DC=Test");
        var kind = ("ObjectClass", "groupPolicyContainer");
        var user = ("SubjectUserName", "actor");
        var domain = ("SubjectDomainName", "EXAMPLE");
        var sid = ("SubjectUserSid", "S-1-5-21-10001-10002-10003-1101");
        JsonObject? Project(XElement root) => GpoEventIdentity.Project(root, id, "Security", Audit);
        var raw = Data(kind, dn, ("ObjectGUID", Different), user, domain, sid);
        var fact = Assert.IsType<JsonObject>(Project(raw));
        Assert.Equal(Guid.Parse(Key).ToString("D"), Assert.Single(fact["ids"]!.AsArray())!.ToString());
        Assert.Equal("example.test", fact["domain"]!.ToString());
        Assert.True(fact["actor"]!.GetValue<bool>());
        Assert.False(Project(Data(kind, dn, user, domain, sid, user))!["actor"]!.GetValue<bool>());
        Assert.False(Project(Data(kind, dn, ("TargetUserName", "other")))!["actor"]!.GetValue<bool>());
        Assert.Null(Project(Data(kind, ("ObjectGUID", Key))));
        Assert.Null(Project(Data(kind, dn, dn)));
        Assert.Null(Project(Data(kind, ("ObjectDN", $"CN={Key},OU=Policies,CN=System,DC=example,DC=test"))));
        Assert.Null(Project(Data(("ObjectClass", "computer"), dn)));
        Assert.Null(GpoEventIdentity.Project(raw, id, "System", Audit));
        Assert.Null(GpoEventIdentity.Project(raw, id, "Security", "Other"));
    }

    [Theory]
    [InlineData(6144, "0")]
    [InlineData(6145, "1332")]
    public void Batch_results_require_consistent_status_and_complete_guid_tokens(int id, string code)
    {
        JsonObject? Project(string list, string result) => GpoEventIdentity.Project(Data(("GPOList", list),
            ("ErrorCode", result)), id, "Security", Audit);
        var fact = Assert.IsType<JsonObject>(Project($"{Different} Policy one\r\n{Key} Policy two", code));
        Assert.Equal(2, fact["ids"]!.AsArray().Count);
        Assert.DoesNotContain("Policy one", fact.ToJsonString());
        Assert.Null(Project($"{Key} test", id == 6144 ? "5" : "0"));
        Assert.Null(Project("Similar name " + Key, code));
        Assert.Null(Project(Key + "extra", code));
        Assert.Null(Project(Key, "invalid"));
    }

    [Theory]
    [InlineData(@"\\dc.example.test\SYSVOL\example.test\Policies\" + Key + @"\gpt.ini", true)]
    [InlineData(@"\\dc.example.test\SYSVOL\example.test\Policies\" + Key + @"\gpt.ini.bak", false)]
    [InlineData(@"\\dc.example.test\SYSVOL\example.test\Policies\" + Key + @"\Scripts\gpt.ini", false)]
    [InlineData(@"\\unrelated.example.net\SYSVOL\example.test\Policies\" + Key + @"\gpt.ini", false)]
    [InlineData(@"\\dc.example.test\unrelated\example.test\Policies\" + Key + @"\gpt.ini", false)]
    public void Read_failure_needs_the_policy_file_in_sysvol(string path, bool accepted)
    {
        var raw = Data(("FilePath", path), ("ErrorCode", "5"));
        Assert.Equal(accepted, GpoEventIdentity.Project(raw, 1058, "System", "Microsoft-Windows-GroupPolicy") is not null);
        Assert.Null(GpoEventIdentity.Project(raw, 1058, "Security", Audit));
    }

    private static AccessDecision Viewer(bool names, bool events = true, string scope = """{"kind":"all"}""")
    {
        var fields = new HashSet<string> { "security", "technical" };
        if (names) fields.Add("identity_basic");
        var caps = new CapabilityDecisionSet(false, new HashSet<string> { "events.view", "field.identity_basic", "field.security", "field.technical" },
            new HashSet<string>(), [], new Dictionary<string, JsonElement>());
        return new("viewer", caps, [new("events.explorer", events,
            [new(JsonSerializer.Deserialize<JsonElement>(scope), fields, new HashSet<string> { "view" }, 1, 1)])]);
    }

    [Theory]
    [InlineData("gpos", true, "1")]
    [InlineData("changes", false, "1")]
    [InlineData("changes", true, "0")]
    public void The_event_read_requires_a_policy_snapshot_and_explicit_request(string tab, bool exact, string flag)
    {
        var query = new Dictionary<string, Microsoft.Extensions.Primitives.StringValues> {
            ["tab"] = tab, ["policy_id"] = "synthetic-policy", ["domain"] = "1", ["policy_events"] = flag
        };
        if (exact) query["snapshot"] = Guid.NewGuid().ToString("D");
        Assert.Throws<ArgumentException>(() => GpoRequest.Parse(new Microsoft.AspNetCore.Http.QueryCollection(query), DateTimeOffset.UtcNow));
    }

    [Fact]
    public void Names_require_a_single_matching_grant_and_explicit_event_access()
    {
        Assert.True(GpoReadStore.CanReadEvent(Viewer(false), 1, 2, "Security"));
        Assert.False(GpoReadStore.CanReadEvent(Viewer(false), 1, 2, "Security", true));
        Assert.True(GpoReadStore.CanReadEvent(Viewer(true), 1, 2, "Security", true));
        Assert.False(GpoReadStore.CanReadEvent(Viewer(true, false), 1, 2, "Security"));
        var allowed = Viewer(true);
        var denied = allowed with { Capabilities = allowed.Capabilities with {
            Policies = [new CapabilityPolicy("field.identity_basic", "deny", true, true)]
        }};
        Assert.False(GpoReadStore.CanReadEvent(denied, 1, 2, "Security", true));
        Assert.True(GpoReadStore.CanReadEvent(denied, 1, 2, "Security"));
        denied = allowed with { Capabilities = allowed.Capabilities with {
            Policies = [new CapabilityPolicy("events.view", "deny", true, false,
                JsonSerializer.Deserialize<JsonElement>("""{"kind":"server","ids":[2]}"""))]
        }};
        Assert.False(GpoReadStore.CanReadEvent(denied, 1, 2, "Security"));
        Assert.True(GpoReadStore.CanReadEvent(denied, 1, 3, "Security"));
        Assert.False(GpoReadStore.CanReadEvent(Viewer(true, scope: """{"kind":"domain","ids":[2]}"""), 1, 2, "Security"));
        foreach (string field in new[] { "field.security", "field.technical" })
        {
            var deniesChannel = WithScope(allowed, field, "deny", new { kind = "channel", values = new[] { "Security" } });
            Assert.False(GpoReadStore.CanReadEvent(deniesChannel, 1, 2, "Security"));
            Assert.True(GpoReadStore.CanReadEvent(deniesChannel, 1, 2, "System"));
            var otherServer = WithScope(allowed, field, "allow", new { kind = "server", ids = new[] { 3L } });
            Assert.False(GpoReadStore.CanReadEvent(otherServer, 1, 2, "Security"));
            Assert.True(GpoReadStore.CanReadEvent(otherServer, 1, 3, "Security"));
            var owner = deniesChannel with { Capabilities = deniesChannel.Capabilities with { IsOwner = true } };
            Assert.True(GpoReadStore.CanReadEvent(owner, 1, 2, "Security", identity: true));
        }
    }

    private static AccessDecision WithScope(AccessDecision access, string capability, string effect, object scope)
    {
        var current = access.Capabilities;
        var capabilities = current.Capabilities.ToHashSet(StringComparer.Ordinal);
        if (effect == "allow") capabilities.Remove(capability);
        return access with { Capabilities = current with {
            Capabilities = capabilities,
            Policies = [.. current.Policies, new(capability, effect, true, false, JsonSerializer.SerializeToElement(scope))],
        }};
    }

    [Fact]
    public async Task Policy_events_require_matching_domain_channel_and_id_and_keep_the_original_time_window()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 588);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy:true);
        var recent = DateTimeOffset.UtcNow.AddMinutes(-2);
        var old = recent.AddDays(-2);
        async Task Write(int batch, int id, DateTimeOffset time, Dictionary<string, string> fields)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds:[id],
                registered:dc, eventChannel:id == 1058 ? "System" : "Security", nativeFields:fields, occurredAt:time,
                packetId:Guid.NewGuid(), sequence:batch, firstRecordId:batch * 10);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        Dictionary<string,string> Change(string guid, string domain) => new() {
            ["ObjectDN"] = $"CN={guid},CN=Policies,CN=System,DC={domain},DC=test", ["ObjectClass"] = "groupPolicyContainer",
            ["ObjectGUID"] = Different, ["SubjectUserName"] = "editor", ["SubjectDomainName"] = "EXAMPLE",
            ["SubjectUserSid"] = "S-1-5-21-10001-10002-10003-1101", ["AttributeValue"] = "never-return-raw"
        };
        await Write(1, 5136, old, Change(Key,"example"));
        await Write(2, 5141, recent, Change(Key,"foreign"));
        await Write(3, 5137, recent, Change(Different,"example"));
        await Write(4, 6144, recent, new() { ["ErrorCode"]="0", ["GPOList"]=Key + " never-return-raw" });
        await Write(5, 6145, recent, new() { ["ErrorCode"]="5", ["GPOList"]=Different + " Other " + Key + " Selected" });
        await Write(6, 1058, recent, new() { ["FilePath"]=@"\\dc.example.test\sysvol\example.test\Policies\" + Key + @"\gpt.ini", ["ErrorCode"]="5" });
        async Task<GpoEventFacts> Read(AccessDecision access, int hotDays = 1, DateTimeOffset? cutoff = null)
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
                ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:HotRetentionDays"] = hotDays.ToString() }).Build();
            return await new GpoReadStore(new PostgresConnectionFactory(config), config)
                .PolicyEventsAsync(access, 1, Guid.Parse(Key), old.AddHours(-1), cutoff ?? recent.AddMinutes(1), ct);
        }
        var predecessor = await Read(Viewer(true));
        string migration = Path.Combine(Sli.Server.Tests.Agents.PostCollectionPostgres.Repository(), "config/postgres_migrations/589_gpo_policy_event_reads.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var full = await Read(Viewer(true));
        Assert.True(JsonNode.DeepEquals(predecessor.Events, full.Events));
        await using var check = new NpgsqlCommand("""
            select exists(select from schema_migrations where version=589 and name='gpo_policy_event_reads')
               and exists(select from pg_index i where i.indexrelid='public.gpo_policy_event589'::regclass
                   and i.indrelid='public.event_cold_facts'::regclass and i.indisvalid and i.indisready and i.indnatts=3)
               and not exists(select from pg_inherits c where c.inhparent='public.event_cold_facts'::regclass
                   and not exists(select from pg_inherits a join pg_index i on i.indexrelid=a.inhrelid
                         where a.inhparent='public.gpo_policy_event589'::regclass and i.indrelid=c.inhrelid and i.indisvalid))
            """, owner);
        Assert.True((bool)(await check.ExecuteScalarAsync(ct))!);
        Assert.Equal("ok", full.State);
        Assert.Equal([1058, 5136, 6144, 6145], full.Events.Select(r => r!["event_id"]!.GetValue<int>()).Order());
        Assert.Equal(@"EXAMPLE\editor", Assert.Single(full.Events, r => r!["actor"] is not null)!["actor"]!.ToString());
        Assert.DoesNotContain("never-return-raw", full.Events.ToJsonString());
        Assert.True(JsonNode.DeepEquals(full.Events, (await Read(Viewer(true), 14)).Events));
        Assert.Single((await Read(Viewer(true), cutoff:recent.AddSeconds(-1))).Events);
        var masked = await Read(Viewer(false));
        Assert.Equal(4, masked.Events.Count);
        Assert.DoesNotContain("editor", masked.Events.ToJsonString());
        Assert.DoesNotContain("dc.example.test", masked.Events.ToJsonString());
        var identityDenied = WithScope(Viewer(true), "field.identity_basic", "deny", new { kind = "channel", values = new[] { "Security" } });
        var limitedIdentity = await Read(identityDenied);
        Assert.All(limitedIdentity.Events.Where(row => row!["channel"]!.ToString() == "Security"),
            row => { Assert.Null(row!["controller"]); Assert.Null(row["actor"]); });
        Assert.Equal("dc.example.test", Assert.Single(limitedIdentity.Events, row => row!["channel"]!.ToString() == "System")!["controller"]!.ToString());
        Assert.Empty((await Read(Viewer(false,false))).Events);
        var scoped = await Read(Viewer(false, scope: """{"kind":"channel","values":["System"]}"""));
        Assert.Equal("limited", scoped.State);
        Assert.Equal(1058, Assert.Single(scoped.Events)!["event_id"]!.GetValue<int>());
        var snapshot = GpoReportTests.ReviewSnapshot();
        snapshot["gpos"]![0]!["guid"] = Key;
        var selected = new GpoPolicySnapshot(Guid.NewGuid(), recent.AddMinutes(1), snapshot);
        var request = new GpoRequest("all", "", "changes", null, "asc", 500, null, "UTC", old.AddHours(-1), recent)
            { PolicyEvents = true, Access = Viewer(false), DomainId = 1, ExactSnapshot = selected.Id };
        var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user") }).Build();
        var store = new GpoReadStore(new PostgresConnectionFactory(cfg), cfg);
        Task<JsonObject> Card(AccessDecision viewer) => GpoPolicyCard.QueryAsync(store, new JsonObject { ["domain_id"] = 1L },
            snapshot, "synthetic-policy", request with { Access = viewer }, ct, selected);
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        var maskedCard = await Card(Viewer(false));
        output.WriteLine($"Policy card events {elapsed.ElapsedMilliseconds} ms");
        Assert.Equal("ok", maskedCard["coverage"]!["policy_events_state"]!.ToString());
        Assert.Equal(4, maskedCard["collections"]!["policy_events"]!.AsArray().Count);
        Assert.DoesNotContain("editor", maskedCard.ToJsonString());
        var denied = await Card(Viewer(false, false));
        Assert.Equal("restricted", denied["coverage"]!["policy_events_state"]!.ToString());
        foreach (string token in new[] { "editor", "never-return-raw", "dc.example.test", Key, "policy_events_manage", "server_id", "actor" })
            Assert.DoesNotContain(token, denied.ToJsonString());
        Assert.Empty(denied["collections"]!["policy_events"]!.AsArray());
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await using var removed = new NpgsqlCommand("""
            select to_regclass('public.gpo_policy_event589') is null and
                not exists(select from schema_migrations where version=589)
            """, owner);
        Assert.True((bool)(await removed.ExecuteScalarAsync(ct))!);
        Assert.True(JsonNode.DeepEquals(full.Events, (await Read(Viewer(true))).Events));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.True((bool)(await check.ExecuteScalarAsync(ct))!);

        var hidden = (Guid.NewGuid(), Guid.NewGuid(), 900002L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, hidden.Item1, hidden.Item2, hidden.Item3, hidden.Item4,
            "hidden.example.test", "Security", ct, "System", completePolicy: true);
        var hiddenRows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [5136], registered: hidden,
            eventChannel: "Security", nativeFields: Change(Key, "example"), occurredAt: old.AddMinutes(1),
            packetId: Guid.NewGuid(), sequence: 1, firstRecordId: 99, hostName: "hidden.example.test");
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, hiddenRows, ct);

        var deniedTechnical = WithScope(Viewer(true), "field.technical", "deny", new { kind = "server", ids = new[] { hidden.Item3 } });
        var scopedController = await Read(deniedTechnical);
        Assert.Equal("limited", scopedController.State);
        Assert.True(JsonNode.DeepEquals(full.Events, scopedController.Events));
        Assert.DoesNotContain("hidden", scopedController.Events.ToJsonString());
        var otherDomain = WithScope(Viewer(true), "field.security", "allow", new { kind = "domain", ids = new[] { 2L } });
        Assert.Equal("restricted", (await Read(otherDomain)).State);

        var everywhereOwner = deniedTechnical with { Capabilities = deniedTechnical.Capabilities with { IsOwner = true } };
        Assert.Contains((await Read(everywhereOwner)).Events, row => row!["controller"]?.ToString() == "hidden.example.test");
    }

    [Fact(Explicit = true)]
    [Trait("Kind", "Volume")]
    public async Task Measure_a_ninety_day_policy_window_under_concurrent_writes()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 588);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(db, Guid.NewGuid(), Guid.NewGuid(), 900001L,
            1L, "dc.example.test", "Security", ct, "System", completePolicy:true);
        // Shadow just the two fact relations in this disposable cluster. LIKE
        // reproduces their installed indexes without firing ingestion triggers.
        await using var seed = new NpgsqlCommand("""
            create schema gpo_benchmark;
            set search_path=gpo_benchmark,public;
            create table event_hot (like public.event_hot including indexes including defaults);
            create table event_cold_facts (like public.event_cold_facts including indexes including defaults)
                partition by range(time_created_utc);
            do $$ declare edge timestamptz := now()-interval '76 days 12 hours';
            begin
              execute format('create table cold_old partition of event_cold_facts for values from (minvalue) to (%L)',edge);
              execute format('create table cold_recent partition of event_cold_facts for values from (%L) to (maxvalue)',edge);
            end $$;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select n, now()-interval '14 days'*(n::float8/50001),4624,1,'dc.example.test',
                    '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$server_id":900001}',
                    '{}','{}' from generate_series(1,50000) n;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select 50000+n, now()-interval '14 days'-interval '75 days'*(n::float8/1685834),
                    case when n%421458=0 or n%70=0 then 5136 when n%4=0 then 4728 else 4732 end,
                    1,'dc.example.test',
                    '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$server_id":900001}'::jsonb ||
                       case when n%421458=0 then '{"$gpo":{"domain":"example.test","ids":["8ab9311a-e5fb-4a5a-8fb7-027d1b877d6d"]}}'::jsonb
                            else '{}'::jsonb end,
                    '{}',jsonb_build_object('padding',repeat('x',1040)) from generate_series(1,1685833) n;
            analyze event_hot;
            analyze event_cold_facts;
            """, db) { CommandTimeout = 0 };
        await seed.ExecuteNonQueryAsync(ct);
        await using var sizes = new NpgsqlCommand("""
            select concat(pg_relation_size('cold_old'), '/', pg_relation_size('cold_recent'), '/',
                          pg_total_relation_size('cold_old')+pg_total_relation_size('cold_recent'))
            """, db);
        output.WriteLine($"Heap old/recent, total with indexes {await sizes.ExecuteScalarAsync(ct)}");
        var now = DateTimeOffset.UtcNow;
        var servers = new long[] { 900001L };
        await using var query = new NpgsqlCommand("explain (analyze, buffers, format json) " + GpoReadStore.PolicyEventsSql, db) { CommandTimeout = 120 };
        foreach (object item in new object[] { now.AddDays(-14), 1L, now.AddDays(-90), now, servers, servers,
                     Guid.Parse(Key).ToString("D"), servers, servers, 101 })
            query.Parameters.Add(new NpgsqlParameter { Value = item });
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        int batches = 0;
        async Task Writer()
        {
            await using var writer = await fixture.Pg.OpenAsync(ct);
            while (!stop.IsCancellationRequested)
            {
                await using var insert = new NpgsqlCommand("""
                    insert into gpo_benchmark.event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                    select 2000000+$1*16+n,now()-interval '20 days',4728,1,'dc.example.test','{}','{}','{}'
                    from generate_series(1,16) n
                    """, writer) { CommandTimeout = 120 };
                insert.Parameters.Add(new NpgsqlParameter { Value = batches });
                await insert.ExecuteNonQueryAsync(ct);
                Interlocked.Increment(ref batches);
                await Task.Delay(25, ct);
            }
        }
        var concurrent = Writer();
        try
        {
            for (int i = 0; i < 12; i++)
            {
                if (i == 6)
                {
                    int before = Volatile.Read(ref batches);
                    var timer = System.Diagnostics.Stopwatch.StartNew();
                    foreach (string table in new[] { "cold_old", "cold_recent" })
                    {
                        await using var index = new NpgsqlCommand($"""
                            create index concurrently gpo_{table} on gpo_benchmark.{table} (domain_id,time_created_utc desc,event_id desc)
                               where event_kind in (5136,5137,5141,6144,6145,1058) and method ? '$gpo'
                            """, db) { CommandTimeout = 0 };
                        await index.ExecuteNonQueryAsync(ct);
                    }
                    output.WriteLine($"Build {timer.ElapsedMilliseconds} ms, concurrent commits {Volatile.Read(ref batches)-before}");
                    await using var size = new NpgsqlCommand("select pg_relation_size('gpo_cold_old') + pg_relation_size('gpo_cold_recent')",db);
                    output.WriteLine($"Index bytes {await size.ExecuteScalarAsync(ct)}");
                }
                bool hit = i % 2 != 0;
                query.Parameters[6].Value = Guid.Parse(hit ? Key : Different).ToString("D");
                var result = JsonNode.Parse((string)(await query.ExecuteScalarAsync(ct))!)![0]!;
                Assert.Equal(hit ? 4d : 0d, result["Plan"]!["Actual Rows"]!.GetValue<double>());
                output.WriteLine($"Hit={hit} planning {result["Planning Time"]} ms, execution {result["Execution Time"]} ms");
                if (i is 0 or 6) Describe(result["Plan"]!);
                // Avoid repeatedly scanning a cold multi-gigabyte heap after
                // a slow first pair. The application deadline stays at 2 s.
                if (i == 1 && result["Execution Time"]!.GetValue<double>() > 2000) i = 5;
            }
        }
        finally
        {
            stop.Cancel();
            await concurrent;
        }
        Assert.True(batches > 0);
        output.WriteLine($"Concurrent commits {batches}");
        void Describe(JsonNode node)
        {
            if (node["Relation Name"] is {} relation)
                output.WriteLine($"{relation} {node["Node Type"]} {node["Index Name"]} filtered={node["Rows Removed by Filter"]}");
            if (node["Plans"] is JsonArray plans) foreach (var child in plans) Describe(child!);
        }
    }

    [Fact]
    public async Task Policy_events_seek_by_event_kind_across_partitions_with_200k_other_events()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true);

        var now = DateTimeOffset.UtcNow.AddMinutes(-1);
        var from = now.AddDays(-7);
        var to = now.AddMinutes(1);
        await using (var parts = new NpgsqlCommand("select public.create_event_storage_partitions($1, $2)", owner))
        {
            parts.Parameters.AddWithValue(DateOnly.FromDateTime(from.UtcDateTime));
            parts.Parameters.AddWithValue(DateOnly.FromDateTime(to.UtcDateTime));
            await parts.ExecuteNonQueryAsync(ct);
        }

        await using (var noise = new NpgsqlCommand("""
            insert into public.event_hot(event_id, time_created_utc, event_kind, domain_id, computer, method, outcome, fields)
            select 1000000 + n,
                   $1 + ($2 - $1) * (n::float8 / 200001),
                   4624,
                   1,
                   'dc.example.test',
                   '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$server_id":900001}'::jsonb,
                   '{}'::jsonb,
                   '{}'::jsonb
            from generate_series(1, 200000) n
            """, owner) { CommandTimeout = 120 })
        {
            noise.Parameters.AddWithValue(from);
            noise.Parameters.AddWithValue(now);
            await noise.ExecuteNonQueryAsync(ct);
        }

        var policyGuid = Guid.Parse(Key).ToString("D");
        var six = new (int Kind, string Channel, string Provider, DateTimeOffset Time, string GpoJson)[]
        {
            (5136, "Security", Audit, from.AddHours(6), $$"""{"ids":["{{policyGuid}}"],"domain":"example.test","actor":true}"""),
            (5137, "Security", Audit, from.AddDays(1).AddHours(6), $$"""{"ids":["{{policyGuid}}"],"domain":"example.test","actor":true}"""),
            (5141, "Security", Audit, from.AddDays(2).AddHours(6), $$"""{"ids":["{{policyGuid}}"],"domain":"example.test","actor":true}"""),
            (6144, "Security", Audit, from.AddDays(3).AddHours(6), $$"""{"ids":["{{policyGuid}}"]}"""),
            (6145, "Security", Audit, from.AddDays(4).AddHours(6), $$"""{"ids":["{{policyGuid}}"]}"""),
            (1058, "System", "Microsoft-Windows-GroupPolicy", from.AddDays(5).AddHours(6), $$"""{"ids":["{{policyGuid}}"],"domain":"example.test"}"""),
        };
        for (int i = 0; i < six.Length; i++)
        {
            var item = six[i];
            var method = new JsonObject
            {
                ["$channel"] = item.Channel,
                ["$provider"] = item.Provider,
                ["$server_id"] = dc.Item3,
                ["$gpo"] = JsonNode.Parse(item.GpoJson),
                ["$principals"] = new JsonObject { ["SubjectDomainName"] = "EXAMPLE", ["SubjectUserName"] = "editor" },
            };
            await using var insert = new NpgsqlCommand("""
                insert into public.event_hot(event_id, time_created_utc, event_kind, domain_id, computer, method, outcome, fields)
                values($1, $2, $3, 1, 'dc.example.test', $4::jsonb, '{}'::jsonb, '{}'::jsonb)
                """, owner);
            insert.Parameters.AddWithValue(2000000L + i);
            insert.Parameters.AddWithValue(item.Time);
            insert.Parameters.AddWithValue(item.Kind);
            insert.Parameters.AddWithValue(method.ToJsonString());
            await insert.ExecuteNonQueryAsync(ct);
        }

        await using (var analyze = new NpgsqlCommand("analyze public.event_hot; analyze public.event_cold_facts;", owner) { CommandTimeout = 60 })
            await analyze.ExecuteNonQueryAsync(ct);

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:HotRetentionDays"] = "14"
        }).Build();
        var result = await new GpoReadStore(new PostgresConnectionFactory(config), config)
            .PolicyEventsAsync(Viewer(true), 1, Guid.Parse(Key), from, to, ct);
        Assert.Equal("ok", result.State);
        Assert.False(result.Truncated);
        Assert.Equal([1058, 6145, 6144, 5141, 5137, 5136],
            result.Events.Select(row => row!["event_id"]!.GetValue<int>()).ToArray());

        await using var readerConn = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await readerConn.OpenAsync(ct);
        await using var tx = await readerConn.BeginTransactionAsync(ct);
        await using (var setup = new NpgsqlCommand("set transaction read only; set local jit=off", readerConn, tx))
            await setup.ExecuteNonQueryAsync(ct);
        var servers = new[] { dc.Item3 };
        await using var explain = new NpgsqlCommand("explain (analyze, buffers, format json) " + GpoReadStore.PolicyEventsSql, readerConn, tx)
            { CommandTimeout = 60 };
        foreach (object arg in new object[] { EventReadService.ShortBoundary(config), 1L, from, to, servers, servers,
                     policyGuid, servers, servers, 101 })
            explain.Parameters.Add(new NpgsqlParameter { Value = arg });
        var planRoot = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!;
        await tx.CommitAsync(ct);

        double totalRowsRead = 0;
        var eventScans = new List<string>();
        void Inspect(JsonNode node)
        {
            string? relation = node["Relation Name"]?.GetValue<string>();
            string? nodeType = node["Node Type"]?.GetValue<string>();
            string? indexName = node["Index Name"]?.GetValue<string>();
            string? indexCond = node["Index Cond"]?.GetValue<string>();
            // Skip the controller EXISTS lookup by primary key on the small servers table.
            if (indexCond is not null && relation != "servers")
                Assert.DoesNotContain("$server_id", indexCond, StringComparison.OrdinalIgnoreCase);
            if (indexName is not null && (indexName.Contains("event_hot", StringComparison.OrdinalIgnoreCase)
                || indexName.Contains("event_cold", StringComparison.OrdinalIgnoreCase)))
                Assert.DoesNotContain("server", indexName, StringComparison.OrdinalIgnoreCase);
            if (relation is not null && (relation.StartsWith("event_hot", StringComparison.Ordinal)
                || relation.StartsWith("event_cold_facts", StringComparison.Ordinal)))
            {
                double actual = node["Actual Rows"]?.GetValue<double>() ?? 0;
                double filtered = node["Rows Removed by Filter"]?.GetValue<double>() ?? 0;
                double rechecked = node["Rows Removed by Index Recheck"]?.GetValue<double>() ?? 0;
                double loops = node["Actual Loops"]?.GetValue<double>() ?? 1;
                double read = (actual + filtered + rechecked) * loops;
                totalRowsRead += read;
                eventScans.Add($"{relation} {nodeType} idx={indexName} cond={indexCond} read={read}");
                Assert.DoesNotContain("server", indexName ?? "", StringComparison.OrdinalIgnoreCase);
            }
            if (node["Plans"] is JsonArray children)
                foreach (var child in children) Inspect(child!);
        }
        Inspect(planRoot["Plan"]!);
        output.WriteLine($"Execution {planRoot["Execution Time"]} ms, totalRowsRead={totalRowsRead}");
        foreach (string scan in eventScans) output.WriteLine(scan);
        Assert.Equal(6d, planRoot["Plan"]!["Actual Rows"]!.GetValue<double>());
        Assert.True(totalRowsRead <= 500, $"Expected at most 500 rows read, got {totalRowsRead}:\n{string.Join('\n', eventScans)}");
    }

    [Fact]
    public async Task Policy_events_cover_truncation_hot_cold_dedup_rights_and_domain_isolation()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        var dc1 = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        var dc2 = (Guid.NewGuid(), Guid.NewGuid(), 900002L, 1L);
        var dcOther = (Guid.NewGuid(), Guid.NewGuid(), 900004L, 2L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc1.Item1, dc1.Item2, dc1.Item3, dc1.Item4,
            "dc1.example.test", "Security", ct, "System", completePolicy: true);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc2.Item1, dc2.Item2, dc2.Item3, dc2.Item4,
            "dc2.example.test", "Security", ct, "System", completePolicy: true);
        await using (var extra = new NpgsqlCommand("""
            insert into public.servers(id, domain_id, hostname, role, is_active)
            values(900003, 1, 'member.example.test', 'member_server', true);
            insert into public.domains(id, forest_id, fqdn, netbios_name)
            select 2, forest_id, 'other.example.test', 'OTHER' from public.domains where id = 1;
            """, owner))
            await extra.ExecuteNonQueryAsync(ct);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dcOther.Item1, dcOther.Item2, dcOther.Item3, dcOther.Item4,
            "dc.other.example.test", "Security", ct, "System", completePolicy: true);

        var now = DateTimeOffset.UtcNow.AddMinutes(-1);
        await using (var parts = new NpgsqlCommand("select public.create_event_storage_partitions($1, $2)", owner))
        {
            parts.Parameters.AddWithValue(DateOnly.FromDateTime(now.AddDays(-6).UtcDateTime));
            parts.Parameters.AddWithValue(DateOnly.FromDateTime(now.AddMinutes(5).UtcDateTime));
            await parts.ExecuteNonQueryAsync(ct);
        }

        async Task InsertRow(string table, long eventId, DateTimeOffset time, int kind, long domainId, long serverId,
            string host, string channel, string provider, Guid policy, string? gpoDomain, bool actor = false)
        {
            var gpo = new JsonObject { ["ids"] = new JsonArray(policy.ToString("D")) };
            if (gpoDomain is not null) gpo["domain"] = gpoDomain;
            if (actor) gpo["actor"] = true;
            var method = new JsonObject
            {
                ["$channel"] = channel,
                ["$provider"] = provider,
                ["$server_id"] = serverId,
                ["$gpo"] = gpo,
                ["$principals"] = new JsonObject { ["SubjectDomainName"] = "EXAMPLE", ["SubjectUserName"] = "alice" },
            };
            await using var cmd = new NpgsqlCommand($$"""
                insert into public.{{table}}(event_id, time_created_utc, event_kind, domain_id, computer, method, outcome, fields)
                values($1, $2, $3, $4, $5, $6::jsonb, '{}'::jsonb, '{}'::jsonb)
                """, owner);
            cmd.Parameters.AddWithValue(eventId);
            cmd.Parameters.AddWithValue(time);
            cmd.Parameters.AddWithValue(kind);
            cmd.Parameters.AddWithValue(domainId);
            cmd.Parameters.AddWithValue(host);
            cmd.Parameters.AddWithValue(method.ToJsonString());
            await cmd.ExecuteNonQueryAsync(ct);
        }

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:HotRetentionDays"] = "1"
        }).Build();
        var store = new GpoReadStore(new PostgresConnectionFactory(config), config);

        // 1. 101 events of one code + 1 newer event of another: newer one is present, truncated is true.
        var truncPolicy = Guid.NewGuid();
        for (int i = 0; i < 101; i++)
            await InsertRow("event_hot", 3000000L + i, now.AddMinutes(-200 + i), 5136, 1, dc1.Item3,
                "dc1.example.test", "Security", Audit, truncPolicy, "example.test", actor: true);
        await InsertRow("event_hot", 3000200L, now.AddMinutes(-1), 5137, 1, dc1.Item3,
            "dc1.example.test", "Security", Audit, truncPolicy, "example.test", actor: true);
        var truncated = await store.PolicyEventsAsync(Viewer(true), 1, truncPolicy, now.AddDays(-1), now.AddMinutes(1), ct);
        Assert.True(truncated.Truncated);
        Assert.Equal(100, truncated.Events.Count);
        Assert.Equal(5137, truncated.Events[0]!["event_id"]!.GetValue<int>());
        Assert.All(truncated.Events, row =>
            Assert.Equal(["actor", "channel", "controller", "event_id", "observed_at"],
                row!.AsObject().Select(pair => pair.Key).Order(StringComparer.Ordinal).ToArray()));

        // 2. Event in hot and cold comes once; events only in cold come.
        var dedupPolicy = Guid.NewGuid();
        await InsertRow("event_hot", 4000001L, now.AddHours(-1), 5136, 1, dc1.Item3,
            "dc1.example.test", "Security", Audit, dedupPolicy, "example.test", actor: true);
        await InsertRow("event_cold_facts", 4000001L, now.AddHours(-1), 5136, 1, dc1.Item3,
            "dc1.example.test", "Security", Audit, dedupPolicy, "example.test", actor: true);
        await InsertRow("event_cold_facts", 4000002L, now.AddHours(-2), 6144, 1, dc1.Item3,
            "dc1.example.test", "Security", Audit, dedupPolicy, null);
        await InsertRow("event_cold_facts", 4000003L, now.AddDays(-3), 1058, 1, dc1.Item3,
            "dc1.example.test", "System", "Microsoft-Windows-GroupPolicy", dedupPolicy, "example.test");
        await InsertRow("event_hot", 4000004L, now.AddDays(-4), 5137, 1, dc1.Item3,
            "dc1.example.test", "Security", Audit, dedupPolicy, "example.test", actor: true);
        await InsertRow("event_cold_facts", 4000004L, now.AddDays(-4), 5137, 1, dc1.Item3,
            "dc1.example.test", "Security", Audit, dedupPolicy, "example.test", actor: true);
        var dedup = await store.PolicyEventsAsync(Viewer(true), 1, dedupPolicy, now.AddDays(-5), now.AddMinutes(1), ct);
        Assert.False(dedup.Truncated);
        Assert.Equal([5136, 6144, 1058, 5137], dedup.Events.Select(row => row!["event_id"]!.GetValue<int>()).ToArray());

        // 3. Rights and domain isolation (including same policy GUID in another domain and non-DC server).
        var sharedPolicy = Guid.NewGuid();
        await InsertRow("event_hot", 5000001L, now.AddMinutes(-10), 5136, 1, dc1.Item3,
            "dc1.example.test", "Security", Audit, sharedPolicy, "example.test", actor: true);
        await InsertRow("event_hot", 5000002L, now.AddMinutes(-20), 1058, 1, dc1.Item3,
            "dc1.example.test", "System", "Microsoft-Windows-GroupPolicy", sharedPolicy, "example.test");
        await InsertRow("event_hot", 5000003L, now.AddMinutes(-30), 6144, 1, dc2.Item3,
            "dc2.example.test", "Security", Audit, sharedPolicy, null);
        await InsertRow("event_hot", 5000004L, now.AddMinutes(-40), 6144, 1, 900003L,
            "member.example.test", "Security", Audit, sharedPolicy, null);
        await InsertRow("event_hot", 5000005L, now.AddMinutes(-5), 5136, 2, dcOther.Item3,
            "dc.other.example.test", "Security", Audit, sharedPolicy, "other.example.test", actor: true);
        await InsertRow("event_hot", 5000006L, now.AddMinutes(-15), 6144, 2, dcOther.Item3,
            "dc.other.example.test", "Security", Audit, sharedPolicy, null);

        var allDomain1 = await store.PolicyEventsAsync(Viewer(true), 1, sharedPolicy, now.AddDays(-1), now.AddMinutes(1), ct);
        Assert.Equal("ok", allDomain1.State);
        Assert.Equal([5136, 1058, 6144], allDomain1.Events.Select(row => row!["event_id"]!.GetValue<int>()).ToArray());
        Assert.DoesNotContain("member.example.test", allDomain1.Events.ToJsonString());
        Assert.DoesNotContain("dc.other.example.test", allDomain1.Events.ToJsonString());

        var onlySecurity = await store.PolicyEventsAsync(Viewer(true, scope: """{"kind":"channel","values":["Security"]}"""),
            1, sharedPolicy, now.AddDays(-1), now.AddMinutes(1), ct);
        Assert.Equal("limited", onlySecurity.State);
        Assert.Equal([5136, 6144], onlySecurity.Events.Select(row => row!["event_id"]!.GetValue<int>()).ToArray());

        var onlySystem = await store.PolicyEventsAsync(Viewer(true, scope: """{"kind":"channel","values":["System"]}"""),
            1, sharedPolicy, now.AddDays(-1), now.AddMinutes(1), ct);
        Assert.Equal("limited", onlySystem.State);
        Assert.Equal([1058], onlySystem.Events.Select(row => row!["event_id"]!.GetValue<int>()).ToArray());

        var oneController = await store.PolicyEventsAsync(Viewer(true, scope: """{"kind":"server","ids":[900001]}"""),
            1, sharedPolicy, now.AddDays(-1), now.AddMinutes(1), ct);
        Assert.Equal("limited", oneController.State);
        Assert.Equal([5136, 1058], oneController.Events.Select(row => row!["event_id"]!.GetValue<int>()).ToArray());
        Assert.DoesNotContain("dc2.example.test", oneController.Events.ToJsonString());

        var withoutIdentity = await store.PolicyEventsAsync(Viewer(false), 1, sharedPolicy, now.AddDays(-1), now.AddMinutes(1), ct);
        Assert.Equal(3, withoutIdentity.Events.Count);
        Assert.All(withoutIdentity.Events, row => { Assert.Null(row!["controller"]); Assert.Null(row["actor"]); });

        var otherDomainScope = await store.PolicyEventsAsync(Viewer(true, scope: """{"kind":"domain","ids":[2]}"""),
            1, sharedPolicy, now.AddDays(-1), now.AddMinutes(1), ct);
        Assert.Equal("restricted", otherDomainScope.State);
        Assert.Empty(otherDomainScope.Events);

        var domain2 = await store.PolicyEventsAsync(Viewer(true), 2, sharedPolicy, now.AddDays(-1), now.AddMinutes(1), ct);
        Assert.Equal("ok", domain2.State);
        Assert.Equal([5136, 6144], domain2.Events.Select(row => row!["event_id"]!.GetValue<int>()).ToArray());
        Assert.All(domain2.Events, row => Assert.Equal("dc.other.example.test", row!["controller"]!.ToString()));
    }

    private sealed class CapturingLogger : ILogger
    {
        public List<(LogLevel Level, Exception? Exception, string Message)> Entries { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, exception, formatter(state, exception)));
    }

    private sealed class StubPolicyEventsStore(Func<CancellationToken, Task<GpoEventFacts>> handler)
        : IGpoReadStore, IGpoPolicyEvents
    {
        public Task<JsonObject> PairAsync(long[]? domains, CancellationToken ct) => throw new NotImplementedException();
        public Task<JsonObject> GraphAsync(JsonObject snapshot, long[]? domains, CancellationToken ct) => throw new NotImplementedException();
        public Task<JsonObject> HistoryAsync(long[]? domains, DateTimeOffset from, DateTimeOffset to, string query, CancellationToken ct) => throw new NotImplementedException();
        public Task<JsonObject> PolicyHistoryAsync(long[] domains, DateTimeOffset from, DateTimeOffset to, string policyId, string guid, CancellationToken ct) => throw new NotImplementedException();
        public Task<GpoEventFacts> PolicyEventsAsync(AccessDecision access, long domain, Guid policy,
            DateTimeOffset from, DateTimeOffset to, CancellationToken ct) => handler(ct);
    }

    [Fact]
    public async Task Policy_events_report_database_error_log_safely_and_rethrow_cancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        var now = DateTimeOffset.UtcNow;
        var snapshot = GpoReportTests.ReviewSnapshot();
        snapshot["gpos"]![0]!["guid"] = Key;
        snapshot["gpos"]![0]!["display_name"] = "Confidential Policy Name";
        snapshot["gpos"]![0]!["owner"] = new JsonObject { ["name"] = "EXAMPLE\\secret-owner" };
        var selected = new GpoPolicySnapshot(Guid.NewGuid(), now, snapshot);
        var request = new GpoRequest("all", "", "changes", null, "asc", 500, null, "UTC", now.AddDays(-7), now)
            { PolicyEvents = true, Access = Viewer(true), DomainId = 1, ExactSnapshot = selected.Id };
        var pair = new JsonObject { ["domain_id"] = 1L };

        var logger = new CapturingLogger();
        var failing = new StubPolicyEventsStore(_ => throw new NpgsqlException("database unavailable"));
        var errored = await GpoPolicyCard.QueryAsync(failing, pair, snapshot, "synthetic-policy", request, ct, selected, logger);
        Assert.Equal("error", errored["state"]!.ToString());
        Assert.Equal("error", errored["coverage"]!["policy_events_state"]!.ToString());
        Assert.Empty(errored["collections"]!["policy_events"]!.AsArray());
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Error, entry.Level);
        Assert.IsType<NpgsqlException>(entry.Exception);
        foreach (string sensitive in new[] { "Confidential Policy Name", "secret-owner", "dc.example.test", Key, Guid.Parse(Key).ToString("D") })
            Assert.DoesNotContain(sensitive, entry.Message, StringComparison.OrdinalIgnoreCase);

        var cancelLogger = new CapturingLogger();
        using var cts = new CancellationTokenSource();
        var cancelling = new StubPolicyEventsStore(token =>
        {
            cts.Cancel();
            token.ThrowIfCancellationRequested();
            return Task.FromResult(new GpoEventFacts("ok", []));
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            GpoPolicyCard.QueryAsync(cancelling, pair, snapshot, "synthetic-policy", request, cts.Token, selected, cancelLogger));
        Assert.Empty(cancelLogger.Entries);

        var unavailable = new StubPolicyEventsStore(_ => Task.FromResult(new GpoEventFacts("unavailable", [])));
        var noDc = await GpoPolicyCard.QueryAsync(unavailable, pair, snapshot, "synthetic-policy", request, ct, selected, cancelLogger);
        Assert.Equal("unavailable", noDc["coverage"]!["policy_events_state"]!.ToString());
        Assert.Empty(cancelLogger.Entries);

        var services = new ServiceCollection();
        var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
            ["ConnectionStrings:Sli"] = "Host=127.0.0.1;Database=sli;Username=adlog_user"
        }).Build();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(cfg);
        services.AddSingleton<IPostgresConnectionFactory>(new PostgresConnectionFactory(cfg));
        services.AddGpoReports();
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        var resolved = Assert.IsType<GpoReadStore>(scope.ServiceProvider.GetRequiredService<IGpoReadStore>());
        Assert.NotNull(resolved.Logger);
    }
}
