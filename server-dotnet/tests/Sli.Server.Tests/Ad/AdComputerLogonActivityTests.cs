using System.Text.Json.Nodes;
using System.Diagnostics;
using Microsoft.AspNetCore.Http;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Tests.Agents;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

// Keep other test collections from competing with the timed PostgreSQL scans.
[CollectionDefinition("AD computer logon performance", DisableParallelization = true)]
public sealed class AdComputerLogonPerformanceCollection;

[Collection("AD computer logon performance")]
public sealed class AdComputerLogonActivityTests(ITestOutputHelper output)
{
    [Fact]
    public void Logons_accept_the_computers_domain_and_keep_the_exact_period_and_scope()
    {
        var request = new DefaultHttpContext().Request;
        request.QueryString = new("?domain=2&period=custom&from=2026-11-01T00:00:00Z&to=2026-11-08T00:00:00Z");
        var parsed = AdV2Endpoints.Parse(request, "ad.computer-logons", "view", [2, 3]);
        Assert.Equal(new long[] { 2 }, parsed.Domains);
        Assert.Equal(DateTimeOffset.Parse("2026-11-01T00:00:00Z"), parsed.Params["period"]!.Time("from_utc"));
        Assert.Equal(DateTimeOffset.Parse("2026-11-08T00:00:00Z"), parsed.Params["period"]!.Time("to_utc"));
        Assert.Throws<AdAccessException>(() => AdV2Endpoints.Parse(request, "ad.computer-logons", "view", [3]));
        request.QueryString = new("?domain=2&domain_id=3");
        Assert.Throws<AdInputException>(() => AdV2Endpoints.Parse(request, "ad.computer-logons", "view", [2, 3]));
    }

    [Fact]
    public async Task Workstation_logons_filter_before_paging_and_keep_every_source_event()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            create table domains (id bigint primary key, fqdn text, is_archived boolean not null default false);
            insert into domains(id,fqdn) values (1, 'example.test'), (2, 'second.example.test');
            create table servers (id bigint primary key, domain_id bigint, hostname text, fqdn text, role text);
            insert into servers values
                (9, 1, 'LAB-DC01', 'lab-dc01.example.test', 'domain_controller'),
                (10, 2, 'LAB-DC01', 'lab-dc01.example.test', 'domain_controller'),
                (11, 1, 'LAB-WS01', 'lab-ws01.example.test', 'workstation'),
                (12, 1, 'LAB-WS02', 'lab-ws02.example.test', 'workstation');
            create table event_hot (
                event_id bigint, time_created_utc timestamptz, event_kind int, domain_id bigint,
                computer text, method jsonb, fields jsonb, outcome jsonb, source_sha256 bytea, actor text, target text, source text,
                primary key(time_created_utc,event_id)
            ) partition by range(time_created_utc);
            create table event_hot_fixture partition of event_hot default;
            create table event_cold_facts (like event_hot);
            create table event_cold_daily (day date, grouping_key bytea, domain_id bigint, event_kind int,
                computer text, method jsonb, outcome jsonb, event_count bigint, first_seen_utc timestamptz,
                last_seen_utc timestamptz, actor text, target text, source text);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,fields,outcome,source_sha256)
            select id, stamp::timestamptz, kind, domain, computer,
                   jsonb_build_object('$server_id', server, '$channel', 'Security', '$provider', 'Microsoft-Windows-Security-Auditing',
                       '$principals', jsonb_build_object('TargetUserName', account, 'TargetDomainName', 'EXAMPLE',
                           'TargetUserSid', 'S-1-5-21-100000001-200000002-300000003-' || sid,
                           'WorkstationName', 'LAB-WS01', 'IpAddress', '192.0.2.22')),
                   null, jsonb_build_object('LogonType', logon_type), decode(repeat('ab', 32), 'hex')
            from (values
                (101, '2026-11-01T10:00:00Z', 4624, 1, 11, 'LAB-WS01', 'alice', 1101, '2'),
                (102, '2026-11-01T11:00:00.123456Z', 4624, 1, 11, 'lab-ws01.example.test.', 'Alice', 1101, '10'),
                (103, '2026-11-01T11:30:00Z', 4624, 1, 11, 'LAB-WS01', 'bob', 1102, '2'),
                (104, '2026-11-01T12:00:00Z', 4624, 1, 9, 'LAB-DC01', 'alice', 1101, '10'),
                (105, '2026-11-01T12:00:00Z', 4624, 1, 9, 'LAB-SRV01', 'alice', 1101, '10'),
                (106, '2026-11-01T12:00:00Z', 4624, 1, 12, 'LAB-WS02', 'alice', 1101, '5'),
                (107, '2026-11-01T12:00:00Z', 4624, 2, 10, 'LAB-WS01', 'alice', 1101, '10'),
                (108, '2026-11-04T00:00:00Z', 4624, 1, 11, 'LAB-WS01', 'alice', 1101, '10'),
                (109, '2026-11-01T12:00:00Z', 4624, 1, 11, 'LAB-WS03', 'alice', 1101, '10'),
                (110, '2026-11-01T12:00:00Z', 4625, 1, 11, 'LAB-WS01', 'alice', 1101, '10')
            ) as fixture(id, stamp, kind, domain, server, computer, account, sid, logon_type);
            """, ct);
        var inventory = Obj(new
        {
            domain_id = 1, fqdn = "example.test", source_state = "complete", observed_at_utc = Iso(DateTimeOffset.UtcNow),
            entity_ids = new Dictionary<string, long>
            {
                ["00000000-0000-4000-8000-000000000001"] = 1, ["00000000-0000-4000-8000-000000000002"] = 2,
                ["00000000-0000-4000-8000-000000000003"] = 3, ["00000000-0000-4000-8000-000000000004"] = 4,
                ["00000000-0000-4000-8000-000000000005"] = 5
            },
            snapshot = new
            {
                metadata = new { collection_status = "complete" },
                objects = new[]
                {
                    Computer(1, "LAB-WS01", "Windows 11 Pro"),
                    Computer(2, "LAB-WS02", "Windows 11 Pro"),
                    Computer(3, "LAB-WS03", "Windows 10 Pro"),
                    Computer(4, "LAB-SRV01", "Windows Server 2022"),
                    Computer(5, "LAB-DC01", "Windows Server 2022"),
                    Computer(6, "LAB-WS04", "Windows 11 Pro")
                }
            }
        });
        static object Computer(int number, string name, string os) => new
        {
            objectGuid = $"00000000-0000-4000-8000-{number:D12}", name, operatingSystem = os,
            dNSHostName = name.ToLowerInvariant() + ".example.test", userAccountControl = number == 5 ? 8192 : 4096,
        };
        var users = JsonNode.Parse("""
            {"domain_id":1,"snapshot":{"users":[
              {"sid":"S-1-5-21-100000001-200000002-300000003-1101","displayName":"Alice Morgan"}
            ]}}
            """)!.AsObject();
        var request = new AdV2Request("ad.computer-logons", "view", null, [1],
            Obj(new { period = new { from_utc = "2026-11-01T00:00:00Z", to_utc = "2026-11-04T00:00:00Z" } }),
            "table", null, false, 1, null, "UTC");
        var boundary = DateTimeOffset.Parse("2026-10-31T00:00:00Z");
        Task<JsonObject> Read(AdV2Request input) => AdLogonReports.ReadStoredAsync(db, input, [inventory], [users], ct, boundary);
        var first = await Read(request);
        Assert.Equal(3, first.Int("filtered_count"));
        var station = Assert.Single(first["items"]!.AsArray());
        Assert.Equal("LAB-WS01", station.Text("display_name"));
        Assert.Equal(3L, station.Int("login_count"));
        Assert.Equal("2026-11-04T00:00:00Z", first["window"].Text("to_utc_exclusive"));
        var second = await Read(request with { Cursor = first.Text("next_cursor") });
        var empty = Assert.Single(second["items"]!.AsArray());
        Assert.Equal("LAB-WS02", empty.Text("display_name"));
        Assert.Equal("empty_unverified", empty.Text("observation_state"));
        Assert.Equal(0, empty.Int("login_count"));
        Assert.Null(empty!["last_observed_logon_at_utc"]);
        var third = await Read(request with { Cursor = second.Text("next_cursor") });
        var missing = Assert.Single(third["items"]!.AsArray());
        Assert.Equal("LAB-WS03", missing.Text("display_name"));
        Assert.Equal("not_collected", missing.Text("observation_state"));
        Assert.Null(missing!["login_count"]);
        Assert.Null(third.Text("next_cursor"));

        JsonObject filter = request.Params.DeepClone().AsObject();
        filter["user"] = "Morgan";
        var matchingStation = Assert.Single((await Read(request with { Params = filter }))["items"]!.AsArray());
        Assert.Equal(2L, matchingStation.Int("login_count"));
        var detail = request with { Action = "detail", Row = station.Text("computer_key"), Params = filter };
        var newer = await Read(detail);
        var observation = Assert.Single(newer["items"]!.AsArray());
        Assert.Equal("EXAMPLE\\Alice", observation.Text("user_name"));
        Assert.Equal("Alice Morgan", observation.Text("user_display_name"));
        Assert.Equal("2026-11-01T11:00:00.123456Z", observation.Text("observed_at_utc"));
        Assert.Equal(102L, observation.Int("source_event_id"));
        var older = await Read(detail with { Cursor = newer.Text("next_cursor") });
        Assert.Equal(101L, Assert.Single(older["items"]!.AsArray()).Int("source_event_id"));
        Assert.Null(older.Text("next_cursor"));
        Assert.Equal("not_collected", (await Read(detail with { Row = "3" })).Text("state"));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => Read(detail with { Row = "4" }));
        await Assert.ThrowsAsync<AdInputException>(() => Read(detail with { Params = request.Params, Cursor = newer.Text("next_cursor") }));
        var observedOnly = request.Params.DeepClone().AsObject();
        observedOnly["with_logons"] = "yes";
        Assert.Equal(1, (await Read(request with { Params = observedOnly })).Int("filtered_count"));

        await PostCollectionPostgres.Sql(db, "insert into event_hot select 201,time_created_utc,event_kind,domain_id,computer,method,fields,outcome,source_sha256,actor,target,source from event_hot where event_id=102", ct);
        var grouped = Assert.Single((await Read(detail))["items"]!.AsArray());
        Assert.Equal(2L, grouped.Int("logon_count"));
        Assert.Equal(2L, grouped.Int("repeat_count"));
        Assert.Equal([201L, 102L], grouped!["source_event_ids"]!.AsArray().Select(value => value!.GetValue<long>()));
        var noEvidence = Assert.Single((await Read(detail with { Principal = new("", 0, "operator") }))["items"]!.AsArray());
        Assert.Equal(2L, noEvidence.Int("repeat_count"));
        Assert.Null(noEvidence!["source_event_id"]);
        Assert.Null(noEvidence["source_event_ids"]);
        Assert.Equal(grouped.Text("row_id"), noEvidence.Text("row_id"));

        await PostCollectionPostgres.Sql(db, """
            insert into servers values(13, 1, 'TEST-ПК', 'test-pc.example.test', 'workstation');
            insert into event_hot
            select 10000+n,time_created_utc,event_kind,domain_id,'TEST-ПК',
                jsonb_set(method,'{$server_id}','13'),fields,outcome,source_sha256,actor,target,source
            from event_hot cross join generate_series(1,3000) n where event_id=102;
            insert into event_hot
            select 50000+n,time_created_utc,4625,domain_id,computer,method,fields,outcome,source_sha256,actor,target,source
            from event_hot cross join generate_series(1,100000) n where event_id=102;
            create index event_hot_fixture_report_coverage on event_hot(domain_id,event_kind,time_created_utc desc,event_id desc);
            analyze event_hot_fixture;
            """, ct);
        var stationParams = request.Params.DeepClone().AsObject();
        stationParams["q"] = "TEST-ПК";
        stationParams["with_logons"] = "yes";
        var standalone = Assert.Single((await Read(request with { Params = stationParams }))["items"]!.AsArray());
        Assert.Equal("server:13", standalone.Text("computer_key"));
        Assert.Null(standalone!["entity_id"]);
        Assert.Equal(3000, standalone.Int("login_count"));
        var standaloneDetail = await Read(detail with { Row = "server:13", Params = stationParams });
        Assert.Single(standaloneDetail["items"]!.AsArray());
        Assert.True(standaloneDetail["has_more"]!.GetValue<bool>());

        await using var plan = new NpgsqlCommand("explain (analyze, buffers, format json) " + AdLogonReports.StoredMatching
            + " select count(*) from matching", db);
        foreach (object parameter in new object[] { new long[] { 1 }, request.Params["period"]!.Time("from_utc"),
            request.Params["period"]!.Time("to_utc"),
            """{"destinations":[{"domain_id":1,"entity_id":-13,"server_id":"13","outside_ad":false,"aliases":["test-пк","test-pc.example.test"]}]}""",
            "{}", "", false, boundary })
            plan.Parameters.Add(new NpgsqlParameter { Value = parameter });
        var explain = (string)(await plan.ExecuteScalarAsync(ct))!;
        var summary = JsonNode.Parse(explain)![0]!;
        var root = summary["Plan"]!;
        long buffers = root.Int("Shared Hit Blocks") + root.Int("Shared Read Blocks");
        output.WriteLine($"Computer logon lookup visited {buffers} PostgreSQL buffers in {summary["Execution Time"]} ms.");
        Assert.True(buffers is >= 1 and <= 2000, explain);

        await CheckWorkgroupHistory(db, ct);
    }

    private async Task CheckWorkgroupHistory(NpgsqlConnection db, CancellationToken ct)
    {
        await using var seed = new NpgsqlCommand("""
            insert into domains values (3, 'workstations.invalid', true);
            insert into servers
            select id,3,case id when 21 then 'USER-ПК' else 'TEST-PC'||id end,
                   case id when 21 then 'user-пк' else 'test-pc'||id||'.workstations.invalid' end,'workstation'
            from generate_series(21,25) id;
            create temporary table workgroup_fixture (like event_hot);
            insert into workgroup_fixture
            select 1000000 + station*100000 + day*2000 + logon,
                   '2026-11-01T00:00:00Z'::timestamptz + make_interval(days => day, secs => logon),
                   4624,3,case station when 21 then 'USER-ПК' else 'TEST-PC'||station||'.example.test' end,
                   jsonb_build_object('$server_id',station,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                       '$origin',jsonb_build_object('plugin_id','sli.workstations'),
                       '$principals',jsonb_build_object('TargetDomainName',case station when 21 then 'USER-ПК' else 'TEST-PC'||station end,
                           'TargetUserName',case logon when 1 then 'machine$' when 2 then 'СИСТЕМА' else 'user' end,
                           'TargetUserSid','S-1-5-21-100000001-200000002-300000003-1101')),
                   '{}'::jsonb,jsonb_build_object('LogonType',case logon when 2 then '5' else '2' end,
                       'TargetLogonId',least(logon,1901)),
                   null,null,null,null
            from generate_series(21,25) station
            cross join generate_series(0,29) day cross join generate_series(1,2000) logon;
            insert into event_cold_daily
            select (time_created_utc at time zone 'UTC')::date,
                   sha256(convert_to(jsonb_build_array(computer,method,outcome)::text,'UTF8')),
                   domain_id,event_kind,computer,method,outcome,count(*),min(time_created_utc),max(time_created_utc),null,null,null
            from workgroup_fixture
            group by (time_created_utc at time zone 'UTC')::date,domain_id,event_kind,computer,method,outcome;
            insert into event_hot select * from workgroup_fixture where time_created_utc>='2026-11-17T00:00:00Z';
            insert into event_cold_facts
            select * from workgroup_fixture where event_id=3159999;
            insert into event_cold_facts
            select id,'2026-11-10T00:00:01Z',event_kind,domain_id,computer,method,fields,outcome,source_sha256,actor,target,source
            from workgroup_fixture cross join generate_series(4000000,4000001) id where event_id=3159999;
            analyze event_hot_fixture;
            analyze event_cold_daily;
            """, db) { CommandTimeout = 0 };
        await seed.ExecuteNonQueryAsync(ct);
        var period = Obj(new { period = new { from_utc = "2026-11-01T00:00:00Z", to_utc = "2026-12-01T00:00:00Z" },
            with_logons = "yes" });
        var request = new AdV2Request("ad.computer-logons", "view", null, [1], period, "table", null, false, 50, null, "UTC")
        {
            WorkgroupDomains = [3]
        };
        var boundary = DateTimeOffset.Parse("2026-11-17T00:00:00Z");
        var conflictingName = JsonNode.Parse("""
            {"domain_id":3,"snapshot":{"users":[{"sid":"S-1-5-21-100000001-200000002-300000003-1101","displayName":"Other identity"}]}}
            """)!.AsObject();
        Task<JsonObject> Read(AdV2Request input) => AdLogonReports.ReadStoredAsync(db, input, [], [conflictingName], ct, boundary);
        var directory = Obj(new {
            domain_id = 1, fqdn = "example.test", observed_at_utc = Iso(boundary), source_state = "complete",
            entity_ids = new { synthetic = 800 }, snapshot = new { objects = new[] {
                new { objectGuid = "synthetic", name = "user-пк$", dnsHostName = "user-пк.example.test", userAccountControl = 4096 }
            } }
        });
        var joined = await AdLogonReports.ReadStoredAsync(db, request, [directory], [], ct, boundary);
        var station = Assert.Single(joined["items"]!.AsArray(), row => row.Int("entity_id") == 800);
        Assert.False(station!["outside_ad"]!.GetValue<bool>());
        Assert.Equal(1, station.Int("domain_id"));
        Assert.Equal(30 * 1998 + 2, station.Int("login_count"));
        var timings = new List<TimeSpan>();
        foreach (int days in new[] { 30, 7 })
        {
            foreach (bool onlyObserved in new[] { true, false })
            {
                var parameters = Obj(new { period = new { from_utc = Iso(DateTimeOffset.Parse("2026-12-01T00:00:00Z").AddDays(-days)),
                    to_utc = "2026-12-01T00:00:00Z" }, with_logons = onlyObserved ? "yes" : "no" });
                var started = Stopwatch.StartNew();
                var result = await Read(request with { Params = parameters });
                started.Stop();
                timings.Add(started.Elapsed);
                output.WriteLine($"{days}-day first page, only with logons={onlyObserved}, took {started.Elapsed.TotalMilliseconds:F1} ms.");
                var stations = result["items"]!.AsArray();
                var workgroupStations = stations.Where(row => row!["outside_ad"]!.GetValue<bool>()).ToArray();
                var adStations = stations.Where(row => !row!["outside_ad"]!.GetValue<bool>()).ToArray();
                Assert.Equal(onlyObserved ? [] : new[] { "server:11", "server:12", "server:13" },
                    adStations.Select(row => row.Text("computer_key")).Order(StringComparer.Ordinal));
                Assert.All(adStations, row =>
                {
                    Assert.Equal(1, row.Int("domain_id"));
                    Assert.Equal("not_collected", row.Text("observation_state"));
                    Assert.Null(row!["login_count"]);
                });
                Assert.Equal(5, workgroupStations.Length);
                Assert.Contains(workgroupStations, row => row.Text("display_name") == "USER-ПК");
                Assert.All(workgroupStations, row =>
                {
                    Assert.Equal("observed", row.Text("observation_state"));
                    Assert.Null(row!["domain_name"]);
                    Assert.Null(row["dns_host_name"]);
                    Assert.Equal(days * 1998 + (days == 30 && row.Text("computer_key") == "server:21" ? 2 : 0), row.Int("login_count"));
                });
            }
        }
        var services = period.DeepClone().AsObject();
        services["service_logons"] = "yes";
        Assert.Equal(30 * 2000 + 2, (await Read(request with { Params = services }))["items"]!.AsArray()
            .Single(row => row.Text("computer_key") == "server:21").Int("login_count"));
        await using var plan = new NpgsqlCommand("explain (analyze, buffers, summary, format json) "
            + AdLogonReports.StoredStationPage(descending: false, hasCursor: false), db);
        var planStations = Enumerable.Range(21, 5).Select(id => new
        {
            entity_id = -id, domain_id = 3, display_name = id == 21 ? "USER-ПК" : "TEST-PC" + id, outside_ad = true
        }).ToArray();
        var planDestinations = planStations.Select(station => new
        {
            station.domain_id, station.entity_id, station.outside_ad, server_id = (-station.entity_id).ToString(),
            aliases = new[] { station.display_name.ToLowerInvariant() }
        });
        var planScope = Obj(new { stations = planStations, destinations = planDestinations }).ToJsonString();
        foreach (object parameter in new object[] { new long[] { 3 }, period["period"]!.Time("from_utc"),
            period["period"]!.Time("to_utc"), planScope, "{}", "", false, boundary, true, 51 })
            plan.Parameters.Add(new NpgsqlParameter { Value = parameter });
        var explain = (string)(await plan.ExecuteScalarAsync(ct))!;
        var summary = JsonNode.Parse(explain)![0]!;
        var planningMs = summary["Planning Time"]!.GetValue<double>();
        output.WriteLine($"PostgreSQL first-page plan {planningMs:F3} ms, execution {summary["Execution Time"]} ms.");
        Assert.InRange(planningMs, 0, 150);
        Assert.All(timings, elapsed => Assert.True(elapsed < TimeSpan.FromSeconds(3), explain));
        Assert.Equal(5, (await Read(request with { Domains = [1, 2] })).Int("filtered_count"));
        Assert.Empty((await Read(request with { WorkgroupDomains = [] }))["items"]!.AsArray());
        var historicalPeriod = Obj(new { period = new { from_utc = "2026-11-10T00:00:00Z", to_utc = "2026-11-11T00:00:00Z" },
            user = "USER-ПК\\user" });
        var detail = request with { Action = "detail", Row = "server:21", Params = historicalPeriod, Limit = 1 };
        var historical = Assert.Single((await Read(detail))["items"]!.AsArray());
        Assert.Equal(@"USER-ПК\user", historical.Text("user_name"));
        Assert.Null(historical!["user_display_name"]);
        Assert.Equal(100L, historical.Int("logon_count"));
        Assert.Equal(100, historical.Int("repeat_count"));
        Assert.Equal("2", historical.Text("logon_type"));
        Assert.Equal("2026-11-10T00:31:41Z", historical.Text("first_seen_utc"));
        Assert.Equal("2026-11-10T00:33:20Z", historical.Text("observed_at_utc"));
        Assert.Null(historical["source_event_id"]);
        var fact = await Read(detail with { Params = Obj(new { period = new { from_utc = "2026-11-10T00:00:00Z", to_utc = "2026-11-10T00:00:02Z" } }) });
        var collapsed = Assert.Single(fact["items"]!.AsArray());
        Assert.Equal(4000001L, collapsed.Int("source_event_id"));
        Assert.Equal(2L, collapsed.Int("repeat_count"));
        Assert.Equal([4000001L, 4000000L], collapsed!["source_event_ids"]!.AsArray().Select(value => value!.GetValue<long>()));

        var recentDetail = detail with { Params = period };
        var latest = await Read(recentDetail);
        var newest = Assert.Single(latest["items"]!.AsArray());
        Assert.Equal(3160000L, newest.Int("source_event_id"));
        Assert.Equal(@"USER-ПК\user", newest.Text("user_name"));
        Assert.Equal("2026-11-30T00:33:20Z", newest.Text("observed_at_utc"));
        Assert.Equal(64, newest.Text("row_id")!.Length);
        var previous = Assert.Single((await Read(recentDetail with { Cursor = latest.Text("next_cursor") }))["items"]!.AsArray());
        Assert.Equal(3159999L, previous.Int("source_event_id"));
        Assert.Equal("2026-11-30T00:33:19Z", previous.Text("observed_at_utc"));
        Assert.NotEqual(newest.Text("row_id"), previous.Text("row_id"));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => Read(detail with { WorkgroupDomains = [] }));
        await CheckSplitTokenLogons(db, request, ct);
    }

    private static async Task CheckSplitTokenLogons(NpgsqlConnection db, AdV2Request request, CancellationToken ct)
    {
        await PostCollectionPostgres.Sql(db, """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,fields,outcome,source)
            select id,'2026-12-03T04:03:08Z'::timestamptz+elapsed*interval '1 microsecond',4624,3,'USER-ПК',
                   jsonb_build_object('$server_id',21,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                       '$principals',jsonb_build_object('TargetDomainName','user-ПК','TargetUserName','user',
                           'WorkstationName',workstation,'IpAddress',address)),
                   jsonb_build_object('TargetLogonId',token,'TargetLinkedLogonId',linked), '{"LogonType":"2"}'::jsonb,
                   coalesce(address,workstation)
            from (values
                (71,       0,'0x11',null,    'USER-ПК',null),
                (72,      21,'0x12',null,    'USER-ПК',null),
                (73, 4000000,'0x21','0X22',  'USER-ПК','192.0.2.21'),
                (74, 7000000,'0x22','0x021', 'USER-ПК','192.0.2.22'),
                (75, 9000000,'0x31',null,    'USER-ПК','192.0.2.21'),
                (76,14000000,'0x32',null,    'USER-ПК','192.0.2.21'),
                (77,18000000,'0x41',null,    'CLIENT1','192.0.2.21'),
                (78,18000021,'0x42',null,    'CLIENT2','192.0.2.21'),
                (79,22000000,'0x51',null,    'CLIENT1','192.0.2.21'),
                (80,22000021,'0x52',null,    'CLIENT1','192.0.2.22'),
                (81,26000000,'0x61','0x0',   'CLIENT1','192.0.2.21'),
                (82,26000021,'0x62','0x0',   'CLIENT1','192.0.2.21'),
                (83,30000000,'0x71','0x72',  'CLIENT1','192.0.2.21'),
                (84,30000021,'0x72','0x73',  'CLIENT1','192.0.2.21'),
                (85,34000000,'0x81',null,    'CLIENT1','192.0.2.21'),
                (86,35000000,'0x82',null,    'CLIENT1','192.0.2.21')
            ) as fixture(id,elapsed,token,linked,workstation,address);
            insert into event_cold_facts select * from event_hot where event_id=71;
            delete from event_hot where event_id=71;
            """, ct);
        var parameters = Obj(new { period = new
        {
            from_utc = "2026-12-01T00:00:00Z", to_utc = "2026-12-31T00:00:00Z"
        }, user = @"USER-ПК\user", q = "USER-ПК" });
        var boundary = DateTimeOffset.Parse("2026-12-03T04:03:08.000010Z");
        Task<JsonObject> Read(AdV2Request input) => AdLogonReports.ReadStoredAsync(db, input, [], [], ct, boundary);
        var stations = await Read(request with { Params = parameters });
        Assert.Equal(14, Assert.Single(stations["items"]!.AsArray()).Int("login_count"));

        var detail = request with { Action = "detail", Row = "server:21", Params = parameters, Limit = 3 };
        var observations = new List<JsonNode?>();
        string? cursor = null;
        do
        {
            var page = await Read(detail with { Cursor = cursor });
            Assert.Equal(14, page.Int("filtered_count"));
            observations.AddRange(page["items"]!.AsArray());
            cursor = page.Text("next_cursor");
        } while (cursor is not null && observations.Count < 14);
        Assert.Null(cursor);
        Assert.Equal(new long[] { 86, 85, 84, 83, 82, 81, 80, 79, 78, 77, 76, 75, 74, 72 },
            observations.Select(row => row.Int("source_event_id")));
        Assert.Equal(14, observations.Select(row => row.Text("row_id")).Distinct().Count());
        Assert.Equal(new long[] { 74, 73 }, observations[^2]!["source_event_ids"]!.AsArray().Select(id => id!.GetValue<long>()));
        Assert.Equal(new long[] { 72, 71 }, observations[^1]!["source_event_ids"]!.AsArray().Select(id => id!.GetValue<long>()));
        Assert.Equal(1L, observations[^1].Int("logon_count"));
        Assert.Equal(2, observations[^1].Int("repeat_count"));
        Assert.Equal("2026-12-03T04:03:08.000021Z", observations[^1].Text("observed_at_utc"));
    }
}
