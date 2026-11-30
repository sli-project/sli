using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Tests.Agents;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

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
            create table servers (id bigint primary key, domain_id bigint, hostname text, fqdn text, role text);
            insert into servers values
                (9, 1, 'LAB-DC01', 'lab-dc01.example.test', 'domain_controller'),
                (10, 2, 'LAB-DC01', 'lab-dc01.example.test', 'domain_controller'),
                (11, 1, 'LAB-WS01', 'lab-ws01.example.test', 'workstation'),
                (12, 1, 'LAB-WS02', 'lab-ws02.example.test', 'workstation');
            create table event_hot (
                event_id bigint, time_created_utc timestamptz, event_kind int, domain_id bigint,
                computer text, method jsonb, fields jsonb, outcome jsonb, source_sha256 bytea
            ) partition by range(time_created_utc);
            create table event_hot_fixture partition of event_hot default;
            insert into event_hot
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
        Task<JsonObject> Read(AdV2Request input) => AdLogonReports.ReadStoredAsync(db, input, [inventory], [users], ct);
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

        await PostCollectionPostgres.Sql(db, "insert into event_hot select 201,time_created_utc,event_kind,domain_id,computer,method,fields,outcome,source_sha256 from event_hot where event_id=102", ct);
        var grouped = Assert.Single((await Read(detail))["items"]!.AsArray());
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
                jsonb_set(method,'{$server_id}','13'),fields,outcome,source_sha256
            from event_hot cross join generate_series(1,3000) n where event_id=102;
            insert into event_hot
            select 50000+n,time_created_utc,4625,domain_id,computer,method,fields,outcome,source_sha256
            from event_hot cross join generate_series(1,100000) n where event_id=102;
            create index event_hot_fixture_report_coverage on event_hot(domain_id,event_kind,time_created_utc)
                where source_sha256 is not null;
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

        await using var plan = new NpgsqlCommand("explain (analyze, buffers, format json) " + AdLogonReports.StoredScope
            + " select count(*) from matching", db);
        foreach (object parameter in new object[] { new long[] { 1 }, request.Params["period"]!.Time("from_utc"),
            request.Params["period"]!.Time("to_utc"),
            """[{"entity_id":-13,"domain_id":1,"display_name":"TEST-ПК","aliases":["test-пк","test-pc.example.test"]}]""",
            "[]", "", false })
            plan.Parameters.Add(new NpgsqlParameter { Value = parameter });
        var explain = (string)(await plan.ExecuteScalarAsync(ct))!;
        var summary = JsonNode.Parse(explain)![0]!;
        var root = summary["Plan"]!;
        long buffers = root.Int("Shared Hit Blocks") + root.Int("Shared Read Blocks");
        output.WriteLine($"Computer logon lookup visited {buffers} PostgreSQL buffers in {summary["Execution Time"]} ms.");
        Assert.True(buffers is >= 1 and <= 2000, explain);
    }
}
