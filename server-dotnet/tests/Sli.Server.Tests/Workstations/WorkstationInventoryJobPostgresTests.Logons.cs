using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.InstallationSetup;
using Sli.Server.Workstations;
using Xunit;
using static Sli.Server.Tests.Workstations.WorkstationProjectionTests;

namespace Sli.Server.Tests.Workstations;

public sealed partial class WorkstationInventoryJobPostgresTests
{
    const string C07 = "workstations.C07";
    const string PolicyKey = "workstations.logon_policy";
    const string HoursKey = "security.working_time";
    const string DayHours = """{"timezone":"UTC","weekdays":[0,1,2,3,4],"start":"09:00","end":"18:00","excluded_dates":[],"exceptions":[]}""";
    const string Rule = """{"scope":{"kind":"station","station_id":"ws:A"},"timezone":"UTC","weekdays":[0],"start":"20:00","end":"23:00","include_cached_interactive":false}""";
    const string Mixed = "{\"version\":7,\"enabled\":true,\"policies\":[" + Rule + "]}";
    const string General = """{"version":7,"enabled":true,"policies":[]}""";

    static Task<int> Setting(NpgsqlConnection db, string key, string? value) => value is null
        ? Exec(db, "delete from public.platform_settings where key=@p0", key)
        : Exec(db, """
            insert into public.platform_settings(key,value,updated_by) values(@p0,@p1,'synthetic')
            on conflict(key) do update set value=excluded.value
            """, key, value);

    static Task<List<JsonObject>> Active(NpgsqlConnection db, string station) => Rows(db, """
        select id,reason_params,quality,resolved_at,revision,evidence_refs from sli_plugin_workstations.check_findings
        where check_id='C07' and station_id=@p0 and status='active'
        """, station);

    [Theory]
    [InlineData(Mixed)]
    [InlineData(General)]
    [InlineData("{\"version\":7,\"policies\":[" + Rule + "]}")]
    public async Task General_hours_reach_unmatched_stations_and_authorized_counts(string raw)
    {
        await using var db = await fixture.Open();
        var (own, foreign) = await Directory(db);
        var b = await Device(db, own);
        var c = await Device(db, foreign);
        await Exec(db, """
            insert into sli_plugin_workstations.station_inventory(station_id,agent_key,domain_id,ad_computer_id)
            values('ws:A','agent-ws:A',11,null),('ws:B',@p2,11,@p0),('ws:C',@p3,22,@p1)
            """, own, foreign, b.Agent.ToString(), c.Agent.ToString());
        await Setting(db, PolicyKey, raw);
        await Setting(db, HoursKey, DayHours);
        var config = await WorkstationEvaluators.LoadPolicy(db, Ct);
        await WorkstationEvaluators.Apply(db, C07, "ws:B", Logon("ws:B", 10, agentKey: b.Agent.ToString()), config, Ct);
        Assert.Empty(await Active(db, "ws:B"));
        var night = Logon("ws:B", 22, agentKey: b.Agent.ToString());
        await WorkstationEvaluators.Apply(db, C07, "ws:B", night, config, Ct);
        var finding = Assert.Single(await Active(db, "ws:B"));
        Assert.Equal("platform", finding["reason_params"].Text("scope_kind"));
        Assert.Equal("working_time", finding["reason_params"].Text("scope_basis"));
        config = await WorkstationEvaluators.LoadPolicy(db, Ct);
        await WorkstationEvaluators.Apply(db, C07, "ws:B", night, config, Ct);
        Assert.Equal(finding.Text("id"), Assert.Single(await Active(db, "ws:B")).Text("id"));
        var summary = Assert.Single(await Rows(db, """
            select counters->'C07' as state from sli_plugin_workstations.station_summary where station_id='ws:B'
            """))["state"]!;
        Equal(Ws.Quality("partial", "coverage_incomplete"), summary["quality"]);
        Equal(Ws.Count(null, "unknown"), summary["stations"]);
        Assert.Equal(7, summary.Number("policy_version"));
        Assert.Equal(Ws.Hash(config!), summary.Text("policy_sha256"));
        Assert.Equal(summary.Text("policy_sha256"), finding["reason_params"].Text("policy_sha256"));
        await WorkstationEvaluators.Apply(db, C07, "ws:C", Logon("ws:C", 22, agentKey: c.Agent.ToString()), config, Ct);
        Assert.Single(await Active(db, "ws:C"));
        var report = await Overview(db, new() { ["check_id"] = "C07" }, domain: 11);
        Assert.Equal("ws:B", Assert.Single(report["items"]!.AsArray()).Text("station_id"));
        var check = report["collections"]!["checks"]!.AsArray().Single(c => c.Text("check_id") == "C07");
        Equal(Ws.Count(1, "at_least"), check!["counts"]!["stations"]);
        if (raw != General)
        {
            await WorkstationEvaluators.Apply(db, C07, "ws:A", Logon("ws:A", 22), config, Ct);
            Assert.Empty(await Active(db, "ws:A"));
            await WorkstationEvaluators.Apply(db, C07, "ws:A", Logon("ws:A", 10), config, Ct);
            var scoped = Assert.Single(await Active(db, "ws:A"))["reason_params"];
            Assert.Equal("station", scoped.Text("scope_kind"));
            Assert.Equal("ws:A", scoped.Text("scope_id"));
        }
        Assert.Equal(8, WorkstationEvaluators.Identities(config)[C07]);
        Assert.Equal(raw, await Scalar(db, "select value from public.platform_settings where key=@p0", PolicyKey));
    }

    [Fact]
    public async Task Exact_ou_requires_matching_domain_and_yields_to_station_rule()
    {
        await using var db = await fixture.Open();
        await Exec(db, """
            insert into sli_plugin_workstations.station_inventory(station_id,agent_key,domain_id,metadata)
            values ('ws:A','agent-ws:A',11,'{"ou_path":"OU=Sales, DC=example, DC=test"}'),
                   ('ws:B','agent-ws:B',11,'{"ou_path":"OU=Sales, DC=example, DC=test"}'),
                   ('ws:C','agent-ws:C',11,'{"ou_path":"OU=Other,DC=example,DC=test"}'),
                   ('ws:D','agent-ws:D',22,'{"ou_path":"OU=Sales,DC=example,DC=test"}')
            """);
        await Setting(db, PolicyKey, """
            {"version":7,"enabled":true,"policies":[
              {"scope":{"kind":"ou","domain_id":11,"ou_path":"ou=sales,dc=example,dc=test"},
               "timezone":"UTC","weekdays":[0],"start":"20:00","end":"23:00","include_cached_interactive":false},
              {"scope":{"kind":"station","station_id":"ws:A"},
               "timezone":"UTC","weekdays":[0],"start":"09:00","end":"18:00","include_cached_interactive":false}]}
            """);
        await Setting(db, HoursKey, DayHours);
        var config = await WorkstationEvaluators.LoadPolicy(db, Ct);
        foreach (string station in new[] { "ws:A", "ws:B", "ws:C", "ws:D" })
            await WorkstationEvaluators.Apply(db, C07, station, Logon(station, 22), config, Ct);
        Assert.Empty(await Active(db, "ws:B"));
        Assert.Equal("station", Assert.Single(await Active(db, "ws:A"))["reason_params"].Text("scope_kind"));
        foreach (string station in new[] { "ws:C", "ws:D" })
            Assert.Equal("platform", Assert.Single(await Active(db, station))["reason_params"].Text("scope_kind"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Nested_hours_select_nearest_scope_and_keep_repeated_evidence(bool parentFirst)
    {
        await using var db = await fixture.Open();
        await Exec(db, """
            insert into sli_plugin_workstations.station_inventory(station_id,agent_key,domain_id,metadata)
            values ('ws:A','agent-ws:A',11,'{"ou_path":"OU=Loading,OU=Dispatch,OU=Warehouse,DC=example,DC=test"}'),
                   ('ws:B','agent-ws:B',11,'{"ou_path":"OU=Loading,OU=Dispatch,OU=Warehouse,DC=example,DC=test"}'),
                   ('ws:C','agent-ws:C',11,'{"ou_path":"OU=Dispatch,OU=Warehouse,DC=example,DC=test"}')
            """);
        await Setting(db, HoursKey, DayHours);
        await Setting(db, PolicyKey, ScopedHours(WarehouseRule));
        var config = await WorkstationEvaluators.LoadPolicy(db, Ct);
        await WorkstationEvaluators.Apply(db, C07, "ws:C", Logon("ws:C", 22), config, Ct);
        Assert.Empty(await Active(db, "ws:C"));
        var day = Logon("ws:C", 10);
        await WorkstationEvaluators.Apply(db, C07, "ws:C", day, config, Ct);
        var finding = Assert.Single(await Active(db, "ws:C"));
        Assert.Equal(Warehouse, finding["reason_params"].Text("scope_id"));
        Assert.Equal(day["payload"].Text("id"), finding["evidence_refs"]![0].Text("observation_id"));
        await WorkstationEvaluators.Apply(db, C07, "ws:C", day, await WorkstationEvaluators.LoadPolicy(db, Ct), Ct);
        Equal(finding, Assert.Single(await Active(db, "ws:C")));

        await Setting(db, PolicyKey, parentFirst ? ScopedHours(WarehouseRule, DispatchRule, StationRule)
            : ScopedHours(DispatchRule, WarehouseRule, StationRule));
        config = await WorkstationEvaluators.LoadPolicy(db, Ct);
        await WorkstationEvaluators.Apply(db, C07, "ws:B", Logon("ws:B", 10), config, Ct);
        await WorkstationEvaluators.Apply(db, C07, "ws:A", Logon("ws:A", 22), config, Ct);
        Assert.Empty(await Active(db, "ws:B"));
        Assert.Empty(await Active(db, "ws:A"));
        await WorkstationEvaluators.Apply(db, C07, "ws:B", Logon("ws:B", 22), config, Ct);
        await WorkstationEvaluators.Apply(db, C07, "ws:A", Logon("ws:A", 10), config, Ct);
        Assert.Equal(Dispatch, Assert.Single(await Active(db, "ws:B"))["reason_params"].Text("scope_id"));
        Assert.Equal("ws:A", Assert.Single(await Active(db, "ws:A"))["reason_params"].Text("scope_id"));
    }

    [Fact]
    public async Task Inactive_policy_preserves_open_findings_and_skips_invalid_hours()
    {
        await using var db = await fixture.Open();
        string[] inactivePolicies = ["""{"version":8,"policies":[]}""", "{\"version\":8,\"enabled\":false,\"policies\":[" + Rule + "]}"];
        foreach (string? raw in new string?[] { null, " ", "null" }.Concat(inactivePolicies))
        {
            await using var tx = await db.BeginTransactionAsync(Ct);
            await CheckInactive(db, raw);
            await tx.RollbackAsync(Ct);
        }
    }

    static async Task CheckInactive(NpgsqlConnection db, string? raw)
    {
        await Exec(db, """
            insert into sli_plugin_workstations.station_inventory(station_id,agent_key)
            values('ws:A','agent-ws:A'),('ws:B','agent-ws:B')
            """);
        await Setting(db, PolicyKey, Mixed);
        await Setting(db, HoursKey, DayHours);
        var night = Logon("ws:B", 22);
        await WorkstationEvaluators.Apply(db, C07, "ws:B", night, await WorkstationEvaluators.LoadPolicy(db, Ct), Ct);
        var original = Assert.Single(await Active(db, "ws:B"));
        await Setting(db, PolicyKey, raw);
        await Setting(db, HoursKey, "bad calendar");
        var inactive = await WorkstationEvaluators.LoadPolicy(db, Ct);
        if (raw?.StartsWith('{') == true) Equal(JsonNode.Parse(raw), inactive);
        else Assert.Null(inactive);
        await WorkstationEvaluators.Apply(db, C07, "ws:B", night, inactive, Ct);
        await WorkstationEvaluators.Apply(db, C07, "ws:B", Logon("ws:B", 23), inactive, Ct);
        await WorkstationEvaluators.Apply(db, C07, "ws:A", Logon("ws:A", 10), inactive, Ct);
        Assert.Empty(await Active(db, "ws:A"));
        var retained = Assert.Single(await Active(db, "ws:B"));
        Assert.Equal(original.Text("id"), retained.Text("id"));
        Assert.Null(retained["resolved_at"]);
        Equal(Ws.Quality("not_collected", "logon_policy_not_configured"), retained["quality"]);
        Assert.Equal(raw, await Scalar(db, "select value from public.platform_settings where key=@p0", PolicyKey));
    }

    [Fact]
    public async Task Calendar_changes_effective_hash_for_both_scopes_without_changing_projection_version()
    {
        await using var db = await fixture.Open();
        await Setting(db, PolicyKey, Mixed);
        await Setting(db, HoursKey, DayHours);
        var before = await WorkstationEvaluators.LoadPolicy(db, Ct);
        await Setting(db, HoursKey, DayHours.Replace("18:00", "17:00"));
        var after = await WorkstationEvaluators.LoadPolicy(db, Ct);
        Assert.Equal(8, WorkstationEvaluators.Identities(before)[C07]);
        Assert.Equal(8, WorkstationEvaluators.Identities(after)[C07]);
        foreach (string station in new[] { "ws:A", "ws:B" })
        {
            var row = Logon(station, 17)["payload"]!.AsObject();
            JsonObject Evaluate(JsonObject? config) =>
                WorkstationEvaluators.EvaluateLogon(row, new() { ["station_id"] = station }, config)!;
            var first = Evaluate(before);
            var second = Evaluate(after);
            Assert.Equal(Ws.Hash(before), first["params"].Text("policy_sha256"));
            Assert.Equal(Ws.Hash(after), second["params"].Text("policy_sha256"));
            Assert.NotEqual(first["params"].Text("policy_sha256"), second["params"].Text("policy_sha256"));
            Assert.Equal(station == "ws:A", first["outside"]!.GetValue<bool>());
            Assert.True(second["outside"]!.GetValue<bool>());
        }
        Assert.Equal(Mixed, await Scalar(db, "select value from public.platform_settings where key=@p0", PolicyKey));
        await Setting(db, HoursKey, "bad calendar");
        var error = await Assert.ThrowsAsync<InstallationException>(() => WorkstationEvaluators.LoadPolicy(db, Ct));
        Assert.Equal("working_time_invalid", error.Message);
    }

    [Fact]
    public async Task Default_hours_use_server_zone_for_empty_and_mixed_lists()
    {
        await using var db = await fixture.Open();
        await Setting(db, "server.timezone", "Asia/Bangkok");
        foreach (string? calendar in new string?[] { null, " ", "null" })
        foreach (string policy in new[] { General, Mixed })
        {
            await Setting(db, HoursKey, calendar);
            await Setting(db, PolicyKey, policy);
            var config = await WorkstationEvaluators.LoadPolicy(db, Ct);
            foreach (int hour in new[] { 2, 11 })
            {
                var row = Logon("ws:B", hour, policy == General ? 1 : 2)["payload"]!.AsObject();
                var result = WorkstationEvaluators.EvaluateLogon(row, new() { ["station_id"] = "ws:B" }, config)!;
                Assert.Equal(hour == 11, result["outside"]!.GetValue<bool>());
                Assert.Equal("Asia/Bangkok", result["params"].Text("timezone"));
                Assert.Equal(hour == 2 ? "2026-12-21T09:00:00+07:00" : "2026-12-21T18:00:00+07:00",
                    result["params"].Text("local_time"));
            }
        }
    }
}
