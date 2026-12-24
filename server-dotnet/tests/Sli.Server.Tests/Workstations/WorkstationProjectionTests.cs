using System.Text.Json.Nodes;
using Sli.Server.InstallationSetup;
using Sli.Server.Workstations;
using Xunit;
namespace Sli.Server.Tests.Workstations;
public sealed class WorkstationProjectionTests
{
    [Theory]
    [InlineData("2026-12-05T05:00:00Z", true)]
    [InlineData("2026-12-07T13:00:00Z", true)]
    [InlineData("2026-12-07T03:00:00Z", false)]
    public void EnabledLogonRuleUsesSharedHoursWhenNoScopedHoursAreSet(string utc, bool outside)
    {
        var reference = Reference()["logons"]!.AsArray().OfType<JsonObject>()
            .First(item => item["expected"]?["outside"]?.GetValue<bool>() == true);
        var row = reference["row"]!.AsObject();
        row["observed_at"] = utc;
        row["observation"]!["facts"]!["logon_type"] = 2;
        var station = reference["station"]!.AsObject();
        var config = WorkstationEvaluators.ValidatePolicy("""{"version":1,"enabled":true,"policies":[]}""");
        config["working_time"] = JsonNode.Parse(InstallationSettings.ResolveWorkingTime(null, "Asia/Bangkok"));

        Assert.Equal(outside, WorkstationEvaluators.EvaluateLogon(row, station, config)!["outside"]!.GetValue<bool>());
        config["enabled"] = false;
        Assert.Null(WorkstationEvaluators.EvaluateLogon(row, station, config)!["outside"]);
        Assert.Null(WorkstationEvaluators.EvaluateLogon(row, station, null)!["outside"]);
    }

    [Fact]
    public void DisabledLogonRuleKeepsItsScheduleAndStopsEvaluatingIt()
    {
        var reference = Reference()["logons"]!.AsArray().OfType<JsonObject>()
            .First(item => item["expected"]?["outside"]?.GetValue<bool>() == true);
        var config = reference["config"]!.DeepClone().AsObject();
        var row = reference["row"]!.AsObject();
        var station = reference["station"]!.AsObject();
        var enabled = WorkstationEvaluators.EvaluateLogon(row, station, config);
        Assert.True(enabled!["outside"]!.GetValue<bool>());

        config["enabled"] = false;
        var normalized = Sli.Server.InstallationSetup.InstallationSettings.LogonPolicy(config.ToJsonString());
        var disabled = WorkstationEvaluators.ValidatePolicy(normalized);
        Assert.Null(WorkstationEvaluators.EvaluateLogon(row, station, disabled)!["outside"]);
        Assert.True(JsonNode.DeepEquals(config["policies"], disabled["policies"]));

        disabled["enabled"] = true;
        Assert.True(WorkstationEvaluators.EvaluateLogon(row, station, disabled)!["outside"]!.GetValue<bool>());
    }

    internal static JsonObject Logon(string station, int hour, int sequence = 1, string? agentKey = null)
    {
        string agent = agentKey ?? "agent-" + station;
        string id = Ws.Hash(new JsonArray(agent, hour, sequence));
        return new()
        {
            ["kind"] = "observations",
            ["payload"] = new JsonObject
            {
                ["id"] = id, ["agent_key"] = agent, ["family"] = "logons", ["event_id"] = 4624,
                ["observed_at"] = $"2026-12-21T{hour:00}:00:00Z",
                ["observation"] = new JsonObject
                {
                    ["agent_key"] = agent, ["source_sha256"] = Ws.Sha(id), ["channel"] = "Security",
                    ["provider_name"] = "Microsoft-Windows-Security-Auditing",
                    ["facts"] = new JsonObject { ["logon_type"] = 2 }
                }
            }
        };
    }

    static JsonObject Evaluate(JsonObject config, int hour, int type = 2, string station = "ws:B", string? sid = null)
    {
        var row = Logon(station, hour, type)["payload"]!.AsObject();
        var facts = row["observation"]!["facts"]!;
        facts["logon_type"] = type;
        facts["logon_user_sid"] = sid;
        return WorkstationEvaluators.EvaluateLogon(row, new() { ["station_id"] = station }, config)!;
    }

    internal const string Warehouse = "ou=warehouse,dc=example,dc=test";
    internal const string Dispatch = "ou=dispatch," + Warehouse;
    internal const string WarehouseRule = """
        {"scope":{"kind":"ou","domain_id":11,"ou_path":"OU=Warehouse, DC=example, DC=test"},
         "timezone":"UTC","weekdays":[0],"start":"20:00","end":"23:00","include_cached_interactive":false}
        """;
    internal const string DispatchRule = """
        {"scope":{"kind":"ou","domain_id":11,"ou_path":"OU=Dispatch,OU=Warehouse,DC=example,DC=test"},
         "timezone":"UTC","weekdays":[0],"start":"08:00","end":"17:00","include_cached_interactive":true}
        """;
    internal const string StationRule = """
        {"scope":{"kind":"station","station_id":"ws:A"},"timezone":"UTC","weekdays":[0],
         "start":"21:00","end":"23:00","include_cached_interactive":false}
        """;

    internal static string ScopedHours(params string[] rules) =>
        "{\"version\":7,\"enabled\":true,\"policies\":[" + string.Join(',', rules) + "]}";

    static JsonObject OuHours(params string[] rules)
    {
        var config = WorkstationEvaluators.ValidatePolicy(ScopedHours(rules));
        config["working_time"] = JsonNode.Parse(InstallationSettings.ResolveWorkingTime("""
            {"timezone":"UTC","weekdays":[0],"start":"09:00","end":"18:00","excluded_dates":[],"exceptions":[]}
            """, "UTC"));
        return config;
    }

    static JsonObject EvaluateOu(JsonObject config, string? path, int hour, int domain = 11,
        int type = 2, string station = "ws:B", string? instant = null)
    {
        var row = Logon(station, hour)["payload"]!.AsObject();
        row["observation"]!["facts"]!["logon_type"] = type;
        if (instant is not null) row["observed_at"] = instant;
        return WorkstationEvaluators.EvaluateLogon(row, new()
        {
            ["station_id"] = station, ["domain_id"] = domain, ["metadata"] = new JsonObject { ["ou_path"] = path }
        }, config)!;
    }

    [Theory]
    [InlineData(Warehouse)]
    [InlineData(Dispatch)]
    [InlineData(" OU=Dispatch , Ou=WareHouse , DC=Example , DC=TEST ")]
    [InlineData(@"OU=Dispatch\, North," + Warehouse)]
    [InlineData(@"OU=Dispatch\\," + Warehouse)]
    public void Warehouse_hours_apply_to_complete_descendant_names(string path)
    {
        var config = OuHours(WarehouseRule, StationRule);
        Assert.False(EvaluateOu(config, path, 22)["outside"]!.GetValue<bool>());
        var day = EvaluateOu(config, path, 10);
        Assert.True(day["outside"]!.GetValue<bool>());
        Assert.Equal(Warehouse, day["params"].Text("scope_id"));
        Assert.False(EvaluateOu(config, path, 10, type: 11)["outside"]!.GetValue<bool>());
        config["enabled"] = false;
        Assert.Null(EvaluateOu(config, path, 10)["outside"]);
    }

    [Theory]
    [InlineData(null, 11)]
    [InlineData(Dispatch, 22)]
    [InlineData(Dispatch, 0)]
    [InlineData("OU=Sales,DC=example,DC=test", 11)]
    [InlineData("OU=NewOU=Warehouse,DC=example,DC=test", 11)]
    [InlineData(@"OU=Dispatch\,OU=Warehouse,DC=example,DC=test", 11)]
    [InlineData(Dispatch + ",", 11)]
    [InlineData("OU=Child,=value," + Warehouse, 11)]
    [InlineData("OU=Child,," + Warehouse, 11)]
    [InlineData("OU=Child,broken," + Warehouse, 11)]
    public void Unrelated_or_invalid_inventory_uses_general_hours(string? path, int domain)
    {
        var config = OuHours(WarehouseRule);
        var result = EvaluateOu(config, path, 22, domain);
        Assert.True(result["outside"]!.GetValue<bool>());
        Assert.Equal("platform", result["params"].Text("scope_kind"));
        Assert.False(EvaluateOu(config, path, 10, domain)["outside"]!.GetValue<bool>());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Closest_ou_supplies_hours_and_cached_flag_unless_station_overrides(bool parentFirst)
    {
        const string path = "OU=Loading," + Dispatch;
        var config = parentFirst ? OuHours(WarehouseRule, DispatchRule, StationRule)
            : OuHours(DispatchRule, WarehouseRule, StationRule);
        foreach (int type in new[] { 2, 11 })
        {
            var result = EvaluateOu(config, path, 22, type: type);
            Assert.True(result["outside"]!.GetValue<bool>());
            Assert.Equal(Dispatch, result["params"].Text("scope_id"));
            Assert.Equal("08:00", result["params"].Text("window_start"));
        }
        Assert.False(EvaluateOu(config, path, 22, station: "ws:A")["outside"]!.GetValue<bool>());
        var day = EvaluateOu(config, path, 10, station: "ws:A");
        Assert.True(day["outside"]!.GetValue<bool>());
        Assert.Equal("ws:A", day["params"].Text("scope_id"));
    }

    [Fact]
    public void Inherited_overnight_hours_end_exclusively_on_Tuesday()
    {
        var config = OuHours(WarehouseRule.Replace("23:00", "08:00"));
        Assert.False(EvaluateOu(config, Dispatch, 20)["outside"]!.GetValue<bool>());
        Assert.False(EvaluateOu(config, Dispatch, 7, instant: "2026-12-22T07:59:59Z")["outside"]!.GetValue<bool>());
        Assert.True(EvaluateOu(config, Dispatch, 8, instant: "2026-12-22T08:00:00Z")["outside"]!.GetValue<bool>());
    }

    static JsonObject MixedHours(string calendar)
    {
        var config = WorkstationEvaluators.ValidatePolicy("""
            {"version":7,"enabled":true,"policies":[
              {"scope":{"kind":"station","station_id":"ws:A"},"timezone":"Asia/Bangkok","weekdays":[0],
               "start":"20:00","end":"23:00","include_cached_interactive":true}]}
            """);
        config["working_time"] = JsonNode.Parse(InstallationSettings.ResolveWorkingTime(calendar, "UTC"));
        return config;
    }

    [Theory]
    [InlineData(18, "2026-12-22T01:00:00+07:00", false)]
    [InlineData(23, "2026-12-22T06:00:00+07:00", true)]
    public void General_overnight_window_belongs_to_Monday(int hour, string local, bool outside)
    {
        var config = MixedHours("""
            {"timezone":"Asia/Bangkok","weekdays":[0],"start":"22:00","end":"06:00","excluded_dates":[],"exceptions":[]}
            """);
        var result = Evaluate(config, hour);
        Assert.Equal(outside, result["outside"]!.GetValue<bool>());
        Assert.Equal("Asia/Bangkok", result["params"].Text("timezone"));
        Assert.Equal(local, result["params"].Text("local_time"));
        Assert.Equal("0", result["params"].Text("weekdays"));
    }

    [Fact]
    public void General_exclusions_and_sid_exceptions_preserve_scoped_zone_and_logon_types()
    {
        const string sid = "S-1-5-21-100000001-200000002-300000003-1001";
        var config = MixedHours($$"""
            {"timezone":"UTC","weekdays":[0],"start":"09:00","end":"18:00","excluded_dates":["2026-12-21"],
             "exceptions":[{"subject_sid":"{{sid}}","start_utc":"2026-12-21T21:00:00Z","end_utc":"2026-12-21T23:00:00Z","reason":"Maintenance"}]}
            """);
        Assert.True(Evaluate(config, 10)["outside"]!.GetValue<bool>());
        Assert.False(Evaluate(config, 22, sid: sid)["outside"]!.GetValue<bool>());
        Assert.True(Evaluate(config, 22, sid: "S-1-5-21-100000001-200000002-300000003-1002")["outside"]!.GetValue<bool>());
        Assert.True(Evaluate(config, 22, 10)["outside"]!.GetValue<bool>());
        Assert.False(Evaluate(config, 22, 11)["outside"]!.GetValue<bool>());
        var scoped = Evaluate(config, 14, station: "ws:A");
        Assert.Equal("Asia/Bangkok", scoped["params"].Text("timezone"));
        Assert.False(scoped["outside"]!.GetValue<bool>());
        Assert.True(Evaluate(config, 22, 11, "ws:A")["outside"]!.GetValue<bool>());
        config["policies"]![0]!["include_cached_interactive"] = false;
        Assert.False(Evaluate(config, 22, 11, "ws:A")["outside"]!.GetValue<bool>());
    }

    static JsonObject Reference()=>JsonNode.Parse(new StreamReader(typeof(WorkstationProjectionTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Workstations.reference.json")!).ReadToEnd())!.AsObject();
    static void Equal(JsonNode? expected,JsonNode? actual)=>Assert.True(JsonNode.DeepEquals(expected,actual),"Expected: "+expected+"\nActual: "+actual);
    [Fact]public void Request_parameters_and_errors_match_the_reference_parser()
    {
        foreach(var vector in Reference()["requests"]!.AsArray().OfType<JsonObject>())
        {
            var query=new Microsoft.AspNetCore.Http.QueryCollection(vector["query"]!.AsObject().ToDictionary(p=>p.Key,p=>new Microsoft.Extensions.Primitives.StringValues(p.Value!.AsArray().Select(n=>n!.GetValue<string>()).ToArray())));
            WorkstationRequest Parse()=>WorkstationReportContract.Parse(vector.Text("key")!,query,now:DateTimeOffset.Parse("2026-10-19T12:00:00Z"));
            if(vector.Text("error") is {} error)Assert.Equal(error,Assert.Throws<WorkstationException>(()=>Parse()).Message);
            else{var r=Parse();Equal(vector["parameters"],r.Parameters);Assert.Equal(vector.Number("limit"),r.Limit);Assert.Equal(vector.Text("cursor"),r.Cursor);}
        }
    }
    [Fact]public void Protection_matches_reference_for_false_unknown_missing_stale_and_future()
    {
        var fixture=Reference();var now=Ws.Time(fixture.Text("now"));
        foreach(var row in fixture["protection"]!.AsArray())Equal(row!["expected"],WorkstationEvaluators.EvaluateProtection(row["snapshot"] as JsonObject,now,"server"));
    }
    [Fact]public void Process_findings_match_native_reference_without_current_process_claims()
    {
        var fixture=Reference();foreach(var row in fixture["processes"]!.AsArray())Equal(row!["expected"],WorkstationEvaluators.ProcessFinding(row["row"]!.AsObject(),fixture.Text("station")!,Ws.Time(fixture.Text("now"))));
    }
    [Fact]public void Native_admin_episodes_keep_actor_member_and_removal_separate()
    {
        var f=Reference();var r=f["admin"]!;var e=WorkstationEvaluators.AdminEvent(r["row"]!.AsObject(),f.Text("station")!);Equal(r["event"],e);
        Equal(r["expected"],WorkstationEvaluators.AdminFinding(e!,r["removed"]!.AsObject(),f.Text("station")!,Ws.Time(f.Text("now")),Ws.Time(f.Text("now"))));
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Service_install_prefers_the_security_subject_and_falls_back_to_the_system_sid(bool paired)
    {
        var fixture = Reference();
        var station = fixture.Text("station")!;
        var sample = Assert.Single(fixture["services"]!.AsArray(), group =>
            group!["rows"]!.AsArray().Select(row => row!["event_id"]!.ToString()).Order()
                .SequenceEqual(new[] { "4697", "7045" }));
        var events = new List<JsonObject>();
        const string sid = "S-1-5-21-100000001-200000002-300000003-1139";
        foreach (var row in sample!["rows"]!.AsArray().OfType<JsonObject>())
        {
            if (row["event_id"]!.ToString() == "7045") row["observation"]!["facts"]!["system_user_sid"] = sid;
            else if (!paired) continue;
            events.Add(WorkstationEvaluators.ServiceEvent(row, station)!);
        }
        var group = Assert.Single(WorkstationEvaluators.ServiceEpisodes(events, station).Groups);
        var finding = WorkstationEvaluators.ServiceFinding(group.Id, group.Items, group.Dedup, events, station, Ws.Time(fixture.Text("now")));
        var expected = paired ? events.Single(e => e["event_id"]!.ToString() == "4697")["actor"]!["sid"]!.ToString() : sid;
        Assert.Equal(expected, finding["reason_params"]!["actor_sid"]!.ToString());
    }

    [Fact]public void Service_and_task_episodes_match_reference_including_exact_pair_and_ambiguity()
    {
        var f=Reference();foreach(var r in f["services"]!.AsArray())
        {
            var events=r!["rows"]!.AsArray().Select(row=>WorkstationEvaluators.ServiceEvent(row!.AsObject(),f.Text("station")!)!).ToList();Equal(r["events"],Ws.Array(events));
            var (groups,superseded)=WorkstationEvaluators.ServiceEpisodes(events,f.Text("station")!);
            Equal(r["superseded"],new JsonArray(superseded.Select(s=>(JsonNode?)JsonValue.Create(s)).ToArray()));
            Equal(r["expected"],Ws.Array(groups.Select(g=>WorkstationEvaluators.ServiceFinding(g.Id,g.Items,g.Dedup,events,f.Text("station")!,Ws.Time(f.Text("now"))))));
        }
    }
    [Fact]public void Logon_policy_matches_timezone_cached_and_unknown_reference()
    {
        var f=Reference();foreach(var r in f["logons"]!.AsArray())Equal(r!["expected"],WorkstationEvaluators.EvaluateLogon(r["row"]!.AsObject(),r["station"]!.AsObject(),r["config"] as JsonObject));
    }
    [Fact]public void Failure_sliding_window_buckets_match_reference_and_bound_evidence()
    {
        var f=Reference();var r=f["failures"]!;var events=r["rows"]!.AsArray().Select(row=>WorkstationEvaluators.FailureEvent(row!.AsObject())!).ToList();Equal(r["events"],Ws.Array(events));
        Equal(r["expected"],Ws.Array(WorkstationEvaluators.FailureBuckets(events,f.Text("station")!,Ws.Time(f.Text("now")),Ws.Time(f.Text("now")))));
    }
    [Fact]public void Device_merge_matches_reference_and_late_delivery_preserves_endpoints()
    {
        var f=Reference();var d=f["device"]!;var e=WorkstationEvaluators.DeviceEvent(d["row"]!.AsObject());Equal(d["event"],e);
        var merged=WorkstationEvaluators.MergeDevice(f.Text("station")!,e!,null);Equal(d["expected"],merged);
        Equal(merged,WorkstationEvaluators.MergeDevice(f.Text("station")!,e!,merged));
    }
    [Theory][InlineData(@"C:\Windows\Temp\..\fixture.exe")][InlineData(@"C:\Windows\Temp\NUL.exe")][InlineData(@"\\fixture\share\fixture.exe")][InlineData(@"C:\Windows\Temp\fixture.exe:stream")]
    public void Ambiguous_paths_never_generate_path_findings(string path)=>Assert.Null(WorkstationEvaluators.PathCategory(path));
    [Fact]public void Corrupt_protection_hash_is_rejected()
    {
        var f=Reference();var snapshot=f["protection"]![0]!["snapshot"]!.DeepClone().AsObject();snapshot["state_sha256"]=new string('0',64);
        Assert.Equal("workstation_protection_snapshot_conflict",Assert.Throws<WorkstationException>(()=>WorkstationEvaluators.EvaluateProtection(snapshot,Ws.Time(f.Text("now")))).Message);
    }
    [Fact]public void Policy_validation_preserves_versioned_consumer_and_rejects_duplicate_scopes()
    {
        var f=Reference();var config=f["logons"]![0]!["config"]!.DeepClone().AsObject();Equal(config,WorkstationEvaluators.ValidatePolicy(config.ToJsonString()));Assert.Equal(2,WorkstationEvaluators.Identities(config)["workstations.C07"]);
        config["policies"]!.AsArray().Add(config["policies"]![0]!.DeepClone());Assert.Throws<WorkstationException>(()=>WorkstationEvaluators.ValidatePolicy(config.ToJsonString()));
    }
}
