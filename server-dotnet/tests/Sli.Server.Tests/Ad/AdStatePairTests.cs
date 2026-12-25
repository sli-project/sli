using System.Text.Json.Nodes;
using Sli.Server.Ad;
using static Sli.Server.Ad.AdJson;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed class AdStatePairTests
{
    static readonly DateTimeOffset At = DateTimeOffset.Parse("2026-12-22T10:46:00Z");

    static JsonObject Entity(int id, string kind, string name, object attributes, int age = 0) => Obj(new
    {
        entity_id = id, domain_id = 1, entity_type = kind, display_name = name,
        source_section = "domain_health", latest_utc = At, observed_at_utc = At.AddHours(-age),
        record = Obj(new { attributes }).ToJsonString()
    });

    static JsonObject Dc(int id, string? error = null, bool off = false, int age = 0) =>
        Entity(id, "ad_computer", $"DC0{id}", new
        {
            infrastructure_role = "domain_controller", connectivity_state = off ? "failed" : "passed",
            health_error_codes = error == null ? System.Array.Empty<string>() : [error]
        }, age);

    static JsonObject Link(int destination, int partition, int? code = 0, int age = 0, int? successAge = 1, int failures = 0) =>
        Entity(destination * 100 + partition, "replication_link", "link", new
        {
            source_dc = $"CN=NTDS Settings,CN=DC0{3-destination},CN=Servers,DC=example,DC=test",
            destination_dc = $"DC0{destination}", naming_context = $"DC=zone{partition},DC=example,DC=test",
            last_replication_result = code, consecutive_failure_count = failures,
            last_replication_success_utc = successAge.HasValue ? Iso(At.AddHours(-successAge.Value)) : null
        }, age);

    static List<JsonObject> Pairs(params JsonObject[] data) => AdInfrastructure.Compose(data, new() { ["view"] = "replication" });

    [Theory]
    [InlineData("passed")]
    [InlineData("failed")]
    public void Absent_controller_preserves_facts_until_seen_again(string services)
    {
        var dc = Entity(1, "ad_computer", "DC01", new
        {
            infrastructure_role = "domain_controller", services_state = services, dns_state = "passed",
            sysvol_state = "passed", netlogon_state = "passed", advertising_state = "passed",
            connectivity_state = "passed", replication_state = "single_controller", spooler_state = "stopped",
            dc_patch = new { build = 20348, ubr = 9999 }
        }, 1);
        dc["spooler_state_at"] = Iso(At.AddHours(-2));
        dc["dc_patch_checked_at"] = Iso(At.AddHours(-3));
        List<JsonObject> Read() => AdInfrastructure.Compose([dc], new(), history: new Dictionary<(long,string,string), JsonObject>());
        var absent = Read();
        Assert.Equal(services, Assert.Single(absent, r => r.Text("control_id") == "dc.services").Text("actual_value"));
        dc["observed_at_utc"] = Iso(At);
        foreach (var current in Read())
        {
            var row = Assert.Single(absent, r => r.Text("row_id") == current.Text("row_id"));
            Assert.Equal(current.Text("actual_value"), row.Text("actual_value"));
            var failed = services == "failed" && row.Text("control_id") == "dc.services";
            Assert.Equal((row.Text("control_id"), failed ? "failed" : "passed"), (current.Text("control_id"), current.Text("qualification")));
            Assert.Equal(failed ? "failed" : "not_evaluated", row.Text("qualification"));
            var time = At.AddHours(row.Text("control_id") switch { "dc.spooler" => -2, "dc.security_updates" => -3, _ => -1 });
            Assert.Equal(time, row.Time("observed_at_utc"));
            Assert.Equal(time, row.Time("previous_at_utc"));
        }
    }

    internal static JsonObject[] Neighbors(int sources, bool legacy)
    {
        using var stream = typeof(AdStatePairTests).Assembly.GetManifestResourceStream("replication-neighbors.json")!;
        var packet = JsonNode.Parse(stream)!.AsObject();
        if (legacy)
            foreach (var record in packet["records"]!.AsArray())
                record!["attributes"]!.AsObject().Remove("source_invocation_id");
        var normalized = Sli.Server.Agents.SnapshotPublication.AdContextBundle.Normalize(packet);
        return normalized["records"]!.AsArray().OfType<JsonObject>()
            .Where(r => r["identity"].Text("kind") == "replication_link")
            .OrderBy(r => r.Text("record_key"), StringComparer.Ordinal)
            .Where(r => sources == 2 || r.Text("record_key")!.EndsWith("002a", StringComparison.Ordinal))
            .Select((r, index) => Obj(new
            {
                entity_id = 10 + index, domain_id = 1, entity_type = "replication_link",
                source_section = "domain_health", observed_at_utc = r["observed_at_utc"], record = r.ToJsonString()
            })).ToArray();
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(1, true)]
    [InlineData(2, true)]
    public void Unnamed_sources_keep_separate_errors_and_stable_ids(int sources, bool legacy)
    {
        var links = Neighbors(sources, legacy);
        var dc = Dc(1);
        dc["latest_utc"] = links[0]["observed_at_utc"]!.DeepClone();
        dc["observed_at_utc"] = links[0]["observed_at_utc"]!.DeepClone();
        var rows = Pairs([dc, .. links]);
        Assert.Equal(sources, rows.Count);
        Assert.Equal(8524, Assert.Single(rows, r => r.Text("qualification") == "failed").Int("error_code"));
        if (sources == 2)
            Assert.Null(Assert.Single(rows, r => r.Text("qualification") == "not_evaluated")["error_code"]);
        var again = Pairs([dc, .. links.Reverse()]);
        Assert.Equal(sources, rows.Select(r => r.Text("row_id")).Distinct().Count());
        Assert.All(rows, row =>
        {
            Assert.Equal("— → DC01", row.Text("entity_name"));
            Assert.Equal(5, row["partitions"]!.AsArray().Count);
            Assert.DoesNotContain("source_invocation_id", row.ToJsonString());
            Assert.DoesNotContain("00000000-0000-", row.ToJsonString());
            Assert.Equal(row.Text("row_id"), Assert.Single(again, r => r.Text("qualification") == row.Text("qualification")).Text("row_id"));
        });
    }

    [Fact]
    public void Only_a_resolved_census_excludes_a_missing_source()
    {
        var dc = Entity(1, "ad_computer", "DC01", new { infrastructure_role = "domain_controller", replication_state = "single_controller" });
        var link = Link(1, 1, 1722);
        Assert.Equal(1722, Assert.Single(Pairs(dc, link)).Int("error_code"));
        dc["expected_dc_count"] = 2;
        Assert.Equal(1722, Assert.Single(Pairs(dc, link)).Int("error_code"));
        dc["expected_dc_count"] = 1;
        var single = Assert.Single(Pairs(dc, link));
        Assert.Equal("dc.replication", single.Text("control_id"));
        Assert.Equal("single_controller", single.Text("actual_value"));
        Assert.Equal("passed", Assert.Single(Pairs(dc)).Text("qualification"));
    }

    [Theory]
    [InlineData(8524, "DNS", "nltest")]
    [InlineData(1722, "по сети", "135")]
    [InlineData(8614, "удалённых объектов", "Не запускайте")]
    [InlineData(8453, "нет прав", "showrepl")]
    [InlineData(5, "нет прав", "showrepl")]
    [InlineData(9876, "Ошибка 9876.", "showrepl")]
    public void One_failure_affects_only_one_direction(int code, string reason, string action)
    {
        var pairs = Pairs([Dc(1), Dc(2), .. Enumerable.Range(1, 5).Select(i => Link(1, i, i == 3 ? code : 0, successAge: i)),
            .. Enumerable.Range(1, 5).Select(i => Link(2, i, successAge: i))]);
        Assert.Equal(new[] { "failed", "passed" }, pairs.Select(r => r.Text("qualification")));
        Assert.Equal("DC02 → DC01", pairs[0].Text("entity_name"));
        Assert.Contains(reason, pairs[0].Text("finding"));
        Assert.Contains(action, pairs[0].Text("action"));
        Assert.Equal(At.AddHours(-3), pairs[0].Time("last_success_utc"));
        Assert.Equal(At.AddHours(-5), pairs[1].Time("last_success_utc"));
        Assert.All(pairs, pair => Assert.Equal(5, pair["partitions"]!.AsArray().Count));
    }

    [Fact]
    public void Failed_pair_shows_the_known_time_of_another_partition()
    {
        var known = Assert.Single(Pairs(Dc(1), Dc(2), Link(1, 1, 1722, successAge: null), Link(1, 2, 1722, successAge: 3), Link(2, 1)),
            r => r.Text("qualification") == "failed");
        Assert.Equal(At.AddHours(-3), known.Time("last_success_utc"));
        Assert.Equal("since", known.Text("actual_value"));
        Assert.Equal(1722, known.Int("error_code"));
        Assert.Equal(2, known["partitions"]!.AsArray().Count);

        var never = Assert.Single(Pairs(Dc(1), Dc(2), Link(1, 1, 1722, successAge: null), Link(1, 2, 1722, successAge: null), Link(2, 1)),
            r => r.Text("qualification") == "failed");
        Assert.Equal("never", never.Text("actual_value"));
    }

    [Fact]
    public void Failed_reading_keeps_the_known_error()
    {
        var row = Assert.Single(Pairs(Dc(1, "replication_unavailable"), Dc(2), Link(1, 1, 1722, age: 1)));
        Assert.Equal("DC02 → DC01", row.Text("entity_name"));
        Assert.Equal(1722, row.Int("error_code"));
        Assert.Equal("failed", row.Text("qualification"));
    }

    [Fact]
    public void Lost_partitions_age_against_the_domain_snapshot_until_a_complete_read_removes_them()
    {
        var healthy = Pairs(Dc(1), Dc(2), Link(1, 1), Link(2, 1));
        Assert.All(healthy, p => Assert.Equal("passed", p.Text("qualification")));
        var off = Pairs(Dc(1), Dc(2, "replication_unavailable", true), Link(1, 1, 1722), Link(2, 1, age: 1));
        Assert.Equal(healthy.Select(p => p.Text("row_id")), off.Select(p => p.Text("row_id")));
        Assert.All(off, p => Assert.Equal("failed", p.Text("qualification")));
        var lost = Assert.Single(Pairs(Dc(1), Dc(2, "replication_limit"), Link(2, 1), Link(2, 2, age: 1, successAge: 2)));
        Assert.Equal("not_evaluated", lost.Text("qualification"));
        Assert.Equal(At.AddHours(-2), lost.Time("last_success_utc"));
        Assert.Equal(2, lost["partitions"]!.AsArray().Count);
        foreach (var dc in new[] { Dc(2, "replication_unavailable"), Dc(2, age: 24) })
        {
            Assert.Equal("not_evaluated", Assert.Single(Pairs(Dc(1), dc, Link(2, 1, age: 1))).Text("qualification"));
            Assert.Equal("failed", Assert.Single(Pairs(Dc(1), dc, Link(2, 1, age: 24, successAge: 25))).Text("qualification"));
        }
        Assert.Empty(Pairs(Dc(1), Dc(2), Link(2, 1, age: 1)));
        var afterRemoval = Dc(2, "replication_limit");
        afterRemoval["last_complete_utc"] = Iso(At.AddHours(-1));
        Assert.Empty(Pairs(Dc(1), afterRemoval, Link(2, 1, age: 2)));
        Assert.Equal("DC02 → DC01", Assert.Single(Pairs(Dc(1), Link(1, 1), Link(2, 1))).Text("entity_name"));
        Assert.Equal("failed", Assert.Single(Pairs(Dc(1), Dc(2), Link(2, 1, successAge: 25))).Text("qualification"));
        Assert.Equal("failed", Assert.Single(Pairs(Dc(1), Dc(2), Link(2, 1, failures: 1))).Text("qualification"));
        Assert.Equal("not_evaluated", Assert.Single(Pairs(Dc(1), Dc(2), Link(2, 1, null))).Text("qualification"));
        Assert.Equal("never", Assert.Single(Pairs(Dc(1), Dc(2), Link(2, 1, 5, successAge: null))).Text("actual_value"));
    }

    [Theory]
    [InlineData("replication_budget_exhausted", false, "not_evaluated", "—")]
    [InlineData("replication_no_neighbors", false, "failed", "Нет партнёров")]
    [InlineData("replication_unavailable", true, "failed", "Контроллер не отвечает")]
    public void First_read_without_partners(string error, bool off, string state, string fact)
    {
        var row = Assert.Single(Pairs(Dc(1), Dc(2, error, off)));
        Assert.Equal("→ DC02", row.Text("entity_name"));
        Assert.Equal(state, row.Text("qualification"));
        Assert.Equal(fact, row.Text("actual_text"));
    }

    [Fact]
    public void Former_single_controller_is_only_recalled_on_read_failure()
    {
        var history = new Dictionary<(long, string, string), JsonObject>
        {
            [(1,"domain_health","replication_state")] = Obj(new { previous_json = "\"single_controller\"", previous_at_utc = At.AddDays(-1) })
        };
        List<JsonObject> Read(JsonObject controller) => AdInfrastructure.Compose([controller, Dc(2), Link(1,1), Link(2,1)], new(), history: history);
        Assert.DoesNotContain(Read(Dc(1)), r => r.Text("control_id") == "dc.replication");
        Assert.Equal("not_evaluated", Assert.Single(Read(Dc(1, "replication_limit")), r => r.Text("control_id") == "dc.replication").Text("qualification"));
    }

    [Fact]
    public void Spns_require_distinct_accounts_in_the_same_domain_and_run()
    {
        var source = Obj(new { domain_id = 1, domain_name = "example.test", run_id = "one", section_status = "complete", record_count = 2 });
        JsonObject Account(int id, string? names, int domain = 1, string run = "one") =>
            Obj(new { entity_id = id, entity_name = "=owner" + id, domain_id = domain, run_id = run, names });
        const string one = """["=HTTP/test"]""";
        const string three = """["HTTP/test","HTTP/test2","HTTP/test3"]""";
        List<JsonObject> Read(params JsonObject[] accounts) => AdInfrastructureExtras.SpnRows([source], accounts);
        Assert.Empty(AdInfrastructureExtras.SpnRows([], [Account(1, one)]));
        Assert.Empty(Read(Account(1, one)));
        Assert.Empty(Read(Account(1, null), Account(2, null)));
        Assert.Empty(Read(Account(1, one), Account(2, "true")));
        Assert.Empty(Read(Account(1, one), Account(2, one, 2), Account(2, one, run: "two")));
        Assert.Equal("passed", Assert.Single(Read(Account(1, one), Account(2, null))).Text("qualification"));
        var duplicate = Assert.Single(Read(Account(1, one), Account(2, one.ToLowerInvariant())));
        Assert.Equal("1 SPN у двух записей", duplicate.Text("actual_text"));
        Assert.Contains("'=HTTP/test;'=owner1", AdInfrastructure.CsvSpn(duplicate["owners"]!.AsArray(), false));
        Assert.Equal("3 SPN у двух записей", Assert.Single(Read(Account(1, three), Account(2, three))).Text("actual_text"));
        source["section_status"] = "partial";
        Assert.Empty(Read(Account(1, one), Account(2, null)));
        Assert.Equal("3 SPN у нескольких записей", Assert.Single(Read(Account(1, three), Account(2, three), Account(3, three))).Text("actual_text"));
    }

    [Fact]
    public void Exports_use_the_authorized_rows_and_visible_search_in_report_time()
    {
        var controller = Entity(1, "ad_computer", "=DC", new { infrastructure_role = "domain_controller" });
        var history = new Dictionary<(long, string, string), JsonObject>
        {
            [(1,"domain_health","services_state")] = Obj(new { previous_json = "\"passed\"", previous_at_utc = "2026-12-21T09:05:00Z" })
        };
        var controls = AdInfrastructure.Compose([controller], new(), history: history);
        var request = new AdV2Request("ad.infrastructure", "export", null, [1], new(), "controls", null, false, 200, null, "Asia/Bangkok");
        string Export(string query)
        {
            request.Params["q"] = query;
            var rows = AdInfrastructure.Filter(controls, request.Params, request.English, request.Timezone);
            return AdInfrastructure.Export(AdV2Store.Result(request.Key, "ok", rows), request).Csv;
        }
        Assert.DoesNotContain("=DC", Export("dc.services"));
        var visible = Export("службы");
        Assert.Contains("'=DC", visible);
        Assert.Contains("Работают · 21.12, 16:05", visible);
        Assert.Contains("Не оценено", visible);
        Assert.Equal(visible, Export("16:05"));
        request.Params["row_id"] = "1:domain.spn";
        Assert.Empty(AdInfrastructure.Export(AdV2Store.Result(request.Key, "empty"), request).Rows);
    }
}
