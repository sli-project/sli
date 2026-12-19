using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Ad;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed class DomainChangesIndexedPostgresTests(ITestOutputHelper output)
{
    [Fact]
    public async Task User_card_changes_match_the_exact_object_guid_in_the_domain()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 583);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        const string guid = "55555555-1111-4222-9000-555555555583";
        const string dn = "CN=Test User,DC=example,DC=test";
        await using (var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role)
                values(900001,1,'dc01','dc01.example.test','domain_controller');
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select 910,id,'guid:'||@guid,'Test User',1,sha256('test-user'::bytea) from storage_v2_entity_type where value='ad_user';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('snapshot')::uuid,'synthetic','1',1,'full',now(),sha256('snapshot'::bytea),'completed');
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
                values(910,1,'object_guid',@guid,@guid,now(),now(),md5('snapshot')::uuid);
            select create_event_storage_partitions(current_date-1,current_date);
            """, owner))
        {
            seed.Parameters.AddWithValue("guid", guid);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var now = DateTimeOffset.UtcNow;
        foreach (var (id, target) in new[] { (811, guid), (812, "55555555-1111-4222-9000-555555555584") })
        {
            var row = DomainChangesColdFactsTests.DirectoryEvent("user", dn: dn, guid: target, attribute: "servicePrincipalName",
                operation: "%%14674", value: "HTTP/app.example.test", domain: 1, server: 900001);
            await using var insert = new NpgsqlCommand("""
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,actor,target,method,outcome,fields)
                values($1,$2,5136,1,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb)
                """, owner);
            foreach (object value in new object[] { id, now.UtcDateTime.AddMinutes(-1), row.Computer, row.Actor!, row.Target!,
                row.Method, row.Outcome, System.Text.Json.JsonSerializer.Serialize(row.Fields) })
                insert.Parameters.Add(new() { Value = value });
            await insert.ExecuteNonQueryAsync(ct);
        }
        await using var reader = await fixture.Pg.OpenAsync(ct, "adlog_user");
        var filters = new JsonObject { ["changes_view"] = "all", ["entity_id"] = 910, ["repeat_mode"] = "collapsed" };
        var request = new AdReportRequest("security", false, false, 1, new(now.AddHours(-1), now), 50, filters, null);
        var query = AdSecurityQuery.Create(request, indexedChanges: true);
        var result = Assert.Single(await AdJson.ReadAsync(reader, query.SelectSql, ct, query.Args.ToArray()));
        Assert.Equal(811, result.Int("event_db_id"));
        Assert.Equal(dn, result.Text("directory_object"));
        Assert.Equal("serviceprincipalname", result.Text("object_field"));
        Assert.Equal("added", DomainChangeNames.Operation(result.Text("op_type")));
    }

    [Fact]
    public async Task Month_of_domain_changes_uses_the_projected_keys_and_keeps_the_same_exact_page()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 583);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using (var seed = new NpgsqlCommand("""
            insert into domains(id,forest_id,domain_sid,fqdn)
                select 2,forest_id,'S-1-5-21-100000001-200000002-300000002','other.example.test' from domains where id=1;
            insert into servers(id,domain_id,hostname,fqdn,role)
                values(900001,1,'dc01','dc01.example.test','domain_controller'),
                      (900002,2,'dc01','dc01.other.example.test','domain_controller');
            select public.create_event_storage_partitions(current_date-20,current_date);
            with hot as (
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select n,current_date-interval '2 days'+n*interval '0.01 seconds',case when n%30=0 then 4728 else 4625 end,
                    1,'dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}', '{}','{}'
                from generate_series(1,30000) n returning *
            )
            insert into event_cold_facts select * from hot where event_kind=4728;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                select n,current_date-interval '19 days'+n*interval '0.01 seconds',case when n%30=0 then 4728 else 4625 end,
                    1,'dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}', '{}','{}'
                from generate_series(30001,60000) n;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
                values(60001,current_date-interval '1 day',4728,1,'dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}', '{}','{}');
            -- Retained fixtures follow the cold-fact import used by neighboring tests.
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,actor,target,event_record_id)
                select id,current_date-interval '1 day'+delay*interval '1 second',kind,domain,'dc01',
                    jsonb_build_object('$server_id',server,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing'),
                    '{}',case when kind=4728 then jsonb_build_object('MemberName',id::text) else '{}'::jsonb end,
                    'S-1-5-21-100000001-200000002-300000001-1001',
                    'S-1-5-21-100000001-200000002-300000001-'||(1002+record/9600),record
                from (values (60002,2,4737,1,900001,9500),(60003,3,4728,1,900001,9501),(60004,3,4728,2,900002,9501),
                    (60005,10,4737,1,900001,9600),(60006,11,4728,1,900001,9601),(60007,12,4728,1,900001,9601))
                    events(id,delay,kind,domain,server,record);
            analyze;
            """, owner) { CommandTimeout = 0 }) await seed.ExecuteNonQueryAsync(ct);
        await using var reader = await fixture.Pg.OpenAsync(ct, "adlog_user");
        var missingKinds = await AdJson.ReadAsync(reader, """
            select kind from unnest($1::integer[]) kind where not public.journal_domain_change_kind550(kind)
            """, ct, AdSecurity.ChangeEventIds());
        Assert.Empty(missingKinds);

        var now = DateTimeOffset.UtcNow;
        var filters = new JsonObject { ["changes_view"] = "all", ["repeat_mode"] = "collapsed", ["changes_order"] = "desc" };
        var request = new AdReportRequest("security", false, false, 1, new(now.AddDays(-30), now), 50, filters, null);
        var baseline = AdSecurityQuery.Create(request, maintenance: true);
        var indexed = AdSecurityQuery.Create(request, maintenance: true, indexedChanges: true);
        var expected = await AdJson.ReadAsync(reader, baseline.SelectSql, ct, baseline.Args.ToArray());
        var actual = await AdJson.ReadAsync(reader, indexed.SelectSql, ct, indexed.Args.ToArray());
        Assert.Equal(expected.Select(row => row.ToJsonString()), actual.Select(row => row.ToJsonString()));
        Assert.Equal(2005, actual[0].Int("display_count"));
        Assert.Equal(60007, actual[0].Int("event_db_id"));
        Assert.Equal(51, actual.Count);
        Assert.All(actual, row => Assert.Equal(1, row.Int("domain_id")));
        Assert.DoesNotContain(actual, row => row.Int("event_db_id") == 60002);
        Assert.Contains(actual, row => row.Int("event_db_id") == 60005);
        var uniquePair = Assert.Single(actual, row => row.Int("event_db_id") == 60003);
        Assert.NotNull(uniquePair["side_events"]);
        var sideEvents = JsonNode.Parse(uniquePair.Text("side_events")!)!.AsArray();
        Assert.Equal(60002, Assert.Single(sideEvents).Int("event_db_id"));

        var emptyQuery = AdSecurityQuery.Create(request with { Domain = 99 }, indexedChanges: true);
        var empty = Assert.Single(await AdJson.ReadAsync(reader, emptyQuery.SelectSql, ct, emptyQuery.Args.ToArray()));
        Assert.Null(empty["event_db_id"]);
        Assert.Equal(0, empty.Int("display_count"));

        var exportFilters = filters.DeepClone().AsObject();
        exportFilters["repeat_mode"] = "individual";
        var export = request with { Export = true, Filters = exportFilters };
        var exportBaseline = AdSecurityQuery.Create(export);
        var exportIndexed = AdSecurityQuery.Create(export, indexedChanges: true);
        var expectedExport = await AdJson.ReadAsync(reader, exportBaseline.SelectSql, ct, exportBaseline.Args.ToArray());
        var actualExport = await AdJson.ReadAsync(reader, exportIndexed.SelectSql, ct, exportIndexed.Args.ToArray());
        Assert.Equal(expectedExport.Select(row => row.ToJsonString()), actualExport.Select(row => row.ToJsonString()));
        Assert.Contains(actualExport, row => row.Int("event_db_id") == 60002);

        async Task<JsonNode> Explain(AdSecurityQuery query)
        {
            await using var command = new NpgsqlCommand("explain (analyze, buffers, format json) " + query.SelectSql, reader) { CommandTimeout = 20 };
            foreach (var argument in query.Args) command.Parameters.Add(new NpgsqlParameter { Value = argument });
            return JsonNode.Parse((string)(await command.ExecuteScalarAsync(ct))!)![0]!;
        }
        var before = await Explain(baseline);
        var after = await Explain(indexed);
        output.WriteLine("30-day query on 60,000 events: {0} ms baseline, {1} ms indexed", before["Execution Time"]!, after["Execution Time"]!);
        static IEnumerable<JsonNode> PlanNodes(JsonNode plan) => new[] { plan }
            .Concat((plan["Plans"] as JsonArray ?? []).OfType<JsonObject>().SelectMany(PlanNodes));
        var nodes = PlanNodes(after["Plan"]!).ToArray();
        Assert.Contains(nodes, plan => plan.Text("Relation Name") == "journal_domain_changes550");
        var cold = nodes.Where(plan => plan.Text("Relation Name")?.StartsWith("event_cold_facts_") == true).ToArray();
        Assert.NotEmpty(cold);
        static double Metric(JsonNode plan, string name) => plan[name]?.GetValue<double>() ?? 0;
        Assert.True(cold.Sum(plan => (Metric(plan, "Actual Rows") + Metric(plan, "Rows Removed by Filter")) * Metric(plan, "Actual Loops")) < 5000);
    }
}
