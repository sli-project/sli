using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Sli.Server.Ad;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Domains;

public sealed partial class HomeSummaryEndpointTests
{
    [Fact]
    public async Task Sidebar_ad_badge_matches_the_destination_with_fresh_stale_and_partial_observations()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into storage_v2_entity_type(value) values('ad_computer') on conflict(value) do nothing;
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select id,'home-sidebar-dc','Synthetic DC',1,sha256('home-sidebar-dc'::bytea)
            from storage_v2_entity_type where value='ad_computer';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
            values('10000000-0000-4000-8000-000000000711','sli.ad','1',1,'full',now()-interval '1 hour',sha256('home-sidebar-run'::bytea),'completed');
            insert into ad_context_sections(run_id,section_name,status,record_count)
            values('10000000-0000-4000-8000-000000000711','domain_health','complete',1),
                  ('10000000-0000-4000-8000-000000000711','domain_posture','complete',0);
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,
                content_sha256,attributes_json,source_run_id)
            select id,'domain_health',now()-interval '1 hour',now()-interval '1 hour',source_core_sha256,
                '{"attributes":{"infrastructure_role":"domain_controller","dns_state":"failed","sysvol_state":"failed",
                "services_state":"failed","advertising_state":"failed","connectivity_state":"passed"}}',
                '10000000-0000-4000-8000-000000000711'
            from entities_v2 where natural_key='home-sidebar-dc';
            """, ct);

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user")
        }).Build();
        var db = new PostgresConnectionFactory(config);
        var store = new AdV2Store(db, config);
        var context = new DefaultHttpContext();
        context.Request.QueryString = new QueryString("?contract=v5&section=context&period=24h&domain_id=1");
        var query = HomeSummaryQuery.Parse(context.Request.Query, DateTimeOffset.UtcNow);
        var restricted = Report("ad.infrastructure", ids: [1]);
        var permitted = restricted with { Capabilities = restricted.Capabilities! with
            { Capabilities = new HashSet<string> { "field.identity_basic" } } };
        async Task<JsonObject> HomeAsync(HomeReport report)
        {
            var home = new HomeSummaryService(new Reports(report), new DomainRepository(db),
                new HomeSummaryReaders(new HomeSummaryRepository(db)), configuration: config, ad: store);
            var result = await home.BuildAsync(new("session", 1, "admin"), query, ct);
            return result["sidebar_counts"]!.AsObject();
        }

        async Task AssertParityAsync(string state, int failures, int? badge, string? badgeState)
        {
            var overview = await store.ReadAsync(new("ad.infrastructure", "view", null, [1],
                new() { ["view"] = "overview" }, "controls", null, false, 200, null, "UTC"), _ => true, ct);
            var failedView = await store.ReadAsync(new("ad.infrastructure", "view", null, [1],
                new() { ["view"] = "overview", ["qualification"] = "failed" }, "controls", null, false, 200, null, "UTC"),
                _ => true, ct);
            AdV2Result.Finish(overview);
            AdV2Result.Finish(failedView);
            Assert.Equal(state, HomeJson.Text(overview, "state"));
            Assert.Equal(failures, overview["items"]!.AsArray().Count(row => HomeJson.Text(row, "qualification") == "failed"));
            Assert.Equal(failures, (int?)failedView["filtered_count"]);
            Assert.Equal(failures > 0 || state != "ok" ? state : "empty", HomeJson.Text(failedView, "state"));
            var result = await HomeAsync(permitted);
            Assert.Equal(badge.HasValue ? overview["items"]!.AsArray().Count : (int?)null, (int?)result["ad_total"]);
            Assert.Equal(badge, (int?)result["ad_failures"]);
            Assert.Equal(badgeState, HomeJson.Text(result, "ad_failures_state"));
        }

        await AssertParityAsync("ok", 4, 4, null);
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_entity_versions set attributes_json=attributes_json ||
                '{"identity":{"object_guid":"10000000-0000-4000-8000-000000000712"}}'::jsonb
            where source_run_id='10000000-0000-4000-8000-000000000711';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status,scope_json)
            values('10000000-0000-4000-8000-000000000713','sli.ad','1',1,'full',now(),sha256('missing-dc'::bytea),'completed',
                '{"dc_enumeration_complete":true,"expected_dc_ids":["10000000-0000-4000-8000-000000000712"]}');
            insert into ad_context_sections(run_id,section_name,status,record_count)
            values('10000000-0000-4000-8000-000000000713','domain_health','complete',0);
            """, ct);
        async Task<JsonObject> Connectivity()
        {
            var controls = await HomeDirectoryControls.Read(store, permitted, [1], query, new(), ct);
            return Assert.Single(controls["items"]!.AsArray().OfType<JsonObject>(),
                row => HomeJson.Text(row, "control_id") == "dc.connectivity");
        }
        foreach (var complete in new[] { true, false })
        {
            if (!complete)
                await PostCollectionPostgres.Sql(owner, """
                    update ad_context_runs set scope_json=jsonb_set(scope_json,'{dc_enumeration_complete}','false')
                    where run_id='10000000-0000-4000-8000-000000000713';
                    """, ct);
            var missing = await Connectivity();
            Assert.Equal("not_evaluated", HomeJson.Text(missing, "qualification"));
            Assert.Equal("passed", HomeJson.Text(missing, "actual_value"));
            Assert.NotNull(missing["previous_at_utc"]);
            await AssertParityAsync("ok", 4, 4, null);
        }
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_entity_versions v set last_observed_at_utc=r.observed_at_utc, source_run_id=r.run_id
            from ad_context_runs r where r.run_id='10000000-0000-4000-8000-000000000713'
                and v.source_run_id='10000000-0000-4000-8000-000000000711';
            update ad_context_sections set record_count=1 where run_id='10000000-0000-4000-8000-000000000713';
            """, ct);
        Assert.Equal("passed", HomeJson.Text(await Connectivity(), "qualification"));
        // Reuse the same synthetic health fixture for a second DC to exceed the five-item preview.
        await PostCollectionPostgres.Sql(owner, """
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select entity_type_id,'home-sidebar-dc2','Synthetic DC 2',1,sha256('home-sidebar-dc2'::bytea)
            from entities_v2 where natural_key='home-sidebar-dc';
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,
                content_sha256,attributes_json,source_run_id)
            select e.id,v.source_section,v.valid_from_utc,v.last_observed_at_utc,e.source_core_sha256,
                jsonb_set(v.attributes_json,'{identity,object_guid}','"10000000-0000-4000-8000-000000000716"'),v.source_run_id
            from entities_v2 e cross join ad_context_entity_versions v
            where e.natural_key='home-sidebar-dc2' and v.source_run_id='10000000-0000-4000-8000-000000000713';
            update ad_context_sections set record_count=2
            where run_id='10000000-0000-4000-8000-000000000713' and section_name='domain_health';
            """, ct);
        await AssertParityAsync("ok", 8, 8, null);
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_runs set observed_at_utc=now()-interval '25 hours'
            where run_id='10000000-0000-4000-8000-000000000711'
            """, ct);
        await AssertParityAsync("stale", 8, 8, "stale");
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_runs set observed_at_utc=now()-interval '1 hour'
            where run_id='10000000-0000-4000-8000-000000000711';
            update ad_context_sections set status='partial'
            where run_id='10000000-0000-4000-8000-000000000711' and section_name='domain_posture'
            """, ct);
        await AssertParityAsync("partial", 8, 8, "partial");

        var denied = await Assert.ThrowsAsync<HomeQueryException>(() => HomeAsync(Report("ad.infrastructure", ids: [2])));
        Assert.Equal("domain_scope_denied", denied.Message);
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_entity_versions set attributes_json=
                '{"attributes":{"infrastructure_role":"domain_controller","dns_state":"passed"}}'
            where source_run_id='10000000-0000-4000-8000-000000000713'
            """, ct);
        await AssertParityAsync("partial", 0, null, null);
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_sections set status='complete'
            where run_id='10000000-0000-4000-8000-000000000711' and section_name='domain_posture';
            update ad_context_runs set observed_at_utc=now()-interval '25 hours'
            where run_id='10000000-0000-4000-8000-000000000711'
            """, ct);
        await AssertParityAsync("stale", 0, null, null);
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_runs set observed_at_utc=now()-interval '1 hour'
            where run_id='10000000-0000-4000-8000-000000000711'
            """, ct);
        await AssertParityAsync("ok", 0, 0, null);
        await PostCollectionPostgres.Sql(owner, """
            insert into storage_v2_entity_type(value) values ('ad_user'),('replication_link') on conflict do nothing;
            insert into ad_context_sections(run_id,section_name,status,record_count)
            values('10000000-0000-4000-8000-000000000711','directory_accounts','complete',5000);
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select id,'spn-account-'||n,'Account '||n,1,sha256(convert_to('account'||n,'UTF8'))
            from storage_v2_entity_type cross join generate_series(1,5000) n where value='ad_user';
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select id,'pair-'||value,'DC02',1,sha256(convert_to('pair-'||value,'UTF8'))
            from storage_v2_entity_type where value in ('ad_computer','replication_link');
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,
                content_sha256,attributes_json,source_run_id)
            select e.id,case when natural_key like 'pair-%' then 'domain_health' else 'directory_accounts' end,
                r.observed_at_utc,r.observed_at_utc,source_core_sha256,
                jsonb_build_object('record_key',natural_key,'attributes',case
                    when natural_key='pair-ad_computer' then '{"infrastructure_role":"domain_controller"}'::jsonb
                    when natural_key='pair-replication_link' then '{"source_dc":"Synthetic DC","destination_dc":"DC02",
                        "naming_context":"DC=example,DC=test","last_replication_result":8524,"consecutive_failure_count":2}'::jsonb
                    when natural_key in ('spn-account-1','spn-account-2') then '{"service_principal_names":["HTTP/app.example.test"]}'::jsonb
                    else '{}'::jsonb end), r.run_id
            from entities_v2 e cross join ad_context_runs r where r.run_id='10000000-0000-4000-8000-000000000711'
                and (natural_key like 'pair-%' or natural_key like 'spn-account-%');
            insert into ad_context_evidence(evidence_key,evidence_type,source_pack_id,source_run_id,observed_at_utc,locator_json,integrity_sha256)
            select 'adctx:'||source_run_id||':'||natural_key,'entity_observation','sli.ad',source_run_id,last_observed_at_utc,
                jsonb_build_object('section','directory_accounts','record_key',natural_key),content_sha256
            from ad_context_entity_versions v join entities_v2 e on e.id=v.entity_id where natural_key like 'spn-account-%';
            """, ct);
        var request = new AdV2Request("ad.infrastructure", "view", null, [1], new(), "controls", null, false, 200, null, "UTC");
        var timer = System.Diagnostics.Stopwatch.StartNew();
        var page = await store.ReadAsync(request, _ => true, ct);
        timer.Stop();
        TestContext.Current.TestOutputHelper!.WriteLine($"5000 accounts: {timer.ElapsedMilliseconds} ms");
        Assert.True(timer.Elapsed < TimeSpan.FromSeconds(3), timer.Elapsed.ToString());
        Assert.Contains("HTTP/app.example.test", page.ToJsonString());
        var deniedPage = await store.ReadAsync(request, fields => !fields.Contains("identity_basic"), ct);
        Assert.DoesNotContain("HTTP/app.example.test", deniedPage.ToJsonString());
        Assert.DoesNotContain("DC02", deniedPage.ToJsonString());
        Assert.Empty(deniedPage["metrics"]!.AsArray());
        var summary = await HomeDirectoryControls.Read(store, permitted, [1], query, new(), ct);
        Assert.Equal(page["items"]!.AsArray().Select(r => r!["row_id"]!.ToString()),
            summary["items"]!.AsArray().Select(r => r!["row_id"]!.ToString()));
        var unnamed = await HomeDirectoryControls.Read(store, restricted, [1], query, new(), ct);
        Assert.DoesNotContain("HTTP/app.example.test", unnamed.ToJsonString());
        Assert.DoesNotContain("domain.spn", unnamed.ToJsonString());
        Assert.Equal(1, (int?)(await HomeAsync(restricted))["ad_failures"]);
        await AssertParityAsync("ok", 2, 2, null);
        // Keep the SPN failure as a baseline. Only DC02 reports health in the following snapshots.
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_entity_versions v set source_run_id=r.run_id,last_observed_at_utc=r.observed_at_utc
            from entities_v2 e cross join ad_context_runs r where e.id=v.entity_id and e.natural_key like 'pair-%'
                and r.run_id='10000000-0000-4000-8000-000000000713';
            update ad_context_entity_versions v set attributes_json=
              '{"identity":{"object_guid":"10000000-0000-4000-8000-000000000714"},
                "attributes":{"infrastructure_role":"domain_controller","replication_state":"single_controller"}}'
            from entities_v2 e where e.id=v.entity_id and e.natural_key='pair-ad_computer';
            update ad_context_entity_versions v set attributes_json=
              '{"attributes":{"source_dc":"DC03","destination_dc":"DC02","naming_context":"DC=example,DC=test",
                "last_replication_result":1722,"consecutive_failure_count":1}}'
            from entities_v2 e where e.id=v.entity_id and e.natural_key='pair-replication_link';
            update ad_context_runs set scope_json='{"dc_enumeration_complete":true,
                "expected_dc_ids":["10000000-0000-4000-8000-000000000714","10000000-0000-4000-8000-000000000715"]}'
            where run_id='10000000-0000-4000-8000-000000000713';
            """, ct);
        await AssertParityAsync("ok", 2, 2, null);
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_runs set scope_json='{"dc_enumeration_complete":true,
                "expected_dc_ids":["10000000-0000-4000-8000-000000000714"]}'
            where run_id='10000000-0000-4000-8000-000000000713';
            """, ct);
        await AssertParityAsync("ok", 1, 1, null);
        await PostCollectionPostgres.Sql(owner, """
            update ad_context_entity_versions v set valid_to_utc=now()
            from entities_v2 e where e.id=v.entity_id and e.natural_key='pair-replication_link';
            """, ct);
        await AssertParityAsync("ok", 1, 1, null);
        foreach (var legacy in new[] { false, true })
        foreach (var sources in new[] { 1, 2 })
        {
            var records = new JsonArray();
            foreach (var link in Sli.Server.Tests.Ad.AdStatePairTests.Neighbors(sources, legacy))
            {
                var record = JsonNode.Parse(link["record"]!.ToString())!;
                record["attributes"]!["destination_dc"] = "DC02";
                record["record_key"] = $"{record["record_key"]}-{legacy}-{sources}";
                records.Add(record);
            }
            await using var command = new Npgsql.NpgsqlCommand("""
                with links as (select value as record from jsonb_array_elements($1::jsonb)),
                inserted as (
                    insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                    select id,record->>'record_key','DC02',1,sha256(convert_to(record->>'record_key','UTF8'))
                    from storage_v2_entity_type cross join links where value='replication_link'
                    returning id,natural_key,source_core_sha256)
                insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,
                    content_sha256,attributes_json,source_run_id)
                select id,'domain_health',r.observed_at_utc,r.observed_at_utc,source_core_sha256,
                    jsonb_set(record,'{attributes,last_replication_success_utc}',to_jsonb(r.observed_at_utc)),r.run_id
                from inserted join links on natural_key=record->>'record_key' cross join ad_context_runs r
                where r.run_id='10000000-0000-4000-8000-000000000713'
                """, owner);
            command.Parameters.AddWithValue(records.ToJsonString());
            await command.ExecuteNonQueryAsync(ct);
            await AssertParityAsync("ok", 2, 2, null);
            await PostCollectionPostgres.Sql(owner, """
                update ad_context_entity_versions v set valid_to_utc=now()
                from entities_v2 e where e.id=v.entity_id and v.valid_to_utc is null
                    and e.natural_key like 'ad-infrastructure:replication_link:%';
                """, ct);
        }
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
