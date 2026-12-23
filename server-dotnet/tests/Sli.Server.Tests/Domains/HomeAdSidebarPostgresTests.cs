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
        var permitted = Report("ad.infrastructure", ids: [1]);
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
        // Reuse the same synthetic health fixture for a second DC to exceed the five-item preview.
        await PostCollectionPostgres.Sql(owner, """
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select entity_type_id,'home-sidebar-dc2','Synthetic DC 2',1,sha256('home-sidebar-dc2'::bytea)
            from entities_v2 where natural_key='home-sidebar-dc';
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,
                content_sha256,attributes_json,source_run_id)
            select e.id,v.source_section,v.valid_from_utc,v.last_observed_at_utc,e.source_core_sha256,v.attributes_json,v.source_run_id
            from entities_v2 e cross join ad_context_entity_versions v
            where e.natural_key='home-sidebar-dc2' and v.source_run_id='10000000-0000-4000-8000-000000000711';
            update ad_context_sections set record_count=2
            where run_id='10000000-0000-4000-8000-000000000711' and section_name='domain_health';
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
            where source_run_id='10000000-0000-4000-8000-000000000711'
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
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
