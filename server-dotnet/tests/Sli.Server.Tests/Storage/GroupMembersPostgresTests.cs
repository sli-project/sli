using System.Diagnostics;
using System.Net;
using Microsoft.AspNetCore.TestHost;
using Sli.Server.Tests.Entities;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Entities;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class GroupMembersPostgresTests(ITestOutputHelper output)
{
    static async Task Seed(NpgsqlConnection db, CancellationToken ct)
    {
        await PostCollectionPostgres.Sql(db, """
            insert into storage_v2_entity_type(value) values('ad_group'),('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select n,t.id,'name:example-'||n,case when n=10006 then 'Team' when n>=20000 then 'Same'
                    else 'Example '||n end,1,sha256(n::text::bytea)
                from (select generate_series(10001,10006) n union all select generate_series(20001,25001)) e
                join storage_v2_entity_type t on t.value=case when n<20000 then 'ad_group' else 'ad_user' end;
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values('11111111-1111-4111-8111-111111111111','sli.ad','1',1,'full',now(),sha256('run'),'completed');
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
                values(10001,1,'sam_account_name','Team','team',now(),now(),'11111111-1111-4111-8111-111111111111');
            with edges(src,dst,kind) as (
                select n,g,'direct' from (values(10001,3),(10002,250),(10003,5000)) groups(g,size)
                cross join lateral generate_series(20001,20000+size) n
                union all select g,p,'direct' from generate_series(10001,10003) g cross join generate_series(10004,10005) p
                union all values(20001,10001,'primary'),(25001,10001,'direct')
            )
            insert into ad_context_relation_versions(relation_key,relation_kind,source_entity_id,target_entity_id,source_section,
                domain_id,valid_from_utc,valid_to_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                select key,'member_of',src,dst,
                    case when src=20003 and dst=10001 then 'privileged_membership' else 'directory_group_graph' end,
                    1,now()-interval '1 day',case when src=25001 then now() end,now(),sha256('edge'),
                    jsonb_build_object('record_key',key,'attributes',jsonb_build_object('membership_type',kind)),
                    '11111111-1111-4111-8111-111111111111'
                from edges cross join lateral (select
                    'member-of:ad:s-1-5-21-100000001-200000002-300000003:00000000-0000-4000-8000-'||lpad(src::text,12,'0')
                    ||':ad:s-1-5-21-100000001-200000002-300000003:00000000-0000-4000-8000-'||lpad(dst::text,12,'0')
                    ||':'||kind as key) agent;
            insert into ad_context_evidence(evidence_key,evidence_type,source_pack_id,source_run_id,observed_at_utc,locator_json,integrity_sha256)
                select relation_key,'relation_observation','sli.ad',source_run_id,now()-interval '1 day',
                    jsonb_build_object('record_key',relation_key),content_sha256 from ad_context_relation_versions;
            analyze ad_context_relation_versions;
            analyze entities_v2;
            """, ct);
    }

    static EntityReadStore Store(SqlPostgresFixture fixture)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string,string?> { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user") }).Build();
        return new EntityReadStore(new PostgresConnectionFactory(config));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Closed_boundary_preserves_the_remaining_members(bool reopen)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        await Seed(db, ct);
        await PostCollectionPostgres.Sql(db, """
            update ad_context_relation_versions set valid_to_utc=now()
            where target_entity_id=10002 and source_entity_id>20150;
            """, ct);
        using var host = await EntityReadEndpointTests.GroupHost(() => Store(fixture));
        using var client = host.GetTestClient();
        const string path = "https://localhost/api/v1/objects/entity/10002?view=members";
        var first = await Page(client, path, ct);
        Assert.Equal(150, EntityReader.Number(first, "total"));
        Assert.Equal(Enumerable.Range(20001, 100).Select(n => (long)n), Ids(first));
        var cursor = first["next_cursor"]!.GetValue<string>();
        await using var close = new NpgsqlCommand("""
            update ad_context_relation_versions set valid_to_utc=now() where id=@cursor
            """, db);
        close.Parameters.AddWithValue("cursor", long.Parse(cursor, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(1, await close.ExecuteNonQueryAsync(ct));
        if (reopen)
            await PostCollectionPostgres.Sql(db, """
                insert into ad_context_relation_versions(relation_key,relation_kind,source_entity_id,target_entity_id,
                    source_section,domain_id,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                select relation_key,relation_kind,source_entity_id,target_entity_id,source_section,domain_id,
                    now(),now(),content_sha256,attributes_json,source_run_id
                from ad_context_relation_versions where target_entity_id=10002 and source_entity_id=20100;
                """, ct);
        var second = await Page(client, path + "&cursor=" + cursor, ct);
        Assert.Equal(reopen ? 150 : 149, EntityReader.Number(second, "total"));
        Assert.Equal(Enumerable.Range(20101, 50).Select(n => (long)n), Ids(second));
        Assert.Null(second["next_cursor"]);
    }

    static IEnumerable<long> Ids(JsonObject page) =>
        page["items"]!.AsArray().OfType<JsonObject>().Select(row => EntityReader.Number(row, "entity_id"));

    static async Task<JsonObject> Page(HttpClient client, string path, CancellationToken ct)
    {
        using var response = await client.GetAsync(path, ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!.AsObject();
    }

    [Fact]
    public async Task Mixed_case_names_page_in_order_and_cursors_stay_scoped()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        await Seed(db, ct);
        await PostCollectionPostgres.Sql(db, """
            update ad_context_relation_versions set valid_to_utc=now()
            where target_entity_id=10002 and source_entity_id>20120;
            update entities_v2 set display_name=(case when id%2=0 then 'user-' else 'USER-' end)
                ||lpad((20121-id)::text,3,'0') where id between 20001 and 20120;
            """, ct);
        using var host = await EntityReadEndpointTests.GroupHost(() => Store(fixture));
        using var client = host.GetTestClient();
        const string path = "https://localhost/api/v1/objects/entity/10002?view=members";
        var first = await Page(client, path, ct);
        var cursor = first["next_cursor"]!.ToString();
        var second = await Page(client, path + "&cursor=" + cursor, ct);
        Assert.Equal(Enumerable.Range(20001, 120).Reverse().Select(n => (long)n), Ids(first).Concat(Ids(second)));
        Assert.Null(second["next_cursor"]);

        await using var hidden = new NpgsqlCommand("""
            select id from ad_context_relation_versions where target_entity_id=10001 and source_section='privileged_membership'
            """, db);
        var hiddenId = (await hidden.ExecuteScalarAsync(ct))!.ToString();
        foreach (var invalid in new[] { cursor, hiddenId, "9223372036854775807" })
        {
            using var response = await client.GetAsync("https://localhost/api/v1/objects/entity/10001?view=members&cursor=" + invalid, ct);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("invalid_entity_cursor", await response.Content.ReadAsStringAsync(ct));
        }
    }

    [Fact]
    public async Task Current_members_are_distinct_scoped_and_paged_independently_of_parents()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        await Seed(db, ct);
        await using var store = Store(fixture);
        using var host = new HostBuilder().UseContentRoot(PostCollectionPostgres.Repository()).Build();
        var directory = new EntityDirectoryReader(store, host.Services.GetRequiredService<IHostEnvironment>());
        var reader = new EntityReader(store, directory, host.Services);
        CapabilityDecisionSet caps = new(false, new HashSet<string> { "objects.view", "objects.privileges",
            "field.privilege", "field.technical", "field.identity_basic" }, new HashSet<string>(), [], new Dictionary<string,JsonElement>());
        foreach (var (id, size) in new[] { (10001,3), (10006,3), (10002,250), (10003,5000) })
        {
            var entity = (await reader.Preflight(id, ct))!;
            var timer = Stopwatch.StartNew();
            var context = (await reader.Object(entity, "entity", 30, caps, ct, true))!["directory_context"]!;
            var elapsed = timer.Elapsed.TotalMilliseconds;
            Assert.Equal(size, EntityReader.Number(context.AsObject(), "members_total"));
            var parents = context["items"]!.AsArray().OfType<JsonObject>().ToArray();
            Assert.Equal(new long[] { 10004, 10005 }, parents.Select(p => EntityReader.Number(p, "related_entity_id")).Order());
            Assert.All(parents, p => Assert.Equal("member_of", p["relation_direction"]!.ToString()));
            if (id == 10006) Assert.Equal("exact_alias", context["resolution"]!.ToString());
            var ids = new List<long>();
            string? cursor = null;
            do
            {
                timer.Restart();
                var page = await directory.Members(entity, caps, cursor, ct);
                var pageMs = timer.Elapsed.TotalMilliseconds;
                Assert.Equal(size, EntityReader.Number(page, "total"));
                var rows = page["items"]!.AsArray();
                Assert.Equal(Math.Min(100, size-ids.Count), rows.Count);
                foreach (var row in rows.OfType<JsonObject>())
                {
                    Assert.Equal("direct", row["membership_type"]!.ToString());
                    ids.Add(EntityReader.Number(row, "entity_id"));
                }
                cursor = page["next_cursor"]?.ToString();
                if (size == 5000)
                {
                    output.WriteLine($"5000 directory {elapsed:F2} ms, first page {pageMs:F2} ms");
                    Assert.InRange(elapsed, 0, 300);
                    Assert.InRange(pageMs, 0, 300);
                    break;
                }
            } while (cursor != null);
            Assert.Equal(Enumerable.Range(20001, size == 5000 ? 100 : size).Select(n => (long)n), ids);
        }

        var group = (await reader.Preflight(10001, ct))!;
        var basic = caps with { Capabilities = new HashSet<string> { "objects.view", "objects.groups" } };
        var visible = await directory.Members(group, basic, null, ct);
        Assert.Equal("2", visible["total"]!.ToString());
        Assert.Equal(2, visible["items"]!.AsArray().Count);
        Assert.All(visible["items"]!.AsArray(), row => {
            Assert.False(row!.AsObject().ContainsKey("entity_id"));
            Assert.False(row.AsObject().ContainsKey("display_name"));
            // The membership type is a privilege field in the directory view; the members list hides it from the same readers.
            Assert.False(row.AsObject().ContainsKey("membership_type"));
        });
        var card = await reader.Object(group, "entity", 30, basic, ct, true);
        Assert.Equal("2", card!["directory_context"]!["members_total"]!.ToString());
        // A reader of names without the privilege field must not learn the membership type from any value.
        var named = basic with { Capabilities = new HashSet<string> { "objects.view", "objects.groups", "field.identity_basic" } };
        card = await reader.Object(group, "entity", 30, named, ct, true);
        Assert.NotEmpty(card!["directory_context"]!["items"]!.AsArray());
        var members = await directory.Members(group, named, null, ct);
        Assert.NotEmpty(members["items"]!.AsArray());
        foreach (var json in new[] { card.ToJsonString(), members.ToJsonString() })
            foreach (var secret in new[] { ":direct", ":primary", "membership_type" })
                Assert.DoesNotContain(secret, json);
        var denied = basic with { Capabilities = new HashSet<string> { "objects.view" } };
        card = await reader.Object(group, "entity", 30, denied, ct, true);
        Assert.Null(card!["directory_context"]!["members_total"]);
    }
}
