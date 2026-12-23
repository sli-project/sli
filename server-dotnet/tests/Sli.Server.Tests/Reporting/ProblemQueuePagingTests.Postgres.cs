using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class ProblemQueuePagingTests
{
    [Fact]
    public async Task HiddenSourceCannotReturnThroughTheEvidenceComputer()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            update findings set target='',source='private-host',rule_code='source-test' where id in (1,2,3,4);
            update findings set source='192.0.2.10' where id in (3,4);
            update finding_event_copies337 set computer='192.0.2.11' where finding_id=4;
            update finding_event_copies337 set computer=case finding_id when 1 then 'private-host'
                else 'PRIVATE-HOST.example.test' end where finding_id in (1,3);
            insert into storage_v2_entity_type(value) values('ad_computer') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select 500,t.id,'asset','asset',d.id,sha256('asset'::bytea) from domains d cross join storage_v2_entity_type t
            where d.fqdn='example.test' and t.value='ad_computer';
            insert into finding_entities(finding_id,entity_id,entity_type,display_name,entity_role)
            values(1,500,'ad_computer','private-host','source_host');
            insert into finding_entities(finding_id,entity_type,display_name,entity_role)
            values(3,'host','private-host','source_host');
            """, ct);
        var reader = new SecurityProblemsReader(new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System), new NoEvidence());
        var context = Context(new() { ["queue_view"] = "open", ["rule_code"] = "source-test", ["fold"] = "false" }) with { DomainIds = [1] };
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        foreach (var filters in new JsonObject[] { new(), new() { ["entity_id"] = "500", ["population"] = "open" }, new() { ["id"] = "1" } })
        {
            var input = context.Params.DeepClone().AsObject();
            foreach (var pair in filters) input[pair.Key] = pair.Value?.DeepClone();
            var restricted = await reader.QueryAsync(context with { Params = input }, ct);
            Assert.Contains(1L, Ids(restricted));
            Assert.DoesNotContain("private-host", restricted.ToJsonString(), StringComparison.OrdinalIgnoreCase);
            if (filters.Count == 0)
            {
                var dc = Assert.Single(restricted["items"]!.AsArray(), row => row!["id"]!.ToString() == "2");
                Assert.Equal("dc01", dc!["queue_participant"]?.ToString());
                Assert.Contains(3L, Ids(restricted));
                var other = Assert.Single(restricted["items"]!.AsArray(), row => row!["id"]!.ToString() == "4");
                Assert.Equal("192.0.2.11", other!["queue_participant"]?.ToString());
            }
            var full = await reader.QueryAsync(context with { Params = input, Access = access.Decision, FieldAccess = fields => access.Fields(fields.ToArray()) }, ct);
            Assert.Contains("private-host", full.ToJsonString());
        }
    }

    [Fact]
    public async Task SearchingSourceIpRequiresTechnicalFields()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            insert into finding_entities(finding_id,entity_type,display_name,entity_role)
            values(1,'ip_address','192.0.2.77','source_ip');
            """, ct);
        var reader = new SecurityProblemsReader(new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System), new NoEvidence());
        var context = Context(new() { ["queue_view"] = "open", ["q"] = "192.0.2.77" }) with { DomainIds = [1] };
        var restricted = await reader.QueryAsync(context, ct);
        Assert.Empty(Ids(restricted));
        Assert.Equal(0, restricted["filtered_count"]!.GetValue<long>());
        Assert.All(restricted["series"]!["queue_counts"]!.AsObject(), count => Assert.Equal(0, count.Value!.GetValue<long>()));
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var full = await reader.QueryAsync(context with { Access = access.Decision, FieldAccess = fields => access.Fields(fields.ToArray()) }, ct);
        Assert.Equal([1L], Ids(full));
        Assert.Equal(1, full["filtered_count"]!.GetValue<long>());
        Assert.Equal(1, full["series"]!["queue_counts"]!["all"]!.GetValue<long>());
    }

    [Fact]
    public async Task OpaqueGroupFiltersMembersAfterAuthorizingTheAnchor()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            insert into domains(id,forest_id,fqdn) select 2,forest_id,'other.example.test' from domains where id=1;
            update finding_event_copies337 set domain_id=2 where finding_id=4;
            update findings set target='',source='private-host',rule_code='source-test' where id in (1,2,3,4);
            update findings set severity='medium',status='confirmed',assigned_to='operator',title='matching' where id in (2,3);
            """, ct);
        var reader = new SecurityProblemsReader(new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System), new NoEvidence());
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var context = Context(new() { ["queue_view"] = "all" }) with { DomainIds = [1], Access = access.Decision,
            FieldAccess = fields => access.Fields(fields.ToArray()) };
        async Task<long[]> Pages(JsonArray key, string filter, string value)
        {
            var input = context with { Params = new() { ["queue_view"] = "all", ["cohort"] = key.ToJsonString(), [filter] = value },
                Paging = context.Paging with { Limit = 1 } };
            if (filter == "time_from") input.Params["time_to"] = HomeWindow.Iso(DateTimeOffset.UtcNow);
            var first = await reader.QueryAsync(input, ct);
            Assert.Equal(2, first["filtered_count"]!.GetValue<long>());
            Assert.Single(Ids(first));
            var second = await reader.QueryAsync(input with { Paging = input.Paging with { Cursor = first["next_cursor"]!.ToString() } }, ct);
            Assert.Equal(2, second["filtered_count"]!.GetValue<long>());
            Assert.Null(second["next_cursor"]);
            return [.. Ids(first), .. Ids(second)];
        }
        var full = new JsonArray("rule-source", "source-test", "private-host");
        var opaque = new JsonArray("group", 1);
        foreach (var (filter, value) in new[] { ("severity", "medium"), ("status", "confirmed"),
            ("queue_assignee", "operator"), ("q", "matching"), ("time_from", HomeWindow.Iso(DateTimeOffset.UtcNow.AddDays(-1))) })
        {
            if (filter == "time_from")
                await PostCollectionPostgres.Sql(db, "update findings set status='closed',last_seen_utc=(now()-interval '5 days')::text where id=1", ct);
            var expected = await Pages(full, filter, value);
            Assert.Equal([2L, 3L], expected.Order());
            Assert.Equal(expected, await Pages(opaque, filter, value));
        }
        foreach (long id in new[] { 4L, 999L })
        {
            context.Params["cohort"] = new JsonArray("group", id).ToJsonString();
            var result = await reader.QueryAsync(context, ct);
            Assert.Empty(Ids(result));
            Assert.Equal(0, result["filtered_count"]!.GetValue<long>());
        }
    }

    [Fact]
    public async Task HiddenSourceGroupOpensOnlyThroughAnAdmittedFinding()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            update findings set target='',source='private-host',rule_code='source-test' where id in (1,2,211);
            insert into storage_v2_entity_type(value) values('ad_computer') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select 500,t.id,'asset','asset',d.id,sha256('asset'::bytea) from domains d cross join storage_v2_entity_type t
            where d.fqdn='example.test' and t.value='ad_computer';
            insert into finding_entities(finding_id,entity_id,entity_type,display_name,entity_role)
            select id,500,'ad_computer','asset','target' from findings where id in (1,2);
            insert into finding_entities(finding_id,entity_type,display_name,entity_role)
            values(2,'host','private-host','source_host');
            """, ct);
        var reader = new SecurityProblemsReader(new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System), new NoEvidence());
        var context = Context(new JsonObject { ["queue_view"] = "open", ["rule_code"] = "source-test" }) with { DomainIds = [1] };
        async Task<JsonObject> Read(ReportQueryContext input)
        {
            var response = await reader.QueryAsync(input, ct);
            Assert.DoesNotContain("private-host", response.ToJsonString(), StringComparison.OrdinalIgnoreCase);
            return response;
        }
        string Key(JsonObject result) => Assert.Single(result["items"]!.AsArray())!["problem_cohort"]!.ToJsonString();
        var key = Key(await Read(context));
        var card = context.Params.DeepClone().AsObject();
        card["entity_id"] = "500";
        card["population"] = "open";
        Assert.Equal(key, Key(await Read(context with { Params = card })));
        var filters = context.Params.DeepClone().AsObject();
        filters["cohort"] = key;
        var group = context with { Params = filters, Paging = context.Paging with { Limit = 1 } };
        var first = await Read(group);
        Assert.Equal(2, first["filtered_count"]!.GetValue<long>());
        var token = first["next_cursor"]!.ToString().Replace('-', '+').Replace('_', '/');
        var decoded = Convert.FromBase64String(token.PadRight((token.Length + 3) / 4 * 4, '='));
        Assert.DoesNotContain("private-host", System.Text.Encoding.UTF8.GetString(decoded));
        var second = await Read(group with { Paging = group.Paging with { Cursor = first["next_cursor"]!.ToString() } });
        Assert.Equal([1L, 2L], Ids(first).Concat(Ids(second)).Order());
        Assert.Empty(Ids(await Read(group with { DomainIds = [2] })));
        filters["cohort"] = new JsonArray("group", 211).ToJsonString();
        Assert.Empty(Ids(await Read(group)));

        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var full = context with { Access = access.Decision, FieldAccess = fields => access.Fields(fields.ToArray()) };
        var original = Key(await reader.QueryAsync(full, ct));
        Assert.Equal(new JsonArray("rule-source", "source-test", "private-host").ToJsonString(), original);
        filters["cohort"] = original;
        Assert.Equal([1L, 2L], Ids(await reader.QueryAsync(full with { Params = filters }, ct)).Order());
        var denied = await Assert.ThrowsAsync<ReportRequestException>(() => Read(group));
        Assert.Equal(403, denied.Status);
        Assert.DoesNotContain("private-host", denied.Message);
    }

    [Fact]
    public async Task QueueSearchAndTrendUsePublishedTitlesAndTypedPasswordSources()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            update findings set last_seen_utc=(now()-interval '10 days')::text;
            update findings set rule_code=case id when 1 then 'semantic.qw.dc-task-updated'
                when 2 then 'semantic.qw.security-log-cleared' else 'semantic.qw.password-brute-force' end,
                target='operator-'||id,source=case when id=4 then '192.0.2.44' else 'dc01' end,
                last_seen_utc=(now()-interval '1 hour')::text where id<=5;
            insert into storage_v2_entity_type(value) values('ad_user'),('ad_computer') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select v.id,t.id,v.label,v.label,d.id,sha256(v.label::bytea)
            from (values(511,'ad_user','station-5'),(512,'ad_computer','operator-5'),
                (513,'ad_user','operator-3'),(514,'ad_computer','operator-3')) v(id,kind,label)
            join storage_v2_entity_type t on t.value=v.kind cross join domains d where d.fqdn='example.test';
            """, ct);
        // Model the stored projection after publication, including malformed legacy values.
        await PostCollectionPostgres.Sql(db, """
            update problem_queue_rows set password_facts=jsonb_build_object('version',1,'account',target,
                'workstation','station-'||id,'attempts',3794-id),
                password_aliases=case id when 3 then '{"addresses":["192.0.2.33"],"accounts":["alias-user"]}'::jsonb
                    when 4 then '{"addresses":null,"accounts":null}'::jsonb
                    else '{"addresses":"192.0.2.55","accounts":42}'::jsonb end
            where id between 3 and 5;
            """, ct);
        var access = ProblemLifecycleTests.Access("security.queue");
        var now = DateTimeOffset.UtcNow;
        var window = new HomeWindow(now.AddDays(-1), now);
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var reader = new SecurityProblemsReader(repository, new NoEvidence());
        async Task<JsonArray> Queue(string? q = null, string language = "en", int? id = null, bool fold = true)
        {
            var filters = new JsonObject { ["queue_view"] = "open", ["time_from"] = HomeWindow.Iso(window.From),
                ["time_to"] = HomeWindow.Iso(window.To), ["fold"] = fold ? "true" : "false" };
            if (q is not null) filters["q"] = q;
            if (id.HasValue) filters["id"] = id.ToString();
            var result = await reader.QueryAsync(Context(filters) with { Access = access.Decision, DomainIds = [1],
                Language = language, FieldAccess = fields => access.Fields(fields.ToArray()) }, ct);
            return result["items"]!.AsArray();
        }
        foreach (var (rule, en, ru) in new[] {
            ("semantic.qw.dc-task-updated", "Scheduled task updated", "Изменено задание планировщика"),
            ("semantic.qw.security-log-cleared", "Security log cleared", "Журнал безопасности очищен") })
        {
            var expected = Assert.Single(await Queue(rule))!["id"]!.ToString();
            Assert.Equal(expected, Assert.Single(await Queue(en))!["id"]!.ToString());
            Assert.Equal(expected, Assert.Single(await Queue(ru, "ru"))!["id"]!.ToString());
        }
        Assert.Empty(await Queue("192.0.2.55"));
        foreach (string q in new[] { "192.0.2.33", "alias-user" })
            Assert.Equal("3", Assert.Single(await Queue(q))!["id"]!.ToString());
        foreach (bool fold in new[] { true, false })
        {
            var items = await Queue(fold: fold);
            var trend = await repository.TrendAsync(new HomeSummaryQuery("v5", 1, "UTC", "custom", now, window, window, window, true)
                { Section = "trend", FoldTrend = fold, Language = "en" }, access, ct);
            foreach (var (id, name) in new[] { (3, "192.0.2.33"), (4, "192.0.2.44"), (5, "station-5") })
            {
                var item = Assert.Single(items, row => row!["id"]!.GetValue<long>() == id)!;
                Assert.Equal(name, item["entity_text"]!.ToString());
                Assert.Equal(item["queue_attack"]!["event_count"]!.ToString(),
                    Assert.Single(trend["top_objects"]!.AsArray(), row => row!["name"]!.ToString() == name)!["events"]!.ToString());
            }
        }
        var station = Assert.Single(await Queue(id: 5))!["queue_links"]!.AsArray();
        Assert.DoesNotContain(station, link => link!["label"]!.ToString() is "station-5" or "operator-5");
        var account = Assert.Single(await Queue(id: 3))!["queue_links"]!.AsArray();
        Assert.Equal("513", Assert.Single(account, link => link!["label"]!.ToString() == "operator-3")!["entity_id"]!.ToString());
        access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic"]);
        Assert.Empty(await Queue("192.0.2.33"));
        var restricted = Assert.Single(await Queue("alias-user"))!;
        Assert.Null(restricted["queue_attack"]!["addresses"]);
        Assert.NotEqual("192.0.2.33", restricted["entity_text"]?.ToString());
    }

    [Fact]
    public async Task QueueFiltersPublishedActorsSourcesAndActivityAcrossPages()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            update findings set last_seen_utc=(now()-interval '10 days')::text,first_seen_utc=(now()-interval '11 days')::text;
            update findings set rule_code=case id when 1 then 'semantic.qw.security-log-cleared'
                when 2 then 'semantic.security.dc_scheduled_task_created' else 'semantic.qw.password-brute-force' end,
                actor='dc01',target=case when id=2 then 'Example task' else 'dc01' end,
                last_seen_utc=(now()-interval '1 hour')::text where id<=3;
            update finding_event_copies337 set event_kind=case finding_id when 1 then 1102 else 4698 end,
                method=method||jsonb_build_object('$provider',case finding_id when 1 then 'Microsoft-Windows-Eventlog'
                    else 'Microsoft-Windows-Security-Auditing' end,
                    '$principals',jsonb_build_object('SubjectUserName','hcadmin','SubjectDomainName','EXAMPLE'))
                where finding_id in (1,2);
            update findings set password_threshold_facts418=jsonb_build_object('version',1,'account_count',300,
                'accounts',(select jsonb_agg('account-'||n order by n) from generate_series(1,20) n),
                'attempts',1266499,'address_count',1,'addresses',jsonb_build_array('192.0.2.83'),'source','192.0.2.83')
                where id=3;
            insert into storage_v2_entity_type(value) values('ad_user'),('ad_computer'),('ip_address') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select v.id,t.id,v.label,v.label,d.id,sha256(v.label::bytea)
            from (values(501,'ad_user','hcadmin'),(502,'ad_computer','dc01'),(503,'ip_address','192.0.2.83')) v(id,kind,label)
            join storage_v2_entity_type t on t.value=v.kind cross join domains d where d.fqdn='example.test';
            """, ct);
        var access = ProblemLifecycleTests.Access("security.queue");
        var now = DateTimeOffset.UtcNow;
        var context = Context(new() { ["queue_view"] = "all", ["time_from"] = HomeWindow.Iso(now.AddDays(-1)),
            ["time_to"] = HomeWindow.Iso(now) }) with {
            Access = access.Decision, DomainIds = [1], Language = "en", FieldAccess = fields => access.Fields(fields.ToArray())
        };
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var reader = new SecurityProblemsReader(repository, new NoEvidence());
        async Task<JsonObject> Queue(string? search = null, int? id = null, int days = 1) {
            var filters = context.Params.DeepClone().AsObject();
            filters["time_from"] = HomeWindow.Iso(now.AddDays(-days));
            if (search is not null) filters["q"] = search;
            if (id.HasValue) { filters["id"] = id.ToString(); filters["fold"] = "true"; }
            return await reader.QueryAsync(context with { Params = filters }, ct);
        }
        var page = await Queue();
        // Every finding here is unresolved, so the day holds the same lines as the month.
        Assert.Equal(64, page["filtered_count"]!.GetValue<long>());
        Assert.Equal(64, page["series"]!["queue_counts"]!["current"]!.GetValue<long>());
        Assert.Equal(0, page["series"]!["queue_counts"]!["resolved"]!.GetValue<long>());
        Assert.Equal(64, (await Queue(days: 30))["series"]!["queue_counts"]!["current"]!.GetValue<long>());
        var actors = (await Queue(@"EXAMPLE\hcadmin"))["items"]!.AsArray();
        Assert.Equal(2, actors.Count);
        Assert.All(actors, row => Assert.Equal(@"EXAMPLE\hcadmin", row!["actor_text"]!.ToString()));
        var clear = Assert.Single((await Queue("Security log cleared", 1))["items"]!.AsArray())!;
        Assert.Equal(@"EXAMPLE\hcadmin", clear["actor_text"]!.ToString());
        Assert.Contains(clear["queue_links"]!.AsArray(), link => link!["entity_id"]!.ToString() == "501");
        Assert.Contains(clear["queue_links"]!.AsArray(), link => link!["entity_id"]!.ToString() == "502");
        foreach (string search in new[] { "192.0.2.83", "ACCOUNT-17" }) {
            var row = Assert.Single((await Queue(search))["items"]!.AsArray())!;
            Assert.Equal("192.0.2.83", row["entity_text"]!.ToString());
            Assert.Equal("300", row["queue_attack"]!["account_count"]!.ToString());
            Assert.Equal("1266499", row["queue_attack"]!["event_count"]!.ToString());
        }
        var attack = Assert.Single((await Queue(id: 3))["items"]!.AsArray())!;
        Assert.Contains(attack["queue_links"]!.AsArray(), link => link!["entity_id"]!.ToString() == "503");
        var window = new HomeWindow(now.AddDays(-1), now);
        var trend = await repository.TrendAsync(new HomeSummaryQuery("v5", 1, "UTC", "custom", now, window, window, window, true)
            { Section = "trend", FoldTrend = true, Language = "en" }, access, ct);
        Assert.Equal("1266499", Assert.Single(trend["top_objects"]!.AsArray(), item =>
            item!["name"]!.ToString() == "192.0.2.83")!["events"]!.ToString());
    }

    [Fact]
    public async Task MediumPasswordRowsForTheSameAccountAndMinuteShareAGroupAndCard()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 575);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(admin, ct);
        await PostCollectionPostgres.Sql(admin, """
            update findings f set rule_code='semantic.qw.password-brute-force',severity='medium',target=p.account,
                first_seen_utc='2026-11-26T03:00:00Z',last_seen_utc=p.last_seen,
                password_threshold_facts418=jsonb_strip_nulls(jsonb_build_object('version',1,'account',p.account,'account_count',1,
                    'attempts',32,'address_count',case when p.address is not null then 1 end,'source',p.address,
                    'password_success',false))
            from (values (1,'Operator.One','2026-11-26T03:31:02Z','192.0.2.10'),
                         (2,'OPERATOR.ONE','2026-11-26T03:31:04Z',null),
                         (3,'operator.one','2026-11-26T03:32:02Z',null),
                         (4,'operator.two','2026-11-26T03:31:04Z',null)) p(id,account,last_seen,address)
            where f.id=p.id;
            insert into finding_status_history(finding_id,old_status,new_status,changed_by,note)
            values(1,'new','confirmed','fixture-operator','Verified account');
            """, ct);
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "raw_evidence", "identity_basic", "technical"]);
        var context = Context(new() { ["queue_view"] = "all", ["severity"] = "medium" }) with
        {
            Access = access.Decision, DomainIds = [1], FieldAccess = fields => access.Fields(fields.ToArray())
        };
        var reader = new SecurityProblemsReader(new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System), new NoEvidence());
        var rows = (await reader.QueryAsync(context, ct))["items"]!.AsArray();
        Assert.Equal(new long[] { 1, 3, 4 }, rows.Select(row => row!["id"]!.GetValue<long>()).Order());
        var representative = Assert.Single(rows, row => row!["id"]!.GetValue<long>() == 1)!;
        Assert.Equal("192.0.2.10", Assert.Single(representative["queue_attack"]!["addresses"]!.AsArray())!.ToString());

        var members = context.Params.DeepClone().AsObject();
        members["cohort"] = representative["problem_cohort"]!.ToString();
        var grouped = (await reader.QueryAsync(context with { Params = members }, ct))["items"]!.AsArray();
        Assert.Equal(new long[] { 1, 2 }, grouped.Select(row => row!["id"]!.GetValue<long>()).Order());

        await using var host = await ReportFixture.Start(ProblemEndpointTests.Facts(), new ReportDefinitionRegistry().Get("security.problems")!,
            nativeReader: reader);
        var detail = await host.Client.GetFromJsonAsync<JsonObject>(
            "/api/v2/reports/security.problems/data?queue_view=all&severity=medium&fold=true&id=1&limit=1", ct);
        var card = Assert.Single(detail!["items"]!.AsArray())!;
        Assert.Equal(1, card["id"]!.GetValue<long>());
        Assert.Equal(representative["problem_cohort"]!.ToString(), card["problem_cohort"]!.ToString());
        Assert.Contains(card["status_history"]!.AsArray(), entry => entry!["note"]?.ToString() == "Verified account");
    }

    [Fact]
    public async Task LabShapedQueueSharesHomeCountAndKeepsAttackMembershipAcrossSeverityPages()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(admin, ct);
        await PostCollectionPostgres.Sql(admin, """
            update findings set status='closed' where id>19;
            update findings set last_seen_utc=(now()-interval '1 minute')::text where id in (17,18,19);
            update findings set rule_code='semantic.qw.password-brute-force',target=case when id<=14 then 'account-'||id
                when id=15 then 'Administrator' else 'Separate account' end,
                severity=case when id=15 then 'critical' else 'high' end,
                first_seen_utc=(now()-interval '1 hour')::text,
                last_seen_utc=(now()-interval '10 minutes'+id*interval '1 second')::text,
                password_threshold_facts418=jsonb_build_object('version',1,'account_count',1,
                    'account',case when id<=14 then 'account-'||id when id=15 then 'Administrator' else 'Separate account' end,
                    'accounts',case when id=15 then '["ADMINISTRATOR","administrator","Administrator"]'::jsonb
                        else jsonb_build_array(case when id<=14 then 'account-'||id else 'Separate account' end) end,
                    'attempts',case when id=15 then 880435 else 1080 end,'address_count',case when id=15 then 38 else 1 end,
                    'addresses',case when id=15 then (select jsonb_agg('198.51.100.'||n order by n) from generate_series(1,38) n)
                        else jsonb_build_array('192.0.2.23') end)
            where id<=16;
            update findings set first_seen_utc=(now()-interval '9 days 1 hour')::text,last_seen_utc=(now()-interval '9 days')::text where id=16;
            update findings set closed_at=now()-interval '1 minute' where id=20;
            update findings set rule_code='semantic.security.dc_scheduled_task_created',target=case when id=17
                then chr(92)||'Microsoft'||chr(92)||'Windows'||chr(92)||'UpdateOrchestrator'||chr(92)||'AC Power Download'
                else chr(92)||'Example task' end where id in (17,18);
            update finding_event_copies337 c set event_kind=4698,
                method=c.method||jsonb_build_object('$principals',jsonb_build_object('SubjectUserName','DC01$','SubjectUserSid','S-1-5-18')),
                fields=jsonb_build_object('TaskName',f.target)
            from findings f where f.id=c.finding_id and f.id in (17,18);
            update finding_event_copies337 c set fields=jsonb_build_object('IpAddress','192.0.2.23','TargetUserName',f.target),
                method=c.method||jsonb_build_object('$principals',jsonb_build_object('SubjectUserSid','S-1-0-0'))
            from findings f where f.id=c.finding_id and f.id<=14;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,source_sha256,evidence_role)
            select finding_id,100+finding_id,time_created_utc,4776,c.domain_id,c.actor,c.computer,c.method,c.outcome,
                jsonb_build_object('Workstation','n7e0278','TargetUserName',f.target),sha256(finding_id::text::bytea),evidence_role
            from finding_event_copies337 c join findings f on f.id=c.finding_id where finding_id<=14;
            """, ct);
        long domain = (await Rows(admin, "select id from domains where fqdn='example.test'")).Single()["id"]!.GetValue<long>();
        var scope = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var from = HomeWindow.Iso(now.AddDays(-7));
        var to = HomeWindow.Iso(now);
        var context = Context(new() { ["queue_view"] = "open", ["time_from"] = from, ["time_to"] = to }) with
        {
            Access = scope.Decision, DomainIds = [domain], FieldAccess = fields => scope.Fields(fields.ToArray())
        };
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var reader = new SecurityProblemsReader(repository, new NoEvidence());
        var timer = System.Diagnostics.Stopwatch.StartNew();
        var queue = await reader.QueryAsync(context, ct);
        Console.WriteLine($"LAB-shaped Problems query: {timer.Elapsed.TotalMilliseconds:F0} ms");
        var rows = queue["items"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Equal(5, queue["filtered_count"]!.GetValue<long>());
        Assert.False(queue["series"]!["show_assignment"]!.GetValue<bool>());
        Assert.Equal(15, rows[0]["id"]!.GetValue<long>());
        // Nine days without activity, still open, so still in the week's queue.
        Assert.Contains(rows, row => row["id"]!.GetValue<long>() == 16);
        Assert.Equal("Administrator", Assert.Single(rows[0]["queue_attack"]!["accounts"]!.AsArray())!.ToString());
        Assert.Equal(880435, rows[0]["queue_attack"]!["event_count"]!.GetValue<long>());
        Assert.Equal(38, rows[0]["queue_attack"]!["addresses"]!.AsArray().Count);
        Assert.DoesNotContain(rows, row => row["id"]!.GetValue<long>() == 17);
        var guess = Assert.Single(rows, row => row["queue_attack"]?["guess_address_group"]?.GetValue<bool>() == true);
        Assert.Equal(14, guess["queue_attack"]!["account_count"]!.GetValue<long>());
        Assert.Equal(15120, guess["queue_attack"]!["event_count"]!.GetValue<long>());
        Assert.Equal("192.0.2.23", Assert.Single(guess["queue_attack"]!["addresses"]!.AsArray())!.ToString());
        var members = context.Params.DeepClone().AsObject();
        members["cohort"] = guess["problem_cohort"]!.ToString();
        Assert.Equal(14, (await reader.QueryAsync(context with { Params = members }, ct))["filtered_count"]!.GetValue<long>());
        var first = await reader.QueryAsync(context with { Paging = context.Paging with { Limit = 2 } }, ct);
        var next = await reader.QueryAsync(context with { Paging = context.Paging with { Limit = 2, Cursor = first["next_cursor"]!.ToString() } }, ct);
        Assert.Equal(rows.Take(4).Select(row => row["id"]!.ToString()),
            first["items"]!.AsArray().Concat(next["items"]!.AsArray()).Select(row => row!["id"]!.ToString()));
        var lowestFirst = await reader.QueryAsync(context with { Paging = context.Paging with { Sort = "severity", Direction = "asc" } }, ct);
        Assert.Equal(15, lowestFirst["items"]!.AsArray()[^1]!["id"]!.GetValue<long>());
        var resolved = await reader.QueryAsync(context with { Params = new() {
            ["queue_view"] = "resolved", ["fold"] = "false", ["closed_from"] = from, ["closed_to"] = to
        } }, ct);
        Assert.Equal(20, Assert.Single(resolved["items"]!.AsArray())!["id"]!.GetValue<long>());

        var report = new HomeReport(new("security.problems", "security.queue", "domain", new HashSet<string> { "security" },
            new HashSet<string>(), null, false), scope.Decision.Reports.Single(), default, default) { Capabilities = scope.Decision.Capabilities };
        var query = HomeSummaryQuery.Parse(new Microsoft.AspNetCore.Http.QueryCollection(new Dictionary<string, Microsoft.Extensions.Primitives.StringValues>
        {
            ["contract"] = "v5", ["period"] = "custom", ["from"] = from, ["to"] = to, ["domain_id"] = domain.ToString()
        }), now);
        var changeAccess = ProblemLifecycleTests.Access("security.events.chains", fields: ["security", "technical", "raw_evidence"],
            caps: ["events.view"]);
        var changesReport = new HomeReport(new("security.events.chains", "security.events.chains", "domain",
            new HashSet<string> { "security" }, new HashSet<string>(), null, false),
            changeAccess.Decision.Reports.Single(), default, default) { Capabilities = changeAccess.Decision.Capabilities };
        var changes = new RecordingChangeStore(now.AddMinutes(-15));
        timer.Restart();
        var home = await new HomePeriodSummary(new HomeSummaryReaders(new HomeSummaryRepository(new ReaderConnections(fixture))),
            null, null, null, null, repository, changes).Build([report, changesReport],
                [new(domain, "example.test", false, new(to, to, "complete", to, to, to, to))], new("api_key", 1, "admin"), query, ct);
        Console.WriteLine($"LAB-shaped Home summary: {timer.Elapsed.TotalMilliseconds:F0} ms");
        Assert.Equal(queue["filtered_count"]!.GetValue<long>(), home["problems"]!["open_count"]!.GetValue<long>());
        Assert.Equal(rows.Select(row => row["id"]!.ToString()), home["problems"]!["items"]!.AsArray().Select(row => row!["id"]!.ToString()));
        Assert.Contains("queue_view=open", home["problems"]!["href"]!.ToString());
        Assert.Contains("problem=" + guess["id"], home["problems"]!["items"]!.AsArray()
            .Single(row => row!["id"]!.ToString() == guess["id"]!.ToString())!["href"]!.ToString());
        Assert.Equal(domain, changes.Request!.Domain);
        Assert.Equal(new AdPeriod(now.AddDays(-7), now), changes.Request.Period);
        Assert.Equal("all", changes.Request.Filters["changes_view"]!.ToString());
        Assert.Equal("collapsed", changes.Request.Filters["repeat_mode"]!.ToString());
        Assert.True(changes.Request.ExcludeAccountLockouts);
        var latest = Assert.Single(home["changes"]!["items"]!.AsArray())!;
        Assert.Equal("Example user", latest["name"]!.ToString());
        Assert.Equal("Example operator", latest["initiator"]!.ToString());
        Assert.Equal(4720, latest["event_id"]!.GetValue<long>());
    }

    private sealed class RecordingChangeStore(DateTimeOffset at) : IAdReportStore
    {
        internal AdReportRequest? Request { get; private set; }
        public Task<JsonObject> ReadAsync(AdReportRequest request, bool sensitive, CancellationToken ct)
        {
            Request = request;
            return Task.FromResult(new JsonObject { ["state"] = "available", ["items"] = new JsonArray(new JsonObject {
                ["event_db_id"] = 450L, ["event_id"] = 4720, ["time_created_utc"] = HomeWindow.Iso(at),
                ["affected_account"] = new JsonObject { ["name"] = "Example user" },
                ["actor"] = new JsonObject { ["name"] = "Example operator" }
            }) });
        }
        public Task<IReadOnlyList<long>> DomainsAsync(long after, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> HasSourceAsync(string kind, long domain, CancellationToken ct) => throw new NotSupportedException();
    }

    const string MembershipFixture = """
        with findings_active as (
          select null::text as fingerprint,null::text as source,0 as repeat_count,n::bigint as id,'synthetic-rule'::text as rule_code,'new'::text as status,
            'high'::text as severity,1::bigint as evidence_count,
            'S-1-5-21-100000001-200000002-300000003-' || case when n<=149 then '1101' else n::text end as target,
            __ACTOR__::text as actor,'2026-10-25T12:00:00Z'::text as first_seen_utc,'2026-10-25T12:00:00Z'::text as last_seen_utc
          from generate_series(1,209) n
        ), finding_entities as (select null::bigint as finding_id,null::text as display_name,'container_entity'::text as entity_role where false),
        finding_event_details337 as (
          select id as finding_id,id as event_db_id,4728 as event_id,7 as domain_id,11 as server_id,
            '2026-10-25T12:00:00Z'::timestamptz as time_created_utc,
            'S-1-5-21-100000001-200000002-300000003-512'::text as target_user_sid,
            'S-1-5-21-100000001-200000002-300000003-' || case when id<=149 then '1101' else id::text end as membership_member_sid,
            'Security'::text as channel,'Microsoft-Windows-Security-Auditing'::text as identity_provider from findings_active
        ),
        domains(id,fqdn) as (values(7,'example.test')),
        semantic_security_scenarios as (select null::bytea as scenario_key,null::text as scenario_kind,null::text as partition_key,null::jsonb as strict_keys_json where false),
        """;

    const string NoEvidenceFixture = """
        with findings_active as (
          select null::text as fingerprint,null::text as source,0 as repeat_count,n::bigint as id,'synthetic-rule'::text as rule_code,'new'::text as status,'high'::text as severity,1::bigint as evidence_count,
            case when n=162 then 'other-actor' when n=164 then null else 'EXAMPLE\operator' end as actor,
            case when n=163 then 'other-object' else 'synthetic-object' end as target,
            case when n=165 then '2026-10-10T09:14:00Z' else '2026-10-09T09:14:00Z' end as first_seen_utc,
            case when n=165 then '2026-10-10T09:14:00Z' else '2026-10-09T09:14:00Z' end as last_seen_utc
          from generate_series(1,166) n
        ), finding_entities as (select 166::bigint as finding_id,'other-group'::text as display_name,'container_entity'::text as entity_role),
        finding_event_details337 as (select null::bigint as finding_id,null::bigint as event_db_id,null::integer as event_id where false),
        domains as (select null::bigint as id,null::text as fqdn where false),
        semantic_security_scenarios as (select null::bytea as scenario_key,null::text as scenario_kind,null::text as partition_key,null::jsonb as strict_keys_json where false),
        """;

    static string Grouped(string fixture, string where = "") => fixture + ProblemCohorts.Queue("from findings_active findings", where, "findings.status", "false")[5..];
    static async Task<JsonObject[]> Rows(NpgsqlConnection db, string sql, params (string Key, object Value)[] parameters)
    {
        await using var command = new NpgsqlCommand(sql, db);
        command.Parameters.AddWithValue("cohort_zone", "UTC");
        foreach (var (key, value) in parameters) command.Parameters.AddWithValue(key, value);
        await using var reader = await command.ExecuteReaderAsync(TestContext.Current.CancellationToken);
        var rows = new List<JsonObject>();
        while (await reader.ReadAsync(TestContext.Current.CancellationToken)) {
            var row = new JsonObject();
            for (int i = 0; i < reader.FieldCount; i++) row[reader.GetName(i)] = reader.IsDBNull(i) ? null : JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(reader.GetValue(i)));
            rows.Add(row);
        }
        return rows.ToArray();
    }

    [Fact]
    public async Task UpgradeGroupsPasswordAliasesAndKeepsFindingHistoryAndHomeCounts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 394);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(owner, ct);
        await PostCollectionPostgres.Sql(owner, """
            update domains set netbios_name='DEMO' where fqdn='example.test';
            update findings set status='closed' where id>17;
            update findings set status='new',severity='high',first_seen_utc=(timestamptz '2026-10-01 UTC'+id*interval '1 hour')::text,
                last_seen_utc=(timestamptz '2026-10-02 UTC'+id*interval '1 hour')::text,
                rule_code=case when id<=8 then 'semantic.qw.password-brute-force' when id<=10 then 'semantic.qw.password-spray'
                    when id=11 then 'semantic.qw.audit-disabled' when id=12 then 'semantic.qw.security-log-cleared'
                    when id=13 then 'semantic.qw.agent-tamper' when id=14 then 'semantic.qw.privileged-group-addition'
                    when id=15 then 'qw.ad-hardening.privileged-nonexpiring' when id=16 then 'qw.ad-hardening.machine-account-quota'
                    else 'qw.ad-hardening.lockout-threshold' end
            where id<=17;
            update findings set severity='medium' where id between 11 and 14;
            insert into finding_status_history(finding_id,new_status,changed_by) values(2,'new','synthetic');

            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select 500,type.id,'synthetic-administrator','Synthetic display name',d.id,sha256('identity'::bytea)
            from domains d cross join storage_v2_entity_type type where d.fqdn='example.test' and type.value='ad_user';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
            select md5('snapshot')::uuid,'synthetic','1',id,'full','2026-10-01 UTC',sha256('snapshot'::bytea),'completed'
            from domains where fqdn='example.test';
            insert into ad_context_sections(run_id,section_name,status,record_count)
            values(md5('snapshot')::uuid,'directory_accounts','complete',1);
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
            values(500,'directory_accounts','2026-10-01 UTC','2026-10-01 UTC',sha256('account'::bytea),
                '{"identity":{"kind":"ad_user","object_sid":"S-1-5-21-100000001-200000002-300000003-500"},"attributes":{"sam_account_name":"Administrator"}}',md5('snapshot')::uuid);
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
            select 500,d.id,a.kind,a.name,lower(a.name),'2026-10-01 UTC','2026-10-01 UTC',md5('snapshot')::uuid
            from domains d cross join (values('sam_account_name','Administrator'),('object_sid','S-1-5-21-100000001-200000002-300000003-500')) a(kind,name)
            where d.fqdn='example.test';

            update finding_event_copies337 e set event_id=100+finding_id,time_created_utc='2026-10-02 UTC',
                method=method||jsonb_build_object('$principals',jsonb_strip_nulls(jsonb_build_object(
                    'TargetUserName',a.name,'TargetDomainName','DEMO','TargetUserSid',case when a.sid then 'S-1-5-21-100000001-200000002-300000003-500' end,
                    'IpAddress',case when finding_id=8 then '192.0.2.11' else '192.0.2.10' end)))
            from (values(1,'Administrator',true),(2,'ADMINISTRATOR',false),(3,'АДМИНИСТРАТОР',true),(4,'DEMO\Administrator',false),
                (5,'Admin',false),(6,'ADMIN',false),(7,'АДМИНИСТРАТОР',false),(8,'Administrator',true),(9,'spray-one',false),(10,'spray-two',false)) a(id,name,sid)
            where e.finding_id=a.id;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,evidence_role)
            select finding_id,200,'2026-10-02 00:01 UTC',4624,domain_id,computer,method,outcome,fields,source_sha256,evidence_role
            from finding_event_copies337 where finding_id=3;
            """, ct);
        Assert.Equal(17, Assert.Single(await Rows(owner, "select count(*) as n from findings where status='new'"))["n"]!.GetValue<long>());
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/395_problem_account_identity.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);

        var repositories = new ReaderConnections(fixture);
        var repository = new ProblemRepository(repositories, TimeProvider.System);
        var query = SecurityProblemsReader.Input(Context() with { DomainIds = null }) with { Compact = true };
        var queue = await repository.FindingsAsync(query, new(Context().Access), ct);
        var items = queue["items"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Equal(12, items.Length);
        var administrator = Assert.Single(items, row => row["severity"]!.ToString()=="critical");
        Assert.Equal("Administrator", administrator["presentation_facts"]!["account"]!.ToString());
        Assert.Equal(4, administrator["occurrence_count"]!.GetValue<long>());
        Assert.Equal(DateTimeOffset.Parse("2026-10-01T01:00:00Z"), DateTimeOffset.Parse(administrator["first_seen_utc"]!.ToString()));
        Assert.Equal(DateTimeOffset.Parse("2026-10-02T04:00:00Z"), DateTimeOffset.Parse(administrator["last_seen_utc"]!.ToString()));
        var grouping = administrator["problem_cohort"]!.ToJsonString();
        var members = await repository.FindingsAsync(query with { GroupQueue = false, Cohort = grouping }, new(Context().Access), ct);
        Assert.Equal(new long[] { 4, 3, 2, 1 }, members["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()));
        Assert.Contains(items, row => row["id"]!.GetValue<long>()==6 && row["occurrence_count"]!.GetValue<long>()==2);
        Assert.Contains(items, row => row["id"]!.GetValue<long>()==7 && row["occurrence_count"]!.GetValue<long>()==1);
        Assert.Contains(items, row => row["id"]!.GetValue<long>()==8 && row["occurrence_count"]!.GetValue<long>()==1);
        Assert.Contains(items, row => row["id"]!.GetValue<long>()==10 && row["occurrence_count"]!.GetValue<long>()==2);
        Assert.Equal(new[] { 1, 4, 4, 3 }, new[] { "critical", "high", "medium", "low" }.Select(severity => items.Count(row => row["severity"]!.ToString()==severity)));

        var home = await new HomeSummaryRepository(repositories).ReadAsync(HomeDecisionSql.Groups(true, allDomains: true),
            new Dictionary<string, object?> { ["from"] = null, ["to"] = null, ["since"] = null }, ct);
        Assert.Equal(items.LongLength, home[0]["total_problems"]!.GetValue<long>());
        Assert.Equal(administrator["occurrence_count"]!.GetValue<long>(), home[0]["total"]!.GetValue<long>());
        Assert.Equal(17, Assert.Single(await Rows(owner, "select count(*) as n from findings where status='new'"))["n"]!.GetValue<long>());
        Assert.Single(await Rows(owner, "select id from finding_status_history where finding_id=2"));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal("high", Assert.Single(await Rows(owner, "select severity from findings where id=3"))["severity"]!.ToString());
    }

    [Fact]
    public async Task RepeatsOfOneObjectAcrossDaysAndActorsHaveOneRowAndLatestTime()
    {
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(TestContext.Current.CancellationToken);
        await using var db = await pg.OpenAsync(TestContext.Current.CancellationToken);
        await PostCollectionPostgres.Sql(db, EmptyPasswordFacts, TestContext.Current.CancellationToken);
        string fixture = NoEvidenceFixture.Replace("generate_series(1,166)", "generate_series(162,166)")
            .Replace("when n=163 then 'other-object'", "when n=163 then 'synthetic-object'");
        var row = Assert.Single(await Rows(db, Grouped(fixture) + " select * from queue_groups"));
        Assert.Equal(5, row["occurrence_count"]!.GetValue<long>());
        Assert.Equal(DateTimeOffset.Parse("2026-10-10T09:14:00Z"), DateTimeOffset.Parse(row["last_seen_utc"]!.ToString()));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RetainedWitnessesGroup209FindingsAndPageAll61RowsEvenWithoutActor(bool missingActor)
    {
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(TestContext.Current.CancellationToken);
        await using var db = await pg.OpenAsync(TestContext.Current.CancellationToken);
        await PostCollectionPostgres.Sql(db, EmptyPasswordFacts, TestContext.Current.CancellationToken);
        string cte = Grouped(MembershipFixture.Replace("__ACTOR__", missingActor ? "null" : "'synthetic-actor'"));
        var counts = Assert.Single(await Rows(db, cte + " select count(*) as groups,sum(occurrence_count) as occurrences from queue_groups"));
        Assert.Equal("61", counts["groups"]!.ToString()); Assert.Equal("209", counts["occurrences"]!.ToString());
        var loaded = new List<JsonObject>(); long? after = null;
        for (int page = 0; page < 2; page++) {
            var rows = await Rows(db, cte + " select * from queue_groups" + (after is null ? "" : " where queue_cursor_id<@after") + " order by queue_cursor_id desc limit 51",
                after is null ? [] : [("after", after.Value)]);
            loaded.AddRange(rows.Take(50)); after = rows.Length > 50 ? rows[49]["queue_cursor_id"]!.GetValue<long>() : null;
        }
        Assert.Equal(61, loaded.Count); Assert.Equal(61, loaded.Select(r => r["id"]!.GetValue<long>()).Distinct().Count());
        Assert.Equal(209, loaded.Sum(r => r["occurrence_count"]!.GetValue<long>())); Assert.Null(after);
        var main = Assert.Single(loaded, r => r["occurrence_count"]!.GetValue<long>() == 149);
        Assert.Equal("rule-object", JsonNode.Parse(main["problem_cohort"]!.ToString())![0]!.ToString());
        // Filtering the population before grouping must also reduce the occurrence count.
        string filtered = Grouped(MembershipFixture.Replace("__ACTOR__", "null"), " where findings.id>100");
        var summary = Assert.Single(await Rows(db, filtered + " select count(*) as groups,sum(occurrence_count) as occurrences from queue_groups"));
        Assert.Equal("61", summary["groups"]!.ToString()); Assert.Equal("109", summary["occurrences"]!.ToString());
    }

    [Fact]
    public async Task SameFindingsGroupWithoutLegacyEvidenceAndDrillDownExactly()
    {
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(TestContext.Current.CancellationToken);
        await using var db = await pg.OpenAsync(TestContext.Current.CancellationToken);
        await PostCollectionPostgres.Sql(db, EmptyPasswordFacts, TestContext.Current.CancellationToken);
        var rows = await Rows(db, Grouped(NoEvidenceFixture) + " select * from queue_groups order by occurrence_count desc");
        Assert.Equal(new long[] { 165, 1 }, rows.Select(r => r["occurrence_count"]!.GetValue<long>()));
        string cohort = rows[0]["problem_cohort"]!.ToString();
        _ = ProblemCohorts.Parse(cohort);
        var members = await Rows(db, NoEvidenceFixture.TrimEnd().TrimEnd(',') + " select findings.id from findings_active findings" + ProblemCohorts.Sql("queue-cohort") + " where cohort.key=@cohort::jsonb order by findings.id", ("cohort", cohort));
        Assert.Equal(Enumerable.Range(1, 166).Where(n => n != 163).Select(n => (long)n), members.Select(r => r["id"]!.GetValue<long>()));
    }

    [Fact]
    public async Task GroupingAndRuntimeReaderCompileWithMigratedReaderRole()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await PostCollectionPostgres.Sql(db, "set search_path=pg_catalog,public", ct);
        Assert.Empty(await Rows(db, ProblemCohorts.Queue("from findings_active findings", " where false", "findings.status", "false") + " select * from queue_groups"));
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        foreach (bool grouped in new[] { true, false }) {
            var query = SecurityProblemsReader.Input(Context()) with { GroupQueue = grouped, BeforeId = 99, Compact = true };
            var result = await repository.FindingsAsync(query, new(Context().Access), ct);
            Assert.Empty(result["items"]!.AsArray()); Assert.Empty(result["summary"]!.AsArray()); Assert.False(result["has_more"]!.GetValue<bool>());
        }
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(admin, ct);
        await using var domain = new NpgsqlCommand("select id from domains where fqdn='example.test'", admin);
        long domainId = Convert.ToInt64(await domain.ExecuteScalarAsync(ct));
        // A published open problem without a domain witness belongs to an all-domain grant,
        // but not to a selected domain. Both screens must make the same choice.
        await PostCollectionPostgres.Sql(admin, "update findings set target='unscoped-object' where id=211", ct);
        foreach (bool allDomains in new[] { false, true }) {
            long[]? scope = allDomains ? null : [domainId];
            var query = SecurityProblemsReader.Input(Context() with { DomainIds = scope }) with { Compact = true };
            var queue = await repository.FindingsAsync(query, new(Context().Access), ct);
            var report = new Sli.Server.Domains.HomeReport(
                new("security.problems", "security.queue", "domain", new HashSet<string> { "security" }, new HashSet<string>(), null, false),
                Context(identity: false).Access.Reports.Single(), default, default);
            var now = DateTimeOffset.UtcNow;
            var stamp = now.ToString("O");
            var domains = new[] { new Sli.Server.Domains.DomainItem(domainId, "example.test", false,
                new(stamp, stamp, "complete", stamp, stamp, stamp, stamp)) };
            var parameters = new Microsoft.AspNetCore.Http.QueryCollection(allDomains ? [] :
                new Dictionary<string, Microsoft.Extensions.Primitives.StringValues> { ["domain_id"] = domainId.ToString() });
            var home = await new Sli.Server.Domains.HomeDecisionSummary(new Sli.Server.Domains.HomeSummaryReaders(
                new Sli.Server.Domains.HomeSummaryRepository(new ReaderConnections(fixture)))).Build(report, domains,
                new("api_key", 1, "admin"), Sli.Server.Domains.HomeSummaryQuery.Parse(parameters, now), ct);
            Assert.Equal(queue["summary"]!.AsArray().Sum(r => r!["count"]!.GetValue<long>()), home["total"]!.GetValue<long>());
            Assert.Equal(allDomains ? 62 : 61, home["total"]!.GetValue<long>());
        }
        foreach (bool grouped in new[] { true, false }) {
            long? after = null; var loaded = new List<JsonObject>();
            do {
                long? previous = after;
                var query = SecurityProblemsReader.Input(Context() with { DomainIds = [domainId] }) with { GroupQueue = grouped, BeforeId = after, Compact = true };
                var result = await repository.FindingsAsync(query, new(Context().Access), ct);
                var items = result["items"]!.AsArray().OfType<JsonObject>().ToArray(); loaded.AddRange(items);
                Assert.Equal(grouped ? 61 : 209, result["summary"]!.AsArray().Sum(r => r!["count"]!.GetValue<long>()));
                if (grouped) Assert.Equal(209, result["summary"]!.AsArray().Sum(r => long.Parse(r!["occurrences"]!.ToString())));
                after = result["has_more"]!.GetValue<bool>() ? items[^1][grouped ? "queue_cursor_id" : "id"]!.GetValue<long>() : null;
                Assert.True(after is null || previous is null || after < previous, "The queue cursor must advance");
            } while (after is not null);
            Assert.Equal(grouped ? 61 : 209, loaded.Count);
            Assert.Equal(loaded.Count, loaded.Select(r => r["id"]!.GetValue<long>()).Distinct().Count());
            Assert.All(loaded, r => Assert.InRange(r["id"]!.GetValue<long>(), 1, 209));
            Assert.Contains(loaded, r => r["status"]!.ToString() == "active"); Assert.Contains(loaded, r => r["status"]!.ToString() == "review");
            if (grouped) Assert.Equal(149, Assert.Single(loaded, r => r["target"]!.ToString() == "synthetic-object")["occurrence_count"]!.GetValue<long>());
            else Assert.Equal(Enumerable.Range(1, 209).Reverse().Select(n => (long)n), loaded.Select(r => r["id"]!.GetValue<long>()));
        }
        foreach (var (parameters, id, expected) in new (JsonObject, long, bool)[] {
            (new() { ["id"] = "212" }, 212, true), (new() { ["population"] = "open" }, 212, false),
            (new() { ["population"] = "attention" }, 212, false), (new() { ["status"] = "closed" }, 212, true),
            (new() { ["risk"] = "accepted" }, 214, true)
        }) {
            var query = SecurityProblemsReader.Input(Context(parameters) with { DomainIds = [domainId] }, id.ToString()) with { Limit = 1, Compact = true };
            var result = await repository.FindingsAsync(query, new(Context().Access), ct);
            Assert.Equal(expected ? 1 : 0, result["items"]!.AsArray().Count);
        }
        await PostCollectionPostgres.Sql(admin, """
            update findings set status=case id when 206 then 'confirmed' else 'repeated' end where id in (206,207);
            """, ct);
        foreach (var (status, queue, ids) in new (string, bool, long[])[] {
            ("active", false, [208]), ("new", false, [205, 204, 203]),
            ("active", true, [209, 208]), ("new", true, [207, 206, 205])
        }) {
            var parameters = new JsonObject { ["status"] = status };
            if (queue) parameters["queue_view"] = "all";
            var query = SecurityProblemsReader.Input(Context(parameters) with { DomainIds = [domainId] }) with {
                GroupQueue = false, Limit = ids.Length, Compact = true
            };
            var result = await repository.FindingsAsync(query, new(Context().Access), ct);
            Assert.Equal(ids, result["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()));
        }
        await PostCollectionPostgres.Sql(admin, """
            update findings set assigned_to='synthetic-owner',status_reason='Earlier decision' where id=206;
            """, ct);
        var close = FindingStatusInput.Parse(new() { ["status"] = "closed" }, "synthetic-operator");
        var resolution = await repository.StatusAsync(206, close, "synthetic-operator", ct);
        var resolved = resolution["finding"]!;
        Assert.Equal("closed", resolved["status"]!.ToString());
        Assert.NotNull(resolved["closed_at"]);
        Assert.Equal("synthetic-owner", resolved["assigned_to"]!.ToString());
        Assert.Equal("Earlier decision", resolved["status_reason"]!.ToString());
        var entry = Assert.Single(resolved["status_history"]!.AsArray())!;
        Assert.Equal("confirmed", entry["old_status"]!.ToString());
        Assert.Equal("closed", entry["new_status"]!.ToString());
        Assert.Equal("synthetic-operator", entry["changed_by"]!.ToString());
        Assert.Null(entry["note"]);
        var retry = await repository.StatusAsync(206, close, "synthetic-operator", ct);
        Assert.False(retry["changed"]!.GetValue<bool>());
        Assert.Single(retry["finding"]!["status_history"]!.AsArray());
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Selected_domain_keeps_workgroup_problems_only_when_the_grant_allows_them()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(admin, ct);
        await PostCollectionPostgres.Sql(admin, """
            insert into domains(forest_id,fqdn,is_archived)
                select forest_id,'workstations.invalid',true from domains where fqdn='example.test';
            update finding_event_copies337
                set domain_id=(select id from domains where fqdn='workstations.invalid') where finding_id=207;
            """, ct);
        await using var domain = new NpgsqlCommand("select id from domains where fqdn='example.test'", admin);
        long domainId = Convert.ToInt64(await domain.ExecuteScalarAsync(ct));
        var context = Context(new() { ["domain"] = domainId, ["queue_view"] = "open", ["fold"] = "false" }) with { DomainIds = [domainId] };
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var query = SecurityProblemsReader.Input(context) with { QueueList = true, Compact = true };
        var all = new ProblemAccess(context.Access);
        var scoped = Problems.ProblemLifecycleTests.Access("security.queue", $$"""{"kind":"domain","ids":[{{domainId}}]}""");
        async Task<long[]> Findings(FindingQuery request, ProblemAccess access)
        {
            var result = await repository.FindingsAsync(request, access, ct);
            return result["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()).ToArray();
        }
        foreach (bool grouped in new[] { false, true })
        {
            var request = query with { GroupQueue = grouped };
            var allFindings = await Findings(request, all);
            var scopedFindings = await Findings(request, scoped);
            Assert.Contains(207L, allFindings);
            Assert.Contains(206L, scopedFindings);
            Assert.DoesNotContain(207L, scopedFindings);
            Assert.DoesNotContain(210L, allFindings);
        }
        var detail = SecurityProblemsReader.Input(context, "207") with { Compact = true };
        Assert.Equal(207L, Assert.Single(await Findings(detail, all)));
        Assert.Empty(await Findings(detail, scoped));
    }

    internal static async Task SeedPopulation(NpgsqlConnection db, CancellationToken ct, int? pendingFinding = null)
    {
        await PostCollectionPostgres.Sql(db, $$"""
            insert into servers(id,domain_id,hostname,fqdn,role)
                select 1,id,'dc01','dc01.example.test','domain_controller' from domains where fqdn='example.test';
            insert into findings(id,fingerprint,rule_code,title,status,severity,source,actor,target,evidence_count,first_seen_utc,last_seen_utc)
            select n,'semantic:'||encode(sha256(('finding-'||n)::bytea),'hex'),'synthetic-rule','Synthetic finding',
                case n when 208 then 'active' when 209 then 'review' when 212 then 'closed' else 'new' end,'high','semantic-production',
                'synthetic-actor',case when n<=149 or n>=210 then 'synthetic-object' else 'object-'||n end,1,now()::text,now()::text
            from generate_series(1,214) n;
            -- 210 is unpublished; 211 has no witness proving access to this domain;
            -- 212 is closed; 213 is suppressed; 214 has an active risk acceptance.
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,source_sha256,evidence_role)
            select n,case when n=213 then 2 else 1 end,now(),4625,d.id,
                case when n=213 then 'S-1-5-21-100000001-200000002-300000003-9999' else 'S-1-5-21-100000001-200000002-300000003-1101' end,'dc01',
                jsonb_build_object('$server_id',1,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('SubjectUserSid',case when n=213 then 'S-1-5-21-100000001-200000002-300000003-9999'
                        else 'S-1-5-21-100000001-200000002-300000003-1101' end)),
                '{}','{}',sha256(n::text::bytea),'semantic_scenario'
            from generate_series(1,214) n cross join domains d where n<>211 and d.fqdn='example.test';
            insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            select md5('scenario-'||n)::uuid,'synthetic','control_gap',sha256(('identity-'||n)::bytea),sha256(('scenario-'||n)::bytea),'synthetic','{}',300,'Synthetic scenario','Synthetic paging',now(),now(),'low' from generate_series(1,214) n;
            insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('synthetic-paging',1,'control_health','disabled','{}',sha256('{}'::bytea));
            insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,coverage_status,reason,observed_at_utc,source_reference)
            select md5('observation-'||n)::uuid,sha256(('observation-'||n)::bytea),'synthetic','synthetic','unknown','Synthetic paging',now(),'synthetic-'||n from generate_series(1,214) n;
            insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,source_reference,evaluation_mode,idempotency_key,evaluation_status,completed_at)
            select md5('job-'||n)::uuid,'synthetic-paging',1,'control_health',md5('observation-'||n)::uuid,(md5('observation-'||n)::uuid)::text,'enabled',sha256(('job-'||n)::bytea),'completed',now() from generate_series(1,214) n;
            insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
            select md5('job-'||n)::uuid,md5('scenario-'||n)::uuid,'enabled','low',1,1,false,'low',1,'unknown',1 from generate_series(1,214) n;
            insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            select md5('scenario-'||n)::uuid,n,md5('job-'||n)::uuid,'semantic:'||encode(sha256(('finding-'||n)::bytea),'hex'),1 from generate_series(1,214) n where n<>210 and n<>{{pendingFinding ?? 0}};
            insert into semantic_suppressions(semantic_type,domain_id,scope_kind,scope_value,reason,expires_at,created_by)
            select 'synthetic-rule',id,'subject_sid','S-1-5-21-100000001-200000002-300000003-9999','Synthetic suppression',now()+interval '1 day','synthetic-user' from domains where fqdn='example.test';
            insert into semantic_suppressions(semantic_type,scope_kind,scope_value,kind,finding_id,reason,responsible_user_id,expires_at,created_by)
            select 'synthetic-rule','finding','214','risk_acceptance',214,'Synthetic accepted risk',id,now()+interval '1 day','synthetic-user' from auth_users where username='platform-owner';
            """, ct);
    }

    sealed class ReaderConnections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }
    // These fixtures exercise legacy schemas or non-password findings only.
    internal const string EmptyPasswordFacts = """
        create function public.password_problem_facts395(bigint,text) returns jsonb
        language plpgsql as $$ begin raise exception 'Password findings require migration 395 in this test'; end $$;
        """;
}
