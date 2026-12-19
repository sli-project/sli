using System.Text.Json.Nodes;
using Sli.Server.Ad;
using Sli.Server.Domains;
using Sli.Server.Entities;
using Sli.Server.Semantic;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class ProblemQueuePagingTests
{
    [Fact]
    public async Task AmbiguousAndFailedLinksStillPublishWithEvidenceAndRefreshTheQueue()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            await SeedPopulation(db, ct);
            await PostCollectionPostgres.Sql(db, """
                insert into storage_v2_entity_type(value) values('ad_computer') on conflict do nothing;
                insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select v.id,t.id,'synthetic-'||v.id,v.label,d.id,sha256(v.label::bytea)
                from (values(501,'shared'),(502,'shared.example.test'),(503,'unique-host')) v(id,label)
                join storage_v2_entity_type t on t.value='ad_computer'
                cross join domains d where d.fqdn='example.test';
                create function public.reject_test_link() returns trigger language plpgsql as $$
                begin
                    raise exception 'synthetic link failure';
                end $$;
                create trigger reject_test_link before update of entity_id on finding_entities
                    for each row when (new.finding_id=2) execute function public.reject_test_link();
                insert into finding_entities(finding_id,entity_type,display_name,entity_role)
                values(1,'host','shared','source_host'),(2,'host','unique-host','source_host'),
                    (3,'host','unique-host','source_host');
                """, ct);
            await tx.CommitAsync(ct);
        }
        var published = await Rows(db, """
            select q.id from problem_queue_rows q
            join semantic_finding_publications p on p.finding_id=q.id
            join finding_event_copies337 e on e.finding_id=q.id
            join finding_entities l on l.finding_id=q.id
            where q.id in (1,2) and l.entity_id is null and coalesce(cardinality(q.entity_ids),0)=0
            order by q.id
            """);
        Assert.Equal<long>([1,2], published.Select(row => row.Int("id")));
        // The same display name on the failed link must not bring finding 2 into this card.
        var card = await Rows(db, EntityReader.ObjectFindingsSql, ("id",503));
        Assert.Equal(3, Assert.Single(card).Int("id"));
    }

    [Fact]
    public async Task UpgradeLinksOpenProblemsWhenAnotherRoleOwnsTheTablesAndNetBiosIsUnknown()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var migrations = MigrationDirectory.Read();
        var repair = migrations.Single(m => m.Version == 706);
        await fixture.StartAsync(ct, throughVersion: 687);
        await using var db = await fixture.Pg.OpenAsync(ct);
        // Native installations keep these tables under the migration role.
        await PostCollectionPostgres.Sql(db, """
            create role synthetic_table_owner nologin;
            alter table finding_entities owner to synthetic_table_owner;
            alter table domains owner to synthetic_table_owner;
            grant select,insert,update,delete on finding_entities,domains to adlog_user;
            grant usage on sequence finding_entities_id_seq to adlog_user;
            """, ct);
        await fixture.Pg.ApplyMigrationsAsync([.. migrations.Where(m => m.Version is > 687 and < 706).Select(m => m.Path)], ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            update domains set netbios_name=null,domain_sid='S-1-5-21-100000001-200000002-300000003' where fqdn='example.test';
            insert into storage_v2_entity_type(value) values('ad_user'),('ad_computer') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select v.id,t.id,'synthetic-'||v.id,v.label,d.id,sha256(v.label::bytea)
            from (values(501,'ad_user','Alice'),(503,'ad_computer','dc01')) v(id,kind,label)
            join storage_v2_entity_type t on t.value=v.kind cross join domains d where d.fqdn='example.test';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
            select md5('links')::uuid,'synthetic','1',id,'full',now(),sha256('snapshot'::bytea),'completed'
            from domains where fqdn='example.test';
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
            select 501,d.id,a.kind,a.name,lower(a.name),now(),now(),md5('links')::uuid
            from domains d cross join (values('sam_account_name','alice'),
                ('object_sid','S-1-5-21-100000001-200000002-300000003-501')) a(kind,name) where d.fqdn='example.test';
            update finding_event_copies337 set method=case finding_id
                when 1 then '{"$principals":{"SubjectUserName":"Alice","SubjectDomainName":"EXAMPLE","SubjectUserSid":"S-1-5-21-100000001-200000002-300000003-501"}}'::jsonb
                else '{"$principals":{"SubjectUserName":"Alice","SubjectDomainName":"OTHER","SubjectUserSid":"S-1-5-21-9-9-9-501"}}'::jsonb end
                where finding_id in (1,2);
            insert into finding_entities(finding_id,entity_type,display_name,entity_role)
            values(1,'account','Alice','actor'),(1,'host','dc01','source_host'),(2,'account','Alice','actor');
            """, ct);
        const string links = "select finding_id,entity_id from finding_entities where entity_id is not null order by entity_id";
        Assert.Empty(await Rows(db, links));

        await fixture.Pg.ApplyMigrationsAsync([repair.Path], ct);
        // The account of a foreign domain with the same name stays unlinked.
        Assert.Equal([(1, 501), (1, 503)], (await Rows(db, links)).Select(row => (row.Int("finding_id"), row.Int("entity_id"))));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(repair.Path, ".rollback.sql"), null, ct);
        Assert.Equal(2, (await Rows(db, links)).Count());
        await fixture.Pg.ApplyMigrationsAsync([repair.Path], ct);
    }

    [Fact]
    public async Task ObjectLinksSurviveUpgradeAndOpenTheSameQueueForUsersAndComputers()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 687);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            insert into storage_v2_entity_type(value) values('ad_user'),('ad_computer') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select v.id,t.id,'synthetic-'||v.id,v.label,d.id,sha256(v.label::bytea)
            from (values(501,'ad_user','First'),(502,'ad_user','Second'),(503,'ad_computer','dc01'),
                (504,'ad_computer','shared'),(505,'ad_computer','shared.example.test')) v(id,kind,label)
            join storage_v2_entity_type t on t.value=v.kind cross join domains d where d.fqdn='example.test';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
            select md5('links')::uuid,'synthetic','1',id,'full',now(),sha256('snapshot'::bytea),'completed'
            from domains where fqdn='example.test';
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
            select a.id,d.id,a.kind,a.name,lower(a.name),now(),now(),md5('links')::uuid
            from domains d cross join (values(501,'sam_account_name','alice'),(502,'sam_account_name','bob'),
                (501,'object_sid','S-1-5-21-100000001-200000002-300000003-501'),
                (502,'object_guid','00000000-0000-0000-0000-000000000502'),
                (502,'distinguished_name','CN=Bob,DC=example,DC=test'),(503,'sam_account_name','dc01$')) a(id,kind,name)
            where d.fqdn='example.test';
            insert into entity_details_v2(entity_id,attributes_json,source_details_sha256)
            values(503,'{"dns_host_name":"recorder.example.test"}',sha256('dns'::bytea));
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
            select id,'directory_accounts',now(),now(),sha256(id::text::bytea),
                '{"attributes":{"sam_account_name":"duplicate"}}',md5('links')::uuid from (values(501),(502)) accounts(id);
            insert into finding_entities(finding_id,entity_type,display_name,entity_role)
            values(1,'account','sid:S-1-5-21-100000001-200000002-300000003-501','actor'),
                (2,'account','EXAMPLE.TEST\Alice','actor'),(2,'account','alice','target_entity'),
                (3,'host','shared','source_host'),(4,'host','DC01.example.test','source_host'),
                (12,'account','duplicate','actor'),(13,'host','recorder.example.test','source_host'),
                (5,'account','other\alice','actor'),(211,'account','alice','actor');
            update findings set rule_code='semantic.qw.password-brute-force',target='Alice' where id=6;
            """, ct);
        var migration = MigrationDirectory.Read(688).Single(m => m.Version == 688);
        await fixture.Pg.ApplyMigrationsAsync([migration.Path], ct);
        Assert.Equal<long>([1,2,6], await Linked(501));
        Assert.Equal<long>([4,13], await Linked(503));
        await PostCollectionPostgres.Sql(db, """
            insert into finding_entities(finding_id,entity_type,display_name,entity_role)
            values(7,'object','guid:00000000-0000-0000-0000-000000000502','target_entity'),
                (8,'object','CN=Bob,DC=example,DC=test','target_entity'),(9,'host','dc01','source_host'),
                (208,'account','alice','actor'),(209,'host','dc01','source_host'),(212,'account','alice','actor'),
                (213,'account','alice','actor'),(214,'account','alice','actor'),(207,'account','alice','actor');
            insert into finding_queue_deferrals(finding_id,until_at) values(207,now()+interval '1 day');
            update findings set rule_code=case id when 10 then 'semantic.qw.password-spray' else 'semantic.qw.password-success' end,
                target=case when id=11 then 'alice' end,source='192.0.2.10' where id in (10,11);
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,evidence_role)
            select v.id,v.event,now(),v.kind,d.id,'dc01',jsonb_build_object('$principals',
                jsonb_build_object('TargetUserName',v.name,'IpAddress',v.ip)),'{}','{}',sha256(v.event::text::bytea),'semantic_scenario'
            from domains d cross join (values(10,101,4625,'alice','192.0.2.10'),(10,102,4625,'bob','192.0.2.10'),
                (10,103,4624,'bob','::ffff:192.0.2.10'),(10,104,4624,'alice','192.0.2.11'),
                (11,105,4624,'alice','192.0.2.10')) v(id,event,kind,name,ip) where d.fqdn='example.test';
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,evidence_role)
            select 14,106,now(),5136,id,'dc01',
                '{"$principals":{"SubjectUserName":"Bob","SubjectUserSid":"S-1-5-21-100000001-200000002-300000003-501"}}',
                '{}','{}',sha256('actor'::bytea),'semantic_scenario' from domains where fqdn='example.test';

            update findings set actor='Bob' where id=14;
            update findings set rule_code='semantic.qw.password-brute-force',target='Alice',
                password_threshold_facts418='{"account_count":300,"attempts":1000}' where id=15;
            update finding_event_copies337 set method='{"$principals":{"SubjectUserName":"Alice","SubjectDomainName":"OTHER"}}'
                where finding_id=16;
            insert into finding_entities(finding_id,entity_type,display_name,entity_role) values(16,'account','Alice','actor');
            update findings set target='unique-synthetic-account' where id=2;
            insert into runtime_worker_heartbeats(worker_name,worker_id,process_pid,status,expected_interval_seconds,details_json,started_at)
            values('semantic','synthetic',1,'idle',30,'{"runtime_mode":"findings-v1","manual_runtime":false}',now());
            """, ct);
        await using (var worker = await fixture.Pg.OpenAsync(ct)) {
            await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
            await AdJson.ReadAsync(worker, SemanticRiskSql.publish_enabled_scenario_finding10, ct,
                14L, "account", "Bob", "actor", 14L, "account", "Bob", "actor");
        }
        Assert.Equal<long>([7,8,10], await Linked(502));
        Assert.Equal<long>([1,2,6,11,14,207,208,212,213,214], await Linked(501));
        Assert.Empty(await Rows(db, "select id from finding_entities where finding_id in (3,5,12,15,16,211) and entity_id is not null"));
        var reader = new SecurityProblemsReader(new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System), new NoEvidence());
        await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await CheckCard(501, [1,2,6,11,14,208]);
        await CheckCard(503, [4,9,13,209]);
        var access = ProblemLifecycleTests.Access("security.queue");
        var detail = await reader.QueryAsync(Context(new JsonObject { ["id"] = "14", ["queue_view"] = "all" }) with {
            DomainIds = [1], Access = access.Decision, FieldAccess = fields => access.Fields(fields.ToArray()) }, ct);
        var problem = Assert.Single(detail["items"]!.AsArray());
        Assert.Contains(problem!["queue_links"]!.AsArray(), link => link.Int("entity_id")==501);
        Assert.DoesNotContain(problem["queue_links"]!.AsArray(), link => link.Int("entity_id")==502);
        var home = Assert.Single(await Rows(app, HomePeriodSql.OpenQueue, ("ids",new long[]{1}), ("identity",true),
            ("assignment",false), ("technical",false), ("queue","all"), ("limit",250), ("offset",0L)));
        var row = Assert.Single(JsonNode.Parse(home["items"]!.ToString())!.AsArray(), item => item.Int("id")==2);
        Assert.Equal(501, row!["entity"].Int("id"));
        Assert.Equal("First", row["entity_name"]!.ToString());
        var restricted = ProblemLifecycleTests.Access("security.queue", """{"mode":"restricted","clauses":[{"entity_ids":[501]}]}""");
        var scope = restricted.Scope("security.queue");
        var args = new Dictionary<string, object?>();
        string filter = scope.Predicate(args, false);
        var permitted = await Rows(app, $"select distinct finding_id from finding_entities where {filter} order by finding_id",
            args.Select(pair => (pair.Key,pair.Value!)).ToArray());
        Assert.Equal(await Linked(501), permitted.Select(link => link.Int("finding_id")));
        foreach (int id in new[] { 501, 502 }) {
            Assert.Equal(id == 501, scope.Allows(new("domain",1) { EntityId = id }));
            var error = await Assert.ThrowsAsync<ReportRequestException>(() => reader.QueryAsync(Card(id) with { Access = restricted.Decision }, ct));
            Assert.Equal(403, error.Status);
        }
        await fixture.RollbackAfterAsync(687, ct);
        Assert.Equal<long>([4,9,13,209], await Linked(503));

        async Task<IEnumerable<long>> Linked(int id) => (await Rows(db, "select distinct finding_id from finding_entities where entity_id=@id order by finding_id", ("id",id)))
            .Select(row => row.Int("finding_id")).ToArray();
        ReportQueryContext Card(int id) => Context(new JsonObject { ["entity_id"] = id, ["queue_view"] = "all",
            ["population"] = "open", ["fold"] = "false" }) with { DomainIds = [1] };
        async Task CheckCard(int id, long[] expected)
        {
            var context = Card(id);
            var card = await reader.QueryAsync(context with { Paging = context.Paging with { Limit = 1 } }, ct);
            var queue = await reader.QueryAsync(context, ct);
            Assert.Equal(expected, queue["items"]!.AsArray().Select(row => row.Int("id")).Order());
            Assert.Equal(expected.Length, card["coverage"]!["open_by_severity"]!.AsObject().Sum(pair => int.Parse(pair.Value!.ToString())));
            var ids = new long[] { id };
            var counts = await AdJson.ReadAsync(app, AdV2Store.AdUsersSemanticSql, ct, ids);
            Assert.Equal(expected.Length, Assert.Single(counts).Int("finding_count"));
            var objects = await Rows(app, EntityReader.ObjectFindingsSql, ("id",id));
            Assert.Equal(expected, objects.Select(item => item.Int("id")).Order());
            var infrastructure = await AdJson.ReadAsync(app, AdV2Store.AdInfrastructureSemanticSql, ct, ids);
            Assert.Equal(expected, infrastructure.Select(item => item.Int("finding_id")).Order());
            if (id == 503) {
                var computers = await AdJson.ReadAsync(app, AdV2Store.AdComputersSemanticSql, ct, ids);
                Assert.Equal(expected, computers.Select(item => item.Int("finding_id")).Order());
            }
            var query = SecurityProblemsReader.Input(context) with { QueueList = true };
            var raw = ProblemRepository.FindingsQueries(query);
            var fallback = await Rows(app, raw.Page, raw.Arguments.Select(pair => (pair.Key,pair.Value!)).ToArray());
            Assert.Equal(expected, fallback.Select(item => item.Int("id")).Order());
        }
    }
}
