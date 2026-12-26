using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Access;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class SecurityProblemsV2Tests
{
    sealed class Database(string connectionString) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct) { var db = new NpgsqlConnection(connectionString); await db.OpenAsync(ct); return db; }
    }
    sealed class Pg : IAsyncDisposable
    {
        readonly PostCollectionPostgres cluster = new(canonicalSchema: true);
        internal NpgsqlConnection Db = null!;
        internal ProblemRepository Repository => new(new Database(cluster.ConnectionString), TimeProvider.System);
        internal ProblemRepository Configured(IConfiguration configuration) => new(new Database(cluster.ConnectionString),TimeProvider.System,configuration);
        internal SecurityProblemEvidence Evidence => new(new Sli.Server.Semantic.SemanticDatabase(new Database(cluster.ConnectionString)));
        internal static async Task<Pg> Start()
        {
            var p = new Pg();
            try {
                await p.cluster.StartAsync(Ct); p.Db = await p.cluster.OpenAsync(Ct);
                await p.Sql("""
                    create table findings_active(id bigint,fingerprint text,source text,rule_code text default 'semantic.synthetic',status text default 'new',severity text default 'low',
                      repeat_count integer default 0,last_seen_utc text default '2026-10-01T12:00:00Z',updated_at timestamptz default now(),
                      created_at timestamptz default '2026-10-03T00:00:00Z',domain_id bigint default 7,published boolean default true,suppressed_until timestamptz,
                      title text default 'Audit policy was changed',summary text,why_it_matters text,recommended_action text,actor text,target text,
                      first_seen_utc text,evidence_count integer default 0,assigned_to text);
                    create table auth_users(id bigint,username text); insert into auth_users values(1,'fixture-user');
                    create table semantic_security_scenarios(scenario_key bytea,scenario_kind text,partition_key text,strict_keys_json jsonb);
                    create table semantic_suppressions(id bigint,finding_id bigint,kind text,responsible_user_id bigint,
                      state text,expires_at timestamptz,semantic_type text not null,domain_id bigint,scope_kind text,scope_value text);
                    create table semantic_control_audit(id bigint,action text,actor text,occurred_at timestamptz,details jsonb);
                    create table runtime_worker_heartbeats(worker_name text,status text,phase text,heartbeat_at timestamptz,expected_interval_seconds int,details_json jsonb);
                    create table findings_refresh_state(pipeline_name text,last_status text,last_error text);
                    create table finding_entities(finding_id bigint,entity_id bigint,entity_type text,display_name text,entity_role text);
                    create table finding_evidence(id bigint,finding_id bigint,event_id bigint,created_at timestamptz default '2026-10-01T00:00:00Z',evidence_role text,note text);
                    create table storage_v2_channel(id bigint,value text);
                    create table servers(id bigint,domain_id bigint,hostname text,role text);
                    create table domains(id bigint,netbios_name text,fqdn text);
                    insert into domains values(7,'EXAMPLE','example.test');
                    create table ad_context_entity_aliases(domain_id bigint,entity_id bigint,alias_type text,normalized_value text);
                    create table ad_context_entity_versions(id bigint,entity_id bigint,source_run_id uuid,source_section text,
                        attributes_json jsonb,valid_from_utc timestamptz,valid_to_utc timestamptz);
                    create table ad_context_runs(run_id uuid,domain_id bigint,status text,observed_at_utc timestamptz);
                    create table ad_context_sections(run_id uuid,section_name text,status text);
                    create table finding_event_details337(finding_id bigint,event_db_id bigint,event_id int,time_created_utc timestamptz,
                        domain_id bigint,server_id bigint,target_user_sid text,subject_user_sid text,membership_member_sid text,channel text,identity_provider text,
                        target_domain_name text,target_user_name text,subject_user_name text,subject_domain_name text,
                        ip_address text,workstation_name text,
                        event_record_id bigint,hostname text,evidence_role text,note text);
                    create table finding_event_copies337(finding_id bigint,event_id bigint,time_created_utc timestamptz,
                        event_kind int,domain_id bigint,evidence_role text,method jsonb,fields jsonb,source text,
                        primary key(finding_id,time_created_utc,event_id,evidence_role));
                    create table event_hot(event_id bigint,time_created_utc timestamptz,event_kind int,domain_id bigint,
                        actor text,target text,source text,computer text,method jsonb,outcome jsonb,fields jsonb);
                    create table event_cold_facts(like event_hot);
                    create table finding_status_history(id bigint,finding_id bigint,old_status text,new_status text,changed_at timestamptz,changed_by text,note text);
                    create function is_semantic_finding_published_v1(bigint) returns boolean language sql as $$select published from findings_active where id=$1$$;
                    create function semantic_finding_in_domains_v265(bigint,bigint[]) returns boolean language sql as $$select $2 is null or domain_id=any($2) from findings_active where id=$1$$;
                    create function semantic_finding_suppressed_v160(bigint,text) returns boolean language sql as $$select coalesce(suppressed_until>statement_timestamp(),false) from findings_active where id=$1$$;
                    create function semantic_finding_review_v160(bigint) returns jsonb language sql as $$select '{"bucket":"machine_account"}'::jsonb$$;
                    create function finding_decoy_context(bigint) returns jsonb language sql as $$select '{"decoy_id":"00000000-0000-4000-8000-000000000003","decoy_revision":1}'::jsonb$$;
                    create function read_file_acl_finding_resources_v265(bigint,bigint[]) returns jsonb language sql as $$select '[]'::jsonb$$;
                    insert into findings_active(id) select generate_series(1,30);
                    insert into findings_active(id,severity,status,repeat_count,suppressed_until) values(99,'critical','repeated',4,now()+interval '1 day');
                    insert into findings_active(id,severity) values(98,'critical');
                    insert into findings_active(id,severity,status,repeat_count) values(97,'high','active',2);
                    insert into findings_active(id,severity,domain_id) values(96,'high',8);
                    insert into findings_active(id,severity,published) values(95,'critical',false);
                    insert into findings_active(id,status) values(94,'closed');
                    insert into findings_active(id) values(93),(92),(91);
                    update findings_active set rule_code='other.rule' where id=92;
                    update findings_active set created_at='2026-10-07T00:00:00Z' where id=91;
                    insert into semantic_suppressions(id,finding_id,kind,responsible_user_id,state,expires_at,semantic_type) values
                      (1,98,'risk_acceptance',1,'active',now()+interval '1 day','semantic.synthetic'),
                      (2,97,'risk_acceptance',1,'active',now()-interval '1 day','semantic.synthetic'),
                      (3,null,'suppression',null,'active',now()+interval '1 day','semantic.synthetic');
                    insert into finding_entities(finding_id,entity_id) select id,case when id=93 then 8 else 9 end from findings_active;
                    """);
                string migration = await File.ReadAllTextAsync(Path.Combine(PostCollectionPostgres.Repository(),
                    "config/postgres_migrations/395_problem_account_identity.sql"), Ct);
                int begin = migration.IndexOf("create function public.password_problem_facts395", StringComparison.Ordinal);
                int end = migration.IndexOf("create function public.notification_password_facts395", StringComparison.Ordinal);
                await p.Sql("create role adlog_user;\n" + migration[begin..end]);
                return p;
            } catch { await p.DisposeAsync(); throw; }
        }
        internal Task Sql(string sql) => PostCollectionPostgres.Sql(Db, sql, Ct);
        internal async Task<JsonArray> Rows(string sql, params (string Key, object? Value)[] args)
        {
            await using var command = new NpgsqlCommand("select to_jsonb(r) from (" + sql + ") r", Db);
            foreach (var (key, value) in args) {
                var parameter = new NpgsqlParameter(key, value ?? DBNull.Value); if (value is null) parameter.NpgsqlDbType = NpgsqlDbType.Unknown;
                command.Parameters.Add(parameter);
            }
            var rows = new JsonArray(); await using var reader = await command.ExecuteReaderAsync(Ct);
            while (await reader.ReadAsync(Ct)) rows.Add(JsonNode.Parse(reader.GetString(0))); return rows;
        }
        public async ValueTask DisposeAsync() { if (Db is not null) await Db.DisposeAsync(); await cluster.DisposeAsync(); }
    }
    static long Total(JsonObject page) => page["summary"]!.AsArray().Sum(r => r!["count"]!.GetValue<long>());

    [Fact]
    public async Task ReportFiltersDoNotBroadenToQueueTabs()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            delete from findings_active;
            insert into findings_active(id,status) values (1,'closed'),(2,'false_positive'),(3,'active'),(4,'review');
            """);
        var reader = new SecurityProblemsReader(pg.Repository, pg.Evidence);
        async Task<long[]> Ids(string filters)
        {
            var response = await reader.QueryAsync(Context(O(filters)) with { DomainIds = [7] }, Ct);
            return response["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()).Order().ToArray();
        }
        Assert.Equal(new long[] { 1 }, await Ids("""{"status":"closed","population":"open","fold":"false"}"""));
        Assert.Equal(new long[] { 1, 2, 3, 4 }, await Ids("""{"population":"all","fold":"false"}"""));
        Assert.Equal(new long[] { 3 }, await Ids("""{"status":"active","population":"open","fold":"false"}"""));
    }

    [Fact]
    public async Task ProblemListAndTrendAgreeAtSubsecondBounds()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            create table finding_queue_deferrals(finding_id bigint, until_at timestamptz);
            create view public.findings as select id,target,source,rule_code,evidence_count,repeat_count from findings_active;
            delete from findings_active;
            insert into findings_active(id,last_seen_utc,created_at,target,repeat_count)
            select id, stamp, stamp::timestamptz, 'synthetic-object', case when id=2 then 2 else 0 end from (values
                (1, '2026-10-01T10:00:00.249Z'),
                (2, '2026-10-01T10:00:00.250Z'),
                (3, '2026-10-01T10:00:00.749Z'),
                (4, '2026-10-01T10:00:00.750Z')) as fixture(id,stamp);
            """);
        const string from = "2026-10-01T10:00:00.250Z", to = "2026-10-01T10:00:00.750Z";
        var request = new Microsoft.AspNetCore.Http.DefaultHttpContext().Request;
        request.QueryString = new($"?contract=v5&section=trend&fold=false&period=custom&from={from}&to={to}");
        var query = HomeSummaryQuery.Parse(request.Query, DateTimeOffset.Parse("2026-10-02T00:00:00Z"));
        var reader = new SecurityProblemsReader(pg.Repository, pg.Evidence);
        var response = await reader.QueryAsync(Context(new JsonObject {
            ["time_from"] = from, ["time_to"] = to, ["fold"] = "false"
        }) with { DomainIds = [7] }, Ct);
        Assert.Equal(new long[] { 2, 3 }, response["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()).Order());
        var chart = await pg.Repository.TrendAsync(query, Access, Ct);
        Assert.Equal(DateTimeOffset.Parse(from), chart["from"]!.GetValue<DateTimeOffset>());
        Assert.Equal(DateTimeOffset.Parse(to), chart["to"]!.GetValue<DateTimeOffset>());
        Assert.Equal(2, Assert.Single(chart["items"]!.AsArray())!["low"]!.GetValue<long>());
        var subject = Assert.Single(chart["top_objects"]!.AsArray())!;
        Assert.Equal("synthetic-object", subject["name"]!.ToString());
        Assert.Equal(2, subject["count"]!.GetValue<long>());
        Assert.Equal(4, subject["events"]!.GetValue<long>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ThreePublishedFindingsHaveOneQueueRowAndTheSameHomeTotal(bool nativeEntity)
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            delete from findings_active;
            insert into findings_active(id,rule_code,target,actor,first_seen_utc,last_seen_utc)
            select n,'semantic.qw.agent-tamper','dc.example.test',case when n=1 then 'EXAMPLE\operator' end,
                '2026-11-11T08:00:00Z','2026-11-'||(10+n)::text||'T08:00:00Z' from generate_series(1,3) n;
            insert into findings_active(id,rule_code,target,first_seen_utc,last_seen_utc,severity)
            select n,'semantic.qw.agent-tamper','dc.example.test','2026-11-11T08:00:00Z','2026-11-13T09:00:00Z','critical' from generate_series(4,7) n;
            update findings_active set published=false where id=4;
            update findings_active set suppressed_until=now()+interval '1 day' where id=5;
            update findings_active set domain_id=8 where id=6;
            insert into semantic_suppressions(id,finding_id,kind,responsible_user_id,state,expires_at,semantic_type) values
                (4,7,'risk_acceptance',1,'active',now()+interval '1 day','semantic.qw.agent-tamper'),
                (5,null,'suppression',null,'active',now()+interval '1 day','semantic.qw.agent-tamper');
            """);
        if (nativeEntity) await pg.Sql("""
            update findings_active set target=null,actor=null,fingerprint='semantic:'||encode(sha256(id::text::bytea),'hex');
            insert into semantic_security_scenarios
            select sha256(id::text::bytea),'qw.agent-tamper','synthetic-source',
                jsonb_build_object('entity','synthetic-computer','episode','episode-'||id) from findings_active;
            """);
        var query = new FindingQuery(null, null, null, null, null, null, null, [7], 50, false) {
            Compact = true, PageQueue = true, GroupQueue = true, Population = "open"
        };
        var queue = await pg.Repository.FindingsAsync(query, Access, Ct);
        var row = Assert.Single(queue["items"]!.AsArray());
        Assert.Equal(3, row!["occurrence_count"]!.GetValue<long>());
        var group = await pg.Repository.FindingsAsync(query with { FindingId = row["id"]!.GetValue<long>() }, Access, Ct);
        var exactGroup = Assert.Single(group["items"]!.AsArray())!;
        Assert.Equal(row["id"]!.GetValue<long>(), exactGroup["id"]!.GetValue<long>());
        Assert.Equal(3, exactGroup["occurrence_count"]!.GetValue<long>());
        Assert.Equal(DateTimeOffset.Parse("2026-11-13T08:00:00Z"), DateTimeOffset.Parse(row["last_seen_utc"]!.ToString()));
        foreach (bool identity in new[] { false, true }) {
            var home = Assert.Single(await pg.Rows(HomeDecisionSql.Groups(identity), ("ids", new long[] { 7 }), ("from", null), ("to", null), ("since", null)));
            Assert.Equal(Total(queue), home!["total_problems"]!.GetValue<long>());
            Assert.Equal(3, home["occurrence_count"]!.GetValue<long>());
        }
        string cohort = row["problem_cohort"]!.ToJsonString();
        _ = ProblemCohorts.Parse(cohort);
        var members = await pg.Repository.FindingsAsync(query with { GroupQueue = false, Cohort = cohort }, Access, Ct);
        Assert.Equal(3, members["items"]!.AsArray().Count);
    }

    [Fact]
    public async Task PopulationAndSummaryApplyEntityRiskDomainsAndCreationCohortBeforeLimit()
    {
        await using var pg = await Pg.Start();
        foreach (bool cohort in new[] { false, true }) foreach (string? risk in new string?[] { null, "accepted", "all" }) {
            var q = new FindingQuery(null, null, null, null, null, risk, 9, [7], 1, false) {
                Compact = true, PageQueue = true,
                RuleCode = cohort ? "semantic.synthetic" : null,
                CreatedFrom = cohort ? "2026-10-01T07:00:00+07:00" : null, CreatedTo = cohort ? "2026-10-07T07:00:00+07:00" : null
            };
            var page = await pg.Repository.FindingsAsync(q, Access, Ct);
            long ordinary = cohort ? 32 : 34; // 30 new, expired risk, closed; optional other rule/end boundary.
            long expected = risk == "accepted" ? 1 : ordinary + (risk == "all" ? 1 : 0);
            Assert.Equal(expected, Total(page)); Assert.Single(page["items"]!.AsArray());
            Assert.Equal(risk == "accepted" || risk == "all" ? 98 : 97, Ids(page)[0]); Assert.Equal(expected > 1, page["has_more"]!.GetValue<bool>());
        }
        foreach (long[] domains in new long[][] { [7], [7, 8] }) {
            var page = await pg.Repository.FindingsAsync(new(null, null, null, null, null, null, null, domains, 1, false) { Compact = true, PageQueue = true }, Access, Ct);
            Assert.Equal(domains.Length == 1 ? 35 : 36, Total(page));
        }
        var exact = await pg.Repository.FindingsAsync(new(null, null, null, null, null, null, null, [7], 1, false) { FindingId = 7, Compact = true, PageQueue = true }, Access, Ct);
        Assert.Equal([7L], Ids(exact)); Assert.Equal(1, Total(exact)); Assert.False(exact["has_more"]!.GetValue<bool>());
    }

    [Fact]
    public async Task ScopedAttentionCombinesExactIdEntityCohortAndExpiredRisk()
    {
        await using var pg = await Pg.Start();
        var q = new FindingQuery(null, null, null, "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z", null, 9, [7], 5, false) {
            FindingId = 97, Population = "attention", RuleCode = "semantic.synthetic", CreatedFrom = "2026-10-01T00:00:00Z", CreatedTo = "2026-10-07T00:00:00Z", Compact = true, PageQueue = true
        };
        var page = await pg.Repository.FindingsAsync(q, Access, Ct); Assert.Equal([97L], Ids(page)); Assert.Equal(1, Total(page));
        Assert.Equal("repeated", page["items"]![0]!["status"]!.ToString()); Assert.Equal("expired", page["items"]![0]!["risk_acceptance"]!["state"]!.ToString());
        foreach (var changed in new[] { q with { Domains = [8] }, q with { EntityId = 8 }, q with { FindingId = 95 }, q with { RuleCode = "other.rule" }, q with { CreatedTo = "2026-10-03T00:00:00Z" }, q with { From = "2026-10-01T12:00:01Z" }, q with { Risk = "accepted" }, q with { Cohort = "[\"finding\",7]" } }) {
            var empty = await pg.Repository.FindingsAsync(changed, Access, Ct); Assert.Empty(Ids(empty)); Assert.Equal(0, Total(empty));
        }
        var cohort = await pg.Repository.FindingsAsync(q with { Cohort = "[\"finding\",97]" }, Access, Ct); Assert.Equal([97L], Ids(cohort)); Assert.Equal(1, Total(cohort));
    }

    [Fact]
    public async Task CompactReaderMapsCanonicalDecoyReferenceWithoutRegistryOrOptionalEnrichment()
    {
        await using var pg = await Pg.Start(); await pg.Sql("update findings_active set rule_code='semantic.qw.account-decoy' where id=7; drop table finding_event_details337; drop table finding_entities; drop table finding_status_history");
        var page = await pg.Repository.FindingsAsync(new(null, null, null, null, null, null, null, null, 1, false) { FindingId = 7, Compact = true }, Access, Ct);
        var row = page["items"]![0]!; Assert.Equal("00000000-0000-4000-8000-000000000003", row["decoy_id"]!.ToString()); Assert.Equal(1, row["decoy_revision"]!.GetValue<int>()); Assert.Null(row["decoy_label"]);
        Assert.Null(row["evidence"]); Assert.Null(row["identity_context"]); Assert.Null(row["linked_case"]);
        // No decoy_label_versions or identity/case tables exist in this cluster.
    }

    [Fact]
    public async Task HomeSqlRanksTheWholeScopedAttentionPopulationBeforeLimitAndRestoresExpiredSuppression()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            delete from findings_active where id in (91,92,93,94,97);
            update semantic_suppressions
            set domain_id=7,scope_kind='subject_sid',scope_value='S-1-5-21-100000001-200000002-300000003-1001'
            where kind='suppression';
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,evidence_role,method)
            values (99,1,'2026-10-01T00:00:00Z',4625,7,'primary',
                '{"$principals":{"SubjectUserSid":"S-1-5-21-100000001-200000002-300000003-1001"}}');
            """);
        async Task<JsonArray> Rows(long domain) => await pg.Rows(HomeSummarySql.Problems, ("ids", new[] { domain }),
            ("from", "2026-10-01T00:00:00Z"), ("to", "2026-10-02T00:00:00Z"), ("all_statuses", false));
        var before = await Rows(7);
        Assert.Equal(6, before.Count);
        // Exclude the unpublished, other-domain, risk-accepted and suppressed findings from both results.
        Assert.DoesNotContain(before, r => r!["id"]!.GetValue<long>() is 95 or 96 or 98 or 99);
        Assert.Equal(30, before[0]!["finding_counts"]!.AsArray().Sum(r => r!["count"]!.GetValue<long>()));
        Assert.Equal(96, Assert.Single(await Rows(8))!["id"]!.GetValue<long>());
        await pg.Sql("update findings_active set suppressed_until=now()-interval '1 second' where id=99");
        var after = await Rows(7); Assert.Equal(99, after[0]!["id"]!.GetValue<long>()); Assert.Equal(6, after.Count);
        Assert.Equal(31, after[0]!["finding_counts"]!.AsArray().Sum(r => r!["count"]!.GetValue<long>()));
        await pg.Sql("insert into findings_active(id,severity,status,repeat_count,last_seen_utc) values(101,'critical','repeated',5,'2026-10-01T11:00:00Z'),(102,'critical','repeated',5,'2026-10-01T11:00:00Z'),(103,'critical','repeated',4,'2026-10-01T13:00:00Z'),(104,'critical','repeated',100,'2026-10-02T00:00:00Z')");
        Assert.Equal(new long[] { 102, 101, 103, 99 }, (await Rows(7)).Take(4).Select(r => r!["id"]!.GetValue<long>()));
        var empty = Assert.Single(await Rows(9))!;
        Assert.Null(empty["id"]);
        Assert.Empty(empty["finding_counts"]!.AsArray());
    }

    [Fact]
    public async Task EvidencePagesAllSeventyCopiesWithSealedContextWithoutExpiredSourceOrLinks()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            insert into finding_event_details337(finding_id,event_db_id,event_id,time_created_utc,event_record_id,hostname,channel,evidence_role,domain_id)
                select 7,n,4719,'2026-10-01T00:00:00Z',n,'dc.example.test','Security','semantic_scenario',7 from generate_series(1,70) n;
            insert into event_cold_facts(event_id,time_created_utc) values(1,'2026-10-01T00:00:00Z');
            """);
        var c = Context(O("""{"status":"new","population":"attention","cohort":"[\"finding\",7]"}"""), 20) with { DomainIds = [7] };
        var reader = new SecurityProblemsReader(pg.Repository, pg.Evidence); var seen = new List<long>(); int pages = 0;
        do {
            var page = await reader.DetailAsync(c, "7", Ct); pages++; Assert.Equal(70, page["filtered_count"]!.GetValue<long>());
            foreach (var item in page["items"]!.AsArray())
                Assert.Equal(item!["evidence_id"]!.GetValue<long>() == 1, item["event_link_available"]!.GetValue<bool>());
            seen.AddRange(page["items"]!.AsArray().Select(r => r!["evidence_id"]!.GetValue<long>()));
            Assert.Equal("ok",page["state"]!.ToString()); Assert.Equal(0,page["coverage"]!["evidence_missing_sources"]!.GetValue<int>());
            if (!page["has_more"]!.GetValue<bool>()) { Assert.Null(page["next_cursor"]); break; }
            c = c with { Paging = c.Paging with { Cursor = page["next_cursor"]!.ToString() } };
        } while (true);
        Assert.Equal(Enumerable.Range(1,70).Select(n => (long)n), seen); Assert.Equal(4, pages);
        await pg.Sql("update findings_active set published=false where id=7; drop table finding_event_details337");
        Assert.Equal(404, (await Assert.ThrowsAsync<ReportRequestException>(() => reader.DetailAsync(c, "7", Ct))).Status);
    }

    [Fact]
    public async Task Event_details_show_retained_account_and_source_only_with_field_access()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            insert into finding_event_details337(finding_id,event_db_id,event_id,time_created_utc,evidence_role,
                event_record_id, target_user_name, subject_user_name, ip_address, workstation_name, hostname, channel, identity_provider)
            values (7,1,4625,'2026-10-01T00:00:00Z','primary',42,'bad�name','SYSTEM','203.0.113.5','client.example.test','dc.example.test','Security','Microsoft-Windows-Security-Auditing'),
                   (7,2,4728,'2026-10-01T00:00:01Z','primary',43,'Administrators','admin','-','client.example.test','dc.example.test',null,null);
            """);
        var c = Context() with { FieldAccess = _ => true, Language = "en" };
        var page = await pg.Evidence.PageAsync(c, 7, null, Ct);
        var events = page["items"]!.AsArray();
        Assert.Equal("(unreadable account name)", events[0]!["account"]!.GetValue<string>());
        Assert.Equal("bad�name", events[0]!["account_raw"]!.GetValue<string>());
        Assert.Equal("203.0.113.5", events[0]!["source"]!.GetValue<string>());
        Assert.Equal("Security:Microsoft-Windows-Security-Auditing:4625.title", events[0]!["event_title_code"]!.GetValue<string>());
        Assert.Equal(42, events[0]!["event_record_id"]!.GetValue<long>());
        Assert.Equal("admin", events[1]!["account"]!.GetValue<string>());
        Assert.Equal("client.example.test", events[1]!["source"]!.GetValue<string>());

        var restricted = await pg.Evidence.PageAsync(c with { FieldAccess = fields => !fields.Contains("identity_basic") }, 7, null, Ct);
        Assert.Null(restricted["items"]![0]!["account"]);
        Assert.Null(restricted["items"]![0]!["account_raw"]);
        Assert.Equal("203.0.113.5", restricted["items"]![0]!["source"]!.GetValue<string>());
        restricted = await pg.Evidence.PageAsync(c with { FieldAccess = fields => !fields.Contains("technical") }, 7, null, Ct);
        Assert.Null(restricted["items"]![0]!["source"]);
        Assert.Equal("(unreadable account name)", restricted["items"]![0]!["account"]!.GetValue<string>());
    }

    static async Task SeedAuditActors(Pg pg)
    {
        // Exercise the retained-copy projection, including its extraction of Windows principals.
        string migration = await File.ReadAllTextAsync(Path.Combine(PostCollectionPostgres.Repository(),
            "config/postgres_migrations/337_detection_short_events.sql"), Ct);
        int begin = migration.IndexOf("create view public.finding_event_details337 as", StringComparison.Ordinal);
        int end = migration.IndexOf("revoke all on public.finding_event_details337", begin, StringComparison.Ordinal);
        await pg.Sql("""
            alter table finding_event_details337 rename to synthetic_event_details;
            alter table finding_event_copies337 add column event_record_id bigint, add column computer text, add column note text;
            """);
        await pg.Sql(migration[begin..end]);
        await pg.Sql("""
            insert into finding_event_copies337(finding_id,event_id,event_record_id,time_created_utc,event_kind,domain_id,
                evidence_role,computer,method,fields)
            select 7,id,5000+id,at_utc::timestamptz,4719,7,'primary',computer,
                jsonb_build_object('$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('SubjectDomainName',domain_name,'SubjectUserName','alex',
                    'SubjectUserSid','S-1-5-21-100000001-200000002-300000003-' || rid)),
                jsonb_build_object('SubcategoryGuid',setting,'AuditPolicyChanges',delta)
            from (values
                (3,'2026-11-22T11:52:43Z','dc-a.example.test','EXAMPLE',1101,'{0CCE9215-69AE-11D9-BED3-505054503030}','%%8448'),
                (4,'2026-11-22T11:53:46Z','dc-b.example.test','OTHER',1102,'0cce9215-69ae-11d9-bed3-505054503030','%%8450')
            ) events(id,at_utc,computer,domain_name,rid,setting,delta);
            """);
    }

    [Fact]
    public async Task Audit_actors_remain_distinct_across_expired_evidence_pages()
    {
        await using var pg = await Pg.Start();
        await SeedAuditActors(pg);
        var reader = new SecurityProblemsReader(pg.Repository, pg.Evidence);
        var context = Context(limit: 1) with { DomainIds = [7], Language = "en" };
        var actors = new List<(string? Account, bool HasRaw)>();
        foreach (int id in new[] { 3, 4 })
        {
            var page = await reader.DetailAsync(context, "7", Ct);
            var item = Assert.Single(page["items"]!.AsArray())!.AsObject();
            Assert.Equal(5000L + id, item["event_record_id"]!.GetValue<long>());
            Assert.False(item["event_link_available"]!.GetValue<bool>());
            Assert.Equal(id == 3 ? "%%8448" : "%%8450", (string?)item["observed_value"]);
            Assert.Equal(id == 3 ? "dc-a.example.test" : "dc-b.example.test", (string?)item["source"]);
            Assert.DoesNotContain("S-1-", item.ToJsonString());
            actors.Add(((string?)item["account"], item.ContainsKey("account_raw")));
            Assert.Equal(id == 3, page["has_more"]!.GetValue<bool>());
            context = context with { Paging = context.Paging with { Cursor = (string?)page["next_cursor"] } };
        }
        Assert.Equal(new (string?, bool)[] { (@"EXAMPLE\alex", false), (@"OTHER\alex", false) }, actors);
    }

    [Fact]
    public async Task Audit_actors_with_distinct_sids_can_share_the_same_qualified_name()
    {
        await using var pg = await Pg.Start();
        await SeedAuditActors(pg);
        await pg.Sql("""
            update finding_event_copies337 set method=jsonb_set(method,'{$principals,SubjectDomainName}','"EXAMPLE"'::jsonb)
                where event_id=4;
            """);
        var subjects = Assert.Single(await pg.Rows("""
            select count(distinct subject_user_sid) as actors
            from finding_event_details337 where event_record_id in (5003,5004)
                and subject_domain_name='EXAMPLE' and subject_user_name='alex'
            """));
        Assert.Equal(2, subjects!["actors"]!.GetValue<int>());

        var reader = new SecurityProblemsReader(pg.Repository, pg.Evidence);
        var page = await reader.DetailAsync(Context() with { DomainIds = [7], Language = "ru" }, "7", Ct);
        var items = page["items"]!.AsArray();
        Assert.Equal(new long[] { 5003, 5004 }, items.Select(item => item!["event_record_id"]!.GetValue<long>()));
        Assert.All(items, item => Assert.Equal(@"EXAMPLE\alex", (string?)item!["account"]));
        string text = page.ToJsonString();
        foreach (string hidden in new[] { "S-1-", "subject_user_sid", "account_sid", "account_raw", "audit_actor" })
            Assert.DoesNotContain(hidden, text);
    }

    [Fact]
    public async Task Audit_actors_use_only_authorized_subject_fields_and_ignore_targets()
    {
        await using var pg = await Pg.Start();
        await SeedAuditActors(pg);
        await pg.Sql("""
            update finding_event_copies337 set method=jsonb_set(method,'{$principals}',method->'$principals' ||
                '{"TargetDomainName":"TARGET","TargetUserName":"recipient","TargetUserSid":"S-1-5-21-100000001-200000002-300000003-1201"}'::jsonb);
            """);
        async Task<JsonArray> Read(ReportQueryContext context)
        {
            var items = (await pg.Evidence.PageAsync(context, 7, null, Ct))["items"]!.AsArray();
            Assert.Equal(2, items.Count);
            string text = items.ToJsonString();
            foreach (string hidden in new[] { "recipient", "TARGET", "S-1-", "account_raw", "account_sid", "audit_actor", "account_domain" })
                Assert.DoesNotContain(hidden, text);
            return items;
        }

        var allowed = Context() with { DomainIds = [7], Language = "ru" };
        var rows = await Read(allowed);
        Assert.Equal(@"EXAMPLE\alex", (string?)rows[0]!["account"]);
        Assert.Equal(@"OTHER\alex", (string?)rows[1]!["account"]);
        foreach (string category in new[] { "identity_basic", "raw_evidence", "security" })
        {
            var denied = await Read(allowed with { FieldAccess = fields => !fields.Contains(category) });
            Assert.All(denied, item => Assert.Null(item!["account"]));
        }
        var limited = await Read(allowed with { FieldAccess = fields => !fields.Contains("technical") });
        Assert.All(limited, item => Assert.Equal("alex", (string?)item!["account"]));
        var split = await Read(allowed with { FieldAccess = fields => !(fields.Contains("identity_basic") && fields.Contains("technical")) });
        Assert.All(split, item => Assert.Equal("alex", (string?)item!["account"]));
        Assert.All(await Read(allowed with { DomainIds = [8] }), item => Assert.Null(item!["account"]));

        await pg.Sql("""
            update finding_event_copies337 set method=(select method from finding_event_copies337 where event_id=3)
                where event_id=4;
            """);
        Assert.All(await Read(allowed), item => Assert.Equal(@"EXAMPLE\alex", (string?)item!["account"]));
        await pg.Sql("""
            update finding_event_copies337 set method=method #- '{$principals,SubjectDomainName}' where event_id=3;
            update finding_event_copies337 set method=method #- '{$principals,SubjectUserName}' where event_id=4;
            """);
        rows = await Read(allowed);
        Assert.Equal("alex", (string?)rows[0]!["account"]);
        Assert.Null(rows[1]!["account"]);
        await pg.Sql("""
            update finding_event_copies337 set method=jsonb_set(method,'{$principals,SubjectUserName}',
                method#>'{$principals,SubjectUserSid}');
            """);
        Assert.All(await Read(allowed), item => Assert.Null(item!["account"]));
    }

    [Fact]
    public async Task Audit_evidence_uses_only_scoped_technical_fields_and_preserves_source_and_paging()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            insert into finding_event_details337(finding_id,event_db_id,event_id,time_created_utc,evidence_role,
                channel,identity_provider,hostname)
            select 7,n,4719,'2026-10-01T00:00:00Z','primary','Security',
                case when n=2 then 'Other' else 'Microsoft-Windows-Security-Auditing' end,'dc.example.test'
            from generate_series(1,3) n;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,evidence_role,fields,source)
            select finding_id,event_db_id,time_created_utc,evidence_role,
                case when event_db_id=3 then '{}'::jsonb else
                '{"SubcategoryGuid":"-","audit_subcategory_guid":"{0CCE9215-69AE-11D9-BED3-505054503030}",
                  "AuditPolicyChanges":"%%8448","IpAddress":"192.0.2.5","private":"excluded"}'::jsonb end,'excluded'
            from finding_event_details337;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,evidence_role,fields)
            values (8,3,'2026-10-01T00:00:00Z','primary','{"AuditPolicyChanges":"%%8451"}'),
                   (7,3,'2026-10-01T00:00:00Z','other','{"AuditPolicyChanges":"%%8451"}');
            insert into event_cold_facts(event_id,time_created_utc) values(2,'2026-10-01T00:00:00Z');
            """);
        var context = Context(limit: 1) with { FieldAccess = fields => !fields.Contains("identity_basic") };
        var reader = new SecurityProblemsReader(pg.Repository, pg.Evidence);
        foreach (var id in new long[] { 1, 2, 3 })
        {
            var page = await reader.DetailAsync(context, "7", Ct);
            Assert.Equal(3L, page["filtered_count"]!.GetValue<long>());
            var item = Assert.Single(page["items"]!.AsArray())!;
            Assert.Equal(id, item["event_db_id"]!.GetValue<long>());
            Assert.Equal(id == 2, item["event_link_available"]!.GetValue<bool>());
            Assert.Equal("dc.example.test", item["source"]!.ToString());
            Assert.Equal(id == 1 ? "{0CCE9215-69AE-11D9-BED3-505054503030}" : null, (string?)item["subcategory_guid"]);
            Assert.Equal(id == 1 ? "%%8448" : null, (string?)item["observed_value"]);
            Assert.Null(item["fields"]);
            Assert.DoesNotContain("excluded", item.ToJsonString());
            Assert.Equal(id < 3, page["has_more"]!.GetValue<bool>());
            context = context with { Paging = context.Paging with { Cursor = (string?)page["next_cursor"] } };
        }
        var denied = await pg.Evidence.PageAsync(Context() with { FieldAccess = fields => !fields.Contains("technical") }, 7, null, Ct);
        Assert.All(denied["items"]!.AsArray(), item => {
            Assert.Null(item!["subcategory_guid"]);
            Assert.Null(item["observed_value"]);
        });
    }

    [Fact]
    public async Task Evidence_starts_with_the_first_event_and_keeps_the_successful_logon_visible()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            update findings_active set rule_code='semantic.qw.password-brute-force' where id=7;
            insert into finding_event_details337(finding_id,event_db_id,event_id,time_created_utc,evidence_role,target_user_name,workstation_name)
            values (7,15,4625,'2026-10-01T00:00:00Z','primary','fixture-admin',null),
                   (7,11,4776,'2026-10-01T00:00:01Z','primary','fixture-admin','-'),
                   (7,12,4624,'2026-10-01T00:00:02Z','primary','fixture-admin','client.example.test');
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,evidence_role,fields)
            values(7,11,'2026-10-01T00:00:01Z','primary','{"Workstation":"client.example.test"}');
            """);
        var context = Context(limit: 1) with { FieldAccess = _ => true };
        var reader = new SecurityProblemsReader(pg.Repository, pg.Evidence);
        foreach (int id in new[] { 4625, 4624, 4776 })
        {
            var page = await reader.DetailAsync(context, "7", Ct);
            var item = Assert.Single(page["items"]!.AsArray())!;
            Assert.Equal(id, item["event_id"]!.GetValue<int>());
            if (id == 4776) Assert.Equal("client.example.test", item["source"]!.GetValue<string>());
            Assert.Equal(id != 4776, page["has_more"]!.GetValue<bool>());
            context = context with { Paging = context.Paging with { Cursor = (string?)page["next_cursor"] } };
        }
    }

    [Fact]
    public async Task Source_clock_ahead_does_not_hide_a_preserved_evidence_copy()
    {
        await using var pg=await Pg.Start();
        await pg.Sql("insert into finding_event_details337(finding_id,event_db_id,time_created_utc,evidence_role) values(7,101,now()+interval '1 day','primary')");
        var page=await pg.Evidence.PageAsync(Context(),7,null,Ct);
        Assert.Equal(101,Assert.Single(page["items"]!.AsArray())!["event_db_id"]!.GetValue<long>());
        Assert.Equal(1,page["total"]!.GetValue<long>());
    }

    [Theory]
    [InlineData("{\"after_id\":1}")]
    [InlineData("{\"version\":2,\"watermark\":\"2026-11-01T00:00:00Z\",\"position\":{\"storage_kind\":\"core_event\",\"native_key\":\"00000000000000000001\"}}")]
    public async Task Retired_link_positions_are_rejected_before_reading_copied_events(string json)
    {
        await using var pg=await Pg.Start();
        var error=await Assert.ThrowsAsync<ReportRequestException>(()=>pg.Evidence.PageAsync(Context(),7,O(json),Ct));
        Assert.Equal("invalid_cursor",error.Message);
    }

    [Fact]
    public async Task Evidence_keyset_keeps_distinct_roles_and_times_for_the_same_event()
    {
        await using var pg=await Pg.Start();
        await pg.Sql("""
            insert into finding_event_details337(finding_id,event_db_id,event_id,time_created_utc,evidence_role,channel)
                values(7,1,4719,'2026-10-01T00:00:00Z','primary','Security'),
                      (7,1,4719,'2026-10-01T00:00:00Z','secondary','Security'),
                      (7,1,4719,'2026-10-02T00:00:00Z','primary','Security'),
                      (7,2,4719,'2026-10-01T00:00:00Z','primary','Security');
            """);
        JsonObject? cursor=null;var seen=new List<string>();
        do {
            var page=await pg.Evidence.PageAsync(Context(limit:1),7,cursor,Ct);
            var item=Assert.Single(page["items"]!.AsArray())!;
            seen.Add(item["event_db_id"]+":"+item["evidence_role"]+":"+DateTimeOffset.Parse(item["time_created_utc"]!.ToString()).Day);
            if(!page["has_more"]!.GetValue<bool>())break;
            cursor=new() { ["version"]=2,["position"]=page["next_position"]!.DeepClone(),["watermark"]=page["watermark"]!.DeepClone() };
            Assert.True(seen.Count<5);
        } while(true);
        Assert.Equal(new[]{"1:primary:1","1:secondary:1","2:primary:1","1:primary:2"},seen);
    }

    [Fact]
    public async Task EvidenceReaderClampsPagesUsesKeysetAndDistinguishesExactAndCappedCounts()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("insert into finding_event_details337(finding_id,event_db_id,time_created_utc,evidence_role) select 7,n,'2026-10-01T00:00:00Z','semantic_scenario' from generate_series(1,10001) n");
        foreach (var (limit, expected) in new[] { (0,1), (1,1), (20,20), (200,200), (1000,200) }) {
            var cursor=new JsonObject { ["version"]=2,["watermark"]="2026-11-01T00:00:00Z",
                ["position"]=new JsonObject { ["storage_kind"]="core_event",["native_key"]="[500,\"2026-10-01T00:00:00Z\",\"semantic_scenario\"]" } };
            var page = await pg.Evidence.PageAsync(Context(limit: limit), 7, cursor, Ct);
            Assert.Equal(expected, page["items"]!.AsArray().Count); Assert.Equal(501, page["items"]![0]!["evidence_id"]!.GetValue<long>()); Assert.True(page["has_more"]!.GetValue<bool>());
            Assert.Null(page["total"]); Assert.Equal(10001, page["total_lower_bound"]!.GetValue<long>());
        }
        foreach (int count in new[] { 10000, 70, 0 }) {
            await pg.Sql("delete from finding_event_details337 where event_db_id>" + count);
            var page = await pg.Evidence.PageAsync(Context(), 7, null, Ct); Assert.Equal(count, page["total"]!.GetValue<long>()); Assert.False(page.ContainsKey("total_lower_bound"));
            if (count == 0) { Assert.Empty(page["items"]!.AsArray()); Assert.False(page["has_more"]!.GetValue<bool>()); }
        }
    }

    [Fact]
    public async Task LinkedCasesAreAuthorizedAndAnUnavailableLinkTableDoesNotBreakTheQueue()
    {
        await using var pg = await Pg.Start();
        await pg.Sql("""
            create table investigations(id bigint,public_id text,status text);
            create table investigation_finding_links(finding_id bigint,investigation_id bigint);
            create table investigation_events(investigation_id bigint,event_db_id bigint);
            create table investigation_evidence_refs(investigation_id bigint,source_domain_id bigint,reference_id text);
            insert into investigations values(4,null,'active'); insert into investigation_finding_links values(7,4);
            insert into investigation_evidence_refs values(4,7,'fixture-reference');
            """);
        var decision = Access.Decision;
        var caseAccess = new ProblemAccess(decision with { Reports = [..decision.Reports, decision.Reports[0] with { ReportKey = "investigations.workspace" }] });
        var q = new FindingQuery(null,null,null,null,null,null,null,null,1,false) { FindingId=7 };
        var linked = await pg.Repository.FindingsAsync(q, caseAccess, Ct); Same(O("""{"id":4,"public_id":null,"status":"active"}"""), linked["items"]![0]!["linked_case"]);
        var unlinked = await pg.Repository.FindingsAsync(q with { FindingId=8 }, caseAccess, Ct); Assert.Null(unlinked["items"]![0]!["linked_case"]);
        var denied = await pg.Repository.FindingsAsync(q, Access, Ct); Assert.Null(denied["items"]![0]!["linked_case"]);
        await pg.Sql("""
            insert into servers(id,domain_id,hostname) values(11,7,'dc.example.test');
            insert into investigation_events values(4,101);
            insert into event_hot values(101,now(),4728,7,null,null,null,'dc.example.test',
                '{"$server_id":11,"$channel":"Security"}','{}','{}');
            """);
        Assert.NotNull((await pg.Repository.FindingsAsync(q, caseAccess, Ct))["items"]![0]!["linked_case"]);
        await pg.Sql("update event_hot set time_created_utc=now()-interval '10 days'");
        foreach(int days in new[]{3,21}) {
            var configuration=new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> {
                ["Sli:Storage:HotRetentionDays"]=days.ToString(System.Globalization.CultureInfo.InvariantCulture)
            }).Build();
            var page=await pg.Configured(configuration).FindingsAsync(q,caseAccess,Ct);
            Assert.Equal(days==21,page["items"]![0]!["linked_case"] is not null);
        }
        await pg.Sql("update event_hot set time_created_utc=now()");
        await pg.Sql("update event_hot set domain_id=8");
        Assert.Null((await pg.Repository.FindingsAsync(q, caseAccess, Ct))["items"]![0]!["linked_case"]);
        await pg.Sql("""
            delete from event_hot;
            create table event_cold_daily(day date,event_kind int,domain_id bigint,method jsonb,event_count bigint);
            insert into event_cold_daily values(current_date-30,4728,7,'{"$server_id":11,"$channel":"Security"}',100);
            """);
        Assert.Null((await pg.Repository.FindingsAsync(q, caseAccess, Ct))["items"]![0]!["linked_case"]);
        await pg.Sql("""
            insert into event_cold_facts values(101,now()-interval '30 days',4728,7,null,null,null,'dc.example.test',
                '{"$server_id":11,"$channel":"Security"}','{}','{}');
            """);
        Assert.NotNull((await pg.Repository.FindingsAsync(q, caseAccess, Ct))["items"]![0]!["linked_case"]);
        await pg.Sql("drop table investigation_finding_links");
        var unavailable = await pg.Repository.FindingsAsync(q, caseAccess, Ct); Assert.Equal([7L], Ids(unavailable)); Assert.Null(unavailable["items"]![0]!["linked_case"]);
    }
}
