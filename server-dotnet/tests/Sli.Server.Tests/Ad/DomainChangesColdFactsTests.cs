using System.Text.Json.Nodes;
using System.Xml.Linq;
using Microsoft.Extensions.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting.V2;
using Sli.Server.Storage.Direct;
using Sli.Server.Storage.EventReports;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed partial class DomainChangesColdFactsTests
{
    private const string Actor = "S-1-5-21-100000001-200000002-300000003-1001";
    private const string Target = "S-1-5-21-100000001-200000002-300000003-1002";
    private const string Member = "S-1-5-21-100000001-200000002-300000003-1003";
    private static readonly AdPeriod Period = new(DateTimeOffset.Parse("2025-11-16T00:00:00Z"), DateTimeOffset.Parse("2026-11-16T00:00:00Z"));
    private static readonly IConfiguration Legacy = new ConfigurationBuilder().AddInMemoryCollection(
        new Dictionary<string, string?> { ["Sli:Storage:ShortEventReads"] = "false" }).Build();
    private static AdReportRequest Request(string kind = "security", int limit = 200, string? cursor = null, JsonObject? filters = null) =>
        new(kind, false, false, 7, Period, limit, filters ?? new(), cursor);

    private sealed class Connections(string dsn) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        { var db = new NpgsqlConnection(dsn); await db.OpenAsync(ct); return db; }
    }

    private sealed class Details(Dictionary<long,JsonObject> native) : IEventReadService
    {
        internal int Calls;
        public Task<IReadOnlyList<AccessResource>> ResourcesAsync(long id, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<AccessResource>>([new("domain",7)]);
        public async Task<Dictionary<long,JsonObject>> DetailsAsync(long[] ids, bool exact,
            Func<long,CancellationToken,Task<bool>> admitted, CancellationToken ct)
        {
            Calls++;
            var result = new Dictionary<long,JsonObject>();
            foreach(long id in ids) if(await admitted(id,ct)) result[id] = new() { ["event_data"] = native[id].DeepClone() };
            return result;
        }
        public Task<JsonObject> RelationsAsync(long id, Func<long,CancellationToken,Task<bool>> admitted, CancellationToken ct) =>
            throw new NotSupportedException();
    }

    [Fact]
    public void Domain_changes_accept_a_year_in_the_public_request()
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/reports/ad.state/security-events";
        context.Request.QueryString = new QueryString("?domain_id=7&time_from=2025-11-16T00:00:00Z&time_to=2026-11-16T00:00:00Z");
        Assert.Equal(Period, AdReportEndpoints.Parse(context.Request).Period);
        var definition = new ReportDefinitionRegistry().Get("security.events.chains")!;
        var (parameters, _) = ReportParameters.Parse(definition, new QueryCollection(new Dictionary<string,StringValues> {
            ["period"] = "custom", ["from"] = "2025-11-16T00:00:00Z", ["to"] = "2026-11-16T00:00:00Z"
        }));
        Assert.Equal("2025-11-16T00:00:00Z", parameters["period"]!["from_utc"]!.ToString());
        Assert.Equal("2026-11-16T00:00:00Z", parameters["period"]!["to_utc"]!.ToString());
    }

    [Fact]
    public void Domain_change_names_decode_escaped_text_and_preserve_directory_identifiers()
    {
        var member = new JsonObject { ["name"] = @"CN=\u0410\u043D\u043D\u0430\, Test,OU=Users,DC=example,DC=test" };
        DomainChangeNames.AddDisplayName(member);
        Assert.Equal("Анна, Test", AdJson.Text(member, "display_name"));
        Assert.Equal(AdJson.Text(member, "name"), AdJson.Text(member, "distinguished_name"));
        var account = new JsonObject { ["name"] = Actor, ["sid"] = Actor };
        DomainChangeNames.AddDisplayName(account);
        Assert.Null(account["display_name"]);
        Assert.Equal(Actor, AdJson.Text(account, "sid"));
        Assert.Equal(512, DomainChangeNames.DisplayText(new string('a', 900))!.Length);
        Assert.Equal("version_number", DomainChangeNames.AttributeKey("versionNumber"));
        Assert.Equal("members", DomainChangeNames.AttributeKey("member"));
        var audit = AdSecurityHydration.Change(4719, new JsonObject { ["AuditPolicyChanges"] = "%%8449" });
        Assert.Equal("%%8449", AdJson.Text(audit, "observed_value"));
    }

    [Fact]
    public async Task Compact_facts_survive_hot_and_legacy_removal_with_fields_filters_and_cursor()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(canonicalSchema: true); await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            create role adlog_storage_owner; create role adlog_storage_worker; create role adlog_user; create role adlog_storage_lifecycle_worker;
            grant adlog_storage_owner to postgres;
            grant create on schema public to adlog_storage_owner;
            create table schema_migrations(version integer primary key,name text);
            insert into schema_migrations values(334,'account_decoy_restore');
            grant select,insert on schema_migrations to adlog_storage_owner;
            create table servers(id bigint primary key,domain_id bigint,hostname text,role text);
            alter table servers add column fqdn text, add column is_active boolean not null default true;
            create table sli_agents(id uuid primary key,status text,assigned_modules jsonb,collection_policy jsonb,rights_probe jsonb);
            alter table sli_agents add column registration_host_name text, add column machine_role text;
            create table sli_agent_module_bindings(agent_id uuid,module_id text,source_name text,policy_revision text);
            create table sli_agent_audit(id bigint,target text,action text,actor text,details jsonb);
            create table sli_agent_stream_receipts(agent_id uuid,module_id text,collection_revision text,collection_channel text,
                received_at timestamptz,sequence bigint,collection_read_error boolean);
            create table storage_v2_channel(id bigint primary key,value text);
            create table storage_v2_provider(id bigint primary key,value text);
            create table storage_v2_keywords(id bigint primary key,value text);
            create table events_v2_core(id bigint primary key,domain_id bigint,server_id bigint,channel_id bigint,provider_id bigint,keywords_id bigint,event_record_id bigint,event_id integer,time_created_utc timestamptz,subject_user_sid text,subject_user_name text,target_user_sid text,target_user_name text,source_core_sha256 bytea,ip_address text,workstation_name text);
            create table event_facts_v2(event_id bigint primary key,account_target_sid text,account_target_name text,membership_member_sid text,membership_member_name text,account_name_before text,account_name_after text,result_code text,source_facts_sha256 bytea);
            create table entities_v2(id bigint primary key,domain_id bigint,display_name text,entity_type_id bigint);
            create table storage_v2_entity_type(id bigint primary key,value text);
            create table ad_context_entity_aliases(domain_id bigint,entity_id bigint,alias_type text,normalized_value text);
            create function entity_v2_is_active(bigint) returns boolean language sql immutable as $$select true$$;
            create table semantic_processing_outbox(source_event_id bigint,job_kind text,status text);
            create table ad_context_entity_versions(entity_id bigint,source_run_id text,source_section text,valid_to_utc timestamptz,last_observed_at_utc timestamptz,attributes_json jsonb);
            create table ad_context_runs(run_id text,status text,scope_json jsonb);
            create table ad_context_evidence(id bigint,source_run_id text,locator_json jsonb);
            insert into servers(id,domain_id,hostname,role) values
                (1,7,'dc01.example.test','domain_controller'),(2,8,'dc01.example.test','domain_controller'),
                (3,7,'member.example.test','member'),(4,9,'quiet.example.test','domain_controller');
            insert into storage_v2_channel values(1,'Security');
            insert into storage_v2_provider values(1,'Microsoft-Windows-Security-Auditing');
            insert into storage_v2_keywords values(1,'AuditSuccess');
            """, ct);
        await pg.ApplyFileAsync(Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/335_event_storage_s2.sql"), null, ct);
        await PostCollectionPostgres.Sql(db, """
            alter table event_hot add column event_record_id bigint;
            alter table event_cold_facts add column event_record_id bigint;
            create table finding_event_details337(event_db_id bigint, finding_id bigint);
            create table findings_active(id bigint, rule_code text, severity text, domain_id bigint, published boolean);
            create table semantic_suppressions(finding_id bigint, kind text, state text, expires_at timestamptz, semantic_type text);
            create function is_semantic_finding_published_v1(bigint) returns boolean language sql as
            $$select published from findings_active where id=$1$$;
            create function semantic_finding_in_domains_v265(bigint,bigint[]) returns boolean language sql as
            $$select domain_id=any($2) from findings_active where id=$1$$;
            create function semantic_finding_suppressed_v160(bigint,text) returns boolean language sql as $$select false$$;
            """, ct);
        var rows = new List<ShortEventRow>(); var nativeData = new Dictionary<long,JsonObject>();
        foreach (var (id, code) in new[] { (1L,4722),(2L,4781),(3L,4728),(4L,4719) })
        {
            var data = new Dictionary<string,string> { ["SubjectUserSid"] = Actor, ["TargetSid"] = Target,
                ["SubjectUserName"] = "operator", ["TargetUserName"] = "affected" };
            if(code == 4728) { data["MemberSid"] = Member; data["MemberName"] = "CN=Alice,DC=example,DC=test"; }
            if(code == 4781) { data["OldTargetUserName"] = "before"; data["NewTargetUserName"] = "after"; }
            if(code == 4719) { data["CategoryId"] = "synthetic-category"; data["SubcategoryGuid"] = "synthetic-subcategory"; data["AuditPolicyChanges"] = "synthetic-change"; }
            XNamespace ns = EventXml.Namespace;
            string time = AdJson.Iso(Period.Start.AddDays(id * 80));
            var xml = new XElement(ns + "Event", new XElement(ns + "System",
                new XElement(ns + "Provider", new XAttribute("Name", AdReportStore.SecurityProvider)),
                new XElement(ns + "EventID", code), new XElement(ns + "EventRecordID", id), new XElement(ns + "Keywords", "0x8020000000000000"),
                new XElement(ns + "TimeCreated", new XAttribute("SystemTime", time)),
                new XElement(ns + "Channel", "Security"), new XElement(ns + "Computer", "dc01.example.test")),
                new XElement(ns + "EventData", data.Select(p => new XElement(ns + "Data", new XAttribute("Name", p.Key), p.Value))));
            var native = EventXml.Parse(xml.ToString(), "dc01.example.test", "dc01.example.test", "Security");
            nativeData[id] = System.Text.Json.JsonSerializer.SerializeToNode(data)!.AsObject();
            rows.Add(ShortEventRow.Create(id, 7, native, Direct4624Projection.Create(native),1)!);

        }
        await SeedCompact(db,[..rows, rows[0] with { EventId = 10, DomainId = 8 }, rows[0] with { EventId = 11, Method = new JsonObject { ["$server_id"] = 3, ["$channel"] = "Security", ["$provider"] = AdReportStore.SecurityProvider }.ToJsonString() }],ct);
        var connections = new Connections(pg.ConnectionString);
        var details = new Details(nativeData);
        var old = new AdReportStore(connections, details, Legacy);
        var quietRequest = Request(filters: new JsonObject { ["changes_view"] = "all" }) with { Domain = 9 };
        async Task<JsonNode?> AssertQuietState(string expected)
        {
            var source = await old.ReadAsync(quietRequest, false, ct);
            var report = SecurityEventsReader.Render("security.events.chains", source);
            Assert.Equal(expected, AdJson.Text(report, "state"));
            Assert.Empty(report["items"]!.AsArray());
            return report["coverage"]?["security_collection"]?[0];
        }
        Assert.False((await AssertQuietState("not_collected"))!["agent_present"]!.GetValue<bool>());
        await PostCollectionPostgres.Sql(db, """
            insert into sli_agents values('00000000-0000-0000-0000-000000000004','active',
                '[{"module_id":"sli.windows.ad-dc","enabled":true,"config":{"policy_revision":"1"}}]','{}','{}');
            insert into sli_agent_module_bindings values('00000000-0000-0000-0000-000000000004',
                'sli.windows.ad-dc','quiet.example.test','1');
            insert into sli_agent_stream_receipts values('00000000-0000-0000-0000-000000000004',
                'sli.windows.ad-dc','1','System',now(),1,false);
            """, ct);
        var systemOnly = (await AssertQuietState("not_collected"))!;
        Assert.True(systemOnly["agent_present"]!.GetValue<bool>());
        var quietController = Assert.Single(systemOnly["controllers"]!.AsArray())!;
        Assert.Equal("quiet.example.test", AdJson.Text(quietController, "hostname"));
        Assert.Null(quietController["last_security_event_utc"]);
        await PostCollectionPostgres.Sql(db, "update sli_agent_stream_receipts set collection_channel='Security'", ct);
        await AssertQuietState("empty");
        await PostCollectionPostgres.Sql(db, "update sli_agent_module_bindings set source_name='dc01.example.test'", ct);
        Assert.Null((await AssertQuietState("not_collected"))!["agent_present"]);
        await PostCollectionPostgres.Sql(db, "update sli_agent_module_bindings set source_name='quiet.example.test'", ct);
        await PostCollectionPostgres.Sql(db, "update sli_agent_stream_receipts set collection_read_error=true", ct);
        var lastSecurity = Period.Start.AddDays(-2);
        var quietEvent = rows[0] with { EventId = 12, DomainId = 9, Layer = "fact", Time = lastSecurity.UtcDateTime,
            Method = new JsonObject { ["$server_id"] = 4, ["$channel"] = "Security", ["$provider"] = AdReportStore.SecurityProvider }.ToJsonString() };
        await SeedCompact(db, [quietEvent, quietEvent with { EventId = 13, Time = lastSecurity.UtcDateTime.AddDays(1),
            Method = new JsonObject { ["$server_id"] = 4, ["$channel"] = "System" }.ToJsonString() }], ct);
        var readError = (await AssertQuietState("not_collected"))!;
        Assert.True(readError["agent_present"]!.GetValue<bool>());
        Assert.Equal(lastSecurity, AdJson.Time(Assert.Single(readError["controllers"]!.AsArray()), "last_security_event_utc"));
        var current = new AdReportStore(connections, details);
        foreach (string kind in new[] { "account", "membership","security" }) {
            var expected = await old.ReadAsync(Request(kind), false, ct);
            var actual = await current.ReadAsync(Request(kind), false, ct);
            Assert.True(JsonNode.DeepEquals(expected,actual));
            Assert.NotEmpty(actual["items"]!.AsArray());
            Assert.All(actual["items"]!.AsArray(),item=>Assert.Null(item!["event_record_id"]));
            string name = kind == "account" ? "subject_user_name" : "name";
            Assert.Null(actual["items"]![0]!["actor"]![name]);
        }
        Assert.Equal(0,details.Calls);
        Assert.True(await current.HasSourceAsync("account", 7, ct));
        await PostCollectionPostgres.Sql(db, """
            delete from event_hot;
            drop table events_v2_core,event_facts_v2,storage_v2_channel,storage_v2_provider,storage_v2_keywords;
            update event_cold_facts set event_record_id=215000+event_id;
            """, ct);
        var page = await current.ReadAsync(Request(limit: 2), false, ct);
        Assert.Equal(new long[] { 4,3 }, page["items"]!.AsArray().Select(r => r!["event_db_id"]!.GetValue<long>()));
        Assert.Equal("synthetic-change", page["items"]![0]!["change"]!["observed_value"]!.ToString());
        string cursor = page["next_cursor"]!.ToString();
        var next = await current.ReadAsync(Request(limit: 2, cursor: cursor), false, ct);
        Assert.Equal(new long[] { 2,1 }, next["items"]!.AsArray().Select(r => r!["event_db_id"]!.GetValue<long>()));
        Assert.Equal("before", next["items"]![0]!["account_change"]!["observed_transition"]!["before"]!["value"]!.ToString());
        var filtered = await current.ReadAsync(Request(filters: new JsonObject { ["group"] = Target, ["q"] = "Alice" }), false, ct);
        Assert.Equal(3, Assert.Single(filtered["items"]!.AsArray())!["event_db_id"]!.GetValue<long>());
        Assert.True(await current.HasSourceAsync("membership", 7, ct));
        Assert.False(await current.HasSourceAsync("account", 99, ct));
        var query = AdSecurityQuery.Create(Request(), useColdFacts:true);
        var daily = await AdJson.ReadAsync(db, query.DailySql, ct, query.DailyArgs.Concat(new object?[] { "Asia/Bangkok" }).ToArray());
        Assert.Equal(4, daily.Sum(r => AdJson.Int(r,"count")));
        Assert.Equal("retained_match_present", (await query.CategoriesAsync(db,ct))["group_membership"]!["state"]!.ToString());
        Assert.Equal("no_retained_match", (await query.CategoriesAsync(db,ct))["authentication"]!["state"]!.ToString());
        Assert.Equal(0,details.Calls);

        var changes = new JsonObject { ["changes_view"] = "all", ["repeat_mode"] = "collapsed" };
        var changed = await current.ReadAsync(Request(filters: changes), false, ct);
        Assert.Equal(4L, AdJson.Int(changed["change_counts"], "all"));
        Assert.Equal(2L, AdJson.Int(changed["change_counts"], "accounts"));
        Assert.Equal(1L, AdJson.Int(changed["change_counts"], "groups"));
        Assert.Equal(1L, AdJson.Int(changed["change_counts"], "audit"));
        var groups = await current.ReadAsync(Request(filters: new JsonObject
        {
            ["changes_view"] = "groups", ["repeat_mode"] = "collapsed", ["target_account"] = Member
        }), false, ct);
        var membership = Assert.Single(groups["items"]!.AsArray());
        Assert.Equal(4728L, AdJson.Int(membership, "event_id"));
        Assert.Equal(215003L, AdJson.Int(membership, "event_record_id"));
        Assert.Equal("operator", AdJson.Text(membership!["actor"], "name"));
        Assert.Equal("success", AdJson.Text(membership["outcome"], "value"));

        await PostCollectionPostgres.Sql(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select event_id+7000+n,time_created_utc-n*interval '100 milliseconds',4737,domain_id,actor,target,source,computer,method,outcome,
                case n when 0 then '{}'::jsonb else '{"SamAccountName":"Renamed Group"}'::jsonb end, event_record_id-1+n*2
            from event_cold_facts cross join generate_series(0,1) n where event_id=3;
            """, ct);
        var groupFilter = new JsonObject { ["changes_view"] = "groups", ["repeat_mode"] = "collapsed", ["group"] = Target };
        var groupOperations = await current.ReadAsync(Request(filters: groupFilter), false, ct);
        Assert.Equal(2L, AdJson.Int(groupOperations["change_counts"], "groups"));
        var primaryGroup = Assert.Single(groupOperations["items"]!.AsArray(), item => AdJson.Int(item, "event_id") == 4728);
        Assert.Equal(7003L, AdJson.Int(Assert.Single(primaryGroup!["side_events"]!.AsArray()), "event_db_id"));
        Assert.Contains(groupOperations["items"]!.AsArray(), item => AdJson.Int(item, "event_db_id") == 7004);
        var operationFilter = groupFilter.DeepClone().AsObject();
        operationFilter["event_id"] = 4728;
        operationFilter["target_account"] = Member;
        var onlyMembership = await current.ReadAsync(Request(filters: operationFilter), false, ct);
        var operation = Assert.Single(onlyMembership["items"]!.AsArray());
        Assert.Equal(7003L, AdJson.Int(Assert.Single(operation!["side_events"]!.AsArray()), "event_db_id"));
        var groupSide = await current.ReadAsync(Request(filters: new JsonObject
        {
            ["changes_view"] = "groups", ["event_db_id"] = 7003L
        }), false, ct);
        Assert.Equal(7003L, AdJson.Int(Assert.Single(groupSide["items"]!.AsArray()), "event_db_id"));

        var pairStart = Period.Start.AddDays(239);
        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select 7100+n,$1::timestamptz,kind,domain_id,'S-1-5-18',target,source,computer,
                   jsonb_set(method,'{$principals,SubjectDomainName}','"EXAMPLE"'),outcome,fields,30000+n
            from event_cold_facts cross join (values (1,4728),(2,4729)) v(n,kind) where event_id=3
            """, ct, pairStart.UtcDateTime);
        var pairWindow = new AdPeriod(pairStart, pairStart.AddSeconds(1));
        var pairRequest = Request(filters: changes) with { Period = pairWindow };
        var paired = await current.ReadAsync(pairRequest, false, ct);
        var primary = Assert.Single(paired["items"]!.AsArray())!;
        Assert.Equal(4729L, AdJson.Int(primary, "event_id"));
        Assert.Equal(7101L, AdJson.Int(Assert.Single(primary["side_events"]!.AsArray()), "event_db_id"));
        Assert.Equal("operator", AdJson.Text(primary["actor"], "name"));
        Assert.Equal("EXAMPLE", AdJson.Text(primary["actor"], "domain"));
        Assert.Equal(1L, AdJson.Int(paired, "filtered_count"));
        Assert.Equal(1L, AdJson.Int(paired["change_counts"], "all"));
        Assert.Equal(1L, AdJson.Int(paired["change_counts"], "groups"));
        var individualPair = await current.ReadAsync(pairRequest with
        {
            Filters = new JsonObject { ["changes_view"] = "groups", ["repeat_mode"] = "individual" }
        }, false, ct);
        Assert.Equal(2L, AdJson.Int(individualPair, "filtered_count"));
        Assert.Equal(2L, AdJson.Int(individualPair["change_counts"], "groups"));

        foreach (var gap in new[] { 1, 3, 4, 23, 25 })
        {
            await AdJson.ReadAsync(db, "update event_cold_facts set event_record_id=30001+$1 where event_id=7102", ct, gap);
            var result = await current.ReadAsync(pairRequest, false, ct);
            var last = Assert.Single(result["items"]!.AsArray())!;
            var first = Assert.Single(last["side_events"]!.AsArray())!;
            Assert.Equal(7101L, AdJson.Int(first, "event_db_id"));
            Assert.Equal(7102L, AdJson.Int(last, "event_db_id"));
            Assert.Equal(30001L, AdJson.Int(first, "event_record_id"));
            Assert.Equal(30001L + gap, AdJson.Int(last, "event_record_id"));
            Assert.Equal(1L, AdJson.Int(result["change_counts"], "all"));
            Assert.Equal(1L, AdJson.Int(result["change_counts"], "groups"));
        }
        var onlyRemoval = await current.ReadAsync(pairRequest with
        {
            Filters = new JsonObject { ["changes_view"] = "groups", ["repeat_mode"] = "collapsed", ["event_id"] = 4729 }
        }, false, ct);
        Assert.Empty(Assert.Single(onlyRemoval["items"]!.AsArray())!["side_events"]?.AsArray() ?? new JsonArray());

        await PostCollectionPostgres.Sql(db, "insert into servers(id,domain_id,hostname,role) values (75,7,'dc75.example.test','domain_controller')", ct);
        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select event_id+n*10,time_created_utc+n*interval '1 second',event_kind,domain_id,actor,
                case when n=3 and event_id=7102 then $1::text else target end,source,computer,
                case when n=1 and event_id=7102 then jsonb_set(method,'{$principals,SubjectUserSid}',to_jsonb($1::text))
                     when n=4 and event_id=7102 then jsonb_set(method,'{$server_id}','75') else method end,
                case when n=5 and event_id=7102 then '{"keywords":"AuditFailure"}'::jsonb else outcome end,
                case when n=2 and event_id=7102 then jsonb_set(fields,'{MemberSid}',to_jsonb($1::text)) else fields end,
                event_record_id+n*100
            from event_cold_facts cross join generate_series(1,6) n where event_id in (7101,7102);
            """, ct, "S-1-5-21-100000001-200000002-300000003-1004");
        await PostCollectionPostgres.Sql(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select 7163,time_created_utc,4728,domain_id,actor,target,source,computer,method,outcome,fields,30640
            from event_cold_facts where event_id=7161;
            """, ct);
        for (int n = 1; n <= 6; n++)
        {
            var separate = await current.ReadAsync(pairRequest with
                { Period = new AdPeriod(pairStart.AddSeconds(n), pairStart.AddSeconds(n + 1)) }, false, ct);
            int expected = n == 6 ? 3 : 2;
            Assert.Equal(expected, separate["items"]!.AsArray().Count);
            Assert.Equal(expected, AdJson.Int(separate["change_counts"], "all"));
            Assert.Equal(expected, AdJson.Int(separate["change_counts"], "groups"));
        }

        var largeStart = Period.Start.AddDays(240).AddHours(1);
        var largeWindow = new AdPeriod(largeStart, largeStart.AddHours(1));
        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 8000+n,$1::timestamptz+n*interval '1 second',4728,domain_id,actor,
                case when n=502 then $2::text else target end,source,computer,
                case when n=502 then jsonb_set(method,'{$principals,TargetSid}',to_jsonb($2::text)) else method end,
                '{}'::jsonb,fields
            from event_cold_facts cross join generate_series(1,502) n where event_id=3
            """, ct, largeStart.UtcDateTime, Member);
        var largeFilters = new JsonObject
        {
            ["changes_view"] = "groups", ["repeat_mode"] = "individual", ["group"] = Target, ["outcome"] = "success",
        };
        var largeRequest = Request(filters: largeFilters) with { Period = largeWindow };
        var firstPage = await current.ReadAsync(largeRequest, false, ct);
        var secondPage = await current.ReadAsync(largeRequest with { Cursor = AdJson.Text(firstPage, "next_cursor") }, false, ct);
        Assert.Equal(501L, AdJson.Int(firstPage["change_counts"], "groups"));
        Assert.Equal(501L, AdJson.Int(secondPage, "filtered_count"));
        Assert.Equal(Enumerable.Range(8102,400).Reverse().Select(id => (long)id),
            firstPage["items"]!.AsArray().Concat(secondPage["items"]!.AsArray()).Select(row => AdJson.Int(row, "event_db_id")));

        var exportDefinition = new ReportDefinitionRegistry().Get("security.events.chains")!;
        var exportGrant = new AtomicReportGrant(System.Text.Json.JsonSerializer.SerializeToElement(new { kind = "all" }),
            new HashSet<string> { "security", "technical", "raw_evidence" }, new HashSet<string> { "export" }, 1, 1);
        var exportAccess = new AccessDecision("owner", new(true, new HashSet<string>(), new HashSet<string>(), [], new Dictionary<string, System.Text.Json.JsonElement>()),
            [new("security.events.chains", true, [exportGrant])]);
        var exportParams = largeFilters.DeepClone().AsObject();
        exportParams["domain"] = 7L;
        exportParams["period"] = new JsonObject { ["from_utc"] = AdJson.Iso(largeWindow.Start), ["to_utc"] = AdJson.Iso(largeWindow.End) };
        var export = await new BuiltinReportExports(null!, null!, current, null!).ExportAsync(
            new(exportDefinition, exportAccess, new("session", 1, "owner"), exportParams, new(null, 200, "UTC", null, "desc", "events"),
                ReportScope.All, [7L], "export", _ => true, [exportGrant]), ct);
        Assert.Equal(500L, export.Rows);
        Assert.True(export.Truncated);
        Assert.StartsWith("ID события;Код события;Категория;Время;", export.Body);
        Assert.DoesNotContain("# has_more=", export.Body);
        Assert.Equal(500, export.Body.Split('\n').Count(row => row.StartsWith('8')));

        await PostCollectionPostgres.Sql(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select n,time_created_utc + n * interval '1 millisecond',event_kind,domain_id,actor,target,source,computer,method,outcome,fields
            from event_cold_facts cross join generate_series(100,5098) n where event_id=1
            """, ct);
        var start = Period.Start.AddDays(80);
        var window = new AdPeriod(start, start.AddHours(2));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var collapsed = await current.ReadAsync(Request(limit: 50, filters: changes) with { Period = window }, false, ct);
        watch.Stop();
        TestContext.Current.TestOutputHelper?.WriteLine($"Domain changes, 5,000 events in two hours: {watch.Elapsed.TotalMilliseconds:F1} ms");
        var batch = Assert.Single(collapsed["items"]!.AsArray());
        Assert.Equal(5000L, AdJson.Int(batch, "repeat_count"));
        Assert.Equal(5098L, AdJson.Int(batch, "event_db_id"));
        Assert.Equal(1L, AdJson.Int(collapsed, "filtered_count"));
        Assert.Equal(1L, AdJson.Int(collapsed["change_counts"], "all"));

        var expansion = Request(limit: 2, filters: new JsonObject
        {
            ["changes_view"] = "all", ["repeat_mode"] = "collapsed", ["batch"] = 5098L
        }) with { Period = window };
        var members = await current.ReadAsync(expansion, false, ct);
        Assert.Equal(new long[] { 5098, 5097 }, members["items"]!.AsArray().Select(item => AdJson.Int(item, "event_db_id")));
        var nextMembers = await current.ReadAsync(expansion with { Cursor = AdJson.Text(members, "next_cursor") }, false, ct);
        Assert.Equal(new long[] { 5096, 5095 }, nextMembers["items"]!.AsArray().Select(item => AdJson.Int(item, "event_db_id")));

        var individual = await current.ReadAsync(Request(limit: 2, filters: new JsonObject
        {
            ["changes_view"] = "accounts", ["repeat_mode"] = "individual", ["changes_order"] = "asc"
        }) with { Period = window }, false, ct);
        Assert.Equal(new long[] { 1, 100 }, individual["items"]!.AsArray().Select(item => AdJson.Int(item, "event_db_id")));
        Assert.Equal(5000L, AdJson.Int(individual, "filtered_count"));
        Assert.All(individual["items"]!.AsArray(), item => Assert.Null(item!["repeat_count"]));

        var lockoutsFrom = DateTimeOffset.Parse("2026-11-27T08:04:00+07:00");
        var lockoutsTo = DateTimeOffset.Parse("2026-11-27T23:07:00+07:00");
        var labWindow = new AdPeriod(lockoutsFrom, lockoutsTo.AddHours(1));
        await CreateEventPartitionsAsync(db, DateOnly.FromDateTime(labWindow.Start.UtcDateTime),
            DateOnly.FromDateTime(labWindow.End.UtcDateTime), ct);
        await PostCollectionPostgres.Sql(db, "update servers set hostname='LAB-DC01' where id=1", ct);
        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select 6000+n,$1::timestamptz+($2::timestamptz-$1::timestamptz)*least(n,10)/10,4740,domain_id,'S-1-0-0','Guest','192.0.2.24',computer,
                jsonb_set(method,'{$principals}',jsonb_build_object(
                    'SubjectUserSid','S-1-0-0','SubjectUserName','LAB-DC01$','TargetUserName','Guest','TargetSid',$3::text)),
                outcome,'{"CallerComputerName":"client.example.test"}'::jsonb,216000+n
            from event_cold_facts cross join generate_series(0,11) n where event_id=1
            """, ct, lockoutsFrom.UtcDateTime, lockoutsTo.UtcDateTime, Target);
        await PostCollectionPostgres.Sql(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 6100+n,time_created_utc,code,domain_id,actor,target,source,computer,method,outcome,'{"CallerComputerName":"n7e0278"}'::jsonb
            from event_cold_facts cross join (values (0,4625),(1,4776)) as auth(n,code) where event_id=6000;
            insert into findings_active values
                (1689,'synthetic.lockout','high',7,true),
                (1690,'semantic.qw.password-brute-force','critical',8,true),
                (1691,'semantic.qw.password-brute-force','critical',7,false),
                (1692,'semantic.qw.password-brute-force','critical',7,true);
            insert into finding_event_details337 values (6000,1689),(6001,1690),(6002,1691),(6100,1692),(6011,1692);
            """, ct);
        var labRequest = Request(limit: 25, filters: changes) with { Period = labWindow };
        watch.Restart();
        var lab = await current.ReadAsync(labRequest with { ChangeProblemDomains = [7] }, false, ct);
        watch.Stop();
        TestContext.Current.TestOutputHelper?.WriteLine($"Domain changes, 12 retained lockouts across 15 h 03 min: {watch.Elapsed.TotalMilliseconds:F1} ms");
        var guest = Assert.Single(lab["items"]!.AsArray())!.AsObject();
        Assert.Equal(4740L, AdJson.Int(guest, "event_id"));
        Assert.Equal(12L, AdJson.Int(guest, "repeat_count"));
        Assert.Equal(lockoutsFrom, guest.Time("first_seen_utc"));
        Assert.Equal(lockoutsTo, guest.Time("time_created_utc"));
        Assert.Equal(1L, AdJson.Int(lab["change_counts"], "accounts"));
        Assert.Equal(1L, AdJson.Int(lab, "filtered_count"));
        var homeRequest = labRequest with { ChangeProblemDomains = [7], ExcludeAccountLockouts = true, Limit = 10 };
        watch.Restart();
        var preview = await current.ReadAsync(homeRequest, false, ct);
        watch.Stop();
        TestContext.Current.TestOutputHelper?.WriteLine($"Home preview with full report count: {watch.Elapsed.TotalMilliseconds:F1} ms");
        Assert.Empty(preview["items"]!.AsArray());
        Assert.Equal(0L, AdJson.Int(preview, "filtered_count"));
        Assert.Equal(1L, AdJson.Int(preview["change_counts"], "all"));
        foreach (var measured in new[] { labRequest with { ChangeProblemDomains = [7] }, homeRequest })
        {
            var sql = AdSecurityQuery.Create(measured);
            await using var explain = new NpgsqlCommand("explain (analyze, buffers, format json) " + sql.SelectSql, db);
            foreach (var arg in sql.Args) explain.Parameters.Add(new NpgsqlParameter { Value = arg });
            var plan = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!;
            var root = plan["Plan"]!;
            TestContext.Current.TestOutputHelper?.WriteLine($"Changes plan preview={measured.ExcludeAccountLockouts}: " +
                $"execution={plan["Execution Time"]} ms hits={root["Shared Hit Blocks"]} reads={root["Shared Read Blocks"]}");
        }
        Assert.Equal("client.example.test", AdJson.Text(guest["caller_computer"], "hostname"));
        Assert.Equal("192.0.2.24", AdJson.Text(guest, "source_ip"));
        Assert.Equal(216011L, AdJson.Int(guest, "event_record_id"));
        Assert.Equal(1692L, AdJson.Int(guest["change_problem"], "id"));
        Assert.Equal("critical", AdJson.Text(guest["change_problem"], "severity"));
        Assert.Null(Assert.Single((await current.ReadAsync(labRequest, false, ct))["items"]!.AsArray())!["change_problem"]);
        var labMembers = await current.ReadAsync(labRequest with
        {
            ChangeProblemDomains = [7],
            Filters = new JsonObject { ["changes_view"] = "all", ["repeat_mode"] = "collapsed", ["batch"] = 6011L },
        }, false, ct);
        var allLockouts = labMembers["items"]!.AsArray();
        Assert.Equal(12, allLockouts.Count);
        Assert.Equal(new long[] { 6011, 6000 }, allLockouts.Where(item => item!["change_problem"] is not null)
            .Select(item => AdJson.Int(item, "event_db_id")));

        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select 6150+n,$1::timestamptz+n*interval '1 second',4719,domain_id,actor,target,source,computer,method,outcome,
                jsonb_build_object('AuditPolicyChanges',delta,'SubcategoryGuid',subcategory),216100+n
            from event_cold_facts cross join (values (0,'%%8449','one'),(1,'%%8450','two'),(2,'%%8451','three'))
                audit(n,delta,subcategory) where event_id=1;
            """, ct, lockoutsTo.UtcDateTime.AddMinutes(3));
        await PostCollectionPostgres.Sql(db, """
            insert into findings_active values (1693,'fixture.audit','high',7,true);
            insert into finding_event_details337 values (6150,1693),(6151,1693);
            """, ct);
        var auditFilters = new JsonObject { ["changes_view"] = "audit", ["repeat_mode"] = "collapsed" };
        var auditRequest = Request(filters: auditFilters) with { Period = labWindow, ChangeProblemDomains = [7] };
        var auditPage = await current.ReadAsync(auditRequest, false, ct);
        Assert.Equal(2L, AdJson.Int(auditPage, "filtered_count"));
        foreach (var domains in new long[][] { [7], [], [8] })
        {
            var destination = await current.ReadAsync(labRequest with { ChangeProblemDomains = domains }, false, ct);
            var summary = await current.ReadAsync(homeRequest with { ChangeProblemDomains = domains }, false, ct);
            Assert.Equal(domains.Contains(7) ? 3L : 4L, AdJson.Int(destination, "filtered_count"));
            Assert.Equal(AdJson.Int(destination, "filtered_count"), AdJson.Int(summary["change_counts"], "all"));
            Assert.Equal(AdJson.Int(destination, "filtered_count") - 1, AdJson.Int(summary, "filtered_count"));
            Assert.DoesNotContain(summary["items"]!.AsArray(), item => AdJson.Int(item, "event_id") == 4740);
        }
        var auditBatch = Assert.Single(auditPage["items"]!.AsArray(), item => AdJson.Int(item, "repeat_count") == 2);
        Assert.Equal(1693L, AdJson.Int(auditBatch!["change_problem"], "id"));
        Assert.True(auditBatch["audit_problem_batch"]!.GetValue<bool>());
        var auditValues = Assert.IsType<JsonArray>(auditBatch["change"]?["observed_values"]);
        Assert.Equal(new[] { "%%8449", "%%8450" },
            auditValues.Select(value => value!.GetValue<string>()).Order(StringComparer.Ordinal));
        auditFilters["batch"] = AdJson.Int(auditBatch, "event_db_id");
        var auditMembers = await current.ReadAsync(auditRequest, false, ct);
        Assert.Equal(new[] { "%%8450", "%%8449" }, auditMembers["items"]!.AsArray().Select(item => AdJson.Text(item!["change"], "observed_value")));
        Assert.All(auditMembers["items"]!.AsArray(), item => Assert.Null(item!["change"]?["observed_values"]));

        const string logon = "{0CCE9215-69AE-11D9-BED3-505054503030}";
        const string state = "{0CCE9210-69AE-11D9-BED3-505054503030}";
        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select 6160+n,$1::timestamptz+n*interval '1 second',4719,domain_id,actor,target,source,computer,method,outcome,
                jsonb_build_object('AuditPolicyChanges','—','SubcategoryGuid','-',
                    'audit_policy_changes',case when n=1 then '%%8451' else '%%8448' end,
                    'audit_subcategory_guid',case when n=2 then $2::text else $3::text end),216200+n
            from event_cold_facts cross join generate_series(1,16) n where event_id=1;
            """, ct, lockoutsTo.UtcDateTime.AddMinutes(4), state, logon);
        await PostCollectionPostgres.Sql(db, """
            insert into findings_active values (1694,'fixture.audit','high',7,true);
            insert into finding_event_details337 select n,1694 from generate_series(6161,6176) n;
            """, ct);
        auditFilters.Remove("batch");
        var groupsPage = await current.ReadAsync(auditRequest, false, ct);
        Assert.Equal(3L, AdJson.Int(groupsPage, "filtered_count"));
        var sixteen = Assert.Single(groupsPage["items"]!.AsArray(), item => AdJson.Int(item, "repeat_count") == 16)!;
        Assert.Equal(new[] { "%%8448", "%%8451" }, sixteen["change"]!["observed_values"]!.AsArray().Select(v => v!.ToString()));
        Assert.Equal(new[] { (state, "%%8448"), (logon, "%%8448"), (logon, "%%8451") },
            sixteen["change"]!["audit_settings"]!.AsArray().Select(v =>
                (v!["subcategory_guid"]!.ToString(), v["observed_value"]!.ToString())).Order());
        var aliasOnly = await current.ReadAsync(auditRequest with {
            Period = new AdPeriod(lockoutsTo.AddMinutes(4), lockoutsTo.AddMinutes(5))
        }, false, ct);
        Assert.True(aliasOnly["change_columns"]!["value"]!.GetValue<bool>());
        auditFilters["batch"] = AdJson.Int(sixteen, "event_db_id");
        var expandedAudit = (await current.ReadAsync(auditRequest, false, ct))["items"]!.AsArray();
        Assert.Equal(16, expandedAudit.Count);
        Assert.All(expandedAudit, item => {
            var id = AdJson.Int(item, "event_db_id");
            Assert.Equal(id == 6162 ? state : logon, AdJson.Text(item!["change"], "subcategory_guid"));
            Assert.Equal(id == 6161 ? "%%8451" : "%%8448", AdJson.Text(item["change"], "observed_value"));
            Assert.Null(item["change"]!["audit_settings"]);
        });

        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select 6200+n,$1::timestamptz+n*interval '100 milliseconds',code,domain_id,actor,target,source,computer,method,
                '{}'::jsonb,changes.fields,217000+n
            from event_cold_facts cross join (values
                (0,4725,'{}'::jsonb),(1,4738,'{"OldUacValue":"0x10","NewUacValue":"0x11"}'::jsonb),
                (2,4724,'{}'::jsonb),(3,4738,'{"SamAccountName":"updated-user"}'::jsonb)
            ) changes(n,code,fields) where event_id=1
            """, ct, lockoutsTo.UtcDateTime.AddMinutes(1));
        var latest = await current.ReadAsync(Request(filters: changes) with
        {
            Period = new AdPeriod(lockoutsTo.AddMinutes(1), lockoutsTo.AddMinutes(2))
        }, false, ct);
        Assert.Equal(3L, AdJson.Int(latest["change_counts"], "all"));
        var disable = Assert.Single(latest["items"]!.AsArray(), item => AdJson.Int(item, "event_id") == 4725);
        Assert.Equal(6201L, AdJson.Int(Assert.Single(disable!["side_events"]!.AsArray()), "event_db_id"));
        var reset = Assert.Single(latest["items"]!.AsArray(), item => AdJson.Int(item, "event_id") == 4724);
        Assert.Equal("unknown", AdJson.Text(reset!["outcome"], "state"));

        await AdJson.ReadAsync(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,event_record_id)
            select 6300+n,$1::timestamptz,5136,domain_id,actor,
                case when n in (8,9) then 'CN=Example policy,DC=example,DC=test'
                     when n in (10,11) then '00000000-0000-0000-0000-000000000000'
                     else '55555555-1111-4222-9000-555555555555' end,
                source,computer,method,outcome,jsonb_build_object(
                    'AttributeLDAPDisplayName','versionNumber','AttributeValue',version,
                    'OperationType',operation,'OpCorrelationID',correlation),218000+n
            from event_cold_facts cross join (values
                (0,'2','%%14675','55555555-1111-4222-9000-555555555556'),
                (1,'3','%%14674','55555555-1111-4222-9000-555555555556'),
                (2,'4','%%14674','55555555-1111-4222-9000-555555555557'),
                (3,'5','%%14675','55555555-1111-4222-9000-555555555558'),
                (4,'6','%%14674','55555555-1111-4222-9000-555555555558'),
                (5,'-','%%14674','55555555-1111-4222-9000-555555555558'),
                (6,' %%8449 ','%%14675','55555555-1111-4222-9000-555555555559'),
                (7,'8','%%14674','55555555-1111-4222-9000-555555555559'),
                (8,'9','%%14675','55555555-1111-4222-9000-555555555560'),
                (9,'10','%%14674','55555555-1111-4222-9000-555555555560'),
                (10,'11','%%14675','55555555-1111-4222-9000-555555555561'),
                (11,'12','%%14674','55555555-1111-4222-9000-555555555561')
            ) modifications(n,version,operation,correlation) where event_id=1
            """, ct, lockoutsTo.UtcDateTime.AddMinutes(2));
        var pairedAttribute = await current.ReadAsync(Request(filters: changes) with
        {
            Period = new AdPeriod(lockoutsTo.AddMinutes(2), lockoutsTo.AddMinutes(3))
        }, false, ct);
        var attributeRows = pairedAttribute["items"]!.AsArray();
        Assert.Equal(11, attributeRows.Count);
        Assert.Equal(11L, AdJson.Int(pairedAttribute, "filtered_count"));
        Assert.Equal(11L, AdJson.Int(pairedAttribute["change_counts"], "all"));
        var replacement = Assert.Single(attributeRows, item => AdJson.Int(item, "event_db_id") == 6301)!;
        Assert.Equal("2", AdJson.Text(replacement["change"], "observed_before"));
        Assert.Equal("3", AdJson.Text(replacement["change"], "observed_value"));
        Assert.Equal(6300L, AdJson.Int(Assert.Single(replacement["side_events"]!.AsArray()), "event_db_id"));
        Assert.All(attributeRows.Where(item => AdJson.Int(item, "event_db_id") != 6301),
            item => Assert.Null(item!["change"]?["observed_before"]));
        var exactAttributeFilters = changes.DeepClone().AsObject();
        exactAttributeFilters["event_db_id"] = 6301;
        var exactAttribute = await current.ReadAsync(Request(filters: exactAttributeFilters) with
        {
            Period = new AdPeriod(lockoutsTo.AddMinutes(2), lockoutsTo.AddMinutes(3))
        }, false, ct);
        var exactAttributeRow = Assert.Single(exactAttribute["items"]!.AsArray())!;
        Assert.Null(exactAttributeRow["change"]?["observed_before"]);
        Assert.Null(exactAttributeRow["side_events"]);

        const string before = "previous@example.test", after = "current@example.test";
        const string guid = "55555555-1111-4222-9000-555555555555";
        const string firstManifest = "55555555-1111-4222-9000-555555555556";
        const string nextManifest = "55555555-1111-4222-9000-555555555557";
        var accountChange = rows[0] with
        {
            EventId = 5500, Kind = 4738, Layer = "fact", Time = start.UtcDateTime.AddMinutes(10),
            Fields = new Dictionary<string, string?> { ["changed_user_principal_name"] = after }
        };
        var directoryChange = accountChange with
        {
            EventId = 5501, Kind = 5136, Target = guid,
            Fields = new Dictionary<string, string?> { ["AttributeLDAPDisplayName"] = "description", ["AttributeValue"] = "Directory service" }
        };
        await SeedCompact(db, [accountChange, directoryChange], ct);
        await PostCollectionPostgres.Sql(db, """
            create table ad_snapshot_history_confirmations(manifest_id uuid, previous_manifest_id uuid, domain_id bigint,
                family text, coverage_state text, batch_id text, observed_at timestamptz);
            create table ad_snapshot_change_history(observed_at timestamptz, record_id text, batch_id text, manifest_id uuid,
                domain_id bigint, family text, record_kind text, payload_json text, object_id text, attribute text,
                before_value text, after_value text);
            insert into entities_v2(id,domain_id) values(15,7);
            """, ct);
        await AdJson.ReadAsync(db, "insert into ad_context_entity_aliases values(7,15,'object_sid',$1),(7,15,'object_guid',$2)", ct, Target.ToLowerInvariant(), guid);
        string batchId = new('c', 64);
        var payload = AdJson.Obj(new
        {
            object_type = "ad_user", object_id = guid, field = "userPrincipalName", kind = "attribute_changed",
            before_sha256 = AdJobPlugin.Digest(JsonValue.Create(before)), after_sha256 = AdJobPlugin.Digest(JsonValue.Create(after))
        });
        string record = AdJobPlugin.Digest(new JsonArray(batchId, payload.DeepClone()));
        await AdJson.ReadAsync(db, """
            insert into ad_snapshot_history_confirmations values
                ($1,null,7,'users_v2','partial',$3,$5),($2,$1,7,'users_v2','complete',$4,$6)
            """, ct, Guid.Parse(firstManifest), Guid.Parse(nextManifest), new string('d', 64), batchId, start.UtcDateTime, start.UtcDateTime.AddMinutes(30));
        await AdJson.ReadAsync(db, """
            insert into ad_snapshot_change_history values
                ($1,$2,$3,$4,7,'users_v2','history',$5,$6,'userPrincipalName',$7,$8)
            """, ct, start.UtcDateTime.AddMinutes(30), record, batchId,
            Guid.Parse(nextManifest), payload.ToJsonString(), guid, before, after);
        var attribute = Request(filters: new JsonObject { ["changes_view"] = "accounts", ["event_id"] = 4738, ["repeat_mode"] = "individual" }) with { Period = window };
        async Task<JsonNode?> AttributeFields(AdReportRequest request)
            => Assert.Single((await current.ReadAsync(request, false, ct))["items"]!.AsArray())!["change"];
        Assert.Null((await AttributeFields(attribute))!["previous_attributes"]);
        var snapshotFields = await AttributeFields(attribute with { IncludeChangeSnapshotValues = true });
        Assert.Equal(before, AdJson.Text(snapshotFields!["previous_attributes"]!["user_principal_name"], "value"));
        Assert.Equal(AdJson.Iso(start), AdJson.Text(snapshotFields["previous_attributes"]!["user_principal_name"], "observed_at_utc"));
        Assert.Equal(after, AdJson.Text(snapshotFields["attributes"], "user_principal_name"));
        await PostCollectionPostgres.Sql(db, "update ad_snapshot_change_history set before_value='tampered@example.test'", ct);
        Assert.Null((await AttributeFields(attribute with { IncludeChangeSnapshotValues = true }))!["previous_attributes"]);
        var directory = await AttributeFields(attribute with
        {
            Filters = new JsonObject { ["changes_view"] = "accounts", ["event_id"] = 5136, ["repeat_mode"] = "individual" }
        });
        Assert.Equal("description", AdJson.Text(directory, "attribute"));
        Assert.Equal("Directory service", AdJson.Text(directory, "observed_value"));

        const string policyGuid = "55555555-1111-4222-9000-555555555559";
        await PostCollectionPostgres.Sql(db, """
            insert into storage_v2_entity_type values(20,'gpo');
            insert into entities_v2 values(21,7,'Password policy',20),(22,8,'Other domain policy',20);
            """, ct);
        await AdJson.ReadAsync(db, "insert into ad_context_entity_aliases values(7,21,'object_guid',$1),(8,22,'object_guid',$1)", ct, policyGuid);
        await SeedCompact(db, [directoryChange with
        {
            EventId = 5505, Target = policyGuid, Time = start.UtcDateTime.AddMinutes(12),
            Fields = new Dictionary<string, string?>
            {
                ["ObjectDN"] = $"CN={{{policyGuid}}},CN=Policies,DC=example,DC=test",
                ["AttributeLDAPDisplayName"] = "versionNumber", ["AttributeValue"] = "3"
            }
        }], ct);
        var gpoRequest = Request(filters: new JsonObject { ["changes_view"] = "accounts", ["event_db_id"] = 5505 }) with { Period = window };
        var gpo = await current.ReadAsync(gpoRequest, false, ct);
        Assert.Null(Assert.Single(gpo["items"]!.AsArray())!["affected_account"]!["display_name"]);
        var namedGpo = await current.ReadAsync(gpoRequest with { IncludeChangeGpoNames = true }, false, ct);
        var policy = Assert.Single(namedGpo["items"]!.AsArray())!;
        Assert.Equal("Password policy", AdJson.Text(policy["affected_account"], "display_name"));
        Assert.Equal("version_number", AdJson.Text(policy["change"], "attribute_key"));
        Assert.Equal("3", AdJson.Text(policy["change"], "observed_value"));

        await SeedCompact(db, [
            accountChange with { EventId = 5502, Target = Member },
            accountChange with { EventId = 5503, Kind = 4722 },
            directoryChange with
            {
                EventId = 5504,
                Fields = new Dictionary<string, string?> { ["AttributeLDAPDisplayName"] = "displayName", ["AttributeValue"] = "Directory account" }
            },
        ], ct);
        var distinct = await current.ReadAsync(Request(filters: changes) with
        {
            Period = new AdPeriod(start.AddMinutes(10), start.AddMinutes(11))
        }, false, ct);
        Assert.Equal(new long[] { 5504, 5503, 5502, 5501, 5500 },
            distinct["items"]!.AsArray().Select(item => AdJson.Int(item, "event_db_id")));
        Assert.Equal(5L, AdJson.Int(distinct, "filtered_count"));
        Assert.Equal(5L, AdJson.Int(distinct["change_counts"], "all"));

        await CheckTemplatesAsync(db, current, connections, ct);
        await CheckDirectoryObjectsAsync(db, current, ct);
        await CheckSamDirectoryPairsAsync(db, current, ct);

        // Record the S2 admission boundary without weakening it for this reader.
        // A separately numbered migration is required before API-role rollout.
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            await PostCollectionPostgres.Sql(db,"set local role adlog_user",ct);
            var denied = await Assert.ThrowsAsync<PostgresException>(() => AdJson.ReadAsync(db, "select event_id from event_cold_facts limit 1", ct));
            Assert.Equal("42501",denied.SqlState);
            await tx.RollbackAsync(ct);
        }
    }

    private static async Task CheckDirectoryObjectsAsync(NpgsqlConnection db, AdReportStore store, CancellationToken ct)
    {
        var start = EventReadService.ShortBoundary(null).AddDays(-3);
        const string admin = "CN=AdminSDHolder,CN=System,DC=example,DC=test";
        const string user = "CN=Test User,DC=example,DC=test";
        const string userId = "55555555-1111-4222-9000-555555555583";
        const string policy = "CN={55555555-1111-4222-9000-555555555559},CN=Policies,CN=System,DC=example,DC=test";
        const string original = "O:SYG:SYD:PAI(A;;GA;;;SY)";
        ShortEventRow Change(int n, string dn, string attribute, string value, int code = 5136) =>
            DirectoryEvent(dn == policy ? "groupPolicyContainer" : dn == user ? "user" : "container",
                dn: dn, code: code, attribute: attribute, value: value, operation: n is 1 or 9 ? "%%14675" : "%%14674",
                correlation: n >= 9 ? "55555555-1111-4222-9000-555555555589" : TemplateOperation,
                guid: dn == user ? userId : dn == policy ? "55555555-1111-4222-9000-555555555584" : "55555555-1111-4222-9000-555555555582")
            with { EventId = 7800 + n, Time = start.UtcDateTime.AddSeconds(n == 10 ? 14 : n) };
        await SeedCompact(db, [
            Change(1, admin, "nTSecurityDescriptor", original),
            Change(2, admin, "nTSecurityDescriptor", original + $"(A;;GA;;;{Member})"),
            Change(3, user, "servicePrincipalName", "HTTP/app.example.test"),
            Change(4, policy, "versionNumber", "7"),
            Change(5, user, "", "", 5137), Change(6, user, "", "", 5141), Change(7, user, "", "", 5139),
            Change(8, user, "nTSecurityDescriptor", original),
            Change(9, admin, "nTSecurityDescriptor", original + $"(A;;WD;;;{Member})"),
            Change(10, admin, "nTSecurityDescriptor", original),
        ], ct);
        await AdJson.ReadAsync(db, """
            insert into entities_v2 values (81,7,'Test group',null),(82,7,'Test User',null)
            """, ct);
        await AdJson.ReadAsync(db, """
            insert into ad_context_entity_aliases values (7,81,'object_sid',$1),(7,82,'object_guid',$2)
            """, ct, Member.ToLowerInvariant(), userId);
        var request = Request(filters: new JsonObject { ["changes_view"] = "all", ["repeat_mode"] = "collapsed" })
            with { Period = new AdPeriod(start, start.AddMinutes(1)), IncludeChangeSnapshotValues = true, IncludeChangeGpoNames = true };
        var result = await store.ReadAsync(request, false, ct);
        var rows = result["items"]!.AsArray().OfType<JsonObject>().ToDictionary(row => row.Int("event_db_id"));
        Assert.False(rows.ContainsKey(7801));
        var descriptor = rows[7802];
        Assert.Equal("AdminSDHolder", Sli.Server.Domains.HomePeriodSummary.ChangeName(descriptor));
        Assert.Equal(admin, descriptor["affected_account"].Text("distinguished_name"));
        Assert.Equal("permissions", descriptor["change"].Text("attribute_key"));
        var grant = Assert.Single(descriptor["change"]!["permissions"]!.AsArray());
        Assert.Equal("Test group", grant.Text("account"));
        Assert.Equal("GA", grant.Text("right"));
        Assert.True(grant!["added"]!.GetValue<bool>());
        Assert.Equal("Test User", Sli.Server.Domains.HomePeriodSummary.ChangeName(rows[7803]));
        Assert.Equal("service_principal_names", rows[7803]["change"].Text("attribute_key"));
        Assert.Equal("added", rows[7803]["change"].Text("operation"));
        Assert.Equal("Password policy", Sli.Server.Domains.HomePeriodSummary.ChangeName(rows[7804]));
        Assert.Equal("7", rows[7804]["change"].Text("observed_value"));
        foreach (var (id, operation) in new[] { (7805, "created"), (7806, "deleted"), (7807, "moved"), (7808, "added") })
        {
            Assert.Equal("Test User", rows[id]["affected_account"].Text("display_name"));
            Assert.Equal(operation, rows[id]["change"].Text("operation"));
        }
        Assert.Null(rows[7808]["change"]!["permissions"]);
        Assert.DoesNotContain(original, result.ToJsonString());
        var search = request.Filters.DeepClone().AsObject();
        search["q"] = "AdminSDHolder";
        var found = await store.ReadAsync(request with { Filters = search }, false, ct);
        Assert.Equal(new long[] { 7810, 7802 }, found["items"]!.AsArray().Select(row => row.Int("event_db_id")));
        var revoked = Assert.Single(rows[7810]["change"]!["permissions"]!.AsArray());
        Assert.Equal("WD", revoked.Text("right"));
        Assert.False(revoked!["added"]!.GetValue<bool>());
        var csv = AdSecurity.Csv(await store.ReadAsync(request with { Export = true }, false, ct));
        Assert.Contains(admin, csv);
        Assert.Contains("servicePrincipalName;Добавлено", csv);
        Assert.Contains("nTSecurityDescriptor;Удалено", csv);
        Assert.DoesNotContain(original, csv);
    }

    private static async Task CheckSamDirectoryPairsAsync(NpgsqlConnection db, AdReportStore store, CancellationToken ct)
    {
        var start = EventReadService.ShortBoundary(null).AddDays(-2);
        const string groupSid = "S-1-5-21-100000001-200000002-300000003-2001";
        const string groupGuid = "55555555-1111-4222-9000-555555555601";
        const string userSid = "S-1-5-21-100000001-200000002-300000003-3001";
        const string userGuid = "55555555-1111-4222-9000-555555555602";
        const string memberASid = "S-1-5-21-100000001-200000002-300000003-4001";
        const string memberBSid = "S-1-5-21-100000001-200000002-300000003-4002";
        const string memberADn = "CN=example.member.a,OU=Users,DC=example,DC=test";
        const string memberBDn = "CN=example.member.b,OU=Users,DC=example,DC=test";
        await AdJson.ReadAsync(db, "insert into entities_v2(id,domain_id,display_name) values(83,7,'Example Group'),(84,7,'Example User'),(85,7,'example.member.a'),(86,7,'example.member.b')", ct);
        await AdJson.ReadAsync(db, "insert into ad_context_entity_aliases values(7,83,'object_sid',$1),(7,83,'object_guid',$2),(7,84,'object_sid',$3),(7,84,'object_guid',$4),(7,85,'object_sid',$5),(7,85,'distinguished_name',$6),(7,86,'object_sid',$7),(7,86,'distinguished_name',$8)",
            ct, groupSid.ToLowerInvariant(), groupGuid, userSid.ToLowerInvariant(), userGuid, memberASid.ToLowerInvariant(), memberADn.ToLowerInvariant(), memberBSid.ToLowerInvariant(), memberBDn.ToLowerInvariant());
        var samGroupMethod = """{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$server_id":"1","$origin":{"plugin_id":"sli.windows.ad-dc"},"$principals":{"SubjectUserSid":"S-1-5-21-100000001-200000002-300000003-1001","TargetSid":"S-1-5-21-100000001-200000002-300000003-2001"}}""";
        var samUserMethod = """{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$server_id":"1","$origin":{"plugin_id":"sli.windows.ad-dc"},"$principals":{"SubjectUserSid":"S-1-5-21-100000001-200000002-300000003-1001","TargetSid":"S-1-5-21-100000001-200000002-300000003-3001"}}""";

        ShortEventRow Dir5136(long id, DateTime at, string guid, string attr, string val, string op, string corr) =>
            DirectoryEvent("group", dn: "CN=Example,DC=example,DC=test", code: 5136,
                attribute: attr, value: val, operation: op, guid: guid, domain: 7, server: 1)
            with
            {
                EventId = id,
                Time = at,
                Fields = new Dictionary<string, string?>
                {
                    ["AttributeLDAPDisplayName"] = attr,
                    ["AttributeValue"] = val,
                    ["OperationType"] = op,
                    ["ObjectGUID"] = "{" + guid + "}",
                    ["OpCorrelationID"] = "{" + corr + "}",
                    ["SubjectUserSid"] = Actor,
                    ["EventRecordID"] = id.ToString(System.Globalization.CultureInfo.InvariantCulture),
                }
            };

        ShortEventRow Sam(long id, DateTime at, int code, string targetSid, string method, Dictionary<string, string?> fields)
        {
            fields["EventRecordID"] = id.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return new ShortEventRow(id, at, code, "fact", Actor, targetSid, null, "dc01.example.test", 7, method, "{}", fields);
        }

        // Case 1: 4728(A) + 5136(A) + 5136(B) in 1s -> A collapses, B stays visible!
        var t1 = start.UtcDateTime.AddSeconds(10);
        // Case 2: 4728(A) + 4728(B) + 5136(A) + 5136(B) in 1s -> 2 rows (each collapses into its own 4728)!
        var t2 = start.UtcDateTime.AddSeconds(30);
        // Case 3: 4728(A) + 4729(A) + 5136(A) in 1s -> 1 row (4729) with BOTH 4728 and 5136 in side_events!
        var t3 = start.UtcDateTime.AddSeconds(50);
        // Case 4: 4725 + 5136(514 -> 66050) -> 2 rows (password never expires must NOT hide under 4725)!
        var t4 = start.UtcDateTime.AddSeconds(70);
        // Case 5: 4725 + 5136(512 -> 514) -> 1 row (4725) with both 5136 in side_events!
        var t5 = start.UtcDateTime.AddSeconds(90);
        // Case 6: 5136(512 -> 512) no-op -> 0 rows!
        var t6 = start.UtcDateTime.AddSeconds(110);
        // Case 7: 4728(A with SID only) + 5136(A with DN) -> 1 row with display_name preserved!
        var t7 = start.UtcDateTime.AddSeconds(130);
        // Case 8 (round 2): displayName case-only change IVAN PETROV -> Ivan Petrov must stay visible!
        var t8 = start.UtcDateTime.AddSeconds(150);
        // Case 9 (round 2): member replacement A->B in one operation (shared OpCorrelationID)
        // must NOT pair delete(A) with add(B); each 5136 belongs only to its own 4729/4728.
        var t9 = start.UtcDateTime.AddSeconds(170);

        await SeedCompact(db, [
            Sam(7901, t1, 4728, groupSid, samGroupMethod, new() { ["MemberSid"] = memberASid, ["MemberName"] = memberADn }),
            Dir5136(7902, t1, groupGuid, "member", memberADn, "%%14674", "aaaaaaaa-0000-4000-8000-000000000001"),
            Dir5136(7903, t1, groupGuid, "member", memberBDn, "%%14674", "aaaaaaaa-0000-4000-8000-000000000002"),

            Sam(7911, t2, 4728, groupSid, samGroupMethod, new() { ["MemberSid"] = memberASid, ["MemberName"] = memberADn }),
            Sam(7912, t2, 4728, groupSid, samGroupMethod, new() { ["MemberSid"] = memberBSid, ["MemberName"] = memberBDn }),
            Dir5136(7913, t2, groupGuid, "member", memberADn, "%%14674", "aaaaaaaa-0000-4000-8000-000000000011"),
            Dir5136(7914, t2, groupGuid, "member", memberBDn, "%%14674", "aaaaaaaa-0000-4000-8000-000000000012"),

            Sam(7921, t3, 4728, groupSid, samGroupMethod, new() { ["MemberSid"] = memberASid, ["MemberName"] = memberADn }),
            Sam(7922, t3, 4729, groupSid, samGroupMethod, new() { ["MemberSid"] = memberASid, ["MemberName"] = memberADn }),
            Dir5136(7923, t3, groupGuid, "member", memberADn, "%%14674", "aaaaaaaa-0000-4000-8000-000000000021"),

            Sam(7931, t4, 4725, userSid, samUserMethod, new()),
            Dir5136(7932, t4, userGuid, "userAccountControl", "514", "%%14675", "aaaaaaaa-0000-4000-8000-000000000031"),
            Dir5136(7933, t4, userGuid, "userAccountControl", "66050", "%%14674", "aaaaaaaa-0000-4000-8000-000000000031"),

            Sam(7941, t5, 4725, userSid, samUserMethod, new()),
            Dir5136(7942, t5, userGuid, "userAccountControl", "512", "%%14675", "aaaaaaaa-0000-4000-8000-000000000041"),
            Dir5136(7943, t5, userGuid, "userAccountControl", "514", "%%14674", "aaaaaaaa-0000-4000-8000-000000000041"),

            Dir5136(7951, t6, userGuid, "userAccountControl", "512", "%%14675", "aaaaaaaa-0000-4000-8000-000000000051"),
            Dir5136(7952, t6, userGuid, "userAccountControl", "512", "%%14674", "aaaaaaaa-0000-4000-8000-000000000051"),

            Sam(7961, t7, 4728, groupSid, samGroupMethod, new() { ["MemberSid"] = memberASid, ["MemberName"] = memberASid }),
            Dir5136(7962, t7, groupGuid, "member", memberADn, "%%14674", "aaaaaaaa-0000-4000-8000-000000000061"),

            Dir5136(7971, t8, userGuid, "displayName", "IVAN PETROV", "%%14675", "aaaaaaaa-0000-4000-8000-000000000071"),
            Dir5136(7972, t8, userGuid, "displayName", "Ivan Petrov", "%%14674", "aaaaaaaa-0000-4000-8000-000000000071"),

            Sam(7981, t9, 4729, groupSid, samGroupMethod, new() { ["MemberSid"] = memberASid, ["MemberName"] = memberASid }),
            Sam(7982, t9, 4728, groupSid, samGroupMethod, new() { ["MemberSid"] = memberBSid, ["MemberName"] = memberBSid }),
            Dir5136(7983, t9, groupGuid, "member", memberADn, "%%14675", "aaaaaaaa-0000-4000-8000-000000000081"),
            Dir5136(7984, t9, groupGuid, "member", memberBDn, "%%14674", "aaaaaaaa-0000-4000-8000-000000000081"),
        ], ct);
        await AdJson.ReadAsync(db, "update event_hot set event_record_id=40000+(event_id-7920) where event_id in (7921,7922)", ct);
        await AdJson.ReadAsync(db, "update event_cold_facts set event_record_id=40000+(event_id-7920) where event_id in (7921,7922)", ct);

        async Task<Dictionary<long, JsonObject>> ReadWindow(DateTime fromUtc, int seconds = 5, bool export = false)
        {
            var req = Request(filters: new JsonObject { ["changes_view"] = "all", ["repeat_mode"] = "collapsed" })
                with { Period = new AdPeriod(fromUtc, fromUtc.AddSeconds(seconds)), Export = export };
            var res = await store.ReadAsync(req, false, ct);
            return res["items"]!.AsArray().OfType<JsonObject>().ToDictionary(row => row.Int("event_db_id"));
        }

        // Case 1: 4728(A) + 5136(B) remain; 5136(A) collapsed into 4728(A)
        var c1 = await ReadWindow(t1.AddSeconds(-1));
        Assert.True(c1.ContainsKey(7901));
        Assert.False(c1.ContainsKey(7902));
        Assert.True(c1.ContainsKey(7903));
        Assert.Contains(c1[7901]["side_events"]!.AsArray(), s => AdJson.Int(s, "event_db_id") == 7902);
        Assert.Equal("members", c1[7903]["change"].Text("attribute_key"));
        Assert.Equal(memberBDn, c1[7903]["change"].Text("observed_value"));

        // Case 2: 2 rows (7911 + 7912), each with its own 5136 attached
        var c2 = await ReadWindow(t2.AddSeconds(-1));
        Assert.Equal(new long[] { 7911, 7912 }, c2.Keys.Order());
        Assert.Contains(c2[7911]["side_events"]!.AsArray(), s => AdJson.Int(s, "event_db_id") == 7913);
        Assert.Contains(c2[7912]["side_events"]!.AsArray(), s => AdJson.Int(s, "event_db_id") == 7914);

        // Case 3: 4729 (7922) holds both 4728 (7921) and 5136 (7923) in side_events
        var c3 = await ReadWindow(t3.AddSeconds(-1));
        Assert.Equal(new long[] { 7922 }, c3.Keys.Order());
        var c3Sides = c3[7922]["side_events"]!.AsArray().Select(s => AdJson.Int(s, "event_db_id")).Order().ToArray();
        Assert.Equal(new long[] { 7921, 7923 }, c3Sides);

        // Case 4: 4725 + 5136(514->66050) stays 2 separate rows
        var c4 = await ReadWindow(t4.AddSeconds(-1));
        Assert.True(c4.ContainsKey(7931));
        Assert.True(c4.ContainsKey(7933));

        // Case 5: 4725 + 5136(512->514) collapses to 1 row with both 5136 in side_events
        var c5 = await ReadWindow(t5.AddSeconds(-1));
        Assert.Equal(new long[] { 7941 }, c5.Keys.Order());
        var c5Sides = c5[7941]["side_events"]!.AsArray().Select(s => AdJson.Int(s, "event_db_id")).Order().ToArray();
        Assert.Equal(new long[] { 7942, 7943 }, c5Sides);

        // Case 6: 5136(512->512) no-op yields 0 rows and 0 count
        var c6Req = Request(filters: new JsonObject { ["changes_view"] = "all", ["repeat_mode"] = "collapsed" })
            with { Period = new AdPeriod(t6.AddSeconds(-1), t6.AddSeconds(5)) };
        var c6Res = await store.ReadAsync(c6Req, false, ct);
        Assert.Empty(c6Res["items"]!.AsArray());
        Assert.Equal(0, c6Res.Int("filtered_count"));
        Assert.Equal(0, c6Res["change_counts"]!.Int("all"));

        // Case 7: 4728(SID only) preserves display_name from paired 5136
        var c7 = await ReadWindow(t7.AddSeconds(-1));
        Assert.Equal(new long[] { 7961 }, c7.Keys.Order());
        Assert.Equal("example.member.a", c7[7961]["member"].Text("display_name"));

        // Case 8 (round 2): displayName case-only change IVAN PETROV -> Ivan Petrov stays visible
        var c8 = await ReadWindow(t8.AddSeconds(-1));
        Assert.Equal(new long[] { 7972 }, c8.Keys.Order());
        Assert.Equal("IVAN PETROV", c8[7972]["change"].Text("observed_before"));
        Assert.Equal("Ivan Petrov", c8[7972]["change"].Text("observed_value"));
        Assert.Equal(new long[] { 7971 }, c8[7972]["side_events"]!.AsArray().Select(s => AdJson.Int(s, "event_db_id")).ToArray());

        // Case 9 (round 2): member replacement A->B with shared OpCorrelationID keeps each 5136 on its own 4729/4728
        var c9 = await ReadWindow(t9.AddSeconds(-1));
        Assert.Equal(new long[] { 7981, 7982 }, c9.Keys.Order());
        Assert.Equal(new long[] { 7983 }, c9[7981]["side_events"]!.AsArray().Select(s => AdJson.Int(s, "event_db_id")).ToArray());
        Assert.Equal(new long[] { 7984 }, c9[7982]["side_events"]!.AsArray().Select(s => AdJson.Int(s, "event_db_id")).ToArray());
        Assert.Equal("example.member.a", c9[7981]["member"].Text("display_name"));
        Assert.Equal("example.member.b", c9[7982]["member"].Text("display_name"));

        // Case 8: Export keeps individual rows uncollapsed
        var c8Export = await ReadWindow(t1.AddSeconds(-1), export: true);
        Assert.Contains(7901L, c8Export.Keys);
        Assert.Contains(7902L, c8Export.Keys);
        Assert.Contains(7903L, c8Export.Keys);
    }

    private static async Task CreateEventPartitionsAsync(NpgsqlConnection db, DateOnly firstDay, DateOnly lastDay, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("select public.create_event_storage_partitions($1::date,$2::date)", db);
        command.Parameters.AddWithValue(firstDay);
        command.Parameters.AddWithValue(lastDay);
        await command.ExecuteNonQueryAsync(ct);
    }

    static async Task SeedCompact(NpgsqlConnection db,IEnumerable<ShortEventRow> rows,CancellationToken ct)
    {
        foreach(var row in rows) {
            var day = DateOnly.FromDateTime(row.Time);
            await CreateEventPartitionsAsync(db, day, day, ct);
            await using var insert=new NpgsqlCommand("""
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                values($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11::jsonb);
                """,db);
            foreach(object? value in new object?[]{row.EventId,row.Time,row.Kind,row.DomainId,row.Actor,row.Target,row.Source,row.Computer,row.Method,row.Outcome,System.Text.Json.JsonSerializer.Serialize(row.Fields)})
                insert.Parameters.Add(new(){Value=value??DBNull.Value});
            await insert.ExecuteNonQueryAsync(ct);
            if(row.Layer=="fact") {
                await using var fact=new NpgsqlCommand("insert into event_cold_facts select * from event_hot where event_id=$1 and time_created_utc=$2",db);
                fact.Parameters.AddWithValue(row.EventId);fact.Parameters.AddWithValue(row.Time);await fact.ExecuteNonQueryAsync(ct);
            }
        }
        await PostCollectionPostgres.Sql(db,"""
            insert into event_cold_daily
            select (time_created_utc at time zone 'UTC')::date,sha256(convert_to(jsonb_build_array(event_kind,domain_id,actor,target,source,computer,method,outcome)::text,'UTF8')),
                event_kind,domain_id,actor,target,source,computer,method,outcome,count(*),min(time_created_utc),max(time_created_utc)
            from event_hot where event_kind in(4624,4625,4771,4776)
            group by 1,event_kind,domain_id,actor,target,source,computer,method,outcome
            """,ct);
    }

}
