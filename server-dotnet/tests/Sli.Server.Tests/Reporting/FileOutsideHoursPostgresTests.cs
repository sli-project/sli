using Sli.Server.Access;
using System.Diagnostics;
using System.Net;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using System.Text.Json.Nodes;
using Sli.Server.Agents.FileAudit;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class FileOutsideHoursPostgresTests
{
    private const string Sid = "S-1-5-21-100000001-200000002-300000003-1199";
    private static JsonObject Calendar() => JsonNode.Parse("""
        {"timezone":"Asia/Krasnoyarsk","weekdays":[0,1,2,3,4],"start":"09:00","end":"18:00","excluded_dates":[],"exceptions":[]}
        """)!.AsObject();

    [Fact]
    public void Calendar_accepts_offset_instants_but_requires_utc_exception_bounds()
    {
        var calendar = Calendar();
        var zone = WorkingTime.Validate(calendar);
        const string outside = "2026-12-23T08:14:46.574249+07:00";
        bool IsOutside(string value) => WorkingTime.Outside(value, Sid, calendar, zone, out _);
        Assert.True(WorkingTime.Outside(outside, Sid, calendar, zone, out var local));
        Assert.Equal(outside, local);
        Assert.False(IsOutside("2026-12-22T16:19:32.759749+07:00"));
        Assert.False(IsOutside("2026-12-23T02:00:00Z"));
        Assert.True(IsOutside("2026-12-23T06:00:00-05:00"));
        foreach (var invalid in new[] { null, "", "invalid", "2026-12-23T08:14:46" })
            Assert.Throws<FormatException>(() => IsOutside(invalid!));
        calendar["start"] = "22:00";
        calendar["end"] = "06:00";
        Assert.False(IsOutside("2026-12-23T05:59:59+07:00"));
        calendar["excluded_dates"]!.AsArray().Add("2026-12-22");
        Assert.True(IsOutside("2026-12-23T05:59:59+07:00"));
        var exception = new JsonObject { ["subject_sid"] = Sid, ["start_utc"] = "2026-12-23T01:00:00Z",
            ["end_utc"] = "2026-12-23T02:00:00Z", ["reason"] = "Shift" };
        calendar["exceptions"]!.AsArray().Add(exception);
        WorkingTime.Validate(calendar);
        Assert.False(IsOutside(outside));
        exception["start_utc"] = outside;
        Assert.Throws<FormatException>(() => WorkingTime.Validate(calendar));
    }

    private sealed class Connections(SqlPostgresFixture fixture, string zone) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
            await using var set = new NpgsqlCommand("select set_config('TimeZone',@zone,false)", db);
            set.Parameters.AddWithValue("zone", zone);
            await set.ExecuteNonQueryAsync(ct);
            return db;
        }
    }

    [Fact]
    public async Task Scheduled_actions_keep_calendar_evidence_and_stable_pages_across_upgrade()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 719);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var migration = MigrationDirectory.Read(720).Single(m => m.Version == 720).Path;
        const long problemId = 937520681;
        async Task Execute(string sql)
        {
            await using var cmd = new NpgsqlCommand(sql, owner);
            cmd.Parameters.AddWithValue("domain", sample["domain_id"]!.GetValue<long>());
            cmd.Parameters.AddWithValue("problem", problemId);
            cmd.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            cmd.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            cmd.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            cmd.Parameters.AddWithValue("sid", Sid);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await Execute("""
            insert into public.platform_settings(key,value,updated_by) values
                ('server.timezone','Asia/Krasnoyarsk','synthetic'),
                ('file_audit.excluded_accounts','["S-1-5-21-100000001-200000002-300000003-1200"]','synthetic')
            on conflict(key) do update set value=excluded.value;
            delete from public.platform_settings where key='security.working_time';
            update domains set domain_sid='S-1-5-21-100000001-200000002-300000003' where id=@domain;
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select 500,id,'fixture-admin','Fixture administrator',@domain,sha256('file-account'::bytea)
                from storage_v2_entity_type where value='ad_user';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('file-account-snapshot')::uuid,'synthetic','1',@domain,'full',timestamptz '2026-12-01T00:00:00Z',sha256('file-account-snapshot'::bytea),'importing');
            insert into ad_context_sections(run_id,section_name,status,record_count)
                values(md5('file-account-snapshot')::uuid,'directory_accounts','complete',1);
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                values(500,'directory_accounts',timestamptz '2026-12-01T00:00:00Z',timestamptz '2026-12-01T00:00:00Z',sha256('file-account'::bytea),
                    '{"identity":{"kind":"ad_user","object_sid":"S-1-5-21-100000001-200000002-300000003-1199"},"attributes":{"sam_account_name":"FixtureAdmin"}}',
                    md5('file-account-snapshot')::uuid);
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
                values(500,@domain,'object_sid','S-1-5-21-100000001-200000002-300000003-1199','s-1-5-21-100000001-200000002-300000003-1199',
                    timestamptz '2026-12-01T00:00:00Z',timestamptz '2026-12-01T00:00:00Z',md5('file-account-snapshot')::uuid);
            update ad_context_runs set status='completed' where run_id=md5('file-account-snapshot')::uuid;
            create temp table samples as
            select lpad(n::text,64,'0') as id,record,stamp,path from (values
                (1,55126961,timestamptz '2026-12-22T16:19:32.759749+07:00','C:\Files\Обмен\Проверка\doc001.docx'),
                (2,55807379,timestamptz '2026-12-23T08:14:46.574249+07:00','C:\Files\Обмен\Проба\doc001.docx')
            ) s(n,record,stamp,path);
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 subject_entity_id,path,object_type,operation,outcome,projection_version,access_mask)
            select id,1,@agent,@source,@scope,stamp,@sid,123,path,'file','write','success',1,2 from samples;
            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select id,@agent,@source,@scope,'Security','Microsoft-Windows-Security-Auditing','fixture',record,4663,
                1,stamp,2,'event_cold_facts:'||record,repeat('a',64),jsonb_build_object('path',path,'AccessList','%%4417','AccessMask','0x2')
            from samples;
            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select id,'event_cold_facts:'||record,id,'primary' from samples;
            insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            values('00000000-0000-4000-8000-000000000001','synthetic-outside-hours','control_gap',sha256('identity'::bytea),sha256('scenario'::bytea),'synthetic','{}',300,'Synthetic scenario','Outside hours',now(),now(),'low');
            insert into findings(id,fingerprint,rule_code,title,severity,source)
            values(@problem,'semantic:'||repeat('a',64),'synthetic-outside-hours','Outside hours','low','semantic-production');
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,computer,
                method,outcome,fields,source_sha256,evidence_role,event_record_id)
            select @problem,record,stamp,4663,@domain,@sid,'FS-01.example.test','{"$channel":"Security"}','{}',
                jsonb_build_object('path',path),sha256(id::bytea),'primary',record from samples where record=55807379;
            insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256) values('synthetic-outside-hours',1,'control_health','disabled','{}',sha256('{}'::bytea));
            insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,coverage_status,reason,observed_at_utc,source_reference)
            values('00000000-0000-4000-8000-000000000001',sha256('synthetic-observation'::bytea),'synthetic','synthetic','unknown','Synthetic SQL observation',now(),'synthetic');
            insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,source_reference,evaluation_mode,idempotency_key,evaluation_status,completed_at)
            values('00000000-0000-4000-8000-000000000001','synthetic-outside-hours',1,'control_health','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000001','enabled',sha256('synthetic-job'::bytea),'completed',now());
            insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
            values('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000001','enabled','low',1,1,false,'low',1,'unknown',1);
            insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            values('00000000-0000-4000-8000-000000000001',@problem,'00000000-0000-4000-8000-000000000001','semantic:'||repeat('a',64),1);
            """);

        const string tab = "out-of-hours";
        const string key = "file-audit.out-of-hours";
        var end = new DateTime(2026,12,23,2,0,0,DateTimeKind.Utc);
        async Task<JsonObject> Read(int days, string zone, string extra = "", bool identity = true, bool queue = false)
        {
            var facts = FileAuditReportTests.Facts(tab);
            if (queue) facts = FileAuditReportTests.WithProblemGrant(facts);
            if (!identity) facts = facts with { DirectCapabilities = facts.DirectCapabilities
                .Where(c => c.GetProperty("capability_key").GetString() != "field.identity_basic").ToArray() };
            var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture, zone)));
            await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get(key), nativeReader: reader);
            var started = Stopwatch.GetTimestamp();
            using var response = await host.Client.GetAsync($"/api/v2/reports/{key}/data?source_kind=server&period=custom"
                + $"&from={end.AddDays(-days):O}&to={end:O}&share={Uri.EscapeDataString(sample["share_key"]!.ToString())}{extra}", ct);
            var body = await ReportFixture.Body(response);
            TestContext.Current.TestOutputHelper!.WriteLine($"{zone} {days}d {Stopwatch.GetElapsedTime(started).TotalMilliseconds:F0} ms");
            if (!identity)
            {
                Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
                Assert.Null(body["items"]);
                var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
                var parameters = new JsonObject { ["source_kind"] = "server", ["period"] = new JsonObject
                    { ["from_utc"] = end.AddDays(-days).ToString("O"), ["to_utc"] = end.ToString("O") } };
                var context = new ReportQueryContext(new ReportDefinitionRegistry().Get(key)!, access, new("session", 1, "viewer"),
                    parameters, new(null, 100, "UTC", null, "desc", null), ReportScope.All, null, "view", _ => false, []);
                return await reader.QueryAsync(context, ct);
            }
            Assert.True(response.StatusCode == HttpStatusCode.OK && body["state"]?.ToString() != "error", body.ToJsonString());
            return body;
        }

        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var allowed = Assert.Single((await Read(1, "UTC", queue: true))["items"]!.AsArray())!;
        Assert.Equal(problemId, allowed["problem_id"]?.GetValue<long>());
        foreach (string zone in new[] { "Asia/Krasnoyarsk", "UTC" })
        foreach (int days in new[] { 1, 7, 30 })
        {
            var data = await Read(days, zone);
            var row = Assert.Single(data["items"]!.AsArray())!;
            Assert.Equal("1", data["filtered_count"]!.ToString());
            Assert.Equal("2026-12-23T08:14:46.574249+07:00", row["details"]!["local_time"]!.ToString());
            Assert.Equal("Asia/Krasnoyarsk", row["schedule_timezone"]!.ToString());
            Assert.Equal("write", row["operation"]!.ToString());
            Assert.Null(row["problem_id"]);
            Assert.DoesNotContain(problemId.ToString(System.Globalization.CultureInfo.InvariantCulture), data.ToJsonString());
            var evidence = Assert.Single(row["evidence"]!.AsArray())!;
            Assert.Equal("55807379", evidence["record_id"]!.ToString());
            Assert.Equal("4663", evidence["event_id"]!.ToString());
            Assert.Equal("event_cold_facts:55807379", evidence["reference"]!.ToString());
        }
        Assert.Single((await Read(1, "UTC", "&account_search=FixtureAdmin"))["items"]!.AsArray());
        Assert.Empty((await Read(1, "UTC", "&account_search=missing"))["items"]!.AsArray());
        Assert.Single((await Read(1, "UTC", "&account_search=1199"))["items"]!.AsArray());
        Assert.Null(Assert.Single((await Read(1, "UTC", identity: false))["items"]!.AsArray())!["subject_entity_id"]);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, "rollback.sql"), null, ct);
        Assert.Single((await Read(1, "Asia/Krasnoyarsk"))["items"]!.AsArray());
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await Execute("""
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,object_type,operation,outcome,projection_version)
            select lpad(n::text,64,'0'),1,@agent,@source,case when n=215 then 'other' else @scope end,stamp,
                case when n=214 then 'S-1-5-21-100000001-200000002-300000003-1200' else @sid end,
                path,'file','read','success',1
            from generate_series(3,215) n cross join samples where record=55807379;
            analyze sli_plugin_file_audit.actions;
            """);
        await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await using var batch = new NpgsqlCommand("""
            select public.file_outside_hours720(@roots::jsonb,@start,@end,null,true,null,null,'{}',200)
            """, app);
        batch.Parameters.AddWithValue("roots", "[" + sample.ToJsonString() + "]");
        batch.Parameters.AddWithValue("start", end.AddDays(-1));
        batch.Parameters.AddWithValue("end", end);
        var first = JsonNode.Parse((string)(await batch.ExecuteScalarAsync(ct))!)!;
        Assert.True(first["has_more"]!.GetValue<bool>());
        Assert.Equal(200, first["items"]!.AsArray().Count);
        Assert.Equal(first["items"]![199]!["id"]!.ToString(), first["after"]!["id"]!.ToString());
        Assert.Equal("15".PadLeft(64,'0'), first["after"]!["id"]!.ToString());
        var expected = Enumerable.Range(2,212).Reverse().Select(n => n.ToString().PadLeft(64,'0')).ToArray();
        var ids = new List<string>();
        string cursor = "";
        do
        {
            var data = await Read(1, "Asia/Krasnoyarsk", "&limit=100" + cursor);
            Assert.Equal(ids.Count == 0 ? "212" : "211", data["filtered_count"]!.ToString());
            ids.AddRange(data["items"]!.AsArray().Select(row => row!["id"]!.ToString()));
            Assert.True(ids.Count <= expected.Length);
            if (cursor == "") await Execute("delete from sli_plugin_file_audit.actions where action_id=lpad('114',64,'0')");
            if (data["next_cursor"] is not { } next) break;
            cursor = "&cursor=" + Uri.EscapeDataString(next.ToString());
        } while (true);
        Assert.Equal(expected, ids);
        await Execute("""
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,object_type,operation,outcome,projection_version)
            select lpad(n::text,64,'0'),1,@agent,@source,@scope,stamp-interval '1 hour',@sid,
                path,'file','read','success',1
            from generate_series(216,5000) n cross join samples where record=55807379;
            analyze sli_plugin_file_audit.actions;
            """);
        await CheckPlans(owner, sample, end, ct);
        await Execute("""
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,object_type,operation,outcome,projection_version)
            select repeat('a',64),1,@agent,@source,@scope,stamp,@sid,path||'.moved','file','rename','success',1
            from samples where record=55807379;
            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select repeat('a',64),'event_cold_facts:'||record,id,'handle_context' from samples where record=55807379;
            """);
        const string oldPath = @"C:\Files\Обмен\Проба\doc001.docx";
        var renamed = Assert.Single((await Read(1, "UTC", "&operation=rename&path=" + Uri.EscapeDataString(oldPath)))["items"]!.AsArray())!;
        Assert.Equal(oldPath, renamed["old_path"]!.ToString());
        Assert.Equal("event_cold_facts:55807379", Assert.Single(renamed["evidence"]!.AsArray())!["reference"]!.ToString());
    }

    private static async Task CheckPlans(NpgsqlConnection owner, JsonObject sample, DateTime end, CancellationToken ct)
    {
        // EXPLAIN of the definer call itself would only show a Result node.
        await using var body = new NpgsqlCommand("""
            select prosrc from pg_proc where pronamespace='public'::regnamespace and proname='file_outside_hours720'
            """, owner);
        var source = (string)(await body.ExecuteScalarAsync(ct))!;
        var query = source[source.IndexOf("with roots", StringComparison.Ordinal)..source.IndexOf(" into result", StringComparison.Ordinal)];
        query = System.Text.RegularExpressions.Regex.Replace(query, @"\bp_[a-z_]+\b", "@$0");
        foreach (bool later in new[] { false, true })
        {
            await using var plan = new NpgsqlCommand("explain (analyze, buffers, format json) " + query, owner);
            plan.Parameters.AddWithValue("p_roots", NpgsqlTypes.NpgsqlDbType.Jsonb, "[" + sample.ToJsonString() + "]");
            plan.Parameters.AddWithValue("p_start", end.AddDays(-1));
            plan.Parameters.AddWithValue("p_end", end);
            plan.Parameters.AddWithValue("p_limit", 200);
            plan.Parameters.AddWithValue("p_nested", true);
            foreach (string name in new[] { "p_path", "p_operation", "p_employee" })
                plan.Parameters.AddWithValue(name, "");
            var after = new JsonObject();
            if (later)
            {
                after["at"] = "2026-12-23T08:14:46.574249+07:00";
                after["id"] = "15".PadLeft(64,'0');
            }
            plan.Parameters.AddWithValue("p_after", NpgsqlTypes.NpgsqlDbType.Jsonb, after.ToJsonString());
            var result = JsonNode.Parse((string)(await plan.ExecuteScalarAsync(ct))!)![0]!;
            static IEnumerable<JsonNode> Nodes(JsonNode node)
            {
                yield return node;
                if (node["Plans"] is JsonArray children)
                    foreach (var child in children.SelectMany(child => Nodes(child!))) yield return child;
            }
            var root = result["Plan"]!;
            var scan = Assert.Single(Nodes(root), node => node["Relation Name"]?.ToString() == "actions");
            TestContext.Current.TestOutputHelper!.WriteLine($"Later={later} {scan["Node Type"]} rows={scan["Actual Rows"]} hits={root["Shared Hit Blocks"]} ms={result["Execution Time"]}");
            Assert.InRange(scan["Actual Rows"]!.GetValue<double>(), 1, 201);
            Assert.Contains("action_id", scan["Index Cond"]?.ToString() ?? "");
        }
    }
    [Fact]
    public async Task Failures_and_cancellation_do_not_become_empty_results()
    {
        const string key = "file-audit.out-of-hours";
        var ct = TestContext.Current.CancellationToken;
        var db = new FileAuditReportTests.Database { OutsideHours = true, Failure = new NpgsqlException("synthetic failure") };
        var reader = new FileAuditReportReader(db);
        var facts = FileAuditReportTests.Facts("out-of-hours");
        await using var host = await ReportFixture.Start(facts,
            new ReportDefinitionRegistry().Get(key), nativeReader: reader);
        async Task Check()
        {
            int calls = db.OutsideHoursCalls;
            using var response = await host.Client.GetAsync("/api/v2/reports/" + key + "/data", ct);
            var body = await ReportFixture.Body(response);
            Assert.Equal(calls + 1, db.OutsideHoursCalls);
            Assert.Equal("error", body["state"]!.ToString());
            Assert.Equal("source_unreadable", body["coverage"]!["reason"]!.ToString());
        }
        await Check();
        db.Failure = null;
        db.Page = new JsonObject { ["items"] = new JsonArray(), ["service_filter_version"] = 99 };
        await Check();
        db.Failure = new OperationCanceledException(ct);
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var context = new ReportQueryContext(new ReportDefinitionRegistry().Get(key)!, access, new("session",1,"viewer"),
            new JsonObject { ["period"] = new JsonObject
                { ["from_utc"] = "2026-12-22T02:00:00Z", ["to_utc"] = "2026-12-23T02:00:00Z" } },
            new(null,100,"UTC",null,"desc",null), ReportScope.All, null, "view", _ => false, []);
        var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.QueryAsync(context, ct));
        Assert.Same(db.Failure, cancelled);
        Assert.Equal(3, db.OutsideHoursCalls);
    }
}
