using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Infrastructure;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class FileServersReportPostgresTests
{
    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    [Fact]
    public async Task File_server_tabs_read_scoped_buffers_and_share_the_observation_count()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 506);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var to = DateTimeOffset.Parse(sample["to_utc"]!.ToString(), CultureInfo.InvariantCulture).UtcDateTime;
        var from = to.AddDays(-30);
        long domain = sample["domain_id"]!.GetValue<long>();
        await using (var seed = new NpgsqlCommand("""
            select public.create_event_storage_partitions((@from-interval '1 day')::date,@to::date);
            insert into public.event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            select n+10000000,@from+(n-1)*interval '9.6 seconds',4688,@domain,@subject,'dc.example.test',
                '{"$origin":{"plugin_id":"sli.windows-eventlog"}}','{}',jsonb_build_object('NewProcessName','C:'||chr(92)||'example.exe')
            from generate_series(1,270000) n;
            create temporary table file_server_activity_fixture as
            select n,case when n<=550 then (n-1)/110+1 end as burst,
                case when n<=550 then @to-((n-1)/110+1)*interval '12 hours'+((n-1)%110)*interval '1 second'
                    else @from+n*interval '16 minutes' end as stamp,
                case when n<=550 then 'write' when n<=650 then 'access_check' else 'read' end as operation,
                @path||chr(92)||'Budgets'||chr(92)||n||'.txt' as path,
                encode(sha256(convert_to('fixture-nested:'||n,'UTF8')),'hex') as action_id,
                encode(sha256(convert_to('fixture-evidence:'||n,'UTF8')),'hex') as evidence_key
            from generate_series(1,2662) n;
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            select action_id,1,@agent,@source,@scope,stamp,@subject,path,'Finance','file',operation,'success',1,'complete','fixture-logon',42
            from file_server_activity_fixture;
            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select evidence_key,@agent,@source,@scope,'Security','Microsoft-Windows-Security-Auditing',
                'fixture-generation',n,case when operation='access_check' then 5145 else 4663 end,
                0,stamp,2,'fixture:'||n,repeat('a',64),jsonb_build_object('path',path)
            from file_server_activity_fixture;
            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select action_id,'fixture:'||n,evidence_key,'primary' from file_server_activity_fixture;
            create temporary table file_server_mass_fixture as
            select burst,encode(sha256(convert_to('fixture-burst:'||burst,'UTF8')),'hex') as result_id,
                min(stamp) as first_seen,max(stamp) as last_seen
            from file_server_activity_fixture where burst is not null group by burst;
            insert into public.findings(fingerprint,rule_code,title,severity,confidence,status,first_seen_utc,last_seen_utc,
                actor,source,summary,why_it_matters,recommended_action,evidence_count,status_reason)
            select 'file-audit:'||result_id,'file-audit.mass-write','Mass write','medium',0.9,'new',
                first_seen::text,last_seen::text,@subject,@source,'Fixture burst','Fixture burst','Review paths',110,'fixture'
            from file_server_mass_fixture;
            insert into sli_plugin_file_audit.rule_results
                (result_id,finding_id,agent_id,source_instance_id,collection_scope_id,rule_code,rule_version,
                 conclusion_state,observed_at,result,result_sha256)
            select m.result_id,f.id,@agent,@source,@scope,'file-audit.mass-write',1,'observed',m.last_seen,
                jsonb_build_object('result_id',m.result_id,'agent_id',@agent::text,'source_instance_id',@source,
                    'collection_scope_id',@scope,'rule_code','file-audit.mass-write','subject_sid',@subject,
                    'observed_at',m.last_seen,'details',jsonb_build_object('window_start',m.first_seen,
                        'window_end',m.last_seen,'distinct_files',110,'threshold',100,'window_seconds',300)),repeat('a',64)
            from file_server_mass_fixture m join public.findings f on f.fingerprint='file-audit:'||m.result_id;
            insert into sli_plugin_file_audit.rule_actions(result_id,action_id)
            select m.result_id,a.action_id from file_server_mass_fixture m join file_server_activity_fixture a using(burst);
            analyze public.event_cold_facts;
            analyze sli_plugin_file_audit.actions;
            analyze sli_plugin_file_audit.observations;
            analyze sli_plugin_file_audit.action_evidence;
            analyze sli_plugin_file_audit.rule_results;
            analyze sli_plugin_file_audit.rule_actions;
            """, owner) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("from", from); seed.Parameters.AddWithValue("to", to);
            seed.Parameters.AddWithValue("domain", domain);
            seed.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            seed.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            seed.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            seed.Parameters.AddWithValue("path", FileServersReportFixture.RootPath);
            seed.Parameters.AddWithValue("subject", FileServersReportFixture.Subject);
            await seed.ExecuteNonQueryAsync(ct);
        }
        string forward = MigrationDirectory.Read(507).Single(migration => migration.Version == 507).Path;
        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        string firstPages = MigrationDirectory.Read(508).Single(migration => migration.Version == 508).Path;
        await fixture.Pg.ApplyFileAsync(firstPages, null, ct);
        var roots = new JsonArray(new JsonObject
        {
            ["agent_id"] = sample["agent_id"]!.DeepClone(), ["source_instance_id"] = sample["source_instance_id"]!.DeepClone(),
            ["collection_scope_id"] = sample["collection_scope_id"]!.DeepClone(), ["path"] = sample["path"]!.DeepClone(),
            ["source_kind"] = "server", ["share_name"] = "Finance"
        });
        await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
        async Task<double> ReadBlocks(string sql, string tab, int limit, string options)
        {
            await using var explain = new NpgsqlCommand("explain (analyze,buffers,format json) " + sql, app);
            foreach (var value in new (NpgsqlDbType Type, object Value)[]
            {
                (NpgsqlDbType.Jsonb, roots.ToJsonString()), (NpgsqlDbType.Text, tab), (NpgsqlDbType.TimestampTz, from),
                (NpgsqlDbType.TimestampTz, to), (NpgsqlDbType.Text, DBNull.Value), (NpgsqlDbType.Boolean, true),
                (NpgsqlDbType.Text, DBNull.Value), (NpgsqlDbType.Text, DBNull.Value), (NpgsqlDbType.Jsonb, options), (NpgsqlDbType.Integer, limit)
            }) explain.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = value.Type, Value = value.Value });
            var plan = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!["Plan"]!;
            double read = new[] { "Shared Hit Blocks", "Shared Read Blocks", "Temp Read Blocks", "Temp Written Blocks" }
                .Sum(key => plan[key]?.GetValue<double>() ?? 0);
            Console.WriteLine($"File-server plan {tab} ({options}): {read} blocks");
            void CheckEventScan(JsonNode node)
            {
                if (node["Relation Name"]?.GetValue<string>().StartsWith("event_cold_facts", StringComparison.Ordinal) == true)
                {
                    double rows = (node["Actual Rows"]?.GetValue<double>() ?? 0) + (node["Rows Removed by Filter"]?.GetValue<double>() ?? 0);
                    double loops = node["Actual Loops"]?.GetValue<double>() ?? 1;
                    Assert.True(rows * loops <= 20, $"{tab} examined {rows * loops} rows in one event partition: {node}");
                }
                if (node["Plans"] is JsonArray children) foreach (var child in children) CheckEventScan(child!);
            }
            CheckEventScan(plan);
            return read;
        }

        var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture)));
        var requests = new List<(string Tab, double Milliseconds)>();
        async Task<JsonObject> Read(string tab, string extra = "", Guid? snapshot = null, DateTime? since = null)
        {
            string key = "file-audit." + tab;
            await using var host = await ReportFixture.Start(FileAuditReportTests.Facts(tab),
                new ReportDefinitionRegistry().Get(key), nativeReader: reader);
            long started = Stopwatch.GetTimestamp();
            string endpoint = snapshot is null ? "data" : $"rows/{snapshot:D}/detail";
            using var response = await host.Client.GetAsync($"/api/v2/reports/{key}/{endpoint}?source_kind=server&period=custom"
                + $"&from={Uri.EscapeDataString((since ?? from).ToString("O"))}&to={Uri.EscapeDataString(to.ToString("O"))}"
                + $"&share={Uri.EscapeDataString(sample["share_key"]!.ToString())}{extra}", ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var result = await ReportFixture.Body(response);
            var elapsed = Stopwatch.GetElapsedTime(started);
            Console.WriteLine($"File-server request {tab} ({endpoint}): {elapsed.TotalMilliseconds:F0} ms");
            requests.Add((tab, elapsed.TotalMilliseconds));
            Assert.NotEqual("error", result["state"]?.ToString());
            return result;
        }
        var overview = Assert.Single((await Read("overview"))["items"]!.AsArray())!;
        var actions = await Read("actions", "&include_nested=true");
        var resource = await Read("actions", "&include_nested=true&path=" + Uri.EscapeDataString(FileServersReportFixture.RootPath));
        Assert.Equal(2669, overview["action_observations"]!.GetValue<int>());
        Assert.Equal(2669, actions["coverage"]!["action_observation_count"]!.GetValue<int>());
        Assert.Equal(2669, resource["coverage"]!["action_observation_count"]!.GetValue<int>());
        Assert.Equal(2118, actions["filtered_count"]!.GetValue<int>());
        Assert.Contains(actions["items"]!.AsArray(), row => row?["record_unit"]?.ToString() == "file_burst");
        Assert.Equal(actions["items"]!.ToJsonString(), resource["items"]!.ToJsonString());
        var lastDay = Assert.Single((await Read("overview", since: to.AddDays(-1)))["items"]!.AsArray())!;
        Assert.Equal(280, lastDay["action_observations"]!.GetValue<int>());
        Assert.Equal(110, lastDay["top_fact"]!["paths"]!.GetValue<int>());
        Assert.Equal("medium", lastDay["top_fact"]!["severity"]!.GetValue<string>());
        Assert.Equal(FileServersReportFixture.Current.ToString("D"), lastDay["snapshot_id"]!.GetValue<string>());
        var checks = await Read("actions", "&operation=access_check&limit=50");
        Assert.Equal(100, checks["filtered_count"]!.GetValue<int>());
        var remaining = await Read("actions", "&operation=access_check&limit=50&cursor=" + Uri.EscapeDataString(checks["next_cursor"]!.ToString()));
        Assert.Equal(50, remaining["items"]!.AsArray().Count);
        Assert.False(remaining["has_more"]!.GetValue<bool>());
        Assert.Equal(100, checks["items"]!.AsArray().Concat(remaining["items"]!.AsArray()).Select(row => row!["id"]!.ToString()).Distinct().Count());
        var mass = (await Read("mass-operations"))["items"]!.AsArray();
        Assert.Equal(5, mass.Count);
        Assert.All(mass, row => Assert.Equal(110, row!["burst"]!["files"]!.AsArray().Count));
        foreach (string tab in new[] { "permission-changes", "access-denials", "out-of-hours", "permissions", "audit-state" })
            await Read(tab);
        var detail = await Read("permissions", $"&compare_snapshot_id={FileServersReportFixture.Before:D}", FileServersReportFixture.Current);
        Assert.Equal("available", detail["detail"]?["comparison"]?["state"]?.ToString());
        const string checksAndTotals = """{"checks_and_totals":true}""";
        var actionBlocks = await ReadBlocks(FileAuditReportReader.FileActionGroupsSql, "actions", 50, """{"burst_partition":"regular"}""");
        var checkBlocks = await ReadBlocks(FileAuditReportReader.ActionSeriesSql, "actions", 50, checksAndTotals);
        var candidateBlocks = await ReadBlocks(FileAuditReportReader.LegacyActionGroupsSql, "actions", 4096,
            """{"internal_batch":true,"burst_partition":"candidates"}""");
        var massBlocks = await ReadBlocks(FileAuditReportReader.ScopedMassRowsSql, "mass-operations", 1, "{}");
        var overviewBlocks = await ReadBlocks(FileAuditReportReader.PermissionOverviewSql, "overview", 50, "{}");
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(firstPages, ".rollback.sql"), null, ct);
        var oldCheckBlocks = await ReadBlocks(FileAuditReportReader.ActionSeriesSql, "actions", 50, checksAndTotals);
        var oldMassBlocks = await ReadBlocks(FileAuditReportReader.MassRowsSql, "mass-operations", 1, "{}");
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(forward, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(forward, null, ct);
        await fixture.Pg.ApplyFileAsync(firstPages, null, ct);
        Assert.InRange(actionBlocks, 0, 23_000);
        Assert.InRange(checkBlocks, 0, Math.Min(15_000, oldCheckBlocks * 0.85));
        Assert.InRange(candidateBlocks, 0, 8000);
        Assert.InRange(massBlocks, 0, Math.Min(8000, oldMassBlocks * 0.30));
        Assert.InRange(overviewBlocks, 0, 6000);
        Assert.All(requests, request => Assert.True(request.Milliseconds < 2000, $"{request.Tab} took {request.Milliseconds:F0} ms"));
    }

    [Fact]
    public async Task File_burst_folds_companion_operations_before_paging_search_and_export()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 467);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var first = DateTimeOffset.Parse(sample["first_seen_utc"]!.ToString(), System.Globalization.CultureInfo.InvariantCulture);
        await using (var insert = new NpgsqlCommand("""
            with burst as (
                select n,case when n<=110 then @root||chr(92)||'file-'||n||'.txt' else @root end as path,
                    case when n<=110 then 'file' else 'directory' end as kind,
                    @at+case when n=221 then interval '1 minute' when n<=110 then ((n-1)*21/109)*interval '1 second' else interval '0' end as stamp,
                    case when n<=110 then 65538 else 2 end as mask
                from generate_series(1,221) n
                union all
                select 222,@root||chr(92)||'FILE-1.txt','file',@at+interval '10 seconds',2
                union all
                select 223,@root||chr(92)||'file-1.txt','file',@at+interval '1 second',2
            ), evidence as (
                insert into sli_plugin_file_audit.observations
                    (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                     event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
                select encode(sha256(convert_to('fixture-observation:'||n,'UTF8')),'hex'),@agent,@source,@scope,'Security','Microsoft-Windows-Security-Auditing',
                    'fixture-generation',n,case when n=223 then 5145 else 4663 end,0,stamp,2,'fixture:'||n,repeat('a',64),jsonb_build_object('path',path)
                from burst returning record_id,evidence_key,core_evidence_ref
            ), actions as (
                insert into sli_plugin_file_audit.actions
                    (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                     logon_id,path,share_name,object_type,access_mask,operation,outcome,server_process_id,projection_version,correlation_state)
                select encode(sha256(convert_to('fixture-action:'||operation||':'||b.n,'UTF8')),'hex'),1,@agent,@source,@scope,
                    stamp,@subject,'fixture-logon',path,'Finance',kind,mask,operation,'success',42,1,'complete'
                from burst b cross join lateral unnest(case when b.n<=110 then array['write','delete_right'] when b.n=223 then array['access_check'] else array['write'] end) operation
                returning action_id
            )
            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select a.action_id,e.core_evidence_ref,e.evidence_key,'primary'
            from evidence e join actions a on a.action_id in (
                encode(sha256(convert_to('fixture-action:write:'||e.record_id,'UTF8')),'hex'),
                encode(sha256(convert_to('fixture-action:delete_right:'||e.record_id,'UTF8')),'hex'),
                encode(sha256(convert_to('fixture-action:access_check:'||e.record_id,'UTF8')),'hex'))
            """, owner))
        {
            insert.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            insert.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            insert.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            insert.Parameters.AddWithValue("root", FileServersReportFixture.RootPath);
            insert.Parameters.AddWithValue("subject", FileServersReportFixture.Subject);
            insert.Parameters.AddWithValue("at", first.UtcDateTime);
            await insert.ExecuteNonQueryAsync(ct);
        }
        var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture)));
        const string key = "file-audit.actions";
        await using var host = await ReportFixture.Start(FileAuditReportTests.Facts("actions"),
            new ReportDefinitionRegistry().Get(key), nativeReader: reader);
        string filter = $"source_kind=server&period=custom&from={Uri.EscapeDataString(sample["from_utc"]!.ToString())}"
            + $"&to={Uri.EscapeDataString(sample["to_utc"]!.ToString())}";
        async Task<JsonObject> Read(string args, bool grouped = false)
        {
            using var response = await host.Client.GetAsync("/api/v2/reports/" + key + "/data?" + filter + (grouped ? "" : "&record_unit=normalized_action") + args, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await ReportFixture.Body(response);
        }

        var page = await Read("&limit=50");
        var all = new JsonArray();
        do
        {
            Assert.Equal(111, page["filtered_count"]!.GetValue<int>());
            foreach (var row in page["items"]!.AsArray()) all.Add(row!.DeepClone());
            if (page["next_cursor"] is not { } cursor) break;
            page = await Read("&limit=50&cursor=" + Uri.EscapeDataString(cursor.ToString()));
        } while (true);
        Assert.Equal(111, all.Select(row => row!["id"]!.ToString()).Distinct().Count());
        Assert.All(all, row => Assert.Equal("write", row!["operation"]!.ToString()));
        Assert.All(all, row => Assert.Equal(4663, row!["event_code"]!.GetValue<int>()));
        var standalone = Assert.Single(all, row => row!["path"]!.ToString() == FileServersReportFixture.RootPath);
        Assert.Equal(1, standalone!["count"]!.GetValue<int>());
        var repeated = Assert.Single(all, row => row!["path"]!.ToString().EndsWith(@"\file-1.txt", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, repeated!["count"]!.GetValue<int>());
        Assert.Equal(first, DateTimeOffset.Parse(repeated["first_seen_utc"]!.ToString(), System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(first.AddSeconds(10), DateTimeOffset.Parse(repeated["last_seen_utc"]!.ToString(), System.Globalization.CultureInfo.InvariantCulture));
        var exact = await Read("&path_search=" + Uri.EscapeDataString(FileServersReportFixture.RootPath) + "&include_nested=false");
        Assert.Equal(1, exact["filtered_count"]!.GetValue<int>());
        using var csv = await host.Client.GetAsync("/api/v2/reports/" + key + "/export.csv?" + filter + "&record_unit=normalized_action", ct);
        Assert.Equal(HttpStatusCode.OK, csv.StatusCode);
        Assert.Equal("111", csv.Headers.GetValues("X-Sli-Export-Rows").Single());

        var packet = Guid.NewGuid();
        await using (var seed = new NpgsqlCommand("""
            insert into public.sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
            values(@agent,'sli.file-audit',1,@packet,repeat('b',64),
                jsonb_build_object('agent_id',@agent::text,'source_instance_id',@source,'sequence',1,
                    'generation','fixture-generation','continuity_state','not_proven'),'{"status":"committed"}');
            insert into public.sli_agent_packet_inbox(packet_id,envelope,packet,event_rows)
            select packet_id,envelope,'{}','[]' from public.sli_agent_receipts where packet_id=@packet;

            insert into sli_plugin_file_audit.access_snapshots(snapshot_id,agent_id,source_instance_id,collection_scope_id,
                observed_at,contract_version,completeness,snapshot_sha256,snapshot,unread_objects)
            select md5('fixture-inventory:'||n)::uuid,s.agent_id,s.source_instance_id,s.collection_scope_id,
                @at-n*interval '1 second',s.contract_version,'partial',
                encode(sha256(convert_to('fixture-inventory:'||n,'UTF8')),'hex'),
                s.snapshot||jsonb_build_object('scan_id',md5('fixture-inventory:'||n)::uuid,'objects','[]'::jsonb),0
            from sli_plugin_file_audit.access_snapshots s cross join generate_series(1,101) n
            where s.snapshot_id=@snapshot
            """, owner))
        {
            seed.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            seed.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            seed.Parameters.AddWithValue("packet", packet);
            seed.Parameters.AddWithValue("snapshot", FileServersReportFixture.Current);
            seed.Parameters.AddWithValue("at", first.UtcDateTime);
            await seed.ExecuteNonQueryAsync(ct);
        }
        async Task<JsonObject> RuleContext()
        {
            await using var query = new NpgsqlCommand(
                "select sli_plugin_file_audit.rule_context(@agent,@packet,@start,@finish)::text", owner);
            query.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            query.Parameters.AddWithValue("packet", packet);
            query.Parameters.AddWithValue("start", first.AddMinutes(-5).UtcDateTime);
            query.Parameters.AddWithValue("finish", first.AddSeconds(21).UtcDateTime);
            return JsonNode.Parse((string)(await query.ExecuteScalarAsync(ct))!)!.AsObject();
        }
        Assert.False((await RuleContext())["complete"]!.GetValue<bool>());

        var upgrade = MigrationDirectory.Read(488).Single(item => item.Version == 488);
        await fixture.Pg.ApplyFileAsync(upgrade.Path, null, ct);
        var context = await RuleContext();
        Assert.True(context["complete"]!.GetValue<bool>());
        Assert.Empty(context["snapshots"]!.AsArray());
        var policy = new JsonObject
        {
            ["roots"] = new JsonArray(new JsonObject
            {
                ["collection_scope_id"] = FileServersReportFixture.Scope,
                ["path"] = FileServersReportFixture.RootPath,
                ["important"] = false
            }),
            ["service_account_exclusions"] = new JsonArray(),
            ["mass_operation_files"] = 100,
            ["mass_operation_seconds"] = 300
        };
        var actions = context["actions"]!.AsArray();
        var result = Assert.Single(FileAuditActivityRules.Evaluate(actions, policy, FileServersReportFixture.Agent.ToString("D"),
            FileServersReportFixture.Source.ToString("D"), context["snapshots"]!.AsArray(), null).Results)!;
        Assert.Equal(110, result["details"]!["distinct_files"]!.GetValue<int>());
        var repeats = new JsonArray(Enumerable.Range(0, 120).Select(index =>
        {
            var action = actions.OfType<JsonObject>().First(item => item["object_type"]!.ToString() == "file"
                && item["operation"]!.ToString() == "write").DeepClone().AsObject();
            action["action_id"] = "repeat-" + index;
            action["path"] = FileServersReportFixture.RootPath + @"\repeat-" + (index % 12);
            return (JsonNode)action;
        }).ToArray());
        var repeatedPaths = FileAuditActivityRules.Evaluate(repeats, policy, FileServersReportFixture.Agent.ToString("D"),
            FileServersReportFixture.Source.ToString("D"), [], null);
        Assert.Equal(12, repeatedPaths.DistinctFiles);
        Assert.Empty(repeatedPaths.Results);

        var groupedPage = await Read("", grouped: true);
        var grouped = Assert.Single(groupedPage["items"]!.AsArray(), row => row?["record_unit"]?.ToString() == "file_burst")!;
        Assert.Equal(4, groupedPage["filtered_count"]!.GetValue<int>());
        Assert.Contains(groupedPage["items"]!.AsArray(), row => row?["record_unit"]?.ToString() == "saved_event_group");
        Assert.Equal(110, grouped["burst"]!["files"]!.AsArray().Count);
        Assert.Equal(110, grouped["burst"]!["operation_counts"]!["write"]!.GetValue<int>());

        const string massKey = "file-audit.mass-operations";
        await using var massHost = await ReportFixture.Start(FileAuditReportTests.Facts("mass-operations"),
            new ReportDefinitionRegistry().Get(massKey), nativeReader: reader);
        using var massResponse = await massHost.Client.GetAsync("/api/v2/reports/" + massKey + "/data?" + filter, ct);
        Assert.Equal(HttpStatusCode.OK, massResponse.StatusCode);
        var massPage = await ReportFixture.Body(massResponse);
        var massBurst = Assert.Single(massPage["items"]!.AsArray())!;
        Assert.Equal(grouped["id"]!.ToString(), massBurst["id"]!.ToString());
        Assert.Equal(110, massBurst["details"]!["distinct_files"]!.GetValue<int>());

        var checks = await Read("&operation=access_check", grouped: true);
        var accessCheck = Assert.Single(checks["items"]!.AsArray())!;
        Assert.Equal("access_check", accessCheck["operation"]!.ToString());
        Assert.Equal(5145, accessCheck["event_code"]!.GetValue<int>());
        var member = await Read("&operation=write&path_search=file-1.txt&include_nested=false", grouped: true);
        Assert.Equal(grouped["id"]!.ToString(), Assert.Single(member["items"]!.AsArray())!["id"]!.ToString());

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(upgrade.Path, ".rollback.sql"), null, ct);
        Assert.False((await RuleContext())["complete"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Retained_groups_acl_and_two_hundred_rows_share_scope_window_and_export_contract()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture)));
        string Filter(string? from = null, string? to = null) =>
            "source_kind=server&share=" + Uri.EscapeDataString(sample["share_key"]!.ToString())
            + "&period=custom&from=" + Uri.EscapeDataString(from ?? sample["from_utc"]!.ToString())
            + "&to=" + Uri.EscapeDataString(to ?? sample["to_utc"]!.ToString());
        async Task<JsonObject> Read(string tab, string query, string? scope = null, bool manageAudit = false)
        {
            var facts = FileAuditReportTests.Facts(tab, scope: scope ?? """{"kind":"all"}""");
            if (manageAudit)
                facts = facts with { Role = "admin", DirectCapabilities = [.. facts.DirectCapabilities,
                    ReportFixture.J("""{"capability_key":"access.manage","effect":"allow","scope_json":{"kind":"all"}}"""),
                    ReportFixture.J("""{"capability_key":"file-audit.audit.manage","effect":"allow","scope_json":{"kind":"all"}}""")] };
            await using var host = await ReportFixture.Start(facts,
                new ReportDefinitionRegistry().Get("file-audit." + tab), nativeReader: reader);
            using var response = await host.Client.GetAsync("/api/v2/reports/file-audit." + tab + "/data?" + query, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await ReportFixture.Body(response);
        }
        var overview = await Read("overview", Filter() + "&employee=" + FileServersReportFixture.Subject + "&operation=permissions");
        var summary = Assert.Single(overview["items"]!.AsArray())!;
        Assert.Equal(7, summary["permission_changes"]!.GetValue<int>());
        Assert.Equal(1, summary["permission_change_groups"]!.GetValue<int>());
        Assert.Equal("saved_4670_events", summary["permission_change_unit"]!.ToString());
        var receipt = Guid.NewGuid();
        await using (var check = new NpgsqlCommand("""
            insert into sli_plugin_file_audit.audit_commands
              (command_id,agent_id,source_instance_id,policy_revision,action,collection_scope_ids,requested_at,actor_kind,actor_id,command_sha256)
            values ('check-fixture',@agent,@source,2,'check',array[@scope],now()-interval '20 minutes','session',1,repeat('b',64));
            insert into sli_plugin_file_audit.audit_receipts
              (receipt_id,command_id,agent_id,source_instance_id,policy_revision,action,collection_scope_id,state,observed_at,reason_code)
            values (@receipt,'check-fixture',@agent,@source,2,'check',@scope,'failed',now()-interval '19 minutes','native_unavailable');
            update public.sli_agents
            set rights_probe='{"agent_version":"26.0.136"}',
                file_audit=jsonb_build_object('request','{"command":{"command_id":"check-fixture","action":"check"}}'::jsonb,
                    'scopes',jsonb_build_object(@scope,jsonb_build_object('receipt_id',@receipt::text)))
            where id=@agent
            """, owner))
        {
            check.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            check.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            check.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            check.Parameters.AddWithValue("receipt", receipt);
            await check.ExecuteNonQueryAsync(ct);
        }
        var resource = Assert.Single((await Read("overview", Filter()))["items"]!.AsArray())!;
        var requirement = resource["audit_receipt"]!["check_agent_requirement"]!;
        Assert.Equal("26.0.136", requirement["agent_version"]!.GetValue<string>());
        Assert.Equal("26.0.154", requirement["minimum_version"]!.GetValue<string>());
        Assert.Null(resource["check_revision"]);
        var newObservation = DateTimeOffset.Parse(sample["to_utc"]!.ToString(), CultureInfo.InvariantCulture).AddMinutes(1);
        await using (var check = new NpgsqlCommand("""
            update public.sli_agents a
            set rights_probe='{"agent_version":"26.0.227"}',
                file_audit=jsonb_build_object(
                    'request',jsonb_build_object('command',jsonb_build_object('command_id','check-fixture',
                        'action','check','collection_scope_ids',jsonb_build_array(@scope)), 'config',p.policy),
                    'state','partial','scopes',jsonb_build_object(@scope,jsonb_build_object(
                        'state','partial','reason_code','policy_missing','observed_at_utc',@observed)))
            from sli_plugin_file_audit.policy_revisions p
            where a.id=@agent and p.agent_id=a.id and p.revision=2
            """, owner))
        {
            check.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            check.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            check.Parameters.AddWithValue("observed", newObservation.ToString("O", CultureInfo.InvariantCulture));
            await check.ExecuteNonQueryAsync(ct);
        }
        var refreshed = Assert.Single((await Read("overview", Filter()))["items"]!.AsArray())!;
        Assert.Equal("failed", refreshed["audit_receipt"]!["state"]!.ToString());
        Assert.Equal("partial", refreshed["check_receipt"]!["state"]!.ToString());
        Assert.Equal(newObservation, DateTimeOffset.Parse(refreshed["check_receipt"]!["observed_at"]!.ToString(), CultureInfo.InvariantCulture));
        Assert.Null(refreshed["check_revision"]);
        var manageable = Assert.Single((await Read("overview", Filter(), manageAudit: true))["items"]!.AsArray())!;
        Assert.NotNull(manageable["check_revision"]);
        foreach (string tab in new[] { "permission-changes", "actions" })
        {
            var page = await Read(tab, Filter());
            var row = Assert.Single(page["items"]!.AsArray())!;
            Assert.Equal("saved_event_group", row["record_unit"]!.ToString());
            Assert.Equal(7, row["aggregate"]!["count"]!.GetValue<int>());
            Assert.Equal("inside", row["aggregate"]!["boundary"]!.ToString());
            Assert.Equal(1, page["filtered_count"]!.GetValue<int>());
        }

        Assert.Single((await Read("overview", Filter() + "&file_server_domain=" + sample["domain_id"]))["items"]!.AsArray());
        Assert.Empty((await Read("overview", Filter() + "&file_server_domain=99999999"))["items"]!.AsArray());

        var foundByPath = await Read("actions", Filter() + "&path_search=finance&account_search=1199");
        Assert.Single(foundByPath["items"]!.AsArray());
        Assert.Empty((await Read("actions", Filter() + "&path_search=missing-example"))["items"]!.AsArray());
        Assert.Empty((await Read("actions", Filter() + "&activity=changes"))["items"]!.AsArray());
        Assert.Empty((await Read("overview", Filter() + "&source_instance_id=another-source"))["items"]!.AsArray());

        var first = DateTimeOffset.Parse(sample["first_seen_utc"]!.ToString(), CultureInfo.InvariantCulture);
        var last = DateTimeOffset.Parse(sample["last_seen_utc"]!.ToString(), CultureInfo.InvariantCulture);
        string boundary = Filter(first.AddSeconds(5).ToString("O"), last.AddSeconds(5).ToString("O"));
        var boundaryOverview = Assert.Single((await Read("overview", boundary))["items"]!.AsArray())!;
        var boundaryGroup = Assert.Single((await Read("permission-changes", boundary + "&record_unit=saved_event_group"))["items"]!.AsArray())!;
        Assert.Null(boundaryOverview["permission_changes"]);
        Assert.Equal("overlap", boundaryGroup["aggregate"]!["boundary"]!.ToString());
        Assert.Equal(1, boundaryOverview["permission_change_count_min"]!.GetValue<int>());
        Assert.Equal(6, boundaryOverview["permission_change_count_max"]!.GetValue<int>());
        Assert.Equal(boundaryOverview["permission_change_count_min"]!.ToString(), boundaryGroup["aggregate"]!["count_min"]!.ToString());

        var objects = await Read("permissions", Filter() + "&view=objects&limit=200");
        Assert.Equal(2, objects["items"]!.AsArray().Count);
        Assert.All(objects["items"]!.AsArray(), row => Assert.Equal(sample["snapshot_id"]!.ToString(), row!["snapshot_id"]!.ToString()));
        await using (var host = await ReportFixture.Start(FileAuditReportTests.Facts("permissions"),
            new ReportDefinitionRegistry().Get("file-audit.permissions"), nativeReader: reader))
        {
            string detail = "/api/v2/reports/file-audit.permissions/rows/" + sample["snapshot_id"] + "/detail?"
                + Filter() + "&path=" + Uri.EscapeDataString(sample["path"]!.ToString());
            using var response = await host.Client.GetAsync(detail + "&compare_snapshot_id=" + sample["before_snapshot_id"], ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var body = await ReportFixture.Body(response);
            Assert.Equal(126, body["detail"]!["object"]!["dacl"]!["aces"]!.AsArray().Count);
            Assert.Equal("deny", body["detail"]!["object"]!["dacl"]!["aces"]![0]!["type"]!.ToString());
            Assert.True(body["detail"]!["object"]!["dacl"]!["aces"]![1]!["inherit_only"]!.GetValue<bool>());
            Assert.Equal("available", body["detail"]!["comparison"]!["state"]!.ToString());
            Assert.Equal("file_id", body["detail"]!["comparison"]!["identity_basis"]!.ToString());
            using var missing = await host.Client.GetAsync(detail + "&compare_snapshot_id=41600000-0000-4000-8000-999999999999", ct);
            Assert.Equal("snapshot_unavailable", (await ReportFixture.Body(missing))["detail"]!["comparison"]!["reason"]!.ToString());

            var continuation = Guid.NewGuid();
            await using (var copy = new NpgsqlCommand("""
                insert into sli_plugin_file_audit.access_snapshots(snapshot_id,agent_id,source_instance_id,collection_scope_id,
                    observed_at,contract_version,completeness,snapshot_sha256,snapshot,unread_objects)
                select @page,agent_id,source_instance_id,collection_scope_id,observed_at+interval '1 second',
                    contract_version,'partial',repeat('8',64),snapshot||jsonb_build_object(
                        'page_number',1,'objects',jsonb_build_array((snapshot->'objects'->1)
                            ||jsonb_build_object('path',snapshot#>>'{share,path}'||chr(92)||'Archive'))),0
                from sli_plugin_file_audit.access_snapshots where snapshot_id=@root
                """, owner))
            {
                copy.Parameters.AddWithValue("page", continuation);
                copy.Parameters.AddWithValue("root", FileServersReportFixture.Current);
                await copy.ExecuteNonQueryAsync(ct);
            }
            string pagedDetail = detail.Replace(FileServersReportFixture.Current.ToString("D"), continuation.ToString("D"), StringComparison.Ordinal);
            using var pagedRequest = await host.Client.GetAsync(pagedDetail + "&compare_snapshot_id=" + FileServersReportFixture.Before, ct);
            var paged = await ReportFixture.Body(pagedRequest);
            Assert.Equal("available", paged["detail"]!["comparison"]!["state"]!.ToString());
            Assert.Equal(126, paged["detail"]!["object"]!["dacl"]!["aces"]!.AsArray().Count);
            Assert.Contains(paged["collections"]!["objects"]!.AsArray(),
                row => row?["path"]?.ToString().EndsWith(@"\Archive", StringComparison.Ordinal) == true);
            var allObjects = await Read("permissions", Filter() + "&view=objects&limit=200");
            Assert.Contains(allObjects["items"]!.AsArray(),
                row => row?["path"]?.ToString() == FileServersReportFixture.RootPath);
            Assert.Contains(allObjects["items"]!.AsArray(),
                row => row?["path"]?.ToString().EndsWith(@"\Archive", StringComparison.Ordinal) == true);
            using var escape = await host.Client.GetAsync(detail.Replace(Uri.EscapeDataString(sample["path"]!.ToString()), Uri.EscapeDataString(@"C:\Shares\FinanceOld")), ct);
            Assert.Equal(HttpStatusCode.NotFound, escape.StatusCode);
        }
        const string deniedScope = """{"mode":"restricted","clauses":[{"source_instance_ids":["not-this-source"]}]}""";
        var denied = await Read("permission-changes", Filter(), deniedScope);
        Assert.Empty(denied["items"]!.AsArray());
        Assert.DoesNotContain(FileServersReportFixture.Source.ToString("D"), denied.ToJsonString());

        // A second delivery of the same durable identity contributes no new group.
        await using (var replay = new NpgsqlCommand("""
            insert into public.event_cold_facts select * from public.event_cold_facts where event_id=@event
            on conflict do nothing;
            """, owner))
        {
            replay.Parameters.AddWithValue("event", FileServersReportFixture.EventId);
            await replay.ExecuteNonQueryAsync(ct);
        }
        Assert.Equal(1, (await Read("actions", Filter()))["filtered_count"]!.GetValue<int>());
        await using (var additional = new NpgsqlCommand("""
            insert into public.event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,source_sha256,event_record_id)
            select f.event_id+n,f.time_created_utc-n*interval '1 second',f.event_kind,f.domain_id,f.actor,f.computer,
                f.method,f.outcome,jsonb_set(f.fields,'{aggregate}',jsonb_build_object(
                    'count',1,'first_seen_utc',f.time_created_utc-n*interval '1 second','last_seen_utc',f.time_created_utc-n*interval '1 second')),
                f.source_sha256,f.event_record_id+n
            from public.event_cold_facts f cross join generate_series(1,204) n where f.event_id=@event;
            """, owner))
        {
            additional.Parameters.AddWithValue("event", FileServersReportFixture.EventId);
            await additional.ExecuteNonQueryAsync(ct);
        }
        var twoHundred = await Read("actions", Filter() + "&record_unit=saved_event_group&limit=200");
        Assert.Equal(200, twoHundred["items"]!.AsArray().Count);
        Assert.Equal(205, twoHundred["filtered_count"]!.GetValue<int>());
        Assert.True(twoHundred["has_more"]!.GetValue<bool>());
        var remainder = await Read("actions", Filter() + "&record_unit=saved_event_group&limit=200&cursor="
            + Uri.EscapeDataString(twoHundred["next_cursor"]!.ToString()));
        Assert.Equal(5, remainder["items"]!.AsArray().Count);
        Assert.False(remainder["has_more"]!.GetValue<bool>());
        await using (var host = await ReportFixture.Start(FileAuditReportTests.Facts("actions"),
            new ReportDefinitionRegistry().Get("file-audit.actions"), nativeReader: reader))
        {
            using var csv = await host.Client.GetAsync("/api/v2/reports/file-audit.actions/export.csv?" + Filter() + "&record_unit=saved_event_group", ct);
            Assert.Equal(HttpStatusCode.OK, csv.StatusCode);
            Assert.Equal("205", csv.Headers.GetValues("X-Sli-Export-Rows").Single());
            Assert.Equal("false", csv.Headers.GetValues("X-Sli-Export-Truncated").Single());
            Assert.Contains("Сохранённая группа", await csv.Content.ReadAsStringAsync(ct));
        }
        await using (var privileges = new NpgsqlCommand("""
            select has_table_privilege('adlog_user','sli_plugin_file_audit.access_snapshots','SELECT'),
                has_function_privilege('adlog_user','public.read_file_audit_snapshot416(jsonb,uuid,timestamptz,text)','EXECUTE')
            """, owner))
        await using (var row = await privileges.ExecuteReaderAsync(ct))
        {
            Assert.True(await row.ReadAsync(ct)); Assert.False(row.GetBoolean(0)); Assert.True(row.GetBoolean(1));
        }
        // The normal fixture executor applies rollback and reapply, then reads the ledger.
        var rolledBack = await fixture.RollbackAfterAsync(415, ct);
        foreach (var path in rolledBack.Reverse()) await fixture.Pg.ApplyFileAsync(path, null, ct);
        await using (var ledger = new NpgsqlCommand("select name from public.schema_migrations where version=416", owner))
            Assert.Equal("file_servers_report_projection", await ledger.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
