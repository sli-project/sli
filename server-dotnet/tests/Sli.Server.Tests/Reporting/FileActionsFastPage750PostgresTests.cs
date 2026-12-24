using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class FileActionsFastPage750PostgresTests(ITestOutputHelper output)
{
    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private static string MigrationPath(int version, bool rollback = false)
    {
        var path = MigrationDirectory.Read(version).Single(m => m.Version == version).Path;
        return rollback ? Path.ChangeExtension(path, ".rollback.sql") : path;
    }

    [Fact]
    public async Task Migration_750_applies_from_723_rolls_back_and_reapplies()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 723);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);
        await using (var check = new NpgsqlCommand("""
            select count(*) from pg_proc
            where proname in ('file_action_fast_page750', 'file_mass_candidates750')
              and pronamespace = 'public'::regnamespace
            """, owner))
            Assert.Equal(2L, await check.ExecuteScalarAsync(ct));

        await using (var idx = new NpgsqlCommand("""
            select count(*) from pg_indexes
            where schemaname = 'sli_plugin_file_audit'
              and indexname in (
                'file_audit_action_root_window750', 'file_audit_action_mut_root750',
                'file_audit_action_check_root750', 'file_audit_evidence_primary750',
                'file_audit_evidence_handle750')
            """, owner))
            Assert.Equal(5L, await idx.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(MigrationPath(750, rollback: true), null, ct);
        await using (var gone = new NpgsqlCommand("select to_regprocedure('public.file_action_fast_page750(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)') is null", owner))
            Assert.True((bool)(await gone.ExecuteScalarAsync(ct))!);

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);
        await using (var ver = new NpgsqlCommand("select max(version) from public.schema_migrations", owner))
            Assert.Equal(750, Convert.ToInt32(await ver.ExecuteScalarAsync(ct), CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task Fast_page_preserves_bursts_checks_pagination_and_root_denial()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 723);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var to = DateTimeOffset.Parse(sample["to_utc"]!.ToString(), CultureInfo.InvariantCulture).UtcDateTime;
        var from = to.AddDays(-30);
        await SeedRowsAsync(owner, sample, from, to, totalRows: 2662, ct);

        var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture)));
        async Task<JsonObject> Read(string tab, string extra = "")
        {
            string key = "file-audit." + tab;
            await using var host = await ReportFixture.Start(FileAuditReportTests.Facts(tab),
                new ReportDefinitionRegistry().Get(key), nativeReader: reader);
            using var response = await host.Client.GetAsync($"/api/v2/reports/{key}/data?source_kind=server&period=custom"
                + $"&from={Uri.EscapeDataString(from.ToString("O"))}&to={Uri.EscapeDataString(to.ToString("O"))}"
                + $"&share={Uri.EscapeDataString(sample["share_key"]!.ToString())}{extra}", ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await ReportFixture.Body(response);
        }

        var beforeActions = await Read("actions", "&include_nested=true&limit=50");
        var beforeMass = await Read("mass-operations", "&limit=50");
        var beforeChecks = await Read("actions", "&operation=access_check&limit=50");

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);

        var afterActions = await Read("actions", "&include_nested=true&limit=50");
        var afterMass = await Read("mass-operations", "&limit=50");
        var afterChecks = await Read("actions", "&operation=access_check&limit=50");
        var afterChecksPage2 = await Read("actions", "&operation=access_check&limit=50&cursor="
            + Uri.EscapeDataString(afterChecks["next_cursor"]!.ToString()));

        Assert.Equal(beforeMass["items"]!.AsArray().Count, afterMass["items"]!.AsArray().Count);
        Assert.True(afterMass["items"]!.AsArray().Count == 5,
            $"Expected 5 mass-ops; before={beforeMass.ToJsonString()}; after={afterMass.ToJsonString()}");
        Assert.Equal(
            beforeMass["items"]!.AsArray().Select(r => r!["id"]!.ToString()).Order(),
            afterMass["items"]!.AsArray().Select(r => r!["id"]!.ToString()).Order());

        Assert.Contains(afterActions["items"]!.AsArray(), row => row?["record_unit"]?.ToString() == "file_burst");
        Assert.Equal(beforeActions["items"]!.AsArray().Select(r => r!["id"]!.ToString()).Take(10),
            afterActions["items"]!.AsArray().Select(r => r!["id"]!.ToString()).Take(10));

        Assert.Equal(50, afterChecks["items"]!.AsArray().Count);
        Assert.Equal(50, afterChecksPage2["items"]!.AsArray().Count);
        Assert.Equal(100, afterChecks["items"]!.AsArray().Concat(afterChecksPage2["items"]!.AsArray())
            .Select(r => r!["id"]!.ToString()).Distinct().Count());
        Assert.Equal(beforeChecks["items"]!.AsArray().Select(r => r!["id"]!.ToString()).Take(10),
            afterChecks["items"]!.AsArray().Select(r => r!["id"]!.ToString()).Take(10));

        // Full-scan small window populates action_observation_count (required by menu-walk).
        await using (var fullHost = await ReportFixture.Start(FileAuditReportTests.Facts("actions"),
            new ReportDefinitionRegistry().Get("file-audit.actions"), nativeReader: reader))
        {
            using var r = await fullHost.Client.GetAsync("/api/v2/reports/file-audit.actions/data?source_kind=server&period=custom"
                + $"&from={Uri.EscapeDataString(to.AddMinutes(-5).ToString("O"))}&to={Uri.EscapeDataString(to.ToString("O"))}"
                + $"&share={Uri.EscapeDataString(sample["share_key"]!.ToString())}&limit=200", ct);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            var fullScanActions = await ReportFixture.Body(r);
            Assert.NotNull(fullScanActions["coverage"]?["action_observation_count"]);
        }

        // Unauthorized root still returns empty items (never leaks rows from other roots).
        var unauthKey = "[\"00000000-0000-0000-0000-000000000000\",\"other\",\"other\"]";
        await using (var unauthHost = await ReportFixture.Start(FileAuditReportTests.Facts("actions"),
            new ReportDefinitionRegistry().Get("file-audit.actions"), nativeReader: reader))
        {
            using var r = await unauthHost.Client.GetAsync("/api/v2/reports/file-audit.actions/data?source_kind=server&period=custom"
                + $"&from={Uri.EscapeDataString(from.ToString("O"))}&to={Uri.EscapeDataString(to.ToString("O"))}"
                + $"&share={Uri.EscapeDataString(unauthKey)}&limit=50", ct);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            var body = await ReportFixture.Body(r);
            Assert.Empty(body["items"]!.AsArray());
        }
    }

    [Fact(Explicit = true)]
    public async Task Benchmark_1m_actions_30d_before_and_after_750()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 723);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var to = DateTimeOffset.Parse(sample["to_utc"]!.ToString(), CultureInfo.InvariantCulture).UtcDateTime;
        var from = to.AddDays(-30);
        const int totalRows = 1_000_000;
        await SeedRowsAsync(owner, sample, from, to, totalRows, ct);

        var roots = new JsonArray(new JsonObject
        {
            ["agent_id"] = sample["agent_id"]!.DeepClone(),
            ["source_instance_id"] = sample["source_instance_id"]!.DeepClone(),
            ["collection_scope_id"] = sample["collection_scope_id"]!.DeepClone(),
            ["path"] = sample["path"]!.DeepClone(),
            ["source_kind"] = "server",
            ["share_name"] = "Finance"
        });
        await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
        async Task<(double Ms, double Blocks, string Plan)> Explain(string sql, string tab, int limit, string options)
        {
            await using var cmd = new NpgsqlCommand("explain (analyze, buffers, format json) " + sql, app) { CommandTimeout = 180 };
            foreach (var (type, value) in new (NpgsqlDbType, object)[]
            {
                (NpgsqlDbType.Jsonb, roots.ToJsonString()), (NpgsqlDbType.Text, tab), (NpgsqlDbType.TimestampTz, from),
                (NpgsqlDbType.TimestampTz, to), (NpgsqlDbType.Text, DBNull.Value), (NpgsqlDbType.Boolean, true),
                (NpgsqlDbType.Text, DBNull.Value), (NpgsqlDbType.Text, DBNull.Value), (NpgsqlDbType.Jsonb, options), (NpgsqlDbType.Integer, limit)
            }) cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = type, Value = value });
            string raw = (string)(await cmd.ExecuteScalarAsync(ct))!;
            var doc = JsonNode.Parse(raw)![0]!;
            double ms = doc["Execution Time"]!.GetValue<double>();
            var plan = doc["Plan"]!;
            double blocks = new[] { "Shared Hit Blocks", "Shared Read Blocks", "Temp Read Blocks", "Temp Written Blocks" }
                .Sum(k => plan[k]?.GetValue<double>() ?? 0);
            return (ms, blocks, raw);
        }

        var beforeReg = await Explain(FileAuditReportReader.LegacyActionGroupsSql, "actions", 50, """{"burst_partition":"regular"}""");
        var beforeCand = await Explain(FileAuditReportReader.LegacyActionGroupsSql, "actions", 4096, """{"internal_batch":true,"burst_partition":"candidates"}""");
        var report = new List<string>
        {
            $"BEFORE (v720, {totalRows} rows) regular: {beforeReg.Ms:F1} ms, {beforeReg.Blocks:F0} blocks",
            $"BEFORE (v720, {totalRows} rows) candidates: {beforeCand.Ms:F1} ms, {beforeCand.Blocks:F0} blocks"
        };
        output.WriteLine(report[^2]);
        output.WriteLine(report[^1]);

        async Task<double> Insert10kMs(string tag)
        {
            var swIns = Stopwatch.StartNew();
            await using var ins = new NpgsqlCommand("""
                insert into sli_plugin_file_audit.actions
                    (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                     path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
                select
                    lpad(to_hex(@base + n), 64, '0'), 1, @agent, @source, @scope,
                    @to - interval '20 days' + (n * interval '1 millisecond'),
                    @subject, @path || chr(92) || 'Bench' || chr(92) || n || '.txt',
                    'Finance', 'file', 'write', 'success', 1, 'complete', 'bench-logon', 555
                from generate_series(1, 10000) n
                """, owner) { CommandTimeout = 120 };
            ins.Parameters.AddWithValue("base", tag == "before" ? 9000000L : 9100000L);
            ins.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            ins.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            ins.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            ins.Parameters.AddWithValue("to", to);
            ins.Parameters.AddWithValue("subject", FileServersReportFixture.Subject);
            ins.Parameters.AddWithValue("path", FileServersReportFixture.RootPath);
            await ins.ExecuteNonQueryAsync(ct);
            swIns.Stop();
            await using var del = new NpgsqlCommand("delete from sli_plugin_file_audit.actions where logon_id = 'bench-logon'", owner) { CommandTimeout = 120 };
            await del.ExecuteNonQueryAsync(ct);
            return swIns.Elapsed.TotalMilliseconds;
        }
        double insertBeforeMs = await Insert10kMs("before");

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);
        await using (var v1 = new NpgsqlCommand("vacuum analyze sli_plugin_file_audit.actions", owner) { CommandTimeout = 120 })
            await v1.ExecuteNonQueryAsync(ct);
        await using (var v2 = new NpgsqlCommand("vacuum analyze sli_plugin_file_audit.action_evidence", owner) { CommandTimeout = 120 })
            await v2.ExecuteNonQueryAsync(ct);
        double insertAfterMs = await Insert10kMs("after");
        report.Add($"INSERT 10k rows: before={insertBeforeMs:F1} ms, after={insertAfterMs:F1} ms");

        async Task<string> ExplainText(string label, string sql)
        {
            await using var cmd = new NpgsqlCommand("explain (analyze, buffers, format text) " + sql, owner) { CommandTimeout = 120 };
            cmd.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            cmd.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            cmd.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            cmd.Parameters.AddWithValue("from", from);
            cmd.Parameters.AddWithValue("to", to);
            var lines = new List<string>();
            await using var rd = await cmd.ExecuteReaderAsync(ct);
            while (await rd.ReadAsync(ct)) lines.Add(rd.GetString(0));
            return $"INNER_EXPLAIN_{label}:\n" + string.Join("\n", lines);
        }
        report.Add(await ExplainText("ACTIONS_PROBE", """
            select a.observed_at from sli_plugin_file_audit.actions a
            where a.agent_id = @agent and a.source_instance_id = @source and a.collection_scope_id = @scope
              and a.observed_at >= @from and a.observed_at < @to and (a.operation <> 'access_check' or a.outcome = 'failure')
            order by a.observed_at desc, a.action_id desc limit 1
            """));
        report.Add(await ExplainText("CHECKS_PROBE", """
            select a.observed_at from sli_plugin_file_audit.actions a
            where a.agent_id = @agent and a.source_instance_id = @source and a.collection_scope_id = @scope
              and a.observed_at >= @from and a.observed_at < @to and a.operation = 'access_check' and a.outcome = 'success'
            order by a.observed_at desc, a.action_id desc limit 1
            """));
        report.Add(await ExplainText("MUT_KEYS_SCAN", """
            select a.subject_sid, a.logon_id, a.server_process_id, a.observed_at, a.action_id
            from sli_plugin_file_audit.actions a
            where a.agent_id = @agent and a.source_instance_id = @source and a.collection_scope_id = @scope
              and a.observed_at >= @to - interval '1 day' and a.observed_at < @to
              and a.outcome = 'success' and a.operation in ('write','rename','delete','delete_right')
              and a.object_type is distinct from 'directory' and a.subject_sid is not null
              and a.logon_id is not null and a.server_process_id is not null
            """));

        async Task<(double Ms, double Blocks, string Plan)> ExplainMassCandidates(int limit, string options)
        {
            await using var cmd = new NpgsqlCommand("explain (analyze, buffers, format json) " + FileAuditReportReader.MassCandidatesSql, app) { CommandTimeout = 180 };
            foreach (var (type, value) in new (NpgsqlDbType, object)[]
            {
                (NpgsqlDbType.Jsonb, roots.ToJsonString()), (NpgsqlDbType.TimestampTz, from),
                (NpgsqlDbType.TimestampTz, to), (NpgsqlDbType.Text, DBNull.Value),
                (NpgsqlDbType.Jsonb, options), (NpgsqlDbType.Integer, limit)
            }) cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = type, Value = value });
            string raw = (string)(await cmd.ExecuteScalarAsync(ct))!;
            var doc = JsonNode.Parse(raw)![0]!;
            double ms = doc["Execution Time"]!.GetValue<double>();
            var plan = doc["Plan"]!;
            double blocks = new[] { "Shared Hit Blocks", "Shared Read Blocks", "Temp Read Blocks", "Temp Written Blocks" }
                .Sum(k => plan[k]?.GetValue<double>() ?? 0);
            return (ms, blocks, raw);
        }

        var afterReg = await Explain(FileAuditReportReader.FastActionPageSql, "actions", 50, """{"mode":"regular","include_mutations":true}""");
        var afterChk = await Explain(FileAuditReportReader.FastActionPageSql, "actions", 50, """{"mode":"checks"}""");
        var afterMass = await ExplainMassCandidates(4096, "{}");
        report.Add($"AFTER (v750, {totalRows} rows) actions: {afterReg.Ms:F1} ms, {afterReg.Blocks:F0} blocks");
        report.Add($"AFTER (v750, {totalRows} rows) checks: {afterChk.Ms:F1} ms, {afterChk.Blocks:F0} blocks");
        report.Add($"AFTER (v750, {totalRows} rows) mass_candidates: {afterMass.Ms:F1} ms, {afterMass.Blocks:F0} blocks");
        await using (var sz = new NpgsqlCommand("""
            select indexrelid::regclass::text, pg_size_pretty(pg_relation_size(indexrelid)), pg_relation_size(indexrelid)
            from pg_index
            where indexrelid::regclass::text like '%750'
            order by 1
            """, owner))
        await using (var rd = await sz.ExecuteReaderAsync(ct))
            while (await rd.ReadAsync(ct))
                report.Add($"INDEX SIZE {rd.GetString(0)}: {rd.GetString(1)} ({rd.GetInt64(2)} bytes)");
        report.Add($"EXPLAIN_BEFORE_REGULAR={beforeReg.Plan}");
        report.Add($"EXPLAIN_AFTER_ACTIONS={afterReg.Plan}");
        report.Add($"EXPLAIN_AFTER_CHECKS={afterChk.Plan}");
        report.Add($"EXPLAIN_AFTER_MASS={afterMass.Plan}");
        foreach (var line in report.TakeLast(3)) output.WriteLine(line);

        var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture)));
        async Task<double> ReadMs(string tab)
        {
            string key = "file-audit." + tab;
            await using var host = await ReportFixture.Start(FileAuditReportTests.Facts(tab),
                new ReportDefinitionRegistry().Get(key), nativeReader: reader);
            var sw = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync($"/api/v2/reports/{key}/data?source_kind=server&period=custom"
                + $"&from={Uri.EscapeDataString(from.ToString("O"))}&to={Uri.EscapeDataString(to.ToString("O"))}"
                + $"&share={Uri.EscapeDataString(sample["share_key"]!.ToString())}&limit=50", ct);
            sw.Stop();
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var body = await ReportFixture.Body(response);
            Assert.True(body["state"]?.ToString() != "error",
                $"HTTP {tab} returned error: {body.ToJsonString()}");
            string msg = $"HTTP {tab} 30d (v750, {totalRows} rows): {sw.Elapsed.TotalMilliseconds:F0} ms, items={body["items"]!.AsArray().Count}";
            report.Add(msg);
            output.WriteLine(msg);
            return sw.Elapsed.TotalMilliseconds;
        }

        double actionsMs = await ReadMs("actions");
        double massMs = await ReadMs("mass-operations");
        Console.WriteLine(string.Join(Environment.NewLine, report));
        Assert.True(actionsMs <= 3000, $"actions 30d took {actionsMs:F0} ms (> 3000 ms)");
        Assert.True(massMs <= 3000, $"mass-operations 30d took {massMs:F0} ms (> 3000 ms)");
    }

    [Fact]
    public async Task Regression_burst_pagination_long_checks_changes_filter_and_forbidden_existing_root()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 723);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var to = DateTimeOffset.Parse(sample["to_utc"]!.ToString(), CultureInfo.InvariantCulture).UtcDateTime;
        var from = to.AddDays(-2);

        // Seed:
        // 1) 120-file write burst near `to - 5m` (same subject/logon/process) -> must collapse to 1 file_burst.
        // 2) 30 older regular reads behind the burst (`to - 25m .. to - 54m`) -> must ALL survive pagination & export.
        // 3) 15 access_check rows spaced 4 minutes apart (`to - 60m .. to - 4m`, 56 min span) -> must collapse into 1 series!
        // 4) A second EXISTING forbidden root with its own row -> must NEVER leak in items, keys, filtered_count, or cursor.
        const string forbiddenScope = "forbidden-scope-750";
        await using (var seed = new NpgsqlCommand("""
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            select
                lpad(to_hex(2000000 + n), 64, '0'), 1, @agent, @source, @scope,
                @to - interval '10 minutes' + (n * interval '1 second'),
                @subject, @path || chr(92) || 'Mass' || chr(92) || 'f' || n || '.txt',
                'Finance', 'file', 'write', 'success', 1, 'complete', 'burst-logon', 77
            from generate_series(1, 120) n;

            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select
                encode(sha256(convert_to('burst-ev:' || n, 'UTF8')), 'hex'),
                @agent, @source, @scope, 'Security', 'Microsoft-Windows-Security-Auditing',
                'burst-gen-1', 200000 + n, 4663, 0,
                @to - interval '10 minutes' + (n * interval '1 second'),
                2, 'burst-ref:' || n, repeat('c', 64),
                jsonb_build_object('path', @path || chr(92) || 'Mass' || chr(92) || 'f' || n || '.txt')
            from generate_series(1, 120) n;

            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select lpad(to_hex(2000000 + n), 64, '0'), 'burst-ref:' || n,
                encode(sha256(convert_to('burst-ev:' || n, 'UTF8')), 'hex'), 'primary'
            from generate_series(1, 120) n;

            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            select
                lpad(to_hex(3000000 + n), 64, '0'), 1, @agent, @source, @scope,
                @to - interval '25 minutes' - (n * interval '1 minute'),
                @subject, @path || chr(92) || 'Old' || chr(92) || 'old' || n || '.txt',
                'Finance', 'file', 'read', 'success', 1, 'complete', 'old-logon-' || n, 200 + n
            from generate_series(1, 30) n;

            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select
                encode(sha256(convert_to('old-ev:' || n, 'UTF8')), 'hex'),
                @agent, @source, @scope, 'Security', 'Microsoft-Windows-Security-Auditing',
                'old-gen-1', 300000 + n, 4663, 0,
                @to - interval '25 minutes' - (n * interval '1 minute'),
                2, 'old-ref:' || n, repeat('d', 64),
                jsonb_build_object('path', @path || chr(92) || 'Old' || chr(92) || 'old' || n || '.txt')
            from generate_series(1, 30) n;

            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select lpad(to_hex(3000000 + n), 64, '0'), 'old-ref:' || n,
                encode(sha256(convert_to('old-ev:' || n, 'UTF8')), 'hex'), 'primary'
            from generate_series(1, 30) n;

            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            select
                lpad(to_hex(4000000 + n), 64, '0'), 1, @agent, @source, @scope,
                @to - interval '60 minutes' + ((n - 1) * interval '4 minutes'),
                @subject, @path || chr(92) || 'Checks' || chr(92) || 'c' || n || '.txt',
                'Finance', 'file', 'access_check', 'success', 1, 'complete', 'chk-logon', 300
            from generate_series(1, 15) n;

            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select
                encode(sha256(convert_to('chk-ev:' || n, 'UTF8')), 'hex'),
                @agent, @source, @scope, 'Security', 'Microsoft-Windows-Security-Auditing',
                'chk-gen-1', 400000 + n, 5145, 0,
                @to - interval '60 minutes' + ((n - 1) * interval '4 minutes'),
                2, 'chk-ref:' || n, repeat('b', 64),
                jsonb_build_object('path', @path || chr(92) || 'Checks' || chr(92) || 'c' || n || '.txt')
            from generate_series(1, 15) n;

            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select lpad(to_hex(4000000 + n), 64, '0'), 'chk-ref:' || n,
                encode(sha256(convert_to('chk-ev:' || n, 'UTF8')), 'hex'), 'primary'
            from generate_series(1, 15) n;

            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            values (
                lpad(to_hex(9999999), 64, '0'), 1, @agent, @source, @forbidden,
                @to - interval '1 minute', 'S-1-5-21-999-999-999-999',
                '\\fs.example.test\Secret\hidden-file.txt', 'Secret', 'file', 'read', 'success', 1, 'complete', 'sec-logon', 999);
            """, owner))
        {
            seed.Parameters.AddWithValue("to", to);
            seed.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            seed.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            seed.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            seed.Parameters.AddWithValue("forbidden", forbiddenScope);
            seed.Parameters.AddWithValue("path", FileServersReportFixture.RootPath);
            seed.Parameters.AddWithValue("subject", FileServersReportFixture.Subject);
            await seed.ExecuteNonQueryAsync(ct);
        }

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);

        var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture)));
        async Task<JsonObject> Read(string extra = "")
        {
            await using var host = await ReportFixture.Start(FileAuditReportTests.Facts("actions"),
                new ReportDefinitionRegistry().Get("file-audit.actions"), nativeReader: reader);
            using var response = await host.Client.GetAsync($"/api/v2/reports/file-audit.actions/data?source_kind=server&period=custom"
                + $"&from={Uri.EscapeDataString(from.ToString("O"))}&to={Uri.EscapeDataString(to.ToString("O"))}"
                + $"&share={Uri.EscapeDataString(sample["share_key"]!.ToString())}{extra}", ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await ReportFixture.Body(response);
        }

        // P1: Walk ALL pages at limit=50 -> must NEVER return empty page with has_more=true & after=null,
        // and must include the 1 file_burst AND all 30 older regular actions.
        var allItems = new List<JsonObject>();
        string? cursor = null;
        for (int pageNo = 0; pageNo < 5; pageNo++)
        {
            var body = await Read("&limit=50" + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)));
            string raw = body.ToJsonString();
            Assert.DoesNotContain(forbiddenScope, raw);
            Assert.DoesNotContain("hidden-file.txt", raw);
            var items = body["items"]!.AsArray().OfType<JsonObject>().ToArray();
            allItems.AddRange(items);
            bool hasMore = body["has_more"]?.GetValue<bool>() == true;
            if (!hasMore) break;
            Assert.NotEmpty(items);
            cursor = body["next_cursor"]?.ToString();
            Assert.False(string.IsNullOrEmpty(cursor));
        }
        Assert.Contains(allItems, r => r["record_unit"]?.ToString() == "file_burst");
        int oldReadCount = allItems.Count(r => r["path"]?.ToString()?.Contains(@"\Old\old") == true);
        Assert.Equal(30, oldReadCount);

        // P1: Long 15-event access_check chain (4 min apart = 56 min span) stays ONE single series!
        var checksPage = await Read("&operation=access_check&limit=50");
        var checkSeries = Assert.Single(checksPage["items"]!.AsArray().OfType<JsonObject>());
        Assert.Equal(15L, checkSeries["count"]!.GetValue<long>());

        // P1: activity=changes still groups the 120-file write burst into 1 file_burst row (not 120 loose rows).
        var changesPage = await Read("&activity=changes&limit=50");
        var changeItems = changesPage["items"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Single(changeItems, r => r["record_unit"]?.ToString() == "file_burst");
        Assert.DoesNotContain(changeItems, r => r["path"]?.ToString()?.Contains(@"\Mass\f") == true && r["record_unit"]?.ToString() != "file_burst");
    }

    [Fact]
    public async Task Regression_actions_cursor_does_not_skip_regular_row_with_older_bursts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 723);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var to = DateTimeOffset.Parse(sample["to_utc"]!.ToString(), CultureInfo.InvariantCulture).UtcDateTime;
        var from = to.AddDays(-1);

        // 1 newest 100-file burst (to-1m .. to-1m-99s), 1 regular read (to-3m),
        // and 50 older 100-file bursts in distinct folders (to-4m .. to-8m, inside the 10-minute candidate window).
        await using (var seed = new NpgsqlCommand("""
            with burst_spec as (
                select 0 as idx, 'BurstTop' as folder, @to - interval '1 minute' - interval '99 seconds' as base_at
                union all
                select g, 'BurstOld' || lpad(g::text, 2, '0'), @to - interval '8 minutes' + ((g - 1) * interval '4 seconds')
                from generate_series(1, 50) g
            ),
            rows_to_insert as (
                select
                    lpad(to_hex(5000000 + b.idx * 100 + f), 64, '0') as action_id,
                    b.base_at + (f * interval '1 second') * (case when b.idx = 0 then 1 else 0.01 end) as at,
                    @path || chr(92) || b.folder || chr(92) || 'f' || f || '.txt' as full_path,
                    'b-logon-' || b.idx as logon_id,
                    5000 + b.idx as pid,
                    500000 + b.idx * 100 + f as rec_id
                from burst_spec b
                cross join generate_series(0, 99) f
            )
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            select action_id, 1, @agent, @source, @scope, at, @subject,
                full_path, 'Finance', 'file', 'write', 'success', 1, 'complete', logon_id, pid
            from rows_to_insert;

            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select
                encode(sha256(convert_to('mb-ev:' || a.action_id, 'UTF8')), 'hex'),
                a.agent_id, a.source_instance_id, a.collection_scope_id, 'Security', 'Microsoft-Windows-Security-Auditing',
                'mb-gen', row_number() over (order by a.action_id) + 500000, 4663, 0,
                a.observed_at, 2, 'mb-ref:' || a.action_id, repeat('e', 64),
                jsonb_build_object('path', a.path)
            from sli_plugin_file_audit.actions a
            where a.logon_id like 'b-logon-%';

            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select a.action_id, 'mb-ref:' || a.action_id,
                encode(sha256(convert_to('mb-ev:' || a.action_id, 'UTF8')), 'hex'), 'primary'
            from sli_plugin_file_audit.actions a
            where a.logon_id like 'b-logon-%';

            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            values (
                lpad(to_hex(5999999), 64, '0'), 1, @agent, @source, @scope,
                @to - interval '3 minutes', @subject,
                @path || chr(92) || 'Solo' || chr(92) || 'must-not-skip.txt',
                'Finance', 'file', 'read', 'success', 1, 'complete', 'solo-logon', 901);

            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            values (
                encode(sha256(convert_to('solo-ev:1', 'UTF8')), 'hex'),
                @agent, @source, @scope, 'Security', 'Microsoft-Windows-Security-Auditing',
                'mb-gen', 599999, 4663, 0, @to - interval '3 minutes', 2, 'solo-ref:1', repeat('f', 64),
                jsonb_build_object('path', @path || chr(92) || 'Solo' || chr(92) || 'must-not-skip.txt'));

            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            values (lpad(to_hex(5999999), 64, '0'), 'solo-ref:1',
                encode(sha256(convert_to('solo-ev:1', 'UTF8')), 'hex'), 'primary');
            """, owner) { CommandTimeout = 120 })
        {
            seed.Parameters.AddWithValue("to", to);
            seed.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            seed.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            seed.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            seed.Parameters.AddWithValue("path", FileServersReportFixture.RootPath);
            seed.Parameters.AddWithValue("subject", FileServersReportFixture.Subject);
            await seed.ExecuteNonQueryAsync(ct);
        }

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);

        var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture)));
        await using var host = await ReportFixture.Start(FileAuditReportTests.Facts("actions"),
            new ReportDefinitionRegistry().Get("file-audit.actions"), nativeReader: reader);

        var allItems = new List<JsonObject>();
        string? cursor = null;
        for (int pageNo = 0; pageNo < 10; pageNo++)
        {
            string url = "/api/v2/reports/file-audit.actions/data?source_kind=server&period=custom"
                + $"&from={Uri.EscapeDataString(from.ToString("O"))}&to={Uri.EscapeDataString(to.ToString("O"))}"
                + $"&share={Uri.EscapeDataString(sample["share_key"]!.ToString())}&limit=50"
                + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor));
            using var response = await host.Client.GetAsync(url, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var body = await ReportFixture.Body(response);
            var items = body["items"]!.AsArray().OfType<JsonObject>().ToArray();
            allItems.AddRange(items);
            if (body["has_more"]?.GetValue<bool>() != true) break;
            Assert.NotEmpty(items);
            cursor = body["next_cursor"]?.ToString();
            Assert.False(string.IsNullOrEmpty(cursor));
        }

        var ids = allItems.Select(r => r["id"]!.ToString()).ToList();
        Assert.Equal(ids.Distinct(StringComparer.Ordinal).Count(), ids.Count);
        Assert.Equal(51, allItems.Count(r => r["record_unit"]?.ToString() == "file_burst"));
        Assert.Contains(allItems, r => r["path"]?.ToString()?.EndsWith(@"Solo\must-not-skip.txt", StringComparison.OrdinalIgnoreCase) == true);
    }

    [Fact]
    public async Task Regression_mass_operations_filter_paginates_published_rows()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 723);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var to = DateTimeOffset.Parse(sample["to_utc"]!.ToString(), CultureInfo.InvariantCulture).UtcDateTime;
        var from = to.AddDays(-2);

        // 50 newer published mass-read rows + 1 older published mass-delete row.
        await using (var seed = new NpgsqlCommand("""
            with spec as (
                select n,
                    case when n <= 50 then 'file-audit.mass-read' else 'file-audit.mass-delete' end as rule_code,
                    @to - (n * interval '1 minute') as ts,
                    encode(sha256(convert_to('pub-mass:' || n, 'UTF8')), 'hex') as result_id
                from generate_series(1, 51) n
            )
            insert into public.findings(fingerprint,rule_code,title,severity,confidence,status,first_seen_utc,last_seen_utc,
                actor,source,summary,why_it_matters,recommended_action,evidence_count,status_reason)
            select 'file-audit:' || result_id, rule_code, 'Mass op ' || n, 'medium', 0.9, 'new',
                ts::text, ts::text, @subject, @source, 'Fixture', 'Fixture', 'Review', 100, 'fixture'
            from spec;

            with spec as (
                select n,
                    case when n <= 50 then 'file-audit.mass-read' else 'file-audit.mass-delete' end as rule_code,
                    @to - (n * interval '1 minute') as ts,
                    encode(sha256(convert_to('pub-mass:' || n, 'UTF8')), 'hex') as result_id
                from generate_series(1, 51) n
            )
            insert into sli_plugin_file_audit.rule_results
                (result_id,finding_id,agent_id,source_instance_id,collection_scope_id,rule_code,rule_version,
                 conclusion_state,observed_at,result,result_sha256)
            select s.result_id, f.id, @agent, @source, @scope, s.rule_code, 1, 'observed', s.ts,
                jsonb_build_object('result_id', s.result_id, 'agent_id', @agent::text, 'source_instance_id', @source,
                    'collection_scope_id', @scope, 'rule_code', s.rule_code, 'subject_sid', @subject,
                    'observed_at', s.ts, 'details', jsonb_build_object('window_start', s.ts - interval '30 seconds',
                        'window_end', s.ts, 'distinct_files', 100, 'threshold', 100, 'window_seconds', 300)),
                repeat('a', 64)
            from spec s join public.findings f on f.fingerprint = 'file-audit:' || s.result_id;
            """, owner) { CommandTimeout = 60 })
        {
            seed.Parameters.AddWithValue("to", to);
            seed.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            seed.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            seed.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            seed.Parameters.AddWithValue("subject", FileServersReportFixture.Subject);
            await seed.ExecuteNonQueryAsync(ct);
        }

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);

        var reader = new FileAuditReportReader(new SemanticDatabase(new Connections(fixture)));
        await using var host = await ReportFixture.Start(FileAuditReportTests.Facts("mass-operations"),
            new ReportDefinitionRegistry().Get("file-audit.mass-operations"), nativeReader: reader);

        using var response = await host.Client.GetAsync("/api/v2/reports/file-audit.mass-operations/data?source_kind=server&period=custom"
            + $"&from={Uri.EscapeDataString(from.ToString("O"))}&to={Uri.EscapeDataString(to.ToString("O"))}"
            + $"&share={Uri.EscapeDataString(sample["share_key"]!.ToString())}&operation=delete&limit=50", ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await ReportFixture.Body(response);
        var items = body["items"]!.AsArray().OfType<JsonObject>().ToArray();
        var item = Assert.Single(items);
        Assert.Equal("file-audit.mass-delete", item["rule_code"]?.ToString());
        Assert.False(body["has_more"]?.GetValue<bool>() == true);
    }

    [Fact]
    public async Task Regression_mass_candidates_equal_timestamp_exceeds_batch_limit()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 723);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sample = await FileServersReportFixture.SeedAsync(owner, ct);
        var to = DateTimeOffset.Parse(sample["to_utc"]!.ToString(), CultureInfo.InvariantCulture).UtcDateTime;
        var from = to.AddDays(-1);
        var sameAt = to.AddMinutes(-10);

        // 250 distinct files sharing the exact same timestamp T0 (exceeds p_limit=100 in direct SQL pagination)
        await using (var seed = new NpgsqlCommand("""
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            select
                lpad(to_hex(6000000 + n), 64, '0'), 1, @agent, @source, @scope,
                @sameAt, @subject,
                @path || chr(92) || 'SameTs' || chr(92) || 'f' || n || '.txt',
                'Finance', 'file', 'write', 'success', 1, 'complete', 'samets-logon', 777
            from generate_series(1, 250) n;

            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select
                encode(sha256(convert_to('st-ev:' || n, 'UTF8')), 'hex'),
                @agent, @source, @scope, 'Security', 'Microsoft-Windows-Security-Auditing',
                'st-gen', 600000 + n, 4663, 0, @sameAt, 2, 'st-ref:' || n, repeat('a', 64),
                jsonb_build_object('path', @path || chr(92) || 'SameTs' || chr(92) || 'f' || n || '.txt')
            from generate_series(1, 250) n;

            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select lpad(to_hex(6000000 + n), 64, '0'), 'st-ref:' || n,
                encode(sha256(convert_to('st-ev:' || n, 'UTF8')), 'hex'), 'primary'
            from generate_series(1, 250) n;
            """, owner) { CommandTimeout = 60 })
        {
            seed.Parameters.AddWithValue("sameAt", sameAt);
            seed.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
            seed.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
            seed.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
            seed.Parameters.AddWithValue("path", FileServersReportFixture.RootPath);
            seed.Parameters.AddWithValue("subject", FileServersReportFixture.Subject);
            await seed.ExecuteNonQueryAsync(ct);
        }

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);

        var roots = new JsonArray(new JsonObject
        {
            ["agent_id"] = sample["agent_id"]!.DeepClone(),
            ["source_instance_id"] = sample["source_instance_id"]!.DeepClone(),
            ["collection_scope_id"] = sample["collection_scope_id"]!.DeepClone(),
        }).ToJsonString();

        await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var cursor = new JsonObject();
        for (int iter = 0; iter < 10; iter++)
        {
            await using var cmd = new NpgsqlCommand(FileAuditReportReader.MassCandidatesSql, app);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Jsonb, Value = roots });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.TimestampTz, Value = from });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.TimestampTz, Value = to });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Jsonb, Value = cursor.ToJsonString() });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = 100 });
            var data = JsonNode.Parse((string)(await cmd.ExecuteScalarAsync(ct))!)!.AsObject();
            foreach (var item in data["items"]!.AsArray().OfType<JsonObject>())
                seenIds.Add(item["id"]!.ToString());
            if (data["has_more"]?.GetValue<bool>() != true) break;
            var after = data["after"]!.AsObject();
            cursor["at"] = after["at"]!.DeepClone();
            cursor["id"] = after["id"]!.DeepClone();
        }
        Assert.Equal(250, seenIds.Count);
    }

    private static async Task SeedRowsAsync(NpgsqlConnection owner, JsonObject sample, DateTime from, DateTime to, int totalRows, CancellationToken ct)
    {
        long domain = sample["domain_id"]!.GetValue<long>();
        await using var seed = new NpgsqlCommand($"""
            select public.create_event_storage_partitions((@from - interval '1 day')::date, @to::date);
            insert into sli_plugin_file_audit.actions
                (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,
                 path,share_name,object_type,operation,outcome,projection_version,correlation_state,logon_id,server_process_id)
            select
                lpad(to_hex(1000000 + n), 64, '0'),
                1, @agent, @source, @scope,
                case when n <= 550 then @to - ((n-1)/110+1)*interval '12 hours' + ((n-1)%110)*interval '1 second'
                     else @from + (n - 551)::double precision / greatest(1, {totalRows} - 550) * extract(epoch from (@to - @from)) * interval '1 second' end,
                @subject,
                @path || chr(92) || 'Budgets' || chr(92) || n || '.txt',
                'Finance', 'file',
                case when n <= 550 then 'write'
                     when n % 10 = 0 then 'access_check'
                     when n % 5 = 0 then 'write'
                     else 'read' end,
                'success', 1, 'complete', 'fixture-logon',
                case when n <= 550 then 42 else 1000 + (n % 500) end
            from generate_series(1, {totalRows}) n;

            insert into sli_plugin_file_audit.observations
                (evidence_key,agent_id,source_instance_id,collection_scope_id,channel,provider,generation,record_id,event_id,
                 event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select
                encode(sha256(convert_to('t48-evidence:' || n, 'UTF8')), 'hex'),
                @agent, @source, @scope, 'Security', 'Microsoft-Windows-Security-Auditing',
                't48-generation', 100000 + n, case when n > 550 and n % 10 = 0 then 5145 else 4663 end,
                0,
                case when n <= 550 then @to - ((n-1)/110+1)*interval '12 hours' + ((n-1)%110)*interval '1 second'
                     else @from + (n - 551)::double precision / greatest(1, {totalRows} - 550) * extract(epoch from (@to - @from)) * interval '1 second' end,
                2, 't48-fixture:' || n, repeat('a', 64),
                jsonb_build_object('path', @path || chr(92) || 'Budgets' || chr(92) || n || '.txt')
            from generate_series(1, {totalRows}) n
            where n <= 2662;

            insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
            select lpad(to_hex(1000000 + n), 64, '0'), 't48-fixture:' || n, encode(sha256(convert_to('t48-evidence:' || n, 'UTF8')), 'hex'), 'primary'
            from generate_series(1, {totalRows}) n
            where n <= 2662;

            create temporary table t48_mass_fixture as
            select (n-1)/110+1 as burst,
                encode(sha256(convert_to('t48-burst:' || ((n-1)/110+1), 'UTF8')), 'hex') as result_id,
                min(a.observed_at) as first_seen, max(a.observed_at) as last_seen
            from generate_series(1, 550) n
            join sli_plugin_file_audit.actions a on a.action_id = lpad(to_hex(1000000 + n), 64, '0')
            group by (n-1)/110+1;

            insert into public.findings(fingerprint,rule_code,title,severity,confidence,status,first_seen_utc,last_seen_utc,
                actor,source,summary,why_it_matters,recommended_action,evidence_count,status_reason)
            select 'file-audit:' || result_id, 'file-audit.mass-write', 'Mass write', 'medium', 0.9, 'new',
                first_seen::text, last_seen::text, @subject, @source, 'Fixture burst', 'Fixture burst', 'Review paths', 110, 'fixture'
            from t48_mass_fixture;

            insert into sli_plugin_file_audit.rule_results
                (result_id,finding_id,agent_id,source_instance_id,collection_scope_id,rule_code,rule_version,
                 conclusion_state,observed_at,result,result_sha256)
            select m.result_id, f.id, @agent, @source, @scope, 'file-audit.mass-write', 1, 'observed', m.last_seen,
                jsonb_build_object('result_id', m.result_id, 'agent_id', @agent::text, 'source_instance_id', @source,
                    'collection_scope_id', @scope, 'rule_code', 'file-audit.mass-write', 'subject_sid', @subject,
                    'observed_at', m.last_seen, 'details', jsonb_build_object('window_start', m.first_seen,
                        'window_end', m.last_seen, 'distinct_files', 110, 'threshold', 100, 'window_seconds', 300)),
                repeat('a', 64)
            from t48_mass_fixture m join public.findings f on f.fingerprint = 'file-audit:' || m.result_id;

            insert into sli_plugin_file_audit.rule_actions(result_id,action_id)
            select m.result_id, lpad(to_hex(1000000 + n), 64, '0')
            from generate_series(1, 550) n
            join t48_mass_fixture m on m.burst = (n-1)/110+1;

            analyze sli_plugin_file_audit.actions;
            analyze sli_plugin_file_audit.observations;
            analyze sli_plugin_file_audit.action_evidence;
            analyze sli_plugin_file_audit.rule_results;
            analyze sli_plugin_file_audit.rule_actions;
            """, owner) { CommandTimeout = 300 };
        seed.Parameters.AddWithValue("from", from);
        seed.Parameters.AddWithValue("to", to);
        seed.Parameters.AddWithValue("domain", domain);
        seed.Parameters.AddWithValue("agent", FileServersReportFixture.Agent);
        seed.Parameters.AddWithValue("source", FileServersReportFixture.Source.ToString("D"));
        seed.Parameters.AddWithValue("scope", FileServersReportFixture.Scope);
        seed.Parameters.AddWithValue("path", FileServersReportFixture.RootPath);
        seed.Parameters.AddWithValue("subject", FileServersReportFixture.Subject);
        await seed.ExecuteNonQueryAsync(ct);
    }
}
