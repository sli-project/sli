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
    public async Task Migration_750_applies_from_720_rolls_back_and_reapplies()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 720);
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
        await fixture.StartAsync(ct, throughVersion: 720);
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
        await fixture.StartAsync(ct, throughVersion: 720);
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

        await fixture.Pg.ApplyFileAsync(MigrationPath(750), null, ct);
        await using (var v1 = new NpgsqlCommand("vacuum analyze sli_plugin_file_audit.actions", owner) { CommandTimeout = 120 })
            await v1.ExecuteNonQueryAsync(ct);
        await using (var v2 = new NpgsqlCommand("vacuum analyze sli_plugin_file_audit.action_evidence", owner) { CommandTimeout = 120 })
            await v2.ExecuteNonQueryAsync(ct);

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
