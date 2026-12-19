using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    private const string AdminDn = "CN=AdminSDHolder,CN=System,DC=example,DC=test";
    private const string UserDn = "CN=client,OU=Test,DC=example,DC=test";

    [Fact]
    public Task T109_import_publishes_both_pairs_once() => PublishT109(16, false);

    [Fact]
    public Task Live_AdminSDHolder_change_is_published_while_Sigma_and_history_are_busy() =>
        PublishT109(16, false, contended: true);

    [Fact(Explicit = true)]
    public async Task T109_fifteen_day_proof_cost()
    {
        await PublishT109(80_000, true);
        await PublishT109(80_000, false);
    }

    private async Task PublishT109(int history, bool predecessor, bool contended = false)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        if (predecessor) await fixture.RollbackAfterAsync(677, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(owner, fixture.Pg.Root, cert, ct);
        await PostCollectionPostgres.Sql(owner, "alter role sli_semantic_login set track_functions='all'", ct);
        await using var storage = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        string guid = Guid.NewGuid().ToString("B");
        var at = DateTime.UtcNow.AddMinutes(-2);
        string Event(int record)
        {
            int kind = record switch { 10 or 12 => 4765, 11 or 13 => 4766, _ => 5136 };
            string attribute = record switch { 7 or 8 => "msDS-KeyCredentialLink", 9 or 14 => "sIDHistory", _ => "nTSecurityDescriptor" };
            string dn = record == 6 ? "CN=other," + AdminDn : record >= 7 ? UserDn : AdminDn;
            var fields = new Dictionary<string, string>();
            if (record < 12)
            {
                fields["SubjectUserName"] = "operator";
                fields["SubjectUserSid"] = "S-1-5-21-100000001-200000002-300000003-1001";
            }
            if (kind == 5136)
            {
                fields["ObjectDN"] = dn;
                fields["ObjectGUID"] = guid;
                fields["ObjectClass"] = record >= 7 ? "user" : "container";
                fields["AttributeLDAPDisplayName"] = attribute;
                fields["OperationType"] = record is 2 or 4 or 8 ? "%%14675" : "%%14674";
            }
            else
            {
                fields["TargetUserName"] = "client";
                fields["TargetSid"] = "S-1-5-21-100000001-200000002-300000003-1002";
                if (kind == 4766) fields["Status"] = "0xc0000022";
            }
            var data = string.Concat(fields.Select(kv => new XElement("Data", new XAttribute("Name", kv.Key), kv.Value)));
            return $"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
                <EventID>{kind}</EventID><EventRecordID>{record}</EventRecordID>
                <TimeCreated SystemTime="{at.AddSeconds(record):yyyy-MM-ddTHH:mm:ss.ffffffZ}"/>
                <Channel>Security</Channel><Computer>{Source}</Computer></System><EventData>{data}</EventData></Event>
                """;
        }

        async Task Import(int first, int count)
        {
            var packet = Sample(first, count, eventXml: Event);
            await ReceiptAsync(owner, packet, ct);
            await using var tx = await app.BeginTransactionAsync(ct);
            await ImportAsync(app, tx, storage, packet, Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json"), ct);
            await tx.CommitAsync(ct);
        }

        await Import(1, 1);
        // Only historical load is bulk copied from the attested template in this private cluster.
        // All fresh events go through receipt validation and DirectAdDcPacket.
        await using (var seed = new NpgsqlCommand("""
            select public.create_event_storage_partitions(time_created_utc::date-14,time_created_utc::date) from event_hot;
            begin;
            set local session_replication_role='replica';
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select 2000000+g,date_trunc('day',h.time_created_utc)-(g%15)*interval '1 day',
                h.event_kind,h.domain_id,h.computer,h.method,h.outcome,h.fields,sha256(int8send(g))
            from event_hot h cross join generate_series(1::bigint,@history-1) g;
            commit;
            -- History precedes every event imported below, as the shared sequence guarantees.
            select setval('storage_v2_event_id_seq',2000000+@history);
            insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind)
            select repeat('a',64),event_id::text,(method->'$origin')-'agent_id'-'log_source_id','core_event' from event_hot;
            analyze event_hot;
            analyze semantic_t109_seen;
            """, owner) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("history", history);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using (var check = new NpgsqlCommand("select count(distinct tableoid)=15 and count(*)=@history from event_hot", owner))
        {
            check.Parameters.AddWithValue("history", history);
            Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        }

        async Task Run(int expected)
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            int jobs = await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            Assert.Equal(expected, jobs);
            var risk = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
            Assert.Equal(0, risk.Number("failed"));
            Assert.Equal(expected, risk.Number("published"));
        }

        if (contended)
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var live = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
                SemanticRuntimeSettings.FindingsMode, 32, independent: true, concurrency: 3);
            var release = new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
            var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                foreach (string name in new[] { "sigma", "password_threshold_history_risk" })
                {
                    var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    await live.Stage(name, worker, _ => { started.SetResult(); return release.Task; }, stop.Token);
                    await started.Task.WaitAsync(ct);
                }
                // A third background request would consume the last slot in the old FIFO.
                await live.Stage("risk", worker, _ => { waiting.SetResult(); return release.Task; }, stop.Token);
                await Import(2, 1);
                var watch = Stopwatch.StartNew();
                await live.RunOnceAsync(worker, stop.Token, keepPump: true);
                await using var visibleProblem = new NpgsqlCommand("""
                    select exists(select from problem_queue_visible543
                        where rule_code=@rule and target=@dn and severity='critical')
                    """, owner);
                visibleProblem.Parameters.AddWithValue("rule", "semantic." + DcAuditEvents.Admin);
                visibleProblem.Parameters.AddWithValue("dn", AdminDn);
                while (await visibleProblem.ExecuteScalarAsync(ct) is not true)
                {
                    Assert.False(waiting.Task.IsCompleted);
                    Assert.True(watch.Elapsed < TimeSpan.FromMinutes(3), "One live pass did not publish the change");
                    await Task.Delay(25, ct);
                }
                output.WriteLine($"Live discovery through visible problem = {watch.ElapsedMilliseconds} ms");
                Assert.False(waiting.Task.IsCompleted);
            }
            finally
            {
                stop.Cancel();
                release.TrySetResult(new());
                await live.StopAsync(Task.CompletedTask, stop);
            }
            return;
        }

        var timer = Stopwatch.StartNew();
        await Import(2, 4);
        double imported = timer.Elapsed.TotalMilliseconds;
        await Run(4);
        await using var visible = new NpgsqlCommand("""
            select q.id,h.event_record_id,h.target,public.short_event_document337(h)#>>'{fields,ObjectDN}',
                q.target,q.severity,q.rule_code,e.source_sha256=h.source_sha256
            from problem_queue_visible543 q
            join finding_event_copies337 e on e.finding_id=q.id and e.evidence_role='semantic_scenario'
            join event_hot h on h.event_id=e.event_id and h.time_created_utc=e.time_created_utc
            order by h.event_record_id
            """, owner);
        var ids = new HashSet<long>();
        await using (var rows = await visible.ExecuteReaderAsync(ct))
        {
            for (int record = 2; record <= 5; record++)
            {
                Assert.True(await rows.ReadAsync(ct));
                Assert.True(ids.Add(rows.GetInt64(0)));
                Assert.Equal(record, rows.GetInt64(1));
                Assert.Equal(guid, rows.GetString(2));
                Assert.Equal(AdminDn, rows.GetString(3));
                Assert.Equal(AdminDn, rows.GetString(4));
                Assert.Equal("critical", rows.GetString(5));
                Assert.Equal("semantic." + DcAuditEvents.Admin, rows.GetString(6));
                Assert.True(rows.GetBoolean(7));
            }
            Assert.False(await rows.ReadAsync(ct));
        }
        double elapsed = timer.Elapsed.TotalMilliseconds;
        output.WriteLine($"predecessor={predecessor}, seen={history}, import={imported:F1} ms, import through queue={elapsed:F1} ms");
        if (!predecessor) Assert.True(elapsed < 180_000);
        if (!predecessor) await Run(0);

        // Restore just the four inputs for a measured read of the same batch.
        await PostCollectionPostgres.Sql(owner, """
            delete from semantic_t109_seen where native_id in
                (select event_id::text from event_hot where event_record_id between 2 and 5);
            """, ct);
        await ExplainT109(worker, predecessor, history, 4, ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind)
            select repeat('a',64),event_id::text,(method->'$origin')-'agent_id'-'log_source_id','core_event'
            from event_hot where event_record_id between 2 and 5;
            """, ct);
        await ExplainT109(worker, predecessor, history + 4, 0, ct);

        if (history == 16)
        {
            await Import(6, 9);
            await Run(4);
            await Run(0);
            await using var rows = await visible.ExecuteReaderAsync(ct);
            var actual = new Dictionary<long,string>();
            while (await rows.ReadAsync(ct)) actual.Add(rows.GetInt64(1), rows.GetString(6));
            Assert.Equal(new long[] { 2,3,4,5,7,9,10,11 }, actual.Keys.Order());
            Assert.Equal("semantic." + DcAuditEvents.Shadow, actual[7]);
            foreach (var id in new[] {9,10,11}) Assert.Equal("semantic." + DcAuditEvents.History, actual[id]);
        }
    }

    private async Task ExplainT109(NpgsqlConnection worker, bool predecessor, int seen, int pending, CancellationToken ct)
    {
        await using var source = new NpgsqlCommand("select source->'scope' from public.t109_detection_sources()", worker);
        string scope = (string)(await source.ExecuteScalarAsync(ct))!;
        await using var tx = await worker.BeginTransactionAsync(ct);
        // Unflushed calls of earlier transactions on this connection are counted too.
        await using var stats = new NpgsqlCommand("""
            select coalesce(sum(calls),0)::bigint from pg_stat_xact_user_functions
            where funcname='short_ref_allowed337'
            """, worker, tx);
        long before = (long)(await stats.ExecuteScalarAsync(ct))!;
        await using var plan = new NpgsqlCommand("explain (analyze,buffers,format json) select * from public.read_t109_native(@scope::jsonb)", worker, tx);
        plan.Parameters.AddWithValue("scope", scope);
        var result = JsonNode.Parse((string)(await plan.ExecuteScalarAsync(ct))!)![0]!;
        long proofs = (long)(await stats.ExecuteScalarAsync(ct))! - before;
        output.WriteLine($"predecessor={predecessor}, seen={seen}, pending={pending}, proof calls={proofs}, plan={result.ToJsonString()}");
        Assert.Equal(pending, result["Plan"]!["Actual Rows"]!.GetValue<double>());
        if (!predecessor) Assert.Equal(pending, proofs);
        await tx.CommitAsync(ct);
    }
}
