using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class T109SourcePostgresTests(ITestOutputHelper output)
{
    [Fact]
    public Task Upgrade_uses_source_index_and_rollback_preserves_results() => Measure(45_000, 1_500);

    [Fact(Explicit = true)]
    public Task Workstation_volume_does_not_drive_dc_read() => Measure(2_500_000, 80_000);

    [Fact]
    public async Task Upgrade_reads_only_new_events_between_hourly_complete_passes()
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        var migration = migrations.Single(m => m.Version == 707);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: migrations.Last(m => m.Version < migration.Version).Version);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, completePolicy: true);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [5136], registered: dc,
            nativeFields: new Dictionary<string,string> { ["AttributeLDAPDisplayName"] = "nTSecurityDescriptor" },
            occurredAt: DateTimeOffset.UtcNow.AddMinutes(-1), packetId: Guid.NewGuid(), sequence: 1, firstRecordId: 1);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        const string sources = "select source->'scope' from t109_detection_sources()";
        await using var discover = new NpgsqlCommand(sources, worker);
        string scope = Assert.IsType<string>(await discover.ExecuteScalarAsync(ct));
        const int history = 5_000;
        const string copy = """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select {0}+g,time_created_utc-g*interval '1 millisecond',event_kind,domain_id,computer,method,outcome,fields,sha256(int8send({0}+g))
            from event_hot h cross join generate_series(1::bigint,{1}) g
            where event_id=(select max(event_id) from event_hot);
            """;
        await PostCollectionPostgres.Sql(owner, $"""
            begin;
            set local session_replication_role='replica';
            update event_hot set event_id=event_id+900000;
            {string.Format(copy, 1000, history)}
            insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind)
            select repeat('a',64),event_id::text,(method->'$origin')-'agent_id'-'log_source_id','core_event' from event_hot where event_id<900000;
            commit;
            analyze event_hot;
            """, ct);

        await using var count = new NpgsqlCommand("select count(*) from read_t109_native(@scope::jsonb)", worker);
        count.Parameters.AddWithValue("scope", scope);
        Assert.True(await Fetched(discover) > 0);
        Assert.True(await Fetched(count) >= history);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        Assert.Equal(scope, await discover.ExecuteScalarAsync(ct));
        Assert.Equal(0, await Fetched(discover));
        long unseen = (long)(await count.ExecuteScalarAsync(ct))!;
        Assert.InRange(await Fetched(count), 0, 100);
        Assert.Equal(unseen, await count.ExecuteScalarAsync(ct));

        // The hourly pass reads everything again.
        await PostCollectionPostgres.Sql(owner, "update t109_read_position707 set full_read_at=now()-interval '2 hours'", ct);
        Assert.True(await Fetched(count) >= history);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(unseen, await count.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);

        async Task<long> Fetched(NpgsqlCommand read)
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            await using var scans = new NpgsqlCommand("""
                select coalesce(sum(seq_tup_read + idx_tup_fetch),0)::bigint from pg_stat_xact_user_tables
                where relid in (select inhrelid from pg_inherits where inhparent='public.event_hot'::regclass)
                """, worker, tx);
            long earlier = (long)(await scans.ExecuteScalarAsync(ct))!;
            read.Transaction = tx;
            await read.ExecuteScalarAsync(ct);
            long fetched = (long)(await scans.ExecuteScalarAsync(ct))! - earlier;
            await tx.CommitAsync(ct);
            read.Transaction = null;
            output.WriteLine($"{read.CommandText}: {fetched}");
            return fetched;
        }
    }

    private async Task Measure(int foreign, int local)
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        var migration = migrations.Single(m => m.Version == 700);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: migrations.Last(m => m.Version < migration.Version).Version);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        async Task Import(int sequence)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [5136], registered: dc,
                nativeFields: new Dictionary<string,string> { ["AttributeLDAPDisplayName"] = "nTSecurityDescriptor" },
                occurredAt: at, packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: sequence);
            var timer = Stopwatch.StartNew();
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            output.WriteLine($"import {sequence} = {timer.Elapsed.TotalMilliseconds:F1} ms");
        }
        await Import(1);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        await using var discover = new NpgsqlCommand("select source->'scope' from t109_detection_sources()", worker);
        string scope = Assert.IsType<string>(await discover.ExecuteScalarAsync(ct));
        await using (var seed = new NpgsqlCommand("""
            select public.create_event_storage_partitions(time_created_utc::date-14,time_created_utc::date) from event_hot;
            begin;
            set local session_replication_role='replica';
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select 2000000+g,date_trunc('day',h.time_created_utc)-(g%15)*interval '1 day',
                h.event_kind,h.domain_id,h.computer,h.method,h.outcome,h.fields,sha256(int8send(g))
            from event_hot h cross join generate_series(1::bigint,@local-1) g;
            insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind)
            select repeat('a',64),event_id::text,(method->'$origin')-'agent_id'-'log_source_id','core_event'
            from event_hot where event_id<2000000+@local-20;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select 3000000+g,date_trunc('day',h.time_created_utc)-((g-1)*15/@foreign)*interval '1 day',
                4688,h.domain_id,'ws.example.test',jsonb_set(h.method,'{$origin,source_instance_id}','"other"'),
                h.outcome,'{}',sha256(int8send(g))
            from event_hot h cross join generate_series(1::bigint,@foreign) g where h.event_id=900001;
            commit;
            analyze event_hot;
            analyze semantic_t109_seen;
            select count(distinct tableoid)=15 and count(*)=@local+@foreign from event_hot;
            """, owner) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("local", local);
            seed.Parameters.AddWithValue("foreign", foreign);
            await using var rows = await seed.ExecuteReaderAsync(ct);
            Assert.True(await rows.NextResultAsync(ct));
            Assert.True(await rows.ReadAsync(ct));
            Assert.True(rows.GetBoolean(0));
        }

        async Task<string[]> Read()
        {
            await using var cmd = new NpgsqlCommand("select row_to_json(r)::text from read_t109_native(@scope::jsonb) r", worker) { CommandTimeout = 0 };
            cmd.Parameters.AddWithValue("scope", scope);
            await using var rows = await cmd.ExecuteReaderAsync(ct);
            var result = new List<string>();
            while (await rows.ReadAsync(ct)) result.Add(rows.GetString(0));
            Assert.Equal(20, result.Count);
            return result.ToArray();
        }
        async Task<long> Explain(string stage)
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            await using var cmd = new NpgsqlCommand("explain (analyze,buffers,format json) select * from read_t109_native(@scope::jsonb)", worker, tx) { CommandTimeout = 0 };
            cmd.Parameters.AddWithValue("scope", scope);
            // The view also holds reads of earlier transactions that this session has
            // not flushed yet, so only the difference belongs to this statement.
            await using var scans = new NpgsqlCommand("""
                select coalesce(sum(seq_tup_read + idx_tup_fetch),0)::bigint from pg_stat_xact_user_tables
                where relid in (select inhrelid from pg_inherits where inhparent='public.event_hot'::regclass)
                """, worker, tx);
            long earlier = (long)(await scans.ExecuteScalarAsync(ct))!;
            var result = JsonNode.Parse((string)(await cmd.ExecuteScalarAsync(ct))!)![0]!;
            var plan = result["Plan"]!;
            long hits = plan["Shared Hit Blocks"]!.GetValue<long>(), reads = plan["Shared Read Blocks"]!.GetValue<long>();
            // EXPLAIN of the security-definer function hides its nested plan.
            // Inspect this transaction's actual scans on the hot partitions.
            long fetched = (long)(await scans.ExecuteScalarAsync(ct))! - earlier;
            await tx.CommitAsync(ct);
            output.WriteLine($"{stage} foreign={foreign} local={local} hits={hits} reads={reads} hotRowsFetched={fetched} ms={result["Execution Time"]}");
            // Allow proof and document lookups for every pending row. Even a
            // single full pass over a foreign partition would exceed this budget.
            if (stage == "after") Assert.InRange(fetched, local, 2L * local);
            Assert.Equal(20, plan["Actual Rows"]!.GetValue<double>());
            return hits + reads;
        }

        var expected = await Read();
        long before = await Explain("before");
        var timer = Stopwatch.StartNew();
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        output.WriteLine($"upgrade = {timer.Elapsed.TotalMilliseconds:F1} ms");
        Assert.Equal(expected, await Read());
        Assert.True(await Explain("after") < before);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(expected, await Read());
        await Import(2);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        await Import(3);
    }
}
