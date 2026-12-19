using System.Diagnostics;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed partial class SemanticPendingSourcePostgresTests
{
    [Fact]
    public async Task Pending_blocks_revisit_late_commits_and_track_attached_copies()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4625, 4625, 4625, 4625]);
        long low = rows[0].EventId, high = rows[3].EventId;
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows[..3], ct);
        await PostCollectionPostgres.Sql(owner, """
            create temp table copies as select * from event_hot;
            delete from event_cold_facts;
            delete from event_hot;
            """, ct);
        const string sql = SemanticProducerBackfill.SelectionSql;
        const string cold = """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,event_record_id)
            select event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,event_record_id
            from copies where event_id=(select min(event_id) from copies)
            """;
        await using (var late = await owner.BeginTransactionAsync(ct)) {
            await PostCollectionPostgres.Sql(owner, cold, ct);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, [rows[3]], ct);
            Assert.Equal([high], await ReadAsync(worker, sql, 500, ct));
            await RecordAsync(worker, [high], ct);
            Assert.Empty(await ReadAsync(worker, sql, 500, ct));
            await late.CommitAsync(ct);
        }
        Assert.Equal([low], await ReadAsync(worker, sql, 1, ct));
        await using (var tx = await worker.BeginTransactionAsync(ct)) {
            await SemanticProducer.RecordDecisions(new SemanticSession(worker, tx), [low], SemanticRuntimeSettings.FindingsMode, ct);
            Assert.Empty(await ReadAsync(worker, sql, 500, ct));
            await tx.RollbackAsync(ct);
        }
        Assert.Equal([low], await ReadAsync(worker, sql, 500, ct));
        await using (var other = Command(worker, $"select max(id) from ({sql}) pending", 500)) {
            other.Parameters[0].Value = SemanticRuntimeSettings.FactsMode;
            Assert.Equal(high, await other.ExecuteScalarAsync(ct));
            other.Parameters[0].Value = SemanticRuntimeSettings.FindingsMode;
            other.Parameters[1].Value = "synthetic-next";
            Assert.Equal(high, await other.ExecuteScalarAsync(ct));
        }
        // The low ID now has both copies. A deleted middle row leaves a
        // stale directory entry, and the third ID only exists in hot storage.
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows[..3], ct);
        await PostCollectionPostgres.Sql(owner, """
            delete from event_cold_facts where event_id<>(select min(event_id) from copies);
            delete from event_hot where event_id=(select event_id from copies order by event_id offset 1 limit 1);
            """, ct);
        Assert.Equal([low, rows[2].EventId], await ReadAsync(worker, sql, 500, ct));
        string day = rows[0].Time.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
        await PostCollectionPostgres.Sql(owner, $"alter table event_hot detach partition event_hot_d{day}", ct);
        Assert.Equal([low], await ReadAsync(worker, sql, 500, ct));
        await PostCollectionPostgres.Sql(owner, $"drop table event_hot_d{day}; delete from event_cold_facts", ct);
        Assert.Empty(await ReadAsync(worker, sql, 500, ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public Task Pending_blocks_upgrade_and_rollback() => CheckBlocks(48, 64);

    [Fact(Explicit = true)]
    public Task Pending_blocks_fragmented_volume() => CheckBlocks(444, 16);

    private async Task CheckBlocks(int blocks, int stride)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        var migrations = MigrationDirectory.Read();
        int previous = migrations.Last(m => m.Version < 684).Version;
        string migration = migrations.Single(m => m.Version == 684).Path;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: previous);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        var native = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4625, 4625],
            nativeTimestamps: [DateTime.UtcNow.AddMinutes(-15).ToString("O"), DateTime.UtcNow.ToString("O")]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, [native[0]], ct);
        int boundary = blocks * 65536;
        // Every earlier block contains an already decided event. The first
        // pending range straddles the final block boundary and has two holes.
        await using (var seed = new NpgsqlCommand("""
            create temp table template_event as select * from event_hot limit 1;
            delete from event_hot;
            delete from event_cold_facts;
            insert into storage_v2_event_identity_allocations(id,server_id,channel_id,event_record_id,time_created_utc,normalized_hash)
            select n,900001,c.id,n,t.time_created_utc,t.source_sha256
            from (select generate_series(65536,@boundary-65536,65536) n
                  union all select n from generate_series(@boundary-4,@boundary+1003) n
                  where n not in (@boundary-2,@boundary+2)) ids
            cross join template_event t join storage_v2_channel c on c.value='Security';
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,event_record_id)
            select a.id,a.time_created_utc,t.event_kind,t.domain_id,t.computer,t.method,t.outcome,t.fields,a.normalized_hash,a.event_record_id
            from storage_v2_event_identity_allocations a cross join template_event t where a.id=a.event_record_id;
            insert into semantic_producer_coverage(runtime_mode,processor_version,decided_ids)
            select @mode,@version,range_agg(int8range(n,n+1)) from generate_series(65536,@boundary-8,@stride) n
            where (n/@stride)%4<>3;
            create temp table original as select decided_ids from semantic_producer_coverage;
            analyze semantic_source_ids516;
            analyze event_cold_facts;
            analyze storage_v2_event_identity_allocations;
            """, owner) { CommandTimeout = 0 }) {
            seed.Parameters.AddWithValue("boundary", boundary);
            seed.Parameters.AddWithValue("stride", stride);
            seed.Parameters.AddWithValue("mode", SemanticRuntimeSettings.FindingsMode);
            seed.Parameters.AddWithValue("version", SemanticEvent.Version);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var bytes = await Scalar(owner, "select pg_column_size(undecided_ids516) from semantic_producer_coverage", ct);
        output.WriteLine($"{blocks} history blocks, {bytes} stored mask bytes");
        // Independent reference from the admitted rows and the generated stride.
        var expected = (long[])(await Scalar(owner, $"""
            select array_agg(id order by id) from semantic_event_source355
            where id>{boundary}-8 or id%{stride}<>0 or (id/{stride})%4=3
            """, ct))!;
        Assert.Equal(1006, expected.Length);
        const string sql = SemanticProducerBackfill.SelectionSql;
        long before = await Explain(worker, sql, "Before 684", 499, ct);
        await Publish("Before 684");
        await PostCollectionPostgres.Sql(owner, """
            delete from semantic_processing_outbox;
            update semantic_producer_coverage set decided_ids=(select decided_ids from original);
            delete from event_hot;
            delete from event_cold_facts where event_id<>event_record_id;
            """, ct);

        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        long after = await Explain(worker, sql, "After 684", 499, ct);
        Assert.True(after * 2 < before, "The mask should be read once across history blocks");
        await Publish("After 684");
        int offset = 499;
        foreach (int take in new[] { 1, 500, 499, 500 }) {
            var page = await ReadAsync(worker, sql, take, ct);
            Assert.Equal(expected.Skip(offset).Take(take), page);
            if (page.Length > 0) await RecordAsync(worker, page, ct);
            offset += page.Length;
        }
        Assert.Equal(expected.Length, offset);
        // Keep the same toasted mask and stale entries. Removing the decided
        // history blocks should save only directory reads, not a mask per block.
        await using (var tx = await owner.BeginTransactionAsync(ct)) {
            await ReadAsync(owner, sql, 500, ct);
            long full = await Explain(owner, sql, "Empty page, all blocks", 500, ct);
            await PostCollectionPostgres.Sql(owner, """
                delete from semantic_source_ids516
                where id_block<>(select event_id/65536 from template_event)
                """, ct);
            long one = await Explain(owner, sql, "Empty page, one block", 500, ct);
            Assert.True(full <= one + blocks * 2, $"Empty page buffers grew from {one} to {full}");
            await tx.RollbackAsync(ct);
        }
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(previous, await Scalar(owner, "select max(version) from schema_migrations", ct));
        Assert.Empty(await ReadAsync(worker, sql, 500, ct));
        await fixture.AssertNoSqlErrorsAsync(ct);

        async Task Publish(string label)
        {
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, [native[1]], ct);
            var clock = Stopwatch.StartNew();
            var pass = await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 500, ct);
            var queued = (long[])(await Scalar(owner, """
                select array_agg(source_event_id order by source_event_id) from semantic_processing_outbox where status='queued'
                """, ct))!;
            output.WriteLine($"{label} fresh commit to visible jobs: {clock.Elapsed.TotalMilliseconds:F3} ms");
            Assert.Equal(1, pass.Number("live_queued"));
            Assert.Equal(499, pass.Number("backfill_queued"));
            Assert.Equal(expected.Take(499).Prepend(native[1].EventId), queued);
        }
    }
}
