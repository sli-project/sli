using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed partial class SemanticPendingSourcePostgresTests(ITestOutputHelper output)
{
    private const int PageSize = 20;
    private const int BufferBudget = 4_000;
    private const int LateId = 10_000_200;

    [Fact]
    public async Task Fragmented_coverage_finds_pending_events_with_bounded_buffers_through_upgrade_and_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        string migrations = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations");
        int predecessor = MigrationDirectory.Read().Last(m => m.Version < 516).Version;
        string migration = Path.Combine(migrations, "516_semantic_pending_source.sql");
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: predecessor);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var native = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, [native[0]], ct);
        // 10,000 gaps, interleaved with decisions. Keep exactly two million
        // short source IDs and leave the last forty eligible for backfill.
        await using (var seed = new NpgsqlCommand("""
            create temp table semantic_template as
                select time_created_utc,event_kind,domain_id,computer,source_sha256,
                    jsonb_build_object('$server_id',method->'$server_id','$channel',method->'$channel',
                        '$provider',method->'$provider','$origin',jsonb_build_object(
                            'plugin_id',method#>'{$origin,plugin_id}','log_source_id',method#>'{$origin,log_source_id}')) as method
                from event_hot where source_sha256 is not null limit 1;
            delete from event_hot;
            delete from event_cold_facts;
            insert into storage_v2_event_identity_allocations(id,server_id,channel_id,event_record_id,time_created_utc,normalized_hash)
            select n+10000000,(h.method->>'$server_id')::bigint,c.id,n+10000000,h.time_created_utc,h.source_sha256
            from generate_series(1,2010000) n cross join semantic_template h
            join storage_v2_channel c on c.value=h.method->>'$channel'
            where n>2000000 or n%200<>0;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,event_record_id)
            select a.id,a.time_created_utc,h.event_kind,h.domain_id,h.computer,h.method,'{}','{}',a.normalized_hash,a.event_record_id
            from storage_v2_event_identity_allocations a cross join semantic_template h where a.id>10000000;
            insert into semantic_producer_coverage(runtime_mode,processor_version,decided_ids)
            select @mode,@version,range_agg(r) from (
                select int8range(n-199,n,'[)') r from generate_series(10000200,12000000,200) n
                union all select int8range(12000001,12009961,'[)')
            ) spans;
            analyze storage_v2_event_identity_allocations;
            analyze event_hot;
            analyze event_cold_facts;
            """, owner) { CommandTimeout = 0 }) {
            seed.Parameters.AddWithValue("mode", SemanticRuntimeSettings.FindingsMode);
            seed.Parameters.AddWithValue("version", SemanticEvent.Version);
            await seed.ExecuteNonQueryAsync(ct);
        }
        Assert.Equal(2_000_000L, await Scalar(owner, "select count(*) from event_cold_facts", ct));
        var spans = (long)(await Scalar(owner, "select count(*) from semantic_producer_coverage cross join lateral unnest(decided_ids)", ct))!;
        Assert.Equal(10_001L, spans);
        output.WriteLine($"Pre-upgrade coverage: {spans} decided spans, 10,000 holes, 2,000,000 source IDs");

        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        var before = await Measure(worker, SemanticBackfillLowerBoundTests.LegacySelectionSql, "Before 516", ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var after = await Measure(worker, SemanticProducerBackfill.SelectionSql, "After 516, first use", ct);
        var warm = await Measure(worker, SemanticProducerBackfill.SelectionSql, "After 516, warm", ct);
        long[] firstPage = Enumerable.Range(12_009_961, PageSize).Select(n => (long)n).ToArray();
        Assert.Equal(firstPage, before.Ids);
        Assert.Equal(firstPage, after.Ids);
        Assert.Equal(firstPage, warm.Ids);

        await RecordAsync(worker, firstPage, ct);
        await using (var late = new NpgsqlCommand("""
            insert into storage_v2_event_identity_allocations(id,server_id,channel_id,event_record_id,time_created_utc,normalized_hash)
            select @id,(h.method->>'$server_id')::bigint,c.id,@id,h.time_created_utc,h.source_sha256
            from semantic_template h join storage_v2_channel c on c.value=h.method->>'$channel';
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,event_record_id)
            select @id,h.time_created_utc,h.event_kind,h.domain_id,h.computer,h.method,'{}','{}',h.source_sha256,@id
            from semantic_template h;
            """, owner)) {
            late.Parameters.AddWithValue("id", (long)LateId);
            await late.ExecuteNonQueryAsync(ct);
        }
        Assert.Equal((long)LateId, (await ReadAsync(worker, SemanticProducerBackfill.SelectionSql, 1, ct)).Single());
        await PostCollectionPostgres.Sql(owner, """
            set role adlog_storage_lifecycle_delete;
            select * from public.expire_short_storage_partitions342('1970-01-01Z','1970-01-01Z','1970-01-01Z');
            reset role;
            """, ct);
        long[] remaining = [LateId, .. Enumerable.Range(12_009_981, PageSize).Select(n => (long)n)];
        var observed = new List<long>();
        foreach (var expected in remaining.Chunk(PageSize)) {
            var page = await ReadAsync(worker, SemanticProducerBackfill.SelectionSql, PageSize, ct);
            Assert.Equal(expected, page);
            observed.AddRange(page);
            await RecordAsync(worker, page, ct);
        }
        Assert.Empty(firstPage.Intersect(observed));
        Assert.Empty(await ReadAsync(worker, SemanticProducerBackfill.SelectionSql, PageSize, ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(predecessor, await Scalar(owner, "select max(version) from schema_migrations", ct));
        Assert.Empty(await ReadAsync(worker, SemanticBackfillLowerBoundTests.LegacySelectionSql, PageSize, ct));
        Assert.Equal(2_000_001L, await Scalar(owner, "select count(*) from event_cold_facts", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
        // Include first-use planning inside the function in the page budget.
        Assert.InRange(after.Buffers, 1, BufferBudget);
        Assert.InRange(warm.Buffers, 1, BufferBudget);
    }

    private async Task<(long[] Ids, long Buffers)> Measure(NpgsqlConnection db, string sql, string label, CancellationToken ct)
    {
        long buffers = await Explain(db, sql, label, PageSize, ct);
        return (await ReadAsync(db, sql, PageSize, ct), buffers);
    }

    private async Task<long> Explain(NpgsqlConnection db, string sql, string label, int limit, CancellationToken ct)
    {
        await using var explain = Command(db, "explain (analyze,buffers,format json) " + sql, limit);
        var execution = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!;
        var plan = execution["Plan"]!;
        long buffers = new[] { "Shared Hit Blocks", "Shared Read Blocks", "Local Hit Blocks", "Local Read Blocks",
            "Temp Read Blocks", "Temp Written Blocks" }.Sum(key => plan[key]?.GetValue<long>() ?? 0);
        double elapsed = execution["Execution Time"]!.GetValue<double>();
        string Shape(JsonNode node) => node["Node Type"]!.ToString() +
            (node["Plans"] is JsonArray children ? $" ({string.Join(", ", children.Select(child => Shape(child!)).Distinct())})" : "");
        output.WriteLine($"{label}: {buffers} buffers, {elapsed:F3} ms, {Shape(plan)}");
        return buffers;
    }

    private static async Task RecordAsync(NpgsqlConnection db, long[] ids, CancellationToken ct)
    {
        await using var tx = await db.BeginTransactionAsync(ct);
        await SemanticProducer.RecordDecisions(new SemanticSession(db, tx), ids, SemanticRuntimeSettings.FindingsMode, ct);
        await tx.CommitAsync(ct);
    }

    private static async Task<long[]> ReadAsync(NpgsqlConnection db, string sql, int limit, CancellationToken ct)
    {
        await using var query = Command(db, sql, limit);
        await using var reader = await query.ExecuteReaderAsync(ct);
        var ids = new List<long>();
        while (await reader.ReadAsync(ct)) ids.Add(reader.GetInt64(0));
        return ids.ToArray();
    }

    private static NpgsqlCommand Command(NpgsqlConnection db, string sql, int limit)
    {
        var query = new NpgsqlCommand(sql, db) { CommandTimeout = 0 };
        query.Parameters.AddWithValue(SemanticRuntimeSettings.FindingsMode);
        query.Parameters.AddWithValue(SemanticEvent.Version);
        query.Parameters.AddWithValue(limit);
        return query;
    }

    private static async Task<object?> Scalar(NpgsqlConnection db, string sql, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand(sql, db) { CommandTimeout = 0 };
        return await query.ExecuteScalarAsync(ct);
    }
}
