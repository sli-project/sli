using Npgsql;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class DetectionWitnessPostgresTests
{
    [Fact]
    public async Task Previous_schema_accepts_compact_witness_index_and_rollback_preserves_source_matching()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 467);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4625, 4776]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);

        async Task AssertWitnessesAsync()
        {
            await using var command = new NpgsqlCommand("""
                select count(*), bool_and(public.detection_catalog_witness451(h.tableoid,h.method->'$origin',h.method->'$channel',true)),
                    bool_and(not public.detection_catalog_witness451(h.tableoid,h.method->'$origin','"Synthetic channel"'::jsonb,true)),
                    bool_and(not public.detection_catalog_witness451(h.tableoid,(h.method->'$origin')||'{"source_generation":"synthetic-invalid"}',h.method->'$channel',true))
                from public.event_hot h where h.source_sha256 is not null
                """, owner);
            await using var result = await command.ExecuteReaderAsync(ct);
            Assert.True(await result.ReadAsync(ct));
            Assert.Equal(2L, result.GetInt64(0));
            Assert.True(result.GetBoolean(1));
            Assert.True(result.GetBoolean(2));
            Assert.True(result.GetBoolean(3));
        }

        await AssertWitnessesAsync();
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/468_compact_detection_witness.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await AssertWitnessesAsync();
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await AssertWitnessesAsync();
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await AssertWitnessesAsync();
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
