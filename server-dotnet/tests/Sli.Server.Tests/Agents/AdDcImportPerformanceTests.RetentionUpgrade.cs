using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task First_retirement_upgrade_recovers_only_proven_publications(bool compactOriginalPacket)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 523);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(admin, fixture.Pg.Root, cert, ct);
        await PostCollectionPostgres.Sql(admin, """
            update sli_agents set assigned_modules=assigned_modules || jsonb_build_array(
                assigned_modules->0 || '{"module_id":"sli.windows.ad-dc-history"}')
            """, ct);
        await using var worker = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");

        var original = Sample(1);
        var reserved = Sample(2); // Same source, timestamp and summary dimensions as record 1.
        await Import(original);
        await Import(Sample(3, eventKind: 4720));
        await ReceiptAsync(admin, reserved, ct);
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            Assert.NotNull(await DirectAdDcPacket.PrepareImportAsync(app, tx, worker,
                Guid.Parse((string)reserved.Envelope["packet_id"]!), reserved.Envelope, reserved.Payload,
                reserved.Rows, catalog, ct));
            await tx.RollbackAsync(ct); // Independent identity reservation has already committed.
        }
        await PostCollectionPostgres.Sql(admin, """
            select * from public.expire_short_storage_partitions342('2026-11-01','2026-01-01','2026-01-01')
            """, ct);
        Assert.Equal((0L, 1L), await Counts());
        if (compactOriginalPacket) await CompactOriginal();

        var migrations = MigrationDirectory.Read(524).Where(m => m.Version <= 527).ToArray();
        foreach (var migration in migrations) await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        // A recovered publication must survive downgrade even if its original
        // packet disappears before the correction can be applied again.
        if (!compactOriginalPacket) await CompactOriginal();
        var correction = migrations.Single(m => m.Version == 527).Path;
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(correction, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(correction, null, ct);
        await using var retired = new NpgsqlCommand("""
            select a.event_record_id from storage_v2_event_identity_allocations a
            where exists(select 1 from short_event_retirement524 p join short_event_generation524 g using(generation)
                         where g.retired and p.event_ids @> a.id)
            order by a.event_record_id
            """, admin);
        if (compactOriginalPacket)
        {
            // Either of the two 4624 IDs could have supplied the one retained count.
            // The cold 4720 fact, in contrast, identifies its exact event.
            await using var reader = await retired.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            Assert.Equal(3L, reader.GetInt64(0));
            Assert.False(await reader.ReadAsync(ct));
            return;
        }

        var history = Sample(1);
        history.Envelope["module_id"] = AgentAdDcValidator.History;
        var cursor = JsonNode.Parse((string)history.Envelope["cursor_after"]!["token"]!)!;
        cursor["channels"]!["Security"]!["before_utc"] = "2026-10-08T00:00:00Z";
        history.Envelope["cursor_after"]!["token"] = CanonicalJson.Serialize(cursor);
        await Import(history);
        Assert.Equal((0L, 1L), await Counts());
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            await ImportAsync(app, tx, worker, reserved, catalog, ct);
            await tx.CommitAsync(ct);
        }
        Assert.Equal((1L, 2L), await Counts());

        async Task CompactOriginal()
        {
            // Latest stream metadata after normal inbox retention contains no native records.
            await using var clear = new NpgsqlCommand("""
                update sli_agent_packet_inbox set packet=jsonb_build_object('header',jsonb_build_object(
                    'channel',collection_channel)),event_rows='[]' where packet_id=@packet
                """, admin);
            clear.Parameters.AddWithValue("packet", Guid.Parse((string)original.Envelope["packet_id"]!));
            Assert.Equal(1, await clear.ExecuteNonQueryAsync(ct));
        }

        async Task Import(Packet packet)
        {
            await ReceiptAsync(admin, packet, ct);
            await using var tx = await app.BeginTransactionAsync(ct);
            await ImportAsync(app, tx, worker, packet, catalog, ct);
            await tx.CommitAsync(ct);
        }

        async Task<(long Hot, long Daily)> Counts()
        {
            await using var cmd = new NpgsqlCommand("""
                select (select count(*) from event_hot where event_kind=4624),
                    (select sum(event_count)::bigint from event_cold_daily where event_kind=4624)
                """, admin);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            return (reader.GetInt64(0), reader.GetInt64(1));
        }
    }
}
