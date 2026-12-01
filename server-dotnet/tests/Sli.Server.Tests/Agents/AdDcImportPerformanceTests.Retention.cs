using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Npgsql;
using Sli.Server.Storage.Direct;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task Short_event_retirement_upgrades_rolls_back_and_reapplies_without_application_grants(
        bool expireBeforeRollback, bool expireWhileRolledBack)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 523);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        string source = Path.Combine(PostCollectionPostgres.Repository(),
            "config/postgres_migrations/524_short_event_retirement.sql");
        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(owner, fixture.Pg.Root, cert, ct);
        await using var worker = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await Import(Sample(1));
        await using var readId = new NpgsqlCommand("select event_id from public.event_hot where event_kind=4624", owner);
        long eventId = Assert.IsType<long>(await readId.ExecuteScalarAsync(ct));
        await using var definitions = new NpgsqlCommand("""
            select pg_get_functiondef('public.write_short_events349(jsonb)'::regprocedure)
                 || chr(10) || pg_get_functiondef('public.write_workstation_journal412(uuid,jsonb)'::regprocedure)
                 || chr(10) || pg_get_functiondef('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)'::regprocedure)
                 || chr(10) || pg_get_functiondef('public.create_event_storage_partitions(date,date)'::regprocedure)
            """, owner);
        string previousWriters = Assert.IsType<string>(await definitions.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(source, null, ct);
        await VerifyInstalled();
        if (expireBeforeRollback) await Expire();

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(source, ".rollback.sql"), null, ct);
        Assert.Equal(previousWriters, await definitions.ExecuteScalarAsync(ct));
        await using (var query = new NpgsqlCommand("""
            select to_regclass('public.short_event_retirement524') is null
               and to_regclass('public.short_event_generation524') is null
                   and (select max(version) from schema_migrations)=523
                   and not has_table_privilege('adlog_user','public.short_event_retirement_rollback524','SELECT')
                   and not has_table_privilege('adlog_storage_worker','public.short_event_retirement_rollback524','SELECT')
            """, owner))
        {
            Assert.Equal(true, await query.ExecuteScalarAsync(ct));
        }

        if (expireWhileRolledBack)
        {
            await Expire();
            // The old binary can reopen the same UTC day without assigning a generation.
            await using var reopen = new NpgsqlCommand("""
                select public.create_event_storage_partitions(date '2026-10-07',date '2026-10-07')
                """, owner);
            await reopen.ExecuteNonQueryAsync(ct);
        }
        await fixture.Pg.ApplyFileAsync(source, null, ct);
        await VerifyInstalled();
        var repeated = Sample(1);
        repeated.Envelope["sequence"] = 2L;
        await Import(repeated);
        await using (var query = new NpgsqlCommand("""
            select (not exists(select 1 from public.event_hot where event_kind=4624))=@expired
                   and (select sum(event_count) from public.event_cold_daily where event_kind=4624)=1
                   and (select count(*) from public.sli_agent_packet_inbox where imported_at is not null)=2
            """, owner))
        {
            query.Parameters.AddWithValue("expired", expireBeforeRollback || expireWhileRolledBack);
            Assert.Equal(true, await query.ExecuteScalarAsync(ct));
        }

        async Task Expire()
        {
            await using var lifecycle = new LifecycleRuntime(name => name switch
            {
                "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
                "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
                _ => null
            }, new LifecycleFiles(fixture.Pg.Root));
            Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
            await lifecycle.ExpirePartitionsAsync(new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc), 1000, ct);
        }

        async Task Import(Packet packet)
        {
            await ReceiptAsync(owner, packet, ct);
            await using var tx = await app.BeginTransactionAsync(ct);
            await ImportAsync(app, tx, worker, packet, catalog, ct);
            await tx.CommitAsync(ct);
        }

        async Task VerifyInstalled()
        {
            await using var query = new NpgsqlCommand("""
                select (select max(version) from schema_migrations)=524
                   and has_table_privilege('adlog_storage_worker','public.short_event_retirement524','SELECT')
                   and not has_table_privilege('adlog_storage_worker','public.short_event_retirement524','INSERT')
                   and not has_table_privilege('adlog_storage_worker','public.short_event_retirement524','UPDATE')
                   and not has_table_privilege('adlog_user','public.short_event_retirement524','SELECT')
                   and has_table_privilege('adlog_storage_worker','public.short_event_generation524','SELECT')
                   and not has_table_privilege('adlog_storage_worker','public.short_event_generation524','UPDATE')
                   and not has_table_privilege('adlog_user','public.short_event_generation524','SELECT')
                   and not has_function_privilege('adlog_user','public.verify_short_event_retirement524(jsonb,boolean)','EXECUTE')
                   and exists(select 1 from public.short_event_retirement524 published
                              where published.event_ids @> cast(@event as bigint))
                """, owner);
            query.Parameters.AddWithValue("event", eventId);
            Assert.Equal(true, await query.ExecuteScalarAsync(ct));
        }
    }

    [Fact]
    public async Task Native_replay_after_retirement_preserves_counts_and_keeps_unseen_late_events()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.InstallAsync(ct, throughVersion: null);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(admin, fixture.Pg.Root, cert, ct);

        await using var worker = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        await using var lifecycle = new LifecycleRuntime(name => name switch
        {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, new LifecycleFiles(fixture.Pg.Root));
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));

        await Import(Sample(1));
        Assert.Equal((1L, 1L, 1L), await Counts());
        await using (var publication = new NpgsqlCommand("""
            select exists(select 1 from public.event_hot h join public.short_event_retirement524 published
                            on published.event_ids @> h.event_id
                          join public.short_event_generation524 g using(generation)
                          where h.event_kind=4624 and not g.retired
                            and g.day=(h.time_created_utc at time zone 'UTC')::date)
            """, admin))
        {
            Assert.Equal(true, await publication.ExecuteScalarAsync(ct));
        }
        await using (var writer = await fixture.Pg.OpenAsync(ct))
        await using (var writing = await writer.BeginTransactionAsync(ct))
        {
            await using var guard = new NpgsqlCommand("lock table only public.event_hot in row exclusive mode", writer, writing);
            await guard.ExecuteNonQueryAsync(ct);
            var boundedExpiry = new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
            {
                Options = "-c role=adlog_storage_lifecycle_delete -c lock_timeout=500ms"
            };
            await using var expiry = new NpgsqlConnection(boundedExpiry.ConnectionString);
            await expiry.OpenAsync(ct);
            await using var expire = new NpgsqlCommand("""
                select * from public.expire_short_storage_partitions342(@hot,@cold,@cold)
                """, expiry);
            expire.Parameters.AddWithValue("hot", DateTime.UtcNow.Date.AddDays(-14));
            expire.Parameters.AddWithValue("cold", DateTime.UtcNow.Date.AddDays(-365));
            var blocked = await Assert.ThrowsAsync<PostgresException>(() => expire.ExecuteNonQueryAsync(ct));
            Assert.Equal(PostgresErrorCodes.LockNotAvailable, blocked.SqlState);
            await writing.RollbackAsync(ct);
        }
        Assert.Equal((1L, 1L, 1L), await Counts());
        await lifecycle.ExpirePartitionsAsync(DateTime.UtcNow.Date, 1000, ct);
        Assert.Equal((0L, 1L, 1L), await Counts());
        await using (var retirement = new NpgsqlCommand("""
            select coalesce(bool_and(g.retired),false)
            from public.short_event_retirement524 published
            join public.short_event_generation524 g using(generation)
            """, admin))
        {
            Assert.Equal(true, await retirement.ExecuteScalarAsync(ct));
        }

        var repeated = Sample(1);
        repeated.Envelope["sequence"] = 2L;
        await Import(repeated);
        Assert.Equal((0L, 1L, 2L), await Counts());

        await Import(Sample(3));
        Assert.Equal((1L, 2L, 3L), await Counts());
        await lifecycle.ExpirePartitionsAsync(DateTime.UtcNow.Date, 1000, ct);

        // A later expiry of the same day must retain the earlier completed IDs too.
        repeated = Sample(1);
        repeated.Envelope["sequence"] = 4L;
        await Import(repeated);
        repeated = Sample(3);
        repeated.Envelope["sequence"] = 5L;
        await Import(repeated);
        Assert.Equal((0L, 2L, 5L), await Counts());

        var conflicting = Sample(1, eventKind: 4720);
        conflicting.Envelope["sequence"] = 6L;
        var conflict = await Assert.ThrowsAsync<DirectSourceConflict>(() => Import(conflicting));
        Assert.True(conflict.Published);
        Assert.Equal((0L, 2L, 5L), await Counts());

        var expireCold = new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
        {
            Options = "-c role=adlog_storage_lifecycle_delete"
        };
        await using (var expiry = new NpgsqlConnection(expireCold.ConnectionString))
        {
            await expiry.OpenAsync(ct);
            await using var expire = new NpgsqlCommand("select * from public.expire_short_storage_partitions342(@cutoff,@cutoff,@cutoff)", expiry);
            expire.Parameters.AddWithValue("cutoff", new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc));
            await expire.ExecuteNonQueryAsync(ct);
        }
        Assert.Equal((0L, 0L, 5L), await Counts());

        repeated = Sample(1);
        repeated.Envelope["sequence"] = 7L;
        await Import(repeated);
        Assert.Equal((0L, 0L, 6L), await Counts());

        await Import(Sample(8));
        Assert.Equal((1L, 1L, 7L), await Counts());

        async Task Import(Packet packet)
        {
            await ReceiptAsync(admin, packet, ct);
            await using var tx = await app.BeginTransactionAsync(ct);
            await ImportAsync(app, tx, worker, packet, catalog, ct);
            await tx.CommitAsync(ct);
        }

        async Task<(long Hot, long Cold, long Imported)> Counts()
        {
            await using var query = new NpgsqlCommand("""
                select (select count(*) from public.event_hot where event_kind=4624),
                       (select coalesce(sum(event_count),0)::bigint from public.event_cold_daily where event_kind=4624),
                       (select count(*) from public.sli_agent_packet_inbox where imported_at is not null)
                """, admin);
            await using var result = await query.ExecuteReaderAsync(ct);
            Assert.True(await result.ReadAsync(ct));
            return (result.GetInt64(0), result.GetInt64(1), result.GetInt64(2));
        }
    }
}
