using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.Operations;
using Sli.Server.Storage.Archive;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed partial class StorageV2RuntimeAuthorizationTests
{
    sealed class ArchiveConnections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var connection = new NpgsqlConnection(fixture.Dsn("adlog_user"));
            await connection.OpenAsync(ct);
            return connection;
        }
    }

    [Fact]
    public async Task Installer_admission_renewal_survives_the_old_expiry_and_refuses_revoked_or_invalid_records()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Token, throughVersion: 579);
        const string migrationName = "580_storage_v2_admission_renewal";
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config", "postgres_migrations", migrationName + ".sql");
        await using var admin = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await admin.OpenAsync(Token);
        await using var runtime = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await runtime.OpenAsync(Token);
        var future = DateTime.UtcNow.AddHours(1);
        var oldExpiry = future.AddTicks(-(future.Ticks % TimeSpan.TicksPerSecond));
        var record = Record() with {
            Authority = "storage-v2-fresh-bootstrap/v1", AuthorizedBy = "sli-native-installer",
            AuthorizedAt = oldExpiry.AddDays(-365).AddMicroseconds(123456), ExpiresAt = oldExpiry,
            Evidence = JsonNode.Parse("""{"kind":"fresh-event-store","version":1,"database":"тест"}""")!.AsObject()
        };

        async Task SeedAsync(DirectRuntimeRecord row, bool tampered = false)
        {
            await using var cmd = new NpgsqlCommand("""
                delete from public.storage_v2_runtime_authorizations;
                insert into public.storage_v2_runtime_authorizations(route,authority,preflight_digest,authorization_digest,
                    archive_root,evidence,authorized_by,authorized_at,expires_at,revoked_at)
                values(@route,@authority,@preflight,@digest,@root,@evidence::jsonb,@owner,@issued,@expires,@revoked)
                """, admin);
            cmd.Parameters.AddWithValue("route", row.Route);
            cmd.Parameters.AddWithValue("authority", row.Authority);
            cmd.Parameters.AddWithValue("preflight", row.PreflightDigest);
            cmd.Parameters.AddWithValue("digest", tampered ? new string('0', 64) : DirectRuntimeAuthorization.Digest(row));
            cmd.Parameters.AddWithValue("root", row.ArchiveRoot);
            cmd.Parameters.AddWithValue("evidence", row.Evidence.ToJsonString());
            cmd.Parameters.AddWithValue("owner", row.AuthorizedBy);
            cmd.Parameters.AddWithValue("issued", row.AuthorizedAt);
            cmd.Parameters.AddWithValue("expires", row.ExpiresAt);
            cmd.Parameters.AddWithValue("revoked", NpgsqlTypes.NpgsqlDbType.TimestampTz, (object?)row.RevokedAt ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(Token);
        }

        async Task<DirectRuntimeAuthorization?> LoadAsync(DateTime now)
        {
            await using var tx = await runtime.BeginTransactionAsync(Token);
            return await DirectRuntimeAuthorization.LoadAsync(runtime, tx, now, Token);
        }

        async Task RefusedAsync(DateTime now) => Assert.Equal("storage_v2_admission_required",
            (await Assert.ThrowsAsync<InvalidOperationException>(() => LoadAsync(now))).Message);

        async Task<DateTime> ExpiresAsync()
        {
            await using var cmd = new NpgsqlCommand("select expires_at from public.storage_v2_runtime_authorizations", runtime);
            return Assert.IsType<DateTime>(await cmd.ExecuteScalarAsync(Token));
        }

        await SeedAsync(record);
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        Assert.NotNull(await LoadAsync(oldExpiry.AddTicks(-1)));
        await RefusedAsync(oldExpiry);
        await RefusedAsync(oldExpiry.AddTicks(1));

        await fixture.Pg.ApplyFileAsync(migration, null, Token);
        await using (var privilege = new NpgsqlCommand("select has_table_privilege(current_user,'public.storage_v2_runtime_authorizations','UPDATE')", runtime))
            Assert.False(Assert.IsType<bool>(await privilege.ExecuteScalarAsync(Token)));
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        Assert.NotNull(await LoadAsync(oldExpiry.AddTicks(-1)));
        Assert.NotNull(await LoadAsync(oldExpiry));
        Assert.NotNull(await LoadAsync(oldExpiry.AddTicks(1)));
        var renewedExpiry = await ExpiresAsync();
        Assert.True(renewedExpiry > oldExpiry);
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        Assert.Equal(renewedExpiry, await ExpiresAsync());

        var bound = record with { ArchiveRoot = ArchiveVolume.External,
            Evidence = ArchiveVolumeTests.Evidence() };
        await SeedAsync(bound);
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        Assert.True(await ExpiresAsync() > oldExpiry);
        Assert.Equal(bound.ArchiveRoot, (await LoadAsync(oldExpiry))!.ArchiveRoot);
        await using (var read = new NpgsqlCommand("select evidence::text from public.storage_v2_runtime_authorizations", runtime))
            Assert.True(JsonNode.DeepEquals(bound.Evidence, JsonNode.Parse((string)(await read.ExecuteScalarAsync(Token))!)));
        var observed = Assert.Single(await new OperationsQueries(new ArchiveConnections(fixture))
            .ReadAsync(OperationsService.ArchiveRootSql, Token))!;
        var admission = ArchiveAdmission.Validate(observed, OpsJson.Time(observed["observed_at"])!.Value.UtcDateTime);
        Assert.True(admission.Volume!.ReadOnly);
        Assert.Equal(bound.ArchiveRoot, admission.Root);

        await SeedAsync(record with { RevokedAt = oldExpiry.AddHours(-2) });
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        Assert.Equal(oldExpiry, await ExpiresAsync());
        await RefusedAsync(oldExpiry.AddTicks(-1));

        await SeedAsync(record, tampered: true);
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        Assert.Equal(oldExpiry, await ExpiresAsync());
        await RefusedAsync(oldExpiry.AddTicks(-1));

        await SeedAsync(Record() with { AuthorizedAt = record.AuthorizedAt, ExpiresAt = oldExpiry });
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        Assert.Equal(oldExpiry, await ExpiresAsync());
        Assert.NotNull(await LoadAsync(oldExpiry.AddTicks(-1)));
        await RefusedAsync(oldExpiry);

        var expired = record with { ExpiresAt = oldExpiry.AddHours(-2) };
        await SeedAsync(expired);
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        Assert.Equal(expired.ExpiresAt, await ExpiresAsync());
        await RefusedAsync(expired.ExpiresAt);

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, Token);
        await DirectRuntimeAuthorization.RenewIfDueAsync(runtime, Token);
        await RefusedAsync(expired.ExpiresAt);
    }
}
