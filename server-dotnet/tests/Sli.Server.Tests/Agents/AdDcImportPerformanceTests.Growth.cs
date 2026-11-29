using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    [Fact]
    public Task Password_event_storage_measurement_covers_native_import_and_semantics() => MeasurePasswordStorageAsync(100);

    [Fact(Explicit = true)]
    public Task Measure_storage_for_100000_password_failures() => MeasurePasswordStorageAsync(100_000);

    private async Task MeasurePasswordStorageAsync(int eventCount)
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

        var settings = new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_login")) { Pooling = true };
        await using var storage = NpgsqlDataSource.Create(settings.ConnectionString);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        var before = await RelationSizesAsync(admin, ct);
        output.WriteLine("Measured the empty PostgreSQL fixture.");
        const int packetSize = 500;
        for (int record = 1; record <= eventCount; record += packetSize)
        {
            var packet = Sample(record, Math.Min(packetSize, eventCount - record + 1), eventXml: PasswordFailureXml);
            await ReceiptAsync(admin, packet, ct);
            await using var tx = await app.BeginTransactionAsync(ct);
            await ImportAsync(app, tx, storage, packet, catalog, ct);
            await tx.CommitAsync(ct);
        }
        var imported = await RelationSizesAsync(admin, ct);
        output.WriteLine($"Imported {eventCount:N0} events.");

        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var semantic = await runtime.OpenAsync(ct);
        const string mode = SemanticRuntimeSettings.FindingsMode;
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable), mode, 128);
        long covered = 0, queued = 0, completed = 0;
        while (covered < eventCount)
        {
            var page = await SemanticProducerBackfill.RunAsync(semantic, mode, packetSize, ct);
            long scanned = page["scanned"]!.GetValue<int>();
            Assert.True(scanned > 0, $"The semantic producer stopped after scanning {covered:N0} events.");
            covered += scanned;
            queued += page["queued"]!.GetValue<int>();
            while (completed < queued)
            {
                var result = await production.ProcessOutbox(semantic, ct);
                Assert.Equal("0", result["failed"]?.ToString());
                Assert.True(long.TryParse(result["completed"]?.ToString(), out long count) && count > 0, result.ToJsonString());
                completed += count;
            }
        }
        Assert.Equal(eventCount, covered);
        Assert.True(completed > 0);

        await using (var query = new NpgsqlCommand("""
            select (select count(*) from event_hot where source_sha256 is not null and event_kind in (4625,4776)),
                   (select coalesce(sum(event_count),0)::bigint from event_cold_daily where event_kind in (4625,4776)),
                   (select count(*) from normalized_events),
                   (select count(*) from canonical_actions)
            """, admin))
        await using (var rows = await query.ExecuteReaderAsync(ct))
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(eventCount, rows.GetInt64(0));
            Assert.Equal(eventCount, rows.GetInt64(1));
            Assert.Equal(completed, rows.GetInt64(2));
            Assert.True(rows.GetInt64(3) > 0);
            output.WriteLine($"Events={eventCount}, normalized={rows.GetInt64(2)}, actions={rows.GetInt64(3)}");
        }

        var processed = await RelationSizesAsync(admin, ct);
        output.WriteLine("Table | import bytes/event | final bytes/event | final delta bytes");
        foreach (var (table, bytes) in processed.OrderByDescending(pair => pair.Value - before.GetValueOrDefault(pair.Key)))
        {
            long delta = bytes - before.GetValueOrDefault(table);
            if (delta != 0)
                output.WriteLine(FormattableString.Invariant($"{table} | {(imported.GetValueOrDefault(table) - before.GetValueOrDefault(table)) / (double)eventCount:F2} | {delta / (double)eventCount:F2} | {delta}"));
        }
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    private static async Task<Dictionary<string, long>> RelationSizesAsync(NpgsqlConnection admin, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("""
            select coalesce(pg_partition_root(c.oid)::text, c.oid::regclass::text),
                   sum(pg_total_relation_size(c.oid))::bigint
            from pg_class c join pg_namespace n on n.oid=c.relnamespace
            where n.nspname in ('public','sli_sigma') and c.relkind='r'
            group by 1
            union all select 'database',pg_database_size(current_database())
            """, admin) { CommandTimeout = 0 };
        await using var rows = await query.ExecuteReaderAsync(ct);
        var sizes = new Dictionary<string, long>(StringComparer.Ordinal);
        while (await rows.ReadAsync(ct)) sizes.Add(rows.GetString(0), rows.GetInt64(1));
        return sizes;
    }

    private static string PasswordFailureXml(int record)
    {
        int kind = record % 2 == 0 ? 4625 : 4776;
        string account = $"synthetic-user-{record / 2 % 20}";
        string data = kind == 4625
            ? $"<Data Name='TargetUserName'>{account}</Data><Data Name='TargetDomainName'>EXAMPLE</Data><Data Name='LogonType'>3</Data><Data Name='Status'>0xc000006d</Data><Data Name='SubStatus'>0xc000006a</Data><Data Name='AuthenticationPackageName'>NTLM</Data><Data Name='IpAddress'>192.0.2.17</Data><Data Name='IpPort'>{record % 16_000 + 49_152}</Data>"
            : $"<Data Name='PackageName'>MICROSOFT_AUTHENTICATION_PACKAGE_V1_0</Data><Data Name='TargetUserName'>{account}</Data><Data Name='Workstation'>synthetic-client</Data><Data Name='Status'>0xc000006a</Data>";
        return $"<Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{kind}</EventID><EventRecordID>{record}</EventRecordID><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime='2026-10-07T00:00:00Z'/><Channel>Security</Channel><Computer>{Source}</Computer></System><EventData>{data}</EventData></Event>";
    }
}
