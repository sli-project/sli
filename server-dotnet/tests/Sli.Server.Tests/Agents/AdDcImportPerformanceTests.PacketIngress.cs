using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Consumer;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    [Fact]
    public async Task Lost_inbox_session_reports_the_first_import_error_and_releases_both_locks()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await PostCollectionPostgres.Sql(owner, """
            create function public.test_close_own_inbox_session() returns trigger
            language plpgsql set search_path=pg_catalog,pg_temp as $$
            begin
                perform pg_terminate_backend(pg_backend_pid());
                return new;
            end $$;
            create trigger test_close_own_inbox_session before update of imported_at on public.sli_agent_packet_inbox
            for each row when (old.imported_at is null and new.imported_at is not null)
            execute function public.test_close_own_inbox_session()
            """, ct);

        var previousError = Console.Error;
        using var log = new StringWriter();
        NpgsqlException error;
        try
        {
            Console.SetError(log);
            error = await Assert.ThrowsAnyAsync<NpgsqlException>(() => ingest.WriteAsync([
                new(4625, DateTimeOffset.UtcNow.AddSeconds(-2), "synthetic-inbox", "192.0.2.4", AccountId: 1),
            ], "Security", ct));
        }
        finally { Console.SetError(previousError); }
        var diagnostic = Assert.Single(log.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(line => line.TrimStart().StartsWith('{'))
            .Select(line => JsonNode.Parse(line))
            .Where(row => (string?)row?["code"] == AdDcProjectionFailure.Code));
        Assert.Equal("hot_events", (string?)diagnostic?["step"]);
        Assert.Equal(error.GetType().Name, (string?)diagnostic?["exception_type"]);
        Assert.Equal((error as PostgresException)?.SqlState, (string?)diagnostic?["sql_state"]);
        Assert.DoesNotContain("synthetic-inbox", diagnostic!.ToJsonString());

        await using var status = new NpgsqlCommand("""
            select count(*) filter (where i.imported_at is null and q.packet_id is null),
                   count(*) filter (where r.packet_id is not null),
                   pg_try_advisory_xact_lock(hashtextextended(@agent,0)),
                   pg_try_advisory_xact_lock(hashtext('ad_log_reports_plugin_runtime_v76'))
            from public.sli_agent_packet_inbox i
            left join public.sli_agent_receipts r on r.packet_id=i.packet_id
            left join public.sli_agent_packet_quarantine q on q.packet_id=i.packet_id
            """, owner);
        status.Parameters.AddWithValue("agent", "sli-agent-import:" + Agent.ToString("D"));
        await using var result = await status.ExecuteReaderAsync(ct);
        Assert.True(await result.ReadAsync(ct));
        Assert.Equal(1L, result.GetInt64(0));
        Assert.Equal(1L, result.GetInt64(1));
        Assert.True(result.GetBoolean(2));
        Assert.True(result.GetBoolean(3));
    }

    [Fact]
    public async Task Signed_dc_packet_counts_unknown_ntlm_names_and_keeps_other_failures()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select id,'synthetic-watch','synthetic-watch',1,sha256('synthetic-watch'::bytea)
                from storage_v2_entity_type where value='ad_user';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('qualified-ntlm-run')::uuid,'synthetic','1',1,'full',now()-interval '1 day',sha256('run'::bytea),'completed');
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                select id,'directory_accounts',now()-interval '1 day',now()-interval '1 day',sha256(natural_key::bytea),
                    '{"attributes":{"sam_account_name":"synthetic-watch"}}',md5('qualified-ntlm-run')::uuid
                from entities_v2 where natural_key='synthetic-watch';
            insert into watch_entry_versions(id,revision,identity,entity_id,collection_scope_id,owner,reason,active,active_from,expires_at,valid_from,actor_type,actor_id)
                select md5('qualified-ntlm-watch')::uuid,1,jsonb_build_object('domain_id',1,'entity_id',id,
                    'sid','S-1-5-21-100000001-200000002-300000003-1001','guid',md5(natural_key)::uuid),id,'ad-domain:1','synthetic','synthetic',
                    true,now()-interval '1 day',now()+interval '1 day',now()-interval '1 day','session',1
                from entities_v2 where natural_key='synthetic-watch';
            """, ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        await ingest.WriteAsync([
            new(4776, at, "missing-user"),
            new(4776, at, "EXAMPLE\\missing-user", "192.0.2.5"),
            new(4625, at, "missing-user", "192.0.2.5"),
            new(4776, at, "existing-user", AccountId: 1),
            new(4625, at, "existing-user", "192.0.2.5", AccountId: 1),
            new(4776, at, "EXAMPLE\\synthetic-watch"),
            new(4771, at, "missing-kerberos-user", "192.0.2.5"),
            new(4625, at, "missing-user@example.test", "192.0.2.5"),
            new(4625, at, "synthetic-watch@example.test", "192.0.2.5")
        ], "Security", ct);

        await using var command = new NpgsqlCommand("""
            select coalesce(sum(attempts) filter (where source=''),0)::bigint,
                   coalesce(sum(attempts) filter (where source='192.0.2.5'),0)::bigint
            from public.failed_logon_counts where event_kind=4776;
            select event_kind,sum(attempts)::bigint from public.failed_logon_counts
            where event_kind in (4625,4771) group by event_kind order by event_kind;
            select event_record_id,event_kind,fields::text,outcome::text from public.event_hot order by event_record_id;
            """, owner);
        await using var rows = await command.ExecuteReaderAsync(ct);
        Assert.True(await rows.ReadAsync(ct));
        Assert.Equal(1L, rows.GetInt64(0));
        Assert.Equal(1L, rows.GetInt64(1));
        Assert.True(await rows.NextResultAsync(ct));
        foreach (int kind in new[] { 4625, 4771 })
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(kind, rows.GetInt32(0));
            Assert.Equal(kind == 4625 ? 2L : 1L, rows.GetInt64(1));
        }
        Assert.True(await rows.NextResultAsync(ct));
        foreach (var (record, kind, status) in new[]
            { (4L, 4776, "0xc000006a"), (5L, 4625, "0xc000006a"), (6L, 4776, "0xc0000064"), (9L, 4625, "0xc0000064") })
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(record, rows.GetInt64(0));
            Assert.Equal(kind, rows.GetInt32(1));
            string field = kind == 4625 ? "SubStatus" : "Status";
            Assert.Equal(status, JsonNode.Parse(rows.GetString(2))![field]?.ToString());
            Assert.Equal(status, JsonNode.Parse(rows.GetString(3))![field]?.ToString());
        }
        Assert.False(await rows.ReadAsync(ct));
    }

    [Fact]
    public async Task Daytime_counting_upgrade_and_rollback_preserve_counts_and_replay()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var migrations = MigrationDirectory.Read();
        string migration = migrations.Single(item => item.Version == 555).Path;
        int previous = migrations.Where(item => item.Version < 555).Max(item => item.Version);
        await fixture.InstallAsync(ct, throughVersion: previous);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        await ingest.WriteAsync([new(4625, at, "missing-before", "192.0.2.5")], "Security", ct);
        await AssertStorageAsync(0, [1]);

        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await ingest.WriteAsync([new(4625, at, "missing-after", "192.0.2.5")], "Security", ct, replayOwner: owner);
        await AssertStorageAsync(1, [1]);

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await ingest.WriteAsync([new(4625, at, "missing-rollback", "192.0.2.5")], "Security", ct);
        await AssertStorageAsync(1, [1, 3]);

        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await ingest.WriteAsync([new(4625, at, "missing-reapplied", "192.0.2.5")], "Security", ct);
        await AssertStorageAsync(2, [1, 3]);

        async Task AssertStorageAsync(long attempts, long[] records)
        {
            await using var command = new NpgsqlCommand("""
                select (select coalesce(sum(attempts),0)::bigint from public.failed_logon_counts),
                       array(select event_record_id from public.event_hot order by event_record_id)
                """, owner);
            await using var result = await command.ExecuteReaderAsync(ct);
            Assert.True(await result.ReadAsync(ct));
            Assert.Equal(attempts, result.GetInt64(0));
            Assert.Equal(records, result.GetFieldValue<long[]>(1));
        }
    }

    [Fact]
    public async Task Qualified_ntlm_migration_preserves_old_events_and_rollback_restores_classification()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        string migration = MigrationDirectory.Read(540).Single(item => item.Version == 540).Path;
        await fixture.RollbackAfterAsync(539, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        await ingest.WriteAsync([new(4776, at, "EXAMPLE\\missing-user")], "Security", ct);
        await VerifyAsync(0, [1]);

        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await ingest.WriteAsync([new(4776, at, "missing-user@example.test")], "Security", ct);
        await VerifyAsync(1, [1]);

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await ingest.WriteAsync([new(4776, at, "EXAMPLE\\another-missing-user")], "Security", ct);
        await VerifyAsync(1, [1, 3]);

        async Task VerifyAsync(long attempts, long[] records)
        {
            await using var command = new NpgsqlCommand("""
                select (select coalesce(sum(attempts),0)::bigint from public.failed_logon_counts),
                       array(select event_record_id from public.event_hot order by event_record_id)
                """, owner);
            await using var result = await command.ExecuteReaderAsync(ct);
            Assert.True(await result.ReadAsync(ct));
            Assert.Equal(attempts, result.GetInt64(0));
            Assert.Equal(records, result.GetFieldValue<long[]>(1));
        }
    }

    internal sealed partial class VolumeIngest : IAsyncDisposable
    {
        private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly WriteSqlPostgresTests.Certificates certificates = new();
        private readonly Dictionary<string, long> positions = [];
        private X509Certificate2? peer;
        private WebApplicationFactory<Program>? app;
        private HttpClient? client;
        private DirectAdDcRuntime? storage;
        private AgentWorkstationInboxConsumer consumer = null!;
        private AdDcConfig config = null!;
        private readonly EventCatalog catalog = EventCatalog.Load();
        private CapturedPosition? captured;
        private long sequence;

        internal static async Task<VolumeIngest> CreateAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
            SemanticProducerPostgresTests.Admission environment, CancellationToken ct, bool powerShell = false)
        {
            var ingest = new VolumeIngest();
            try
            {
                await ingest.StartAsync(fixture, owner, environment, ct, powerShell);
                return ingest;
            }
            catch
            {
                await ingest.DisposeAsync();
                throw;
            }
        }

        private async Task StartAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
            SemanticProducerPostgresTests.Admission environment, CancellationToken ct, bool powerShell)
        {
            string root = PostCollectionPostgres.Repository();
            environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(root, "config/plugin_packages/v3"));
            environment.Set("SLI_PLUGIN_RUNTIME_DIR", null);
            environment.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "postgres-import.queue.lock"));
            var channels = new JsonObject { ["Security"] = true, ["System"] = !powerShell, ["Directory Service"] = false };
            if (powerShell)
                foreach (string channel in DcCursor.Channels.Skip(DcCursor.LegacyChannelCount))
                    channels[channel] = channel == PowerShellLog;
            config = AdDcConfig.Parse(new JsonObject
            {
                ["source_name"] = Source, ["connect_address"] = Source, ["batch_size"] = powerShell ? 32 : 128,
                ["initial_read_hours"] = "all", ["channels"] = channels
            }, catalog);
            peer = certificates.Ca.Issue(new CertificateRequest("CN=synthetic.example.test", key, HashAlgorithmName.SHA256), Agent, Host);
            string trustPath = Path.Combine(fixture.Pg.Root, "synthetic-agent-trust.txt");
            await File.WriteAllTextAsync(trustPath, certificates.Root.ExportCertificatePem() + "\n" + certificates.Issuer.ExportCertificatePem(), ct);
            string connection = new NpgsqlConnectionStringBuilder(fixture.Dsn("adlog_user")) { Pooling = true }.ConnectionString;
            environment.Set("ConnectionStrings__Sli", connection);
            environment.Set("Sli__AgentMtlsCaFile", trustPath);
            await SeedAsync(owner, fixture.Pg.Root, peer, ct, Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())),
                TimeSpan.FromDays(7), config.ToJson());
            await PostCollectionPostgres.Sql(owner, "insert into log_sources(name) values('System') on conflict do nothing", ct);
            var settings = new Dictionary<string, string?>
            {
                ["Sli:TrustedProxies"] = "", ["Sli:AuthRequired"] = "1", ["Sli:AllowUnauthenticated"] = "0",
                ["Sli:OwnerSetup"] = "0", ["Sli:ProjectRoot"] = root,
                ["Sli:HttpRatePerMinute"] = "5000",
                ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "data-runtime"),
                ["Sli:LogDirectory"] = Path.Combine(fixture.Pg.Root, "logs-runtime"),
                ["Sli:Storage:ArchiveRoot"] = fixture.Pg.Root, ["Sli:Storage:HistoryReadMode"] = "disabled",
                ["urls"] = "http://127.0.0.1:0"
            };
            app = new WebApplicationFactory<Program>().WithWebHostBuilder(builder => builder.UseTestServer()
                .ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(settings))
                .ConfigureLogging(logging => logging.ClearProviders())
                .ConfigureServices(services =>
                {
                    services.RemoveAll<IHostedService>();
                    services.AddSingleton(certificates.Ca);
                }));
            // Inject only the transport certificate. The endpoint authenticates it and verifies the packet signature.
            client = VolumeClient(peer);
            storage = DirectAdDcRuntime.TryCreate(
                name => name == "ADLOG_STORAGE_V2_WORKER_DSN" ? fixture.Dsn("sli_storage_login") : null,
                _ => throw new InvalidOperationException(), Path.Combine(root, "config/event_catalog.json"));
            Assert.NotNull(storage);
            consumer = new AgentWorkstationInboxConsumer(app.Services.GetRequiredService<IPostgresConnectionFactory>(), storage);
        }

        private HttpClient VolumeClient(X509Certificate2 certificate) => new(app!.Server.CreateHandler(context =>
        {
            context.Features.Get<IHttpRequestFeature>()!.RawTarget = context.Request.Path;
            context.Connection.ClientCertificate = certificate;
        })) { BaseAddress = new Uri("https://localhost"), Timeout = Timeout.InfiniteTimeSpan };

        internal async Task WriteAsync(IReadOnlyList<VolumeEvent> events, string channel, CancellationToken ct,
            NpgsqlConnection? replayOwner = null)
        {
            var signer = new EcdsaPacketSigner(key);
            long previous = positions.GetValueOrDefault(channel);
            var native = events.Select((item, index) =>
            {
                long record = previous + index + 1;
                return new EventRow(item.Xml(record), $"<Bookmark Channel='{channel}' RecordId='{record}' IsCurrent='true'/>");
            }).ToArray();
            int offset = 0;
            while (offset < native.Length)
            {
                var log = new VolumeLog(native.Skip(offset).Take(config.BatchSize).ToArray());
                var now = DateTimeOffset.UtcNow;
                var module = new AdDcModule(Host.ToString("D"), config, log, catalog);
                var sample = Assert.IsType<Sample>(module.Collect(captured, now, channel).Sample);
                var packet = Packets.Make(signer, Agent.ToString("D"), ++sequence, sample, now);
                var receipt = await AgentPacketReportPostgresTests.PostAsync(client!, packet, ct);
                Assert.True(receipt["status"]?.ToString() == "committed", receipt.ToJsonString());
                var result = await consumer.RunOnceAsync(1, ct);
                Assert.True(result.Imported == 1, string.Join(", ", result.PendingReasons));
                if (replayOwner is not null && offset == 0)
                {
                    var duplicate = await AgentPacketReportPostgresTests.PostAsync(client!, packet, ct);
                    receipt["status"] = "duplicate";
                    Assert.True(JsonNode.DeepEquals(receipt, duplicate), duplicate.ToJsonString());
                    Assert.Equal(0, (await consumer.RunOnceAsync(1, ct)).Scanned);

                    await using var requeue = new NpgsqlCommand(
                        "update sli_agent_packet_inbox set imported_at=null where packet_id=@packet", replayOwner);
                    requeue.Parameters.AddWithValue("packet", Guid.Parse(packet.Envelope.PacketId));
                    Assert.Equal(1, await requeue.ExecuteNonQueryAsync(ct));
                    var replay = await consumer.RunOnceAsync(1, ct);
                    Assert.True(replay.Imported == 1, string.Join(", ", replay.PendingReasons));
                }
                int collected = sample.Payload["records"]!.AsArray().Count;
                Assert.True(collected > 0 && sample.FilteredCount == 0);
                offset += collected;
                captured = new(sample.Generation, sample.CursorAfter);
            }
            positions[channel] = previous + offset;
        }

        public async ValueTask DisposeAsync()
        {
            client?.Dispose();
            if (app is not null) await app.DisposeAsync();
            if (storage is not null) await storage.DisposeAsync();
            peer?.Dispose();
            certificates.Dispose();
            key.Dispose();
        }

        private sealed class VolumeLog(EventRow[] rows) : IEventLogSource
        {
            public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new(rows);
        }
    }
}
