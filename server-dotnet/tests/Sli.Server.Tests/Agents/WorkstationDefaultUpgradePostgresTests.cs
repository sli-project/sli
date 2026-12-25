using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Workstations;
using Xunit;
using Ws = Sli.Server.Workstations.Ws;

namespace Sli.Server.Tests.Agents;

[Collection("Semantic producer environment")]
public sealed class WorkstationDefaultUpgradePostgresTests
{
    [Fact]
    public async Task AcceptedPacketIsImportedBeforeTheSettingsChange()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var station = await Station.StartAsync(ct);
        var first = await station.SendAsync(4698, ct);

        string held = await station.CheckInAsync(ct);
        await station.Consumer.RunOnceAsync(10, ct);
        Assert.Equal((true, false), await station.StateAsync(first, ct));
        Assert.Equal("2", held);
        Assert.Equal(1L, await station.EventsAsync(4698, ct));

        Assert.Equal("3", await station.CheckInAsync(ct));
        var second = await station.SendAsync(4720, ct);
        await station.Consumer.RunOnceAsync(10, ct);
        Assert.Equal((true, false), await station.StateAsync(second, ct));
        Assert.Equal(1L, await station.EventsAsync(4720, ct));
    }

    [Fact]
    public async Task StuckPacketHoldsTheChangeOnlyUntilALaterOneIsImported()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var station = await Station.StartAsync(ct);
        var stuck = await station.SendAsync(4698, ct);
        // The consumer refuses this one on every pass, without a quarantine row.
        await Ws.Exec(station.Owner, """
            update sli_agent_packet_inbox set envelope=jsonb_set(envelope,'{packet_id}',to_jsonb(gen_random_uuid()::text))
              where packet_id=@p0
            """, ct, stuck);
        await station.Consumer.RunOnceAsync(10, ct);
        var later = await station.SendAsync(4698, ct);
        Assert.Equal("2", await station.CheckInAsync(ct));

        await station.Consumer.RunOnceAsync(10, ct);
        Assert.Equal((true, false), await station.StateAsync(later, ct));
        Assert.Equal((false, false), await station.StateAsync(stuck, ct));
        Assert.Equal("3", await station.CheckInAsync(ct));
    }

    [Fact]
    public async Task PacketsThatWillNotBeImportedDoNotHoldTheChange()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var station = await Station.StartAsync(ct);
        var quarantined = await station.SendAsync(4698, ct);
        var disabled = await station.SendAsync(4698, ct);
        var otherAgent = await station.SendAsync(4698, ct);
        var otherModule = await station.SendAsync(4698, ct);
        await Ws.Exec(station.Owner, """
            insert into public.sli_agent_packet_quarantine(packet_id,reason_code,event_ordinal)
              values(@p0,'source_event_allocation_hash_mismatch',0);
            update sli_agent_packet_inbox set module_disabled_at=clock_timestamp() where packet_id=@p1;
            update sli_agent_packet_inbox set envelope=jsonb_set(envelope,'{agent_id}',to_jsonb(gen_random_uuid()::text)) where packet_id=@p2;
            update sli_agent_packet_inbox set envelope=jsonb_set(envelope,'{module_id}','"sli.windows.ad-dc"') where packet_id=@p3;
            """, ct, quarantined, disabled, otherAgent, otherModule);

        Assert.Equal("3", await station.CheckInAsync(ct));
    }

    [Fact]
    public async Task ModuleTurnedOffByTheAdministratorStillDisablesThePacket()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var station = await Station.StartAsync(ct);
        var packet = await station.SendAsync(4698, ct);
        await station.TurnOffAsync(ct);

        await station.CheckInAsync(ct);
        await station.Consumer.RunOnceAsync(10, ct);
        Assert.Equal((false, true), await station.StateAsync(packet, ct));
        Assert.Equal(0L, await station.EventsAsync(4698, ct));
    }

    [Fact]
    public async Task IntakeWaitsForTheChangingCheckInAndIsAskedToRetry()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var station = await Station.StartAsync(ct);
        var old = station.Make(4698);
        await using var checkInDb = await station.OpenAsync(ct);
        await using var intakeDb = await station.OpenAsync(ct);
        await using var checkIn = await checkInDb.BeginTransactionAsync(ct);
        Assert.Equal("3", await station.CheckInAsync(checkInDb, checkIn, ct));

        await using var intake = await intakeDb.BeginTransactionAsync(ct);
        var receiving = station.ReceiveAsync(intakeDb, intake, old, ct);
        await station.WaitForLockAsync(intakeDb.ProcessID, receiving, ct);
        await checkIn.CommitAsync(ct);
        var receipt = await receiving;
        await intake.CommitAsync(ct);

        Assert.Equal("retry_later", receipt["status"]!.ToString());
        Assert.Equal("3", receipt["policy_revision"]!.ToString());
        Assert.Equal(0L, await Ws.Scalar(station.Owner, "select count(*) from sli_agent_packet_inbox", ct));
    }

    [Fact]
    public async Task CheckInWaitsForTheOpenIntakeAndKeepsTheSettings()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var station = await Station.StartAsync(ct);
        var old = station.Make(4698);
        await using var intakeDb = await station.OpenAsync(ct);
        await using var checkInDb = await station.OpenAsync(ct);
        await using var intake = await intakeDb.BeginTransactionAsync(ct);
        Assert.Equal("committed", (await station.ReceiveAsync(intakeDb, intake, old, ct))["status"]!.ToString());

        await using var checkIn = await checkInDb.BeginTransactionAsync(ct);
        var checking = station.CheckInAsync(checkInDb, checkIn, ct);
        await station.WaitForLockAsync(checkInDb.ProcessID, checking, ct);
        await intake.CommitAsync(ct);
        Assert.Equal("2", await checking);
        await checkIn.CommitAsync(ct);
    }

    // An enrolled station still on the old default, on a server that already offers the new one.
    private sealed class Station : IAsyncDisposable
    {
        private const string Name = "ws-upgrade";
        private readonly SqlPostgresFixture fixture = new();
        private readonly WriteSqlPostgresTests.Certificates ca = new();
        private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private Sli.Server.Tests.Semantic.SemanticProducerPostgresTests.Admission environment = null!;
        private X509Certificate2 certificate = null!;
        private DirectAdDcRuntime storage = null!;
        private NpgsqlConnection app = null!;
        private Guid agent, host;
        private WorkstationPolicy policy = null!;
        private (string Generation, Cursor Position)? progress;
        private int sequence;

        public NpgsqlConnection Owner { get; private set; } = null!;
        public AgentWorkstationInboxConsumer Consumer { get; private set; } = null!;

        public static async Task<Station> StartAsync(CancellationToken ct)
        {
            var station = new Station();
            var fixture = station.fixture;
            await fixture.StartAsync(ct);
            station.environment = new(mode: null);
            station.environment.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "post-collection.lock"));
            station.environment.Set("SLI_PLUGIN_RUNTIME_DIR", null);
            station.environment.Set("SLI_PLUGIN_LOCK_DIR", null);
            var later = await fixture.RollbackAfterAsync(689, ct);
            station.Owner = await fixture.Pg.OpenAsync(ct);
            await Ws.Exec(station.Owner, """
                update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running'
                  where plugin_id='sli.workstations';
                insert into log_sources(name) values('Security') on conflict do nothing;
                """, ct);
            (station.agent, station.host, station.certificate, station.policy) = await AgentPacketReportPostgresTests
                .EnrollPackagedWorkstationAsync(fixture, station.Owner, station.ca.Ca, station.key, Name, ct);
            await fixture.Pg.ApplyMigrationsAsync(later.Reverse(), ct);
            await WorkerSqlPostgresTests.AuthorizeStorageAsync(station.Owner, fixture.Pg.Root, ct);
            station.app = await station.OpenAsync(ct);
            station.storage = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")),
                Path.Combine(PostCollectionPostgres.Repository(), "config", "event_catalog.json"));
            station.Consumer = new AgentWorkstationInboxConsumer(
                new WorkstationControlsPolishPostgresTests.Connections(fixture.Dsn("adlog_user")), station.storage);
            return station;
        }

        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
            await db.OpenAsync(ct);
            return db;
        }

        private Task<Sli.Server.Agents.AgentIdentity> AuthenticateAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct) =>
            new AgentIdentityService(ca.Ca).AuthenticateAsync(db, tx, certificate, false, ct);

        public async Task<string> CheckInAsync(CancellationToken ct)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var revision = await CheckInAsync(app, tx, ct);
            await tx.CommitAsync(ct);
            return revision;
        }

        // Same locks as the check-in endpoint. Returns the revision and picks up the settings, as the agent does.
        public async Task<string> CheckInAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
        {
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            var reply = await new AgentClientControlService(new AgentControlAudit(), TimeProvider.System)
                .CheckInAsync(db, tx, await AuthenticateAsync(db, tx, ct), ct, adminEvents: true);
            if (AgentPolicyAssignments.FindCurrent(reply["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId) is { } module)
                policy = WorkstationPolicy.Parse(module["config"]!.AsObject());
            return reply["policy_revision"]!.ToString();
        }

        public SignedPacket Make(int eventId)
        {
            var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
            int record = ++sequence;
            var row = new EventRow($"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
                <EventID>{eventId}</EventID><EventRecordID>{record}</EventRecordID>
                <TimeCreated SystemTime="{Iso8601.Format(now)}"/><Channel>Security</Channel>
                <Computer>{Name}</Computer></System><EventData><Data Name='SubjectUserName'>admin</Data>
                <Data Name='TaskName'>\FixtureTask</Data><Data Name='TargetDomainName'>{Name}</Data>
                <Data Name='TargetUserName'>local</Data></EventData></Event>
                """, $"bookmark-{record}");
            var sample = new WorkstationsModule(host.ToString("D"), policy, new Log(row))
                .Collect(progress is { } last ? new(last.Generation, last.Position) : null, now, "Security").Sample!;
            progress = (sample.Generation, sample.CursorAfter);
            return Packets.Make(new EcdsaPacketSigner(key), agent.ToString("D"), record, sample, now);
        }

        public async Task<JsonObject> ReceiveAsync(NpgsqlConnection db, NpgsqlTransaction tx, SignedPacket packet, CancellationToken ct)
        {
            var ingress = new AgentPacketService(TimeProvider.System,
                AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => 20L * 1024 * 1024 * 1024 },
                new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, TimeProvider.System));
            return await ingress.ReceiveAsync(db, tx, await AuthenticateAsync(db, tx, ct), certificate, packet.ToJson(), ct);
        }

        public async Task<Guid> SendAsync(int eventId, CancellationToken ct)
        {
            var packet = Make(eventId);
            await using var tx = await app.BeginTransactionAsync(ct);
            Assert.Equal("committed", (await ReceiveAsync(app, tx, packet, ct))["status"]!.ToString());
            await tx.CommitAsync(ct);
            return Guid.Parse(packet.Envelope.PacketId);
        }

        public async Task WaitForLockAsync(int pid, Task blocked, CancellationToken ct)
        {
            while (!(bool)(await Ws.Scalar(Owner, "select cardinality(pg_blocking_pids(@p0))>0", ct, pid))!)
            {
                Assert.False(blocked.IsCompleted, "the second transaction did not wait for the agent row");
                await Task.Delay(20, ct);
            }
        }

        public async Task TurnOffAsync(CancellationToken ct)
        {
            long revision = Convert.ToInt64(await Ws.Scalar(Owner, "select policy_revision from sli_agents where id=@p0", ct, agent));
            await using var tx = await app.BeginTransactionAsync(ct);
            await new AgentModuleAssignmentService(new AgentControlAudit()).AssignAsync(app, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = agent, expected_revision = revision, module_id = WorkstationsModule.ModuleId, enabled = false,
            }), "fixture-admin", ct);
            await tx.CommitAsync(ct);
        }

        public async Task<(bool Imported, bool Disabled)> StateAsync(Guid packet, CancellationToken ct) =>
            ((bool)(await Ws.Scalar(Owner, "select imported_at is not null from sli_agent_packet_inbox where packet_id=@p0", ct, packet))!,
             (bool)(await Ws.Scalar(Owner, "select module_disabled_at is not null from sli_agent_packet_inbox where packet_id=@p0", ct, packet))!);

        public async Task<long> EventsAsync(int eventId, CancellationToken ct) =>
            (long)(await Ws.Scalar(Owner, "select count(*) from event_hot where event_kind=@p0", ct, eventId))!;

        public async ValueTask DisposeAsync()
        {
            if (storage is not null) await storage.DisposeAsync();
            if (app is not null) await app.DisposeAsync();
            if (Owner is not null) await Owner.DisposeAsync();
            certificate?.Dispose();
            key.Dispose();
            ca.Dispose();
            environment?.Dispose();
            await fixture.DisposeAsync();
        }
    }

    private sealed class Log(EventRow row) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new([row]);
    }
}
