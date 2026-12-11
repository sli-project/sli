using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Server.Agents;
using Sli.Server.Agents.Ingress;
using Sli.Server.Infrastructure;
using Sli.Server.InstallationSetup;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentPacketServiceTests
{
    private sealed class Clock(DateTimeOffset now) : TimeProvider { public override DateTimeOffset GetUtcNow() => now; }

    [Fact]
    public async Task RestoredDcResumesFromAnOlderTipAndPublishesOneTemporaryLossLine()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 577);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/578_agent_restore_epoch.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);

        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var tipAt = now.AddHours(-2);
        var agent = AdDcImportPerformanceTests.Agent;
        var host = AdDcImportPerformanceTests.Host;
        string source = AdDcImportPerformanceTests.Source;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signer = new EcdsaPacketSigner(key);
        using var cert = new CertificateRequest("CN=dc.example.test", key, HashAlgorithmName.SHA256).CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        string fingerprint = Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await AdDcImportPerformanceTests.SeedAsync(owner, fixture.Pg.Root, cert, ct, fingerprint);
        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        var identity = new AgentIdentity(agent, host, fingerprint, "active");
        var clock = new Clock(now);
        var service = new AgentPacketService(clock, new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),
            new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, clock));

        SignedPacket Packet(long sequence, int record, DateTimeOffset observed) => Packets.Make(signer, agent.ToString("D"), sequence,
            AgentPacketReportPostgresTests.CaptureSample(observed, source, host, record), observed);
        async Task<JsonObject> Receive(SignedPacket packet)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var receipt = await service.ReceiveAsync(db, tx, identity, cert, packet.ToJson(), ct);
            await tx.CommitAsync(ct);
            return receipt;
        }
        async Task AddEpoch(DateTimeOffset capturedAt, DateTimeOffset restoredAt)
        {
            await using var command = new NpgsqlCommand("insert into sli_agent_restore_epochs values(@id,@capture,@restore)", owner);
            command.Parameters.AddWithValue("id", Guid.NewGuid());
            command.Parameters.AddWithValue("capture", capturedAt);
            command.Parameters.AddWithValue("restore", restoredAt);
            await command.ExecuteNonQueryAsync(ct);
        }
        static void AssertGap(JsonObject receipt)
        {
            Assert.Equal("retry_later", receipt["status"]!.GetValue<string>());
            Assert.Equal("agent_sequence_gap", receipt["error_code"]!.GetValue<string>());
        }

        var tip = Packet(504, 23, tipAt);
        // Only the old tip survives in the restored receipt ledger.
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            var ledger = new AgentPacketLedger(db, tx);
            await ledger.StoreAsync(tip.Envelope, tip.Payload, null, AgentReceipt.Make(tip.Envelope,"committed",null,tipAt), ct);
            await tx.CommitAsync(ct);
        }
        await using (var receiptTime = new NpgsqlCommand("update sli_agent_receipts set received_at=@time where agent_id=@id", owner))
        {
            receiptTime.Parameters.AddWithValue("time", tipAt);
            receiptTime.Parameters.AddWithValue("id", agent);
            Assert.Equal(1, await receiptTime.ExecuteNonQueryAsync(ct));
        }

        var next = Packet(507, 26, now);
        AssertGap(await Receive(next));
        await AddEpoch(tipAt.AddMinutes(-1), now.AddHours(-1));
        AssertGap(await Receive(next));
        var captured = tipAt.AddMinutes(1);
        var restored = now.AddMinutes(-20);
        await AddEpoch(captured, restored);
        Assert.Equal("committed", (await Receive(next))["status"]!.GetValue<string>());
        Assert.Equal("duplicate", (await Receive(next))["status"]!.GetValue<string>());
        AssertGap(await Receive(Packet(509, 28, now)));

        await using (var proof = new NpgsqlCommand("""
            select (select jsonb_array_length(event_rows) from sli_agent_packet_inbox where packet_id=@packet),
                count(*) filter (where action='sequence_gap_accepted' and details->>'reason'='restore'),
                count(*) filter (where action='sequence_gap_authorized')
            from sli_agent_audit where target=@agent
            """, db))
        {
            proof.Parameters.AddWithValue("packet", Guid.Parse(next.Envelope.PacketId));
            proof.Parameters.AddWithValue("agent", agent.ToString("D"));
            await using var reader = await proof.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            Assert.Equal(1, reader.GetInt32(0));
            Assert.Equal(1L, reader.GetInt64(1));
            Assert.Equal(0L, reader.GetInt64(2));
        }
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"),
        }).Build();
        var database = new InstallationDatabase(new PostgresConnectionFactory(config));
        var agents = await database.ReadAsync(session => session.QueryAsync(InstallationService.Sql("setup-agents.sql"), ct), ct);
        var gap = Assert.Single(SetupCollectionHealth.View(agents, [], now)["restore_gaps"]!.AsArray())!;
        Assert.Equal(source, gap["name"]!.GetValue<string>());
        Assert.Equal(restored, DateTimeOffset.Parse(gap["restored_at"]!.GetValue<string>()));
        Assert.Equal(captured, DateTimeOffset.Parse(gap["captured_at"]!.GetValue<string>()));
        Assert.Null(SetupCollectionHealth.View(agents, [], restored.AddDays(14))["restore_gaps"]);
    }

    [Fact]
    public void Published_gaps_keep_the_missing_source_and_valid_interval()
    {
        var expiry = JsonNode.Parse("""
            {
              "sli.windows.ad-dc": {"data_gap": {"from_utc": "2026-11-21T10:21:00Z", "to_utc": "2026-11-21T10:22:00Z"}},
              "sli.ad-snapshot": {"data_gap": {"from_utc": "2026-11-21T11:00:00Z", "to_utc": "2026-11-21T10:00:00Z"}}
            }
            """);
        var gap = Assert.Single(SetupCollectionHealth.DataGaps(expiry))!;
        Assert.Equal("sli.windows.ad-dc", gap["module_id"]!.GetValue<string>());
        Assert.Equal("2026-11-21T10:21:00Z", gap["from_utc"]!.GetValue<string>());
        Assert.Equal("2026-11-21T10:22:00Z", gap["to_utc"]!.GetValue<string>());
    }

    [Fact]
    public void Published_record_gaps_keep_each_native_channel_even_without_a_delivery_outage()
    {
        var expiry = JsonNode.Parse("""
            {
              "sli.workstations": {
                "data_gap": {"from_utc": "2026-11-21T10:21:00Z", "to_utc": "2026-11-21T10:22:00Z"},
                "record_gaps": {"Security": "2026-11-21T10:22:00Z", "System": "2026-11-21T10:23:00Z"}
              }
            }
            """);
        var gaps = SetupCollectionHealth.DataGaps(expiry, TimeSpan.FromMinutes(5)).OfType<JsonObject>().ToArray();
        Assert.Equal(["Security", "System"], gaps.Select(gap => gap["channel"]!.GetValue<string>()));
        Assert.All(gaps, gap =>
        {
            Assert.Equal("sli.workstations", gap["module_id"]!.GetValue<string>());
            Assert.Equal(gap["from_utc"]!.GetValue<string>(), gap["to_utc"]!.GetValue<string>());
        });
    }

    [Fact]
    public async Task ExpiryAdvancesOnlyTheSignedNextPositionWithoutAcceptingOldData()
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture();
        await fixture.StartAsync(ct,throughVersion:340);
        string migration=Path.Combine(PostCollectionPostgres.Repository(),"config/postgres_migrations/348_agent_packet_expiry.sql");
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        // Keep the predecessor and rollback check before the current ingress runs on its complete schema.
        foreach (var pending in MigrationDirectory.Read(341))
            await fixture.Pg.ApplyFileAsync(pending.Path, null, ct);
        await using var db=new NpgsqlConnection(fixture.Dsn("adlog_user")); await db.OpenAsync(ct);
        await using var tx=await db.BeginTransactionAsync(ct);
        Guid agent=Guid.NewGuid(),host=Guid.NewGuid();
        await using(var seed=new NpgsqlCommand("insert into sli_agents(id,host_id,key_fingerprint,registration_host_name) values(@agent,@host,repeat('a',64),'dc.example.test')",db,tx))
        { seed.Parameters.AddWithValue("agent",agent); seed.Parameters.AddWithValue("host",host); await seed.ExecuteNonQueryAsync(ct); }
        var identity=new AgentIdentity(agent,host,new string('a',64),"active");
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now=Iso8601.Truncate(DateTimeOffset.UtcNow);
        using var cert=new CertificateRequest("CN=example.test",key,HashAlgorithmName.SHA256).CreateSelfSigned(now.AddDays(-1),now.AddDays(1));
        var diagnostics=new AgentIngressDiagnostics(fixture.Pg.Root,NullLogger<AgentIngressDiagnostics>.Instance,TimeProvider.System);
        AgentPacketService Service(DateTimeOffset time) => new(new Clock(time),new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),diagnostics);
        SignedPacket Make(long sequence,string before,DateTimeOffset time,string continuity="not_proven") =>
            Packets.Make(new EcdsaPacketSigner(key),agent.ToString("D"),sequence,
                new Sample("sli.heartbeat",host.ToString("D"),"heartbeat",host.ToString("D"),new Cursor("record_id",before),
                    new Cursor("record_id",sequence.ToString()),new JsonObject { ["contract"]="sli.heartbeat.v1",["status"]="alive" },ContinuityState:continuity),time);
        Task<JsonObject> Receive(SignedPacket packet,DateTimeOffset? time=null) => Service(time??now).ReceiveAsync(db,tx,identity,cert,packet.ToJson(),ct);

        var accepted=Make(1,"",now.AddDays(-10));
        Assert.Equal("committed",(await Receive(accepted,now.AddDays(-10)))["status"]!.GetValue<string>());
        Assert.Equal("duplicate",(await Receive(accepted))["status"]!.GetValue<string>());
        var expired=Make(2,"1",now.AddDays(-8));
        var refusal=await Receive(expired);
        Assert.Equal("rejected",refusal["status"]!.GetValue<string>());
        Assert.Equal("agent_packet_expired",refusal["error_code"]!.GetValue<string>());
        Assert.Null(refusal["committed_cursor"]); Assert.Null(refusal["evidence_ref"]);
        Assert.Equal("agent_packet_expired",(await Receive(expired))["error_code"]!.GetValue<string>());
        Assert.Equal("agent_sequence_conflict",(await Receive(Make(2,"1",now.AddDays(-8))))["error_code"]!.GetValue<string>());

        var ledger=new AgentPacketLedger(db,tx);
        // An unobserved old sequence cannot authorize jumping over missing packets.
        Assert.Equal("agent_packet_expired",(await Receive(Make(6,"5",now.AddDays(-8))))["error_code"]!.GetValue<string>());
        Assert.Equal(2L,(await ledger.LatestAsync(expired.Envelope,ct)).Envelope!["sequence"]!.GetValue<long>());
        var tampered=expired.ToJson(); tampered["envelope"]!["sequence"]=3;
        await Assert.ThrowsAsync<ProtocolException>(()=>Service(now).ReceiveAsync(db,tx,identity,cert,tampered,ct));
        var wrongPayload=expired.ToJson(); wrongPayload["payload"]!["status"]="changed";
        await Assert.ThrowsAsync<ProtocolException>(()=>Service(now).ReceiveAsync(db,tx,identity,cert,wrongPayload,ct));
        var reused=Make(3,"2",now,"gap");
        var reusedEnvelope=reused.Envelope with { PacketId=expired.Envelope.PacketId };
        reused=reused with { Envelope=reusedEnvelope,Signature=Convert.ToBase64String(new EcdsaPacketSigner(key).Sign(Packets.SignedMessage(reusedEnvelope))) };
        Assert.Equal("agent_packet_id_conflict",(await Receive(reused))["error_code"]!.GetValue<string>());
        Assert.Equal("agent_replay_window",(await Receive(Make(3,"2",now.AddMinutes(6))))["error_code"]!.GetValue<string>());
        Assert.Equal("agent_reset_invalid",(await Receive(Make(3,"2",now)))["error_code"]!.GetValue<string>());
        Assert.Equal("agent_cursor_mismatch",(await Receive(Make(3,"wrong",now)))["error_code"]!.GetValue<string>());
        var next=Make(3,"2",now,"gap");
        Assert.Equal("committed",(await Receive(next))["status"]!.GetValue<string>());
        Assert.Equal("duplicate",(await Receive(next))["status"]!.GetValue<string>());
        Assert.Equal("committed",(await Receive(Make(4,"3",now)))["status"]!.GetValue<string>());
        var state=await ledger.SummaryAsync(next.Envelope,ct);
        Assert.False(state!["expiry_pending"]!.GetValue<bool>());
        var gaps=SetupCollectionHealth.DataGaps(new JsonObject { ["sli.heartbeat"]=state.DeepClone() });
        Assert.Equal("sli.heartbeat",gaps[0]!["module_id"]!.GetValue<string>());
        Assert.Equal(Iso8601.Format(now.AddDays(-10)),gaps[0]!["from_utc"]!.GetValue<string>());
        Assert.Equal(Iso8601.Format(now),gaps[0]!["to_utc"]!.GetValue<string>());
        await using(var count=new NpgsqlCommand("select (select count(*) from sli_agent_receipts where agent_id=@agent),(select count(*) from sli_agent_packet_inbox where envelope->>'agent_id'=@agent::text)",db,tx))
        {
            count.Parameters.AddWithValue("agent",agent); await using var rows=await count.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct)); Assert.Equal(3L,rows.GetInt64(0)); Assert.Equal(0L,rows.GetInt64(1));
        }
        await tx.RollbackAsync(ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
