using Sli.Server.Storage.Lifecycle;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Protocol;
using Sli.Server.Agents;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Agents.Ingress;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Problems;
using Sli.Server.InstallationSetup;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Reporting;
using Sli.Server.Tests.Storage;
using Xunit;
using EventXml = Sli.Agent.Core.EventXml;
using FileAuditPolicy = Sli.Agent.Core.FileAuditPolicy;

namespace Sli.Server.Tests.Agents;

public partial class FileAuditConsumerDatabaseTests
{
    private sealed class Clock(DateTimeOffset now):TimeProvider { public override DateTimeOffset GetUtcNow()=>now; }
    private static readonly Guid Agent=Guid.Parse("00000000-0000-4000-8000-000000000227");
    // Enable the future 7a branch only inside a disposable, owned cluster.
    internal static Task Enable(NpgsqlConnection db,CancellationToken ct)=>PostCollectionPostgres.Sql(db,"""
        create or replace function public.agent_module_enabled_v380(p_module text) returns boolean
        language sql stable security definer set search_path=pg_catalog,pg_temp as $$
          select p_module not in ('sli.workstations','sli.vpn-nps','sli.radius-accounting')
        $$;
        """,ct);
    private static async Task Register(NpgsqlConnection db,CancellationToken ct,string? scopeRoot=null)
    {
        var (_,_,policy)=AgentFileAuditValidatorTests.ActionPacket();
        if(scopeRoot is not null)policy.Roots[0]!["path"]=scopeRoot;
        await using var seed=new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role) values(900227,1,'files','files.example.test','file_server');
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,assigned_modules)
              values(@agent,@host,repeat('a',64),'files.example.test',@assignments);
            """,db);
        seed.Parameters.AddWithValue("agent",Agent);seed.Parameters.AddWithValue("host",AgentFileAuditValidatorTests.ActionHost);
        seed.Parameters.AddWithValue("assignments",NpgsqlDbType.Jsonb,new JsonArray(new JsonObject {
            ["module_id"]="sli.file-audit",["enabled"]=true,["config"]=policy.Value.DeepClone() }).ToJsonString());
        await seed.ExecuteNonQueryAsync(ct);
    }
    private static async Task<(Guid Id,JsonObject Envelope,JsonObject Body,JsonArray Rows)> Seed(NpgsqlConnection db,CancellationToken ct,
        string operation,int kind,int sequence=1,Action<JsonObject>? change=null)
    {
        var (e,body,_)=AgentFileAuditValidatorTests.ActionPacket(operation,kind);
        change?.Invoke(body);
        e=e with { AgentId=Agent.ToString(),Sequence=sequence,PayloadSha256=Packets.Digest(body),PayloadBytes=CanonicalJson.Length(body),
            RecordCount=body["records"]!.AsArray().Count };
        var envelope=e.ToJson();var rows=new JsonArray(body["records"]!.AsArray().Select(r=>r!["payload"]!.DeepClone()).ToArray());
        var id=Guid.Parse(e.PacketId);
        await using var seed=new NpgsqlCommand("""
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
              values(@agent,'sli.file-audit',@sequence,@packet,@hash,@envelope,@receipt);
            insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows) values(@packet,@envelope,@body,@rows);
            """,db);
        seed.Parameters.AddWithValue("agent",Agent);seed.Parameters.AddWithValue("sequence",sequence);seed.Parameters.AddWithValue("packet",id);
        seed.Parameters.AddWithValue("hash",Packets.Digest(envelope));seed.Parameters.AddWithValue("envelope",NpgsqlDbType.Jsonb,envelope.ToJsonString());
        seed.Parameters.AddWithValue("receipt",NpgsqlDbType.Jsonb,AgentReceipt.Make(e,"committed",null,DateTimeOffset.Parse(e.ObservedAtUtc)).ToJsonString());
        seed.Parameters.AddWithValue("body",NpgsqlDbType.Jsonb,body.ToJsonString());seed.Parameters.AddWithValue("rows",NpgsqlDbType.Jsonb,rows.ToJsonString());
        await seed.ExecuteNonQueryAsync(ct);return(id,envelope,body,rows);
    }
    internal static async Task<(Guid Id, string Digest)> ImportHistoricalAction(
        SqlPostgresFixture fixture, NpgsqlConnection db, CancellationToken ct)
    {
        await Register(db, ct);
        await Enable(db, ct);
        var sample = await Seed(db, ct, "write", 4663);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using var tx = await app.BeginTransactionAsync(ct);
        var step = await FileAuditInboxConsumer.ProcessNextAsync(app, tx, null, ct);
        Assert.True(step.Imported, step.PendingReason);
        await tx.CommitAsync(ct);
        return (sample.Id, Packets.Digest(sample.Envelope));
    }

    private static async Task<long> Number(NpgsqlConnection db,string sql,CancellationToken ct)
    { await using var cmd=new NpgsqlCommand(sql,db);return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct)); }
    // The problem belongs to the domain of its server: the queue shows it there and nowhere else.
    private static async Task AssertProblemDomain(NpgsqlConnection app, long problem, CancellationToken ct)
    {
        foreach (var (domain, expected) in new[] { (1L, true), (2L, false) })
        {
            await using var check = new NpgsqlCommand("select public.semantic_finding_in_domains_v265(@id,@domains)", app);
            check.Parameters.AddWithValue("id", problem);
            check.Parameters.AddWithValue("domains", new[] { domain });
            Assert.Equal(expected, (bool)(await check.ExecuteScalarAsync(ct))!);
            var queue = ProblemRepository.FindingsQueries(
                new FindingQuery(null, null, null, null, null, null, null, [domain], 50, false)
                { QueueView = "open", QueueList = true, PageQueue = true }, useQueueRead: true, useStoredRows: true);
            await using var page = new NpgsqlCommand("select count(*) from (" + queue.Page + ") q where q.id=@problem", app);
            foreach (var (name, value) in queue.Arguments) page.Parameters.AddWithValue(name, value ?? DBNull.Value);
            page.Parameters.AddWithValue("problem", problem);
            Assert.Equal(expected ? 1L : 0L, (long)(await page.ExecuteScalarAsync(ct))!);
        }
    }
    private static async Task Write(NpgsqlConnection db,Guid packet,JsonArray rows,CancellationToken ct)
    {
        await using var cmd=new NpgsqlCommand("select write_file_actions389(@packet,@rows)",db);
        cmd.Parameters.AddWithValue("packet",packet);cmd.Parameters.AddWithValue("rows",NpgsqlDbType.Jsonb,rows.ToJsonString());
        await cmd.ExecuteNonQueryAsync(ct);
    }

    [Fact]
    public async Task File_audit_resends_after_restart_or_records_unavailable_sequences_before_continuing()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 404);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Enable(owner, ct);
        await Register(owner, ct);
        var (example, payload, _) = AgentFileAuditValidatorTests.ActionPacket();
        var capturedAt = Iso8601.ParseUtc(example.ObservedAtUtc);
        var serverTime = capturedAt;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(capturedAt.AddDays(-1), capturedAt.AddDays(1));
        var identity = new AgentIdentity(Agent, AgentFileAuditValidatorTests.ActionHost, new string('a', 64), "active");
        using var state = new StorageLifecycleTests.State();

        Cursor Position(int record) => record == 0 ? Cursor.Start("bookmark") : new Cursor("bookmark", new JsonObject {
            ["record_id"] = record, ["bookmark"] = $"synthetic-{record}", ["generation"] = example.Generation,
        }.ToJsonString());
        SignedPacket Packet(int sequence)
        {
            var action = payload["records"]![0]!["payload"]!.DeepClone();
            action["record_id"] = sequence;
            var body = CollectionPacket.Make("files.example.test", "Security", example.Generation,
                new JsonObject { ["after_record_id"] = sequence == 1 ? null : JsonValue.Create(sequence - 1), ["last_record_id"] = sequence },
                [new PacketRecord("file_action", sequence, action)], "not_proven", payload["context"]!.AsObject(), capturedAt);
            return Packets.Make(new EcdsaPacketSigner(key), Agent.ToString("D"), sequence,
                new Sample(FileAuditPolicy.ModuleId, example.SourceInstanceId, example.Channel, example.Generation,
                    Position(sequence - 1), Position(sequence), body, LostCount: 0), capturedAt);
        }
        async Task<JsonObject> Send(SignedPacket packet, string? negotiation = Receipt.FileAuditRecoverySupported, bool commit = true)
        {
            var clock = new Clock(serverTime);
            var service = new AgentPacketService(clock, new AgentInboxLimits(10000,100000000,10000,100000000,10000,100000000,1000000000),
                new AgentIngressDiagnostics(state.Path, NullLogger<AgentIngressDiagnostics>.Instance, clock));
            await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
            await db.OpenAsync(ct);
            await using var tx = await db.BeginTransactionAsync(ct);
            await using var locked = new NpgsqlCommand("select id from sli_agents where id=@agent for no key update", db, tx);
            locked.Parameters.AddWithValue("agent", Agent);
            Assert.Equal(Agent, await locked.ExecuteScalarAsync(ct));
            var result = await service.ReceiveAsync(db, tx, identity, cert, packet.ToJson(), ct, negotiation);
            if (commit) await tx.CommitAsync(ct);
            return result;
        }

        var first = Packet(1);
        var second = Packet(2);
        var third = Packet(3);
        Assert.True(Receipt.IsDeliveryProof(first.Envelope, await Send(first)));
        var early = await Send(third);
        Assert.True(Receipt.IsFileAuditSequenceGap(third.Envelope, early));
        Assert.Null(early["resend"]);
        Assert.True(Receipt.IsDeliveryProof(second.Envelope, await Send(second, commit: false)));
        Assert.Equal(1, await Number(owner, "select count(*) from sli_agent_packet_inbox where imported_at is null", ct));
        serverTime += Receipt.FileAuditRetryInterval + TimeSpan.FromSeconds(1);
        Assert.Equal(2L, (await Send(third))["resend"]!["from_sequence"]!.GetValue<long>());
        Assert.True(Receipt.IsDeliveryProof(second.Envelope, await Send(second)));
        Assert.True(Receipt.IsDeliveryProof(third.Envelope, await Send(third)));
        Assert.Equal(0, await Number(owner, "select count(*) from sli_agent_audit where action='sequence_gap_accepted'", ct));

        var sixth = Packet(6);
        Assert.True(Receipt.IsFileAuditSequenceGap(sixth.Envelope, await Send(sixth)));
        serverTime += Receipt.FileAuditRetryInterval + TimeSpan.FromSeconds(1);
        Assert.Null((await Send(sixth, negotiation: null))["resend"]);
        var request = await Send(sixth, Guid.NewGuid().ToString("D"));
        Assert.Equal(4L, request["resend"]!["from_sequence"]!.GetValue<long>());
        var token = Receipt.FileAuditResendToken(sixth.Envelope, request);
        Assert.NotNull(token);
        Assert.Equal(0, await Number(owner, "select count(*) from sli_agent_audit where action='sequence_gap_accepted'", ct));
        var accepted = await Send(sixth, token.Value.ToString("D"));
        Assert.True(Receipt.HasRecordedFileAuditGap(sixth.Envelope, accepted));
        Assert.Equal("duplicate", Receipt.Status(await Send(sixth, token.Value.ToString("D"))));
        var seventh = Packet(7);
        Assert.True(Receipt.IsDeliveryProof(seventh.Envelope, await Send(seventh)));
        Assert.Equal(1, await Number(owner, "select count(*) from sli_agent_audit where action='sequence_gap_accepted'", ct));

        await using var read = new NpgsqlCommand("select packet_expiry::text from sli_agents", owner);
        var health = SetupCollectionHealth.View(new JsonArray(new JsonObject {
            ["id"] = Agent.ToString("D"), ["status"] = "active", ["packet_expiry"] = JsonNode.Parse((string)(await read.ExecuteScalarAsync(ct))!),
        }), new JsonArray(), serverTime);
        var gap = Assert.Single(health["items"]!.AsArray())!["file_audit_sequence_gap"]!;
        Assert.Equal("4", gap["from_sequence"]!.GetValue<string>());
        Assert.Equal("5", gap["to_sequence"]!.GetValue<string>());
        Assert.Equal(serverTime, Iso8601.ParseUtc(gap["accepted_at"]!.GetValue<string>()));
    }

    [Fact]
    public Task Gap_marked_file_audit_packet_recovers_the_stream_and_imports_native_actions() =>
        VerifyFileStreamAsync(superseded: false);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task Superseded_empty_packet_and_queued_events_resume_under_the_verified_revision(bool dedicated) =>
        VerifyFileStreamAsync(superseded: true, dedicated);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task Superseded_packets_expire_without_rule_actions_during_working_hours(bool dedicated) =>
        VerifyFileStreamAsync(superseded: true, dedicated, insideHours: true);

    private static async Task VerifyFileStreamAsync(bool superseded, bool dedicated = false, bool insideHours = false)
    {
        const string source = "files.example.test";
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 462);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Register(owner, ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agents set collection_policy=jsonb_set(collection_policy,'{manage_windows_audit}','true')", ct);
        var (_, _, policy) = AgentFileAuditValidatorTests.ActionPacket();
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var host = AgentFileAuditValidatorTests.ActionHost;
        var generation = host.ToString("D");
        var identity = new AgentIdentity(Agent, host, new string('a', 64), "active");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var signer = new EcdsaPacketSigner(key);
        var clock = new Clock(now);
        var service = new AgentPacketService(clock,
            new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),
            new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, clock));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var access = new CapabilityDecisionSet(true, new HashSet<string>(), new HashSet<string>(), [],
                new Dictionary<string, System.Text.Json.JsonElement>());
            await new FileAuditControlService(new AgentControlAudit()).Enqueue(app, tx, new JsonObject
            {
                ["agent_id"] = Agent.ToString("D"), ["expected_revision"] = 1, ["config"] = policy.Value.DeepClone(),
                ["enabled"] = true, ["activate_collection"] = true,
                ["command"] = new JsonObject
                {
                    ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = "explicit-apply",
                    ["action"] = "apply", ["policy_revision"] = "2", ["collection_scope_ids"] = new JsonArray("scope:files")
                }
            }, new Principal("session", 1, "admin"), access, ct);
            var report = ReportForRoot(policy, "directory", now.AddMinutes(-1));
            Assert.Equal("accepted", (await new FileAuditIngestService(null!).Ingest(
                app, tx, identity, report, ct, () => new MemoryStream()))["status"]!.ToString());
            Assert.True(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app, tx, Agent, "2", true, ct));
            await tx.CommitAsync(ct);
        }

        Sample Capture(int before, int after, DateTimeOffset observed, string continuity, string revision)
        {
            Cursor Bookmark(int record) => new("bookmark", new JsonObject
            {
                ["record_id"] = record, ["bookmark"] = $"synthetic-{record}", ["generation"] = generation
            }.ToJsonString());
            var records = new List<PacketRecord>();
            var kinds = new JsonObject();
            for (int record = before + 1; record <= after; record++)
            {
                var xml = $"""
                    <Event xmlns="{EventXml.Namespace}"><System>
                    <Provider Name="{FileAuditPolicy.Provider}"/><EventID>4663</EventID><Keywords>0x8020000000000000</Keywords>
                    <EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{observed.UtcDateTime:O}"/>
                    <Channel>Security</Channel><Computer>{source}</Computer></System><EventData>
                    <Data Name="SubjectUserSid">S-1-5-21-100000001-200000002-300000003-1001</Data>
                    <Data Name="SubjectLogonId">0x12</Data><Data Name="ProcessId">0x10</Data><Data Name="HandleId">0x44</Data>
                    <Data Name="ObjectType">File</Data><Data Name="ObjectName">C:\Files\item-{record}.txt</Data>
                    <Data Name="AccessMask">0x2</Data></EventData></Event>
                    """;
                records.Add(new PacketRecord("event_xml", record, EventXml.Parse(xml, source, "localhost", "Security")));
                kinds[record.ToString(System.Globalization.CultureInfo.InvariantCulture)] = "file";
            }
            var context = new JsonObject { ["policy_revision"] = revision, ["filtered_count"] = 0, ["lost_count"] = 0, ["read_error"] = null };
            if (kinds.Count > 0) context["object_kinds"] = kinds;
            var body = CollectionPacket.Make(source, "Security", generation,
                new JsonObject { ["after_record_id"] = before, ["last_record_id"] = after },
                records, "not_proven", context, observed);
            return new Sample(FileAuditPolicy.ModuleId, generation, "Security", generation,
                Bookmark(before), Bookmark(after), body, PolicyRevision: revision, ContinuityState: continuity, LostCount: 0);
        }
        SignedPacket Packet(int sequence, int before, int after, DateTimeOffset observed, string continuity = "not_proven", string revision = "2") =>
            Packets.Make(signer, Agent.ToString("D"), sequence, Capture(before, after, observed, continuity, revision), observed);

        var previous = Packet(superseded ? 3 : 1968, 100, 100, now.AddDays(-5), revision: superseded ? "1" : "2");
        var tip = previous.Envelope;
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt)
              values(@agent,'sli.file-audit',@sequence,@packet,@hash,@envelope,@receipt)
            """, owner))
        {
            seed.Parameters.AddWithValue("agent", Agent);
            seed.Parameters.AddWithValue("sequence", tip.Sequence);
            seed.Parameters.AddWithValue("packet", Guid.Parse(tip.PacketId));
            seed.Parameters.AddWithValue("hash", Packets.Digest(tip.ToJson()));
            seed.Parameters.AddWithValue("envelope", NpgsqlDbType.Jsonb, tip.ToJson().ToJsonString());
            seed.Parameters.AddWithValue("receipt", NpgsqlDbType.Jsonb, AgentReceipt.Make(tip, "committed", null, now.AddDays(-5)).ToJsonString());
            await seed.ExecuteNonQueryAsync(ct);
        }
        async Task<JsonObject> Send(SignedPacket packet, string? recovery = Receipt.FileAuditRecoverySupported, bool commit = true)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            await using var locked = new NpgsqlCommand("select id from sli_agents where id=@agent for no key update", app, tx);
            locked.Parameters.AddWithValue("agent", Agent);
            Assert.Equal(Agent, await locked.ExecuteScalarAsync(ct));
            var result = await service.ReceiveAsync(app, tx, identity, cert, packet.ToJson(), ct, recovery);
            if (commit) await tx.CommitAsync(ct);
            return result;
        }

        if (superseded)
        {
            // Overnight shifts belong to their starting day. Monday is day zero.
            var start = now.AddHours(-1);
            var shiftDay = insideHours ? start : start.AddDays(3);
            var weekday = ((int)shiftDay.DayOfWeek + 6) % 7;
            var calendar = new JsonObject
            {
                ["timezone"] = "UTC", ["weekdays"] = new JsonArray(weekday),
                ["start"] = start.ToString("HH:mm", System.Globalization.CultureInfo.InvariantCulture),
                ["end"] = start.AddHours(2).ToString("HH:mm", System.Globalization.CultureInfo.InvariantCulture),
                ["excluded_dates"] = new JsonArray(), ["exceptions"] = new JsonArray()
            };
            await using var setting = new NpgsqlCommand("""
                insert into platform_settings(key,value,updated_by) values ('security.working_time',@calendar,'test')
                on conflict (key) do update set value=excluded.value
                """, owner);
            setting.Parameters.AddWithValue("calendar", NpgsqlDbType.Jsonb, InstallationSettings.WorkingTime(calendar.ToJsonString()));
            await setting.ExecuteNonQueryAsync(ct);
            Assert.Equal("duplicate", Receipt.Status(await Send(previous)));
            using var queue = new Sli.Agent.Core.FilePacketQueue(Path.Combine(fixture.Pg.Root, "spool"),
                new Sli.Agent.Core.PhysicalDurableFiles(), 10000000, 86400);
            SignedPacket Enqueue(int first, int last, string revision) => queue.Capture(signer, Agent.ToString("D"),
                Capture(first, last, now, "not_proven", revision), now);
            for (int i = 0; i < 3; i++)
            {
                var acked = Enqueue(100, 100, "1");
                Assert.True(queue.Acknowledge(acked, AgentReceipt.Make(acked.Envelope, "committed", null, now)));
            }
            var empty = Enqueue(100, 100, "1");
            var oldEvents = Enqueue(100, 101, "1");
            var events = Enqueue(101, 108, "2");
            foreach (var original in new[] { empty, oldEvents, events })
            {
                var packet = original;
                var receipt = await Send(packet);
                if (packet != events)
                {
                    Assert.Equal("2", Receipt.FileAuditRestampRevision(packet.Envelope, receipt));
                    Assert.False(queue.Acknowledge(packet, receipt));
                    packet = Assert.IsType<SignedPacket>(queue.RestampFileAudit(packet, receipt, signer));
                    Assert.True(JsonNode.DeepEquals(original.Payload["records"], packet.Payload["records"]));
                    receipt = await Send(packet);
                }
                Assert.True(Receipt.IsDeliveryProof(packet.Envelope, receipt), receipt.ToJsonString());
                Assert.True(queue.Acknowledge(packet, receipt));
                await using var tx = await app.BeginTransactionAsync(ct);
                if (dedicated) {
                    var step = await FileAuditInboxConsumer.ProcessNextAsync(app, tx, null, ct);
                    Assert.Equal(Guid.Parse(packet.Envelope.PacketId), step.PacketId);
                    Assert.True(step.Imported, step.PendingReason);
                } else {
                    var step = await AgentWorkstationInboxConsumer.ProcessNextAsync(app, tx, null, ct);
                    Assert.Equal(Guid.Parse(packet.Envelope.PacketId), step.PacketId);
                    Assert.True(step.Imported, step.PendingReason);
                }
                await tx.CommitAsync(ct);
            }
            Assert.Empty(queue.Pending());
            if (insideHours)
            {
                Assert.Equal(0, await Number(owner, "select count(*) from sli_plugin_file_audit.rule_actions", ct));
                await ExpiredFilePacketsDrainAutomatically(fixture, owner, ct, linked: 0);
            }
            else
                await ExpiredFilePacketsDrainAutomatically(fixture, owner, ct, linked: 2);
            Assert.Equal(8, await Number(owner, "select count(*) from sli_plugin_file_audit.observations where event_id=4663", ct));
            Assert.Equal(8, await Number(owner, "select count(*) from sli_plugin_file_audit.actions where operation='write'", ct));
            return;
        }
        var earlier = Packet(1993, 124, 124, now.AddDays(-4));
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var observation = await new AgentSequenceRecovery(app, tx).ObserveAsync(
                identity, earlier.Envelope, tip.ToJson(), now.AddDays(-4), false, ct);
            Assert.NotNull(observation.Observation);
            await tx.CommitAsync(ct);
        }
        var stale = await Send(Packet(1969, 100, 101, now, revision: "1"));
        Assert.Equal("rejected", Receipt.Status(stale));
        Assert.Equal("2", stale["policy_revision"]!.ToString());
        Assert.Equal(Receipt.FileAuditRevisionMismatch, stale["error_reason"]!.ToString());
        Assert.False(stale["transport_advanced"]!.GetValue<bool>());
        var gap = Packet(2073, 204, 206, now, "gap");
        var request = await Send(gap);
        Assert.True(Receipt.IsFileAuditSequenceGap(gap.Envelope, request), request.ToJsonString());
        Assert.Equal(1969L, request["resend"]!["from_sequence"]!.GetValue<long>());
        var token = Receipt.FileAuditResendToken(gap.Envelope, request);
        Assert.NotNull(token);
        var unsupported = await Send(gap, recovery: null);
        Assert.True(Receipt.IsFileAuditSequenceGap(gap.Envelope, unsupported));
        Assert.Null(unsupported["resend"]);
        Assert.Equal(token, Receipt.FileAuditResendToken(gap.Envelope, await Send(gap, Guid.NewGuid().ToString("D"))));
        Assert.Equal(0, await Number(owner, "select count(*) from sli_agent_packet_inbox", ct));
        var accepted = await Send(gap, token.Value.ToString("D"));
        Assert.True(Receipt.HasRecordedFileAuditGap(gap.Envelope, accepted), accepted.ToJsonString());
        Assert.Equal("1969", accepted["sequence_gap"]!["from_sequence"]!.ToString());
        Assert.Equal("2072", accepted["sequence_gap"]!["to_sequence"]!.ToString());
        Assert.Equal("duplicate", Receipt.Status(await Send(gap, token.Value.ToString("D"))));

        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var step = await AgentWorkstationInboxConsumer.ProcessNextAsync(app, tx, null, ct);
            Assert.Equal(Guid.Parse(gap.Envelope.PacketId), step.PacketId);
            Assert.True(step.Imported, step.PendingReason);
            await tx.CommitAsync(ct);
        }
        Assert.Equal(2, await Number(owner, "select count(*) from sli_plugin_file_audit.observations where event_id=4663", ct));
        Assert.Equal(2, await Number(owner, "select count(*) from sli_plugin_file_audit.actions where operation='write'", ct));
        Assert.Equal(1, await Number(owner, "select count(*) from sli_agent_audit where action='sequence_gap_accepted'", ct));

        var invalid = await Send(Packet(2074, 206, 206, now, "gap"), commit: false);
        Assert.Equal("rejected", Receipt.Status(invalid));
        Assert.Equal("invalid_continuity", invalid["error_detail"]!.ToString());
        var next = Packet(2074, 206, 206, now);
        var nextReceipt = await Send(next);
        Assert.True(Receipt.IsDeliveryProof(next.Envelope, nextReceipt), nextReceipt.ToJsonString());
        Assert.Null(nextReceipt["sequence_gap"]);

        await using var read = new NpgsqlCommand("select packet_expiry::text from sli_agents", owner);
        var health = SetupCollectionHealth.View(new JsonArray(new JsonObject
        {
            ["id"] = Agent.ToString("D"), ["status"] = "active", ["registration_host_name"] = source,
            ["packet_expiry"] = JsonNode.Parse((string)(await read.ExecuteScalarAsync(ct))!)
        }), new JsonArray(), now);
        var item = Assert.Single(health["items"]!.AsArray())!;
        Assert.Equal(source, item["name"]!.ToString());
        var latest = item["file_audit_sequence_gap"]!;
        Assert.Equal("1969", latest["from_sequence"]!.ToString());
        Assert.Equal("2072", latest["to_sequence"]!.ToString());
    }

    [Fact]
    public async Task An_unsupported_check_waits_for_the_minimum_agent_version_and_stores_one_failure()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 424);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Register(owner, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agents set policy_revision=3,assigned_modules='[]',rights_probe='{\"agent_version\":\"26.0.136\"}'", ct);
        var (_, _, policy) = AgentFileAuditValidatorTests.ActionPacket();
        var identity = new AgentIdentity(Agent, AgentFileAuditValidatorTests.ActionHost, new string('a', 64), "active");
        var principal = new Principal("session", 1, "admin");
        var access = new CapabilityDecisionSet(true, new HashSet<string>(), new HashSet<string>(), [],
            new Dictionary<string, System.Text.Json.JsonElement>());
        var audit = new AgentControlAudit();
        var control = new FileAuditControlService(audit);
        var ingest = new FileAuditIngestService(null!);
        var now = DateTimeOffset.Parse("2026-11-25T00:08:00Z");
        var client = new AgentClientControlService(audit, new Clock(now));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using var tx = await app.BeginTransactionAsync(ct);

        async Task Enqueue(string id, int expected) => await control.Enqueue(app, tx, new JsonObject {
            ["agent_id"] = Agent.ToString(), ["expected_revision"] = expected, ["config"] = policy.Value.DeepClone(),
            ["command"] = new JsonObject {
                ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = id,
                ["action"] = "check", ["policy_revision"] = (expected + 1).ToString(), ["collection_scope_ids"] = new JsonArray("scope:files")
            }
        }, principal, access, ct);
        async Task<string?> Offered() => (await client.CheckInAsync(app, tx, identity, ct))["file_audit"]?["command"]?["command_id"]?.ToString();
        async Task ReportVersion(string version) => await client.ReportAsync(app, tx, identity, new JsonObject {
            ["applied_policy_revision"] = 4, ["collection_state"] = "active", ["agent_version"] = version
        }, ct);
        async Task Accept(JsonObject report) => Assert.Equal("accepted",
            (await ingest.Ingest(app, tx, identity, report, ct, () => new MemoryStream()))["status"]!.ToString());

        const string commandId = "unsupported-check";
        await Enqueue(commandId, 3);
        Assert.Equal(commandId, await Offered());
        var failed = ReportForRoot(policy, "directory", now, commandId, "4", "check");
        failed["snapshots"] = new JsonArray();
        failed["scopes"] = new JsonArray(new JsonObject {
            ["collection_scope_id"] = "scope:files", ["state"] = "failed", ["reason_code"] = "native_unavailable",
            ["required_masks"] = new JsonObject(), ["actual_masks"] = new JsonObject()
        });
        for (int i = 0; i < 100; i++)
        {
            failed["observed_at_utc"] = Iso8601.Format(now.AddSeconds(30 * i));
            await Accept(failed);
            Assert.Null(await Offered());
        }
        var status = await control.Status(app, tx, Agent.ToString(), principal, access, ct);
        Assert.Equal("26.0.136", status.GetProperty("check_agent_requirement").GetProperty("agent_version").GetString());
        Assert.Equal("26.0.154", status.GetProperty("check_agent_requirement").GetProperty("minimum_version").GetString());
        Assert.Equal(now, DateTimeOffset.Parse(status.GetProperty("reported_at").GetString()!));

        await ReportVersion("26.0.153");
        Assert.Null(await Offered());
        await ReportVersion("26.0.227");
        Assert.Equal(commandId, await Offered());
        var assignment = await client.CheckInAsync(app, tx, identity, ct);
        Assert.Equal("26.0.227", assignment["file_audit_retry_version"]?.ToString());
        var retry = await control.Status(app, tx, Agent.ToString(), principal, access, ct);
        Assert.Equal("pending", retry.GetProperty("state").GetString());
        // A new attempt can fail with the same reason. It is retained separately.
        failed["observed_at_utc"] = Iso8601.Format(now.AddHours(2));
        await Accept(failed);
        Assert.Null(await Offered());
        Assert.Null((await client.CheckInAsync(app, tx, identity, ct))["file_audit_retry_version"]);
        await Accept(failed);
        Assert.Null(await Offered());
        await ReportVersion("26.0.226");
        Assert.Null(await Offered());
        await ReportVersion("26.0.227");
        var selection = new JsonObject {
            ["agent_id"] = Agent.ToString(), ["source_instance_id"] = AgentFileAuditValidatorTests.ActionHost.ToString(),
            ["collection_scope_id"] = "scope:files", ["expected_revision"] = 4
        };
        var viewer = new Principal("session", 2, "viewer");
        var denied = await Assert.ThrowsAsync<AgentControlException>(() => control.CheckResource(app, tx, selection, viewer,
            new CapabilityDecisionSet(false, new HashSet<string>(), new HashSet<string>(), [],
                new Dictionary<string, System.Text.Json.JsonElement>()), ct));
        Assert.Equal("file_audit_request_denied", denied.Message);
        var selected = await control.CheckResource(app, tx, selection, principal, access, ct);
        var nextCommand = selected.GetProperty("command_id").GetString();
        Assert.NotEqual(commandId, nextCommand);
        Assert.Equal(nextCommand, await Offered());
        var stale = await Assert.ThrowsAsync<AgentControlException>(() => control.CheckResource(app, tx, selection, principal, access, ct));
        Assert.Equal("agent_policy_revision_conflict", stale.Message);
        await tx.CommitAsync(ct);
        Assert.Equal(2, await Number(owner, "select count(*) from sli_plugin_file_audit.audit_receipts where command_id='unsupported-check'", ct));
    }

    [Fact]
    public async Task Check_receipt_retention_keeps_the_first_and_last_legacy_failure_and_new_attempts()
    {
        const int version = 445;
        var ct = TestContext.Current.CancellationToken;
        int previous = MigrationDirectory.Read().Where(m => m.Version < version).Max(m => m.Version);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: previous);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into sli_plugin_file_audit.audit_commands values
                ('legacy-check','00000000-0000-4000-8000-000000000227','synthetic',4,'check',
                 array['scope:files'],'2026-11-25 00:00:00+00','session',1,repeat('a',64));
            insert into sli_plugin_file_audit.audit_receipts
                (receipt_id,command_id,agent_id,source_instance_id,policy_revision,action,collection_scope_id,state,observed_at,reason_code)
            select gen_random_uuid(),c.command_id,c.agent_id,c.source_instance_id,c.policy_revision,c.action,
                c.collection_scope_ids[1],'failed',c.requested_at + n * interval '1 minute',
                case when n=3 then 'unknown' else 'native_unavailable' end
            from sli_plugin_file_audit.audit_commands c cross join generate_series(1,5) n;
            """, ct);
        string migration = MigrationDirectory.Read(version).Single(m => m.Version == version).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(5, await Number(owner, "select count(*) from sli_plugin_file_audit.audit_receipts", ct));
        await PostCollectionPostgres.Sql(owner, """
            insert into sli_plugin_file_audit.audit_receipts
                (receipt_id,command_id,agent_id,source_instance_id,policy_revision,action,collection_scope_id,state,observed_at,reason_code)
            select gen_random_uuid(),c.command_id,c.agent_id,c.source_instance_id,c.policy_revision,c.action,
                c.collection_scope_ids[1],'failed',c.requested_at + n * interval '1 minute','native_unavailable'
            from sli_plugin_file_audit.audit_commands c cross join generate_series(6,8) n;
            """, ct);
        await using var maintenance = new NpgsqlConnection(fixture.Dsn("sli_storage_lifecycle_delete_login"));
        await maintenance.OpenAsync(ct);
        await PostCollectionPostgres.Sql(maintenance, "set role adlog_storage_lifecycle_delete", ct);
        Assert.Equal(1, await Number(maintenance, "select public.prune_file_audit_check_receipts431(1)", ct));
        Assert.Equal(1, await Number(maintenance, "select public.prune_file_audit_check_receipts431(1)", ct));
        Assert.Equal(0, await Number(maintenance, "select public.prune_file_audit_check_receipts431(1)", ct));
        await using var times = new NpgsqlCommand("""
            select array_agg(extract(minute from observed_at at time zone 'UTC')::integer order by observed_at)
            from sli_plugin_file_audit.audit_receipts
            """, owner);
        Assert.Equal(new[] { 1, 3, 5, 6, 7, 8 }, (int[])(await times.ExecuteScalarAsync(ct))!);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(0, await Number(owner, $"select count(*) from schema_migrations where version={version}", ct));
    }

    [Theory]
    [InlineData("partial", true)]
    [InlineData("blocked", true)]
    [InlineData("partial", false)]
    public async Task Broad_write_grants_survive_paging_and_publish_one_domain_problem(string scopeState, bool registered)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Register(owner, ct);
        if (!registered)
            await PostCollectionPostgres.Sql(owner, "delete from servers where id=900227", ct);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agents set collection_policy=jsonb_set(collection_policy,'{manage_windows_audit}','true'),
                assigned_modules=assigned_modules #- '{0,config,source_name}'
            """, ct);
        var (_, _, policy) = AgentFileAuditValidatorTests.ActionPacket();
        policy.Value.Remove("source_name");
        const string commandId = "broad-write-check";
        var identity = new AgentIdentity(Agent, AgentFileAuditValidatorTests.ActionHost, new string('a',64), "active");
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var access = new CapabilityDecisionSet(true, new HashSet<string>(), new HashSet<string>(), [],
                new Dictionary<string,System.Text.Json.JsonElement>());
            await new FileAuditControlService(new AgentControlAudit()).Enqueue(app, tx, new JsonObject {
                ["agent_id"]=Agent.ToString(), ["expected_revision"]=1, ["config"]=policy.Value.DeepClone(),
                ["enabled"]=true, ["activate_collection"]=true,
                ["command"]=new JsonObject { ["contract_id"]="sli.file-audit.audit-command.v1", ["command_id"]=commandId,
                    ["action"]="apply", ["policy_revision"]="2", ["collection_scope_ids"]=new JsonArray("scope:files") }
            }, new Principal("session",1,"admin"), access, ct);
            await tx.CommitAsync(ct);
        }

        var now = Iso8601.Truncate(DateTimeOffset.UtcNow).AddMinutes(-2);
        const string write = "D:PAI(A;OICI;0x1301bf;;;WD)";
        JsonObject Page(string scan, int page, int seconds, string dacl)
        {
            var report = ReportForRoot(policy, "directory", now.AddSeconds(seconds), commandId);
            var snapshot = report["snapshots"]![0]!.AsObject();
            snapshot["scan_id"] = scan;
            snapshot["page_number"] = page;
            snapshot["has_more"] = page == 0;
            snapshot["completeness"] = "partial";
            snapshot["share"]!["dacl"] = dacl;
            var item = snapshot["objects"]![0]!;
            item["sacl"] = "S:(AU;SA;FW;;;WD)";
            item["dacl"] = dacl;
            if (page == 1)
            {
                item["path"] = @"C:\Files\child";
                item["object_id"] = "child";
                item["object_type"] = "file";
                item["dacl"] = "D:(A;ID;0x1301bf;;;WD)";
            }
            snapshot.Remove("snapshot_id");
            snapshot.Remove("snapshot_sha256");
            var hash = Packets.Digest(snapshot);
            snapshot["snapshot_sha256"] = hash;
            snapshot["snapshot_id"] = AuthAudit.Uuid5(commandId + hash).ToString();
            var receipt = report["scopes"]![0]!;
            receipt["state"] = scopeState;
            receipt["reason_code"] = scopeState == "blocked" ? "management_disabled" : "coverage_incomplete";
            return report;
        }
        async Task Accept(JsonObject report)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var result = await new FileAuditIngestService(null!).Ingest(app, tx, identity, report, ct, () => new MemoryStream());
            Assert.Equal("accepted", result["status"]!.ToString());
            await tx.CommitAsync(ct);
        }
        var resource = new JsonObject {
            ["agent_id"]=Agent.ToString(), ["plugin_id"]="sli.file-audit",
            ["source_instance_id"]=AgentFileAuditValidatorTests.ActionHost.ToString(), ["collection_scope_id"]="scope:files"
        };
        await using (var installation = new NpgsqlCommand("select installation_id::text from semantic_default_installation", owner))
            resource["installation_id"] = (string)(await installation.ExecuteScalarAsync(ct))!;
        async Task<JsonArray> Permissions()
        {
            await using var rows = new NpgsqlCommand("""
                select (sli_plugin_file_audit.report_rows(jsonb_build_array(@root::jsonb),'permissions',
                    now()-interval '1 day',now(),null,true,null,null,null,100)->'items')::text
                """, app);
            rows.Parameters.AddWithValue("root", resource.ToJsonString());
            return JsonNode.Parse((string)(await rows.ExecuteScalarAsync(ct))!)!.AsArray();
        }

        await Accept(Page(Guid.NewGuid().ToString(), 0, 0, "D:(A;;FW;;;BA)"));
        await Accept(Page(Guid.NewGuid().ToString(), 0, 1, "unparseable"));
        const string count = "select count(*) from sli_plugin_file_audit.rule_results";
        Assert.Equal(0, await Number(owner, count, ct));
        Assert.Empty(await Permissions());

        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        var production = new SemanticProduction(null!, new(true,true,false,true,true,true), SemanticRuntimeSettings.FindingsMode, 1);
        const string published = """
            from public.findings_active where rule_code='semantic.qw.file-acl-broad-write'
            and public.is_semantic_finding_published_v1(id)
            """;
        async Task AssertVerdicts(string snapshot, string status)
        {
            await using var query = new NpgsqlCommand("""
                select public.file_acl_native_verdict_v265(@resource::jsonb,r.result_id,r.result_sha256)->>'status'
                from sli_plugin_file_audit.rule_results r
                join sli_plugin_file_audit.rule_snapshots s using(result_id)
                where s.snapshot_id=@snapshot
                """, owner);
            query.Parameters.AddWithValue("resource", resource.ToJsonString());
            query.Parameters.AddWithValue("snapshot", Guid.Parse(snapshot));
            await using var reader = await query.ExecuteReaderAsync(ct);
            for (int i = 0; i < 2; i++)
            {
                Assert.True(await reader.ReadAsync(ct));
                Assert.Equal(status, reader.GetString(0));
            }
            Assert.False(await reader.ReadAsync(ct));
        }

        long? problem = null;
        for (int round = 1; round <= 2; round++)
        {
            var scan = Guid.NewGuid().ToString();
            var first = Page(scan, 0, 10 * round, write);
            string snapshot = first["snapshots"]![0]!["snapshot_id"]!.ToString();
            await Accept(first);
            Assert.Equal(2 * round, await Number(owner, count, ct));
            await Accept(first);
            Assert.Equal(2 * round, await Number(owner, count, ct));
            await using (var links = new NpgsqlCommand("""
                select count(distinct r.result_id) from sli_plugin_file_audit.rule_results r
                join sli_plugin_file_audit.rule_snapshots s using(result_id)
                where r.rule_code='file-audit.broad-write' and s.snapshot_id=@snapshot
                """, owner))
            {
                links.Parameters.AddWithValue("snapshot", Guid.Parse(snapshot));
                Assert.Equal(2L, await links.ExecuteScalarAsync(ct));
            }
            var rows = await Permissions();
            Assert.Equal(["ntfs","smb"], rows.Select(r => r!["details"]!["layer"]!.ToString()).Order());
            Assert.All(rows, r => Assert.Equal(snapshot, r!["snapshot_id"]!.ToString()));
            await Accept(Page(scan, 1, 10 * round + 1, write));
            Assert.True(JsonNode.DeepEquals(rows, await Permissions()));
            Assert.Equal(2 * round, await Number(owner, count, ct));

            if (!registered && round == 1)
            {
                await AssertVerdicts(snapshot, "verified_excluded");
                await using var excluded = await worker.BeginTransactionAsync(ct);
                var result = await SemanticProduction.RunFileAclResource(new SemanticSession(worker, excluded), resource, ct);
                Assert.Equal(0, result.Number("jobs"));
                Assert.Equal("verified_excluded", Assert.Single(result["diagnostics"]!.AsObject()).Key);
                await excluded.CommitAsync(ct);
                Assert.Equal(0, await Number(owner, "select count(*) " + published, ct));
                await PostCollectionPostgres.Sql(owner, """
                    insert into servers(id,domain_id,hostname,fqdn,role,is_active)
                    values(900227,1,'files','files.example.test','file_server',true)
                    """, ct);
                continue;
            }
            await AssertVerdicts(snapshot, "verified");
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                var session = new SemanticSession(worker, tx);
                var page = Assert.Single(await session.QueryAsync("select public.read_file_acl_results($1::jsonb) as page", ct, resource))!["page"]!;
                Assert.True(page["diagnostics"]!.AsObject().Count == 0, page["diagnostics"]!.ToJsonString());
                Assert.Equal(["verified","verified"], page["items"]!.AsArray().Select(v => v!["status"]!.ToString()));
                var definition = DefaultDetectionDefinitions.Read()["qw.file-acl-broad-write"]!.DeepClone();
                var execution = definition["source_selector"]!["execution"]!;
                execution["resource"] = resource.DeepClone();
                string key = "default:qw.file-acl-broad-write:" + PasswordJson.Hash(execution)[..32];
                var admission = Assert.Single(await session.QueryAsync("select public.ensure_default_qw_policy($1,1,$2) as admitted",
                    ct, key, CanonicalJson.Serialize(definition, ensureAscii: false)));
                Assert.True(admission.Flag("admitted"));
                var jobs = await SemanticProduction.RunFileAclResource(session, resource, ct);
                Assert.True(jobs.Number("jobs") > 0, jobs.ToJsonString());
                await tx.CommitAsync(ct);
            }
            var risk = await production.ProcessRisk(worker, ct);
            Assert.True(risk.Number("failed") == 0 && (problem is not null || risk.Number("published") == 1), risk.ToJsonString());
            Assert.Equal(1, await Number(owner, "select count(*) " + published, ct));
            var id = await Number(owner, "select id " + published, ct);
            problem ??= id;
            Assert.Equal(problem, id);
            await using var visible = new NpgsqlCommand("""
                select public.semantic_finding_in_domains_v265(@id,array[1::bigint])
                   and not public.semantic_finding_in_domains_v265(@id,array[2::bigint])
                """, app);
            visible.Parameters.AddWithValue("id", id);
            Assert.Equal(true, await visible.ExecuteScalarAsync(ct));
            if (round == 2 && registered && scopeState == "partial")
            {
                await PostCollectionPostgres.Sql(owner,
                    "delete from sli_plugin_file_audit.audit_receipts where command_id='broad-write-check'", ct);
                await AssertVerdicts(snapshot, "snapshot_proof_mismatch");
            }
        }
    }

    [Fact]
    public async Task First_check_result_is_accepted_without_authorizing_file_events()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 410);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Register(owner, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agents set policy_revision=3,assigned_modules='[]'", ct);

        var (envelope, packet, policy) = AgentFileAuditValidatorTests.ActionPacket("permissions", 4670);
        var now = Iso8601.ParseUtc(envelope.ObservedAtUtc);
        const string commandId = "first-file-check";
        var identity = new AgentIdentity(Agent, AgentFileAuditValidatorTests.ActionHost, new string('a', 64), "active");
        var principal = new Principal("session", 1, "admin");
        var access = new CapabilityDecisionSet(true, new HashSet<string>(), new HashSet<string>(), [],
            new Dictionary<string, System.Text.Json.JsonElement>());
        var control = new FileAuditControlService(new AgentControlAudit());
        var ingest = new FileAuditIngestService(null!);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);

        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var queued = await control.Enqueue(app, tx, new JsonObject {
                ["agent_id"] = Agent.ToString(), ["expected_revision"] = 3, ["config"] = policy.Value.DeepClone(),
                ["command"] = new JsonObject {
                    ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = commandId,
                    ["action"] = "check", ["policy_revision"] = "4", ["collection_scope_ids"] = new JsonArray("scope:files")
                }
            }, principal, access, ct);
            Assert.Equal("pending", queued.GetProperty("state").GetString());
            await tx.CommitAsync(ct);
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=example.test", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        packet["context"]!["policy_revision"] = "4";
        var signed = Packets.Make(new EcdsaPacketSigner(key), Agent.ToString(), 1,
            new Sample("sli.file-audit", envelope.SourceInstanceId, "Security", envelope.Generation,
                envelope.CursorBefore, envelope.CursorAfter, packet, PolicyRevision: "4",
                ContinuityState: "not_proven", FilteredCount: 0, LostCount: 0), now);
        var clock = new Clock(now);
        var events = new AgentPacketService(clock,
            new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),
            new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, clock));
        var report = ReportForRoot(policy, "directory", now, commandId, "4", "check");

        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            Assert.False(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app, tx, Agent, "4", false, ct));
            var accepted = await ingest.Ingest(app, tx, identity, report, ct, () => new MemoryStream());
            Assert.Equal("accepted", accepted["status"]!.ToString());
            var replay = await ingest.Ingest(app, tx, identity, report, ct, () => new MemoryStream());
            Assert.Equal("accepted", replay["status"]!.ToString());

            var forged = (JsonObject)report.DeepClone();
            forged["command_id"] = "different-check";
            var error = await Assert.ThrowsAsync<AgentControlException>(() =>
                ingest.Ingest(app, tx, identity, forged, ct, () => new MemoryStream()));
            Assert.Equal("file_audit_result_invalid", error.Message);
            forged["command_id"] = commandId;
            forged["scopes"]![0]!["collection_scope_id"] = "scope:unrequested";
            error = await Assert.ThrowsAsync<AgentControlException>(() =>
                ingest.Ingest(app, tx, identity, forged, ct, () => new MemoryStream()));
            Assert.Equal("file_audit_result_invalid", error.Message);
            var rejected = await events.ReceiveAsync(app, tx, identity, cert, signed.ToJson(), ct);
            Assert.Equal("module_disabled", rejected["error_code"]!.ToString());
            Assert.False(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app, tx, Agent, "4", true, ct));

            var status = await control.Status(app, tx, Agent.ToString(), principal, access, ct);
            Assert.Equal("verified", status.GetProperty("state").GetString());
            Assert.False(status.GetProperty("may_own_audit").GetBoolean());
            await tx.CommitAsync(ct);
        }
        Assert.Equal(1, await Number(owner, "select count(*) from sli_plugin_file_audit.audit_receipts where action='check'", ct));
        Assert.Equal(1, await Number(owner, "select count(*) from sli_plugin_file_audit.access_snapshots", ct));
        Assert.Equal(0, await Number(owner, "select count(*) from sli_agent_packet_inbox", ct));

        // A native inspection failure can return a scope result for every selected root.
        var anotherRoot = policy.Roots[0]!.DeepClone();
        anotherRoot["collection_scope_id"] = "scope:another";
        anotherRoot["path"] = @"C:\Another";
        anotherRoot["share_name"] = "Another";
        policy.Roots.Add(anotherRoot);
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            const string secondCommand = "multi-scope-check";
            await control.Enqueue(app, tx, new JsonObject {
                ["agent_id"] = Agent.ToString(), ["expected_revision"] = 4, ["config"] = policy.Value.DeepClone(),
                ["command"] = new JsonObject {
                    ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = secondCommand,
                    ["action"] = "check", ["policy_revision"] = "5",
                    ["collection_scope_ids"] = new JsonArray("scope:files", "scope:another")
                }
            }, principal, access, ct);
            var failed = (JsonObject)report.DeepClone();
            failed["command_id"] = secondCommand;
            failed["policy_revision"] = "5";
            failed["snapshots"] = new JsonArray();
            failed["scopes"] = new JsonArray(new[] { "scope:files", "scope:another" }.Select(scope =>
                (JsonNode?)new JsonObject {
                    ["collection_scope_id"] = scope, ["state"] = "failed", ["reason_code"] = "native_unavailable",
                    ["required_masks"] = new JsonObject(), ["actual_masks"] = new JsonObject()
                }).ToArray());
            var stale = await Assert.ThrowsAsync<AgentControlException>(() =>
                ingest.Ingest(app, tx, identity, report, ct, () => new MemoryStream()));
            Assert.Equal("module_disabled", stale.Message);

            var firstScope = (JsonObject)failed.DeepClone();
            firstScope["scopes"]!.AsArray().RemoveAt(1);
            var firstObserved = Iso8601.Format(now.AddSeconds(1));
            firstScope["observed_at_utc"] = firstObserved;
            Assert.Equal("accepted", (await ingest.Ingest(app, tx, identity, firstScope, ct, () => new MemoryStream()))["status"]!.ToString());
            var secondScope = (JsonObject)failed.DeepClone();
            secondScope["scopes"]!.AsArray().RemoveAt(0);
            Assert.Equal("accepted", (await ingest.Ingest(app, tx, identity, secondScope, ct, () => new MemoryStream()))["status"]!.ToString());
            var status = await control.Status(app, tx, Agent.ToString(), principal, access, ct);
            Assert.Equal("failed", status.GetProperty("state").GetString());
            Assert.Equal(firstObserved, status.GetProperty("reported_at").GetString());
            Assert.Equal(2, status.GetProperty("scopes").EnumerateObject().Count());

            for (var delivery = 0; delivery < 2; delivery++)
                Assert.Equal("accepted", (await ingest.Ingest(app, tx, identity, failed, ct, () => new MemoryStream()))["status"]!.ToString());
            var verifiedScopes = (await control.Status(app, tx, Agent.ToString(), principal, access, ct)).GetProperty("scopes");
            Assert.Equal(firstObserved, verifiedScopes.GetProperty("scope:files").GetProperty("observed_at_utc").GetString());
            await tx.CommitAsync(ct);
        }
        Assert.Equal(2, await Number(owner, "select count(*) from sli_plugin_file_audit.audit_receipts where command_id='multi-scope-check'", ct));
    }

    [Fact]
    public async Task Scope_inventory_upgrade_keeps_the_discovery_request_and_names_the_registered_source()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 420);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Register(owner, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agents set policy_revision=3,assigned_modules='[]'", ct);
        var (envelope, _, policy) = AgentFileAuditValidatorTests.ActionPacket("permissions", 4670);
        policy.Value.Remove("source_name");
        var now = Iso8601.ParseUtc(envelope.ObservedAtUtc);
        var identity = new AgentIdentity(Agent, AgentFileAuditValidatorTests.ActionHost, new string('a', 64), "active");
        var control = new FileAuditControlService(new AgentControlAudit());
        var ingest = new FileAuditIngestService(null!);
        var principal = new Principal("session", 1, "admin");
        var access = new CapabilityDecisionSet(true, new HashSet<string>(), new HashSet<string>(), [],
            new Dictionary<string, System.Text.Json.JsonElement>());
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);

        async Task QueueCheck(int expectedRevision, string id)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var queued = await control.Enqueue(app, tx, new JsonObject {
                ["agent_id"] = Agent.ToString(), ["expected_revision"] = expectedRevision, ["config"] = policy.Value.DeepClone(),
                ["command"] = new JsonObject {
                    ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = id,
                    ["action"] = "check", ["policy_revision"] = (expectedRevision + 1).ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["collection_scope_ids"] = new JsonArray("scope:files")
                }
            }, principal, access, ct);
            Assert.Equal("pending", queued.GetProperty("state").GetString());
            await tx.CommitAsync(ct);
        }

        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/422_file_audit_scope_inventory.sql");
        await QueueCheck(3, "pre-upgrade-check");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(1, await Number(owner, "select count(*) from acquisition_source_instances where display_name='files.example.test' and source_kind='sli.file-audit.server'", ct));
        await using (var labels = new NpgsqlCommand("select sli_plugin_file_audit.report_roots()->0->>'source_name'", app))
            Assert.Equal("files.example.test", await labels.ExecuteScalarAsync(ct));

        // A subsequent scope save registers the host through the regular control path.
        await PostCollectionPostgres.Sql(owner, "delete from acquisition_source_instances where source_kind='sli.file-audit.server'", ct);
        const string commandId = "post-upgrade-check";
        await QueueCheck(4, commandId);
        await using (var registration = new NpgsqlCommand("select display_name from acquisition_source_instances where source_instance_id=@source", owner))
        {
            registration.Parameters.AddWithValue("source", identity.HostId.ToString("D"));
            Assert.Equal("files.example.test", await registration.ExecuteScalarAsync(ct));
        }
        await using (var privileges = new NpgsqlCommand("select has_table_privilege(current_user,'public.acquisition_source_instances','insert')", app))
            Assert.Equal(false, await privileges.ExecuteScalarAsync(ct));
        await using (var privileges = new NpgsqlCommand("select has_column_privilege(current_user,'public.sli_file_audit_smb_catalog','scope_inventory','select')", app))
            Assert.Equal(false, await privileges.ExecuteScalarAsync(ct));

        var requestId = Guid.NewGuid();
        async Task Submit(DateTimeOffset at, string dacl)
        {
            var result = ReportForRoot(policy, "directory", at, commandId, "5", "check");
            var scope = result["scopes"]![0]!;
            scope["state"] = "partial";
            scope["reason_code"] = "local_groups_unavailable:2221";
            var snapshot = result["snapshots"]![0]!.AsObject();
            snapshot["completeness"] = "partial";
            snapshot["local_groups"]!["complete"] = false;
            snapshot["share"]!["dacl"] = dacl;
            snapshot.Remove("snapshot_id");
            snapshot.Remove("snapshot_sha256");
            var hash = Packets.Digest(snapshot);
            snapshot["snapshot_sha256"] = hash;
            snapshot["snapshot_id"] = AuthAudit.Uuid5(commandId + hash).ToString();
            await using var tx = await app.BeginTransactionAsync(ct);
            Assert.Equal("accepted", (await ingest.Ingest(app, tx, identity, result, ct, () => new MemoryStream()))["status"]!.ToString());
            await tx.CommitAsync(ct);
        }
        const string dacl = "D:(A;;FA;;;SY)";
        await Submit(now, dacl);
        await FileAuditCatalog.PollAsync(app, Agent, ct);
        await using (var pending = new NpgsqlCommand("update public.sli_file_audit_smb_catalog set request_id=@request,expires_at=now()+interval '5 minutes' where agent_id=@agent", owner))
        {
            pending.Parameters.AddWithValue("request", requestId);
            pending.Parameters.AddWithValue("agent", Agent);
            Assert.Equal(1, await pending.ExecuteNonQueryAsync(ct));
        }
        await Submit(now, dacl);
        await Submit(now.AddSeconds(-1), "D:");
        Assert.Equal(requestId.ToString("D"), (await FileAuditCatalog.PollAsync(app, Agent, ct))!["request_id"]!.ToString());

        await using (var catalog = new NpgsqlCommand("""
            select source_id,inventory_revision,scope_inventory#>>'{scope:files,share_name}',
                scope_inventory#>>'{scope:files,path}',scope_inventory#>>'{scope:files,dacl}',result_status,shares::text
            from public.sli_file_audit_smb_catalog where agent_id=@agent
            """, owner))
        {
            catalog.Parameters.AddWithValue("agent", Agent);
            await using var row = await catalog.ExecuteReaderAsync(ct);
            Assert.True(await row.ReadAsync(ct));
            Assert.Equal(identity.HostId.ToString("D"), row.GetString(0));
            Assert.Equal(5, row.GetInt64(1));
            Assert.Equal("Files", row.GetString(2));
            Assert.Equal(@"C:\Files", row.GetString(3));
            Assert.Equal(dacl, row.GetString(4));
            Assert.True(row.IsDBNull(5));
            Assert.Equal("[]", row.GetString(6));
        }
        Assert.Equal(2, await Number(owner, "select count(*) from sli_plugin_file_audit.access_snapshots where completeness='partial'", ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(0, await Number(owner, "select count(*) from acquisition_source_instances where source_kind='sli.file-audit.server'", ct));
        Assert.Equal(1, await Number(owner, "select count(*) from sli_file_audit_smb_catalog where request_id is not null", ct));
        Assert.Equal(2, await Number(owner, "select count(*) from sli_plugin_file_audit.access_snapshots where completeness='partial'", ct));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task Paged_unicode_apply_publishes_110_file_writes_while_a_backfill_drains(bool configuredSourceName) =>
        PublishPagedFileWritesAsync(configuredSourceName);

    [Fact]
    public async Task Known_paths_require_an_intact_scan_and_a_live_receipt()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct,throughVersion:714);
        string migration = MigrationDirectory.Read(715).First().Path;
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,"rollback.sql"),null,ct);
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Register(owner,ct);
        var packet = await Seed(owner,ct,"write",4663);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        Assert.Equal(0,await Number(owner,"""
            select count(*) from pg_proc p cross join lateral aclexplode(p.proacl) acl
            where p.proname='rule_known_paths715' and (acl.grantee=0
                or has_function_privilege('adlog_notification_worker',p.oid,'execute'))
            """,ct));
        async Task<JsonObject> Lookup(Guid id,string paths = """["c:\\файл"]""")
        {
            await using var cmd = new NpgsqlCommand("""
                select sli_plugin_file_audit.rule_known_paths715(@agent,@packet,'scope:files',
                    '2026-12-11 UTC','2026-12-12 UTC',@paths)::text
                """,app);
            cmd.Parameters.AddWithValue("agent",Agent);
            cmd.Parameters.AddWithValue("packet",id);
            cmd.Parameters.AddWithValue("paths",NpgsqlDbType.Jsonb,paths);
            return JsonNode.Parse((string)(await cmd.ExecuteScalarAsync(ct))!)!.AsObject();
        }
        await Assert.ThrowsAsync<PostgresException>(()=>Lookup(Guid.NewGuid()));
        foreach (string invalid in new[]{"{}","[1]","["+string.Join(",",Enumerable.Repeat("\"x\"",4097))+"]"})
            await Assert.ThrowsAsync<PostgresException>(()=>Lookup(packet.Id,invalid));
        async Task Change(string sql,bool complete,int matches=1)
        {
            await PostCollectionPostgres.Sql(owner,sql,ct);
            var result = await Lookup(packet.Id);
            Assert.Equal(complete,result["complete"]!.GetValue<bool>());
            Assert.Equal(matches,result["paths"]!.AsArray().Count);
        }
        await Change("""
            insert into sli_plugin_file_audit.access_snapshots
                (snapshot_id,agent_id,source_instance_id,collection_scope_id,observed_at,contract_version,
                 completeness,snapshot_sha256,snapshot,unread_objects)
            select md5(n::text)::uuid,id,host_id::text,'scope:files','2026-12-01 UTC'::timestamptz+n*interval '1 minute',
                1,'partial',repeat('b',64),jsonb_build_object('scan_id',case when n>=3 then 'b' else 'a' end,
                'page_number',case when n>=3 then n-3 else n end,'has_more',true,'objects',case when n=0 then
                '[{"path":"C:/ФАЙЛ","object_type":"file"},{"path":"C:/Folder","object_type":"directory"}]'::jsonb
                else '[]'::jsonb end),0 from sli_agents cross join generate_series(0,514) n
            """,false,0);
        async Task AssertFinishedPagePlan()
        {
            await PostCollectionPostgres.Sql(owner,"analyze sli_plugin_file_audit.access_snapshots",ct);
            await using var cmd = new NpgsqlCommand("""
                explain (analyze, format json)
                select s.observed_at,s.snapshot_id,s.snapshot->>'scan_id',(s.snapshot->>'page_number')::int
                from sli_plugin_file_audit.access_snapshots s
                where s.agent_id=@agent and s.source_instance_id=(select host_id::text from sli_agents where id=@agent)
                  and s.collection_scope_id='scope:files' and s.observed_at<='2026-12-11 UTC'
                  and s.snapshot->'has_more'='false'::jsonb
                order by s.observed_at desc,s.snapshot_id desc limit 1
                """,owner);
            cmd.Parameters.AddWithValue("agent",Agent);
            Assert.Contains("file_audit_finished_snapshot715",(string)(await cmd.ExecuteScalarAsync(ct))!);
        }
        await AssertFinishedPagePlan();
        await Change("""
            update sli_plugin_file_audit.access_snapshots set snapshot=jsonb_set(snapshot,'{has_more}','false'),
                observed_at='2026-12-11 01:00 UTC' where snapshot->>'scan_id'='a' and snapshot->>'page_number'='2'
            """,false,0);
        await Change("""
            update sli_plugin_file_audit.access_snapshots set observed_at='2026-12-01 00:02 UTC'
            where snapshot->>'scan_id'='a' and snapshot->>'page_number'='2'
            """,true);
        await AssertFinishedPagePlan();
        await Change("update sli_plugin_file_audit.access_snapshots set unread_objects=1 where snapshot->>'page_number'='1'",false);
        await Change("""
            update sli_plugin_file_audit.access_snapshots set unread_objects=0;
            insert into sli_plugin_file_audit.actions(action_id,contract_version,agent_id,source_instance_id,
                collection_scope_id,observed_at,path,operation,outcome,projection_version,handle_id,server_process_id)
            select repeat('c',64),1,id,host_id::text,'scope:files','2026-11-30 UTC','C:/Folder','delete_right',
                'success',1,'1',2 from sli_agents
            """,true);
        await Change("update sli_plugin_file_audit.actions set observed_at='2026-12-12 UTC',path='C:/Other'",true);
        await Change("update sli_plugin_file_audit.actions set path='C:/FOLDER'",false);
        await Change("""
            insert into sli_plugin_file_audit.actions(action_id,contract_version,agent_id,source_instance_id,
                collection_scope_id,observed_at,path,operation,outcome,projection_version,handle_id,server_process_id)
            select repeat('d',64),1,id,host_id::text,'scope:files','2026-12-12 UTC','c:/folder','delete',
                'success',1,'1',2 from sli_agents
            """,true);
        await Change("update sli_plugin_file_audit.actions set handle_id=null",false);
        await Change("""
            delete from sli_plugin_file_audit.actions;
            delete from sli_plugin_file_audit.access_snapshots where snapshot->>'page_number'='1'
            """,false);
    }

    [Fact]
    public Task Known_paths_are_queried_only_when_the_window_reaches_100_files() =>
        PublishPagedFileWritesAsync(true, checkLookupThreshold:true);

    // onProblem lets another test work with the problem the detector has just published; the scenario stops there.
    internal static async Task PublishPagedFileWritesAsync(bool configuredSourceName,
        Func<SqlPostgresFixture, NpgsqlConnection, long, string, Task>? onProblem = null, bool checkLookupThreshold = false)
    {
        const string root = @"C:\SLI-Lab-Files\Обмен";
        const string commandId = "paged-unicode-apply";
        // Without a configured source_name the agent sends the source id as the packet header.
        string source = configuredSourceName ? "files.example.test" : AgentFileAuditValidatorTests.ActionHost.ToString();
        const string sid = "S-1-5-21-100000001-200000002-300000003-1001";
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct,throughVersion:461);
        await fixture.Pg.ApplyFileAsync(Path.Combine(PostCollectionPostgres.Repository(),
            "config/postgres_migrations/462_file_actions_and_problems.sql"), null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        if (!checkLookupThreshold) await SemanticOutboxThroughputPostgresTests.Seed(owner, 1, 149_998, ct);
        string lanes = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/463_semantic_outbox_lanes.sql");
        await fixture.Pg.ApplyFileAsync(lanes, null, ct);
        string episodes = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/464_file_ransom_episodes.sql");
        await Register(owner, ct, root);
        await PostCollectionPostgres.Sql(owner, "update sli_agents set collection_policy=jsonb_set(collection_policy,'{manage_windows_audit}','true')", ct);
        await PostCollectionPostgres.Sql(owner, """
            update domains set domain_sid='S-1-5-21-100000001-200000002-300000003' where id=1;
            update servers set fqdn='FILES.example.test' where id=900227;
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select 500,id,'fixture-admin','Fixture administrator',1,sha256('file-account'::bytea)
                from storage_v2_entity_type where value='ad_user';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('file-account-snapshot')::uuid,'synthetic','1',1,'full',now()-interval '1 day',sha256('file-account-snapshot'::bytea),'importing');
            insert into ad_context_sections(run_id,section_name,status,record_count)
                values(md5('file-account-snapshot')::uuid,'directory_accounts','complete',1);
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                values(500,'directory_accounts',now()-interval '1 day',now()-interval '1 day',sha256('file-account'::bytea),
                    '{"identity":{"kind":"ad_user","object_sid":"S-1-5-21-100000001-200000002-300000003-1001"},"attributes":{"sam_account_name":"FixtureAdmin"}}',
                    md5('file-account-snapshot')::uuid);
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
                values(500,1,'object_sid','S-1-5-21-100000001-200000002-300000003-1001','s-1-5-21-100000001-200000002-300000003-1001',
                    now()-interval '1 day',now()-interval '1 day',md5('file-account-snapshot')::uuid);
            update ad_context_runs set status='completed' where run_id=md5('file-account-snapshot')::uuid;
            """,ct);
        var (_, _, policy) = AgentFileAuditValidatorTests.ActionPacket();
        policy.Roots[0]!["path"] = root;
        if (!configuredSourceName)
        {
            // The configuration made by the server, on a domain controller.
            policy.Value.Remove("source_name");
            await PostCollectionPostgres.Sql(owner, """
                update sli_agents set assigned_modules=assigned_modules #- '{0,config,source_name}';
                update servers set role='domain_controller' where id=900227;
                """, ct);
        }
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        var observed = now.AddMilliseconds(-31);
        var referenceAt = now.AddHours(-8);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=example.test",key,HashAlgorithmName.SHA256).CreateSelfSigned(now.AddDays(-1),now.AddDays(1));
        var signer = new EcdsaPacketSigner(key);
        var host = AgentFileAuditValidatorTests.ActionHost;
        var generation = $"{host:D}:11111111-1111-4111-8111-111111111111";
        var identity = new AgentIdentity(Agent, host, new string('a',64), "active");
        var client = new AgentClientControlService(new AgentControlAudit(), new Clock(now));
        var service = new AgentPacketService(new Clock(now),new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),
            new AgentIngressDiagnostics(fixture.Pg.Root,NullLogger<AgentIngressDiagnostics>.Instance,new Clock(now)));
        var ingest = new FileAuditIngestService(null!);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var access = new CapabilityDecisionSet(true,new HashSet<string>(),new HashSet<string>(),[],new Dictionary<string,System.Text.Json.JsonElement>());
            await new FileAuditControlService(new AgentControlAudit()).Enqueue(app, tx, new JsonObject
            {
                ["agent_id"] = Agent.ToString(), ["expected_revision"] = 1, ["config"] = policy.Value.DeepClone(),
                ["enabled"] = true, ["activate_collection"] = true,
                ["command"] = new JsonObject { ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = commandId,
                    ["action"] = "apply", ["policy_revision"] = "2", ["collection_scope_ids"] = new JsonArray("scope:files") }
            }, new Principal("session",1,"admin"), access, ct);
            await tx.CommitAsync(ct);
        }

        string scan = Guid.NewGuid().ToString();
        string PathOf(int index) => $"{root}\\item-{index}.txt";
        JsonObject Page(int page, string scanId, int seconds)
        {
            var report = ReportForRoot(policy,"directory",referenceAt.AddSeconds(seconds),commandId);
            var snapshot = report["snapshots"]![0]!.AsObject();
            snapshot["share"]!["path"] = root;
            snapshot["scan_id"] = scanId;
            snapshot["page_number"] = page;
            snapshot["completeness"] = "partial";
            snapshot["has_more"] = page == 0;
            var objects = snapshot["objects"]!.AsArray();
            var template = objects[0]!.AsObject();
            template["path"] = root;
            var file = template.DeepClone().AsObject();
            file["object_type"] = "file";
            if (page != 0) objects.Clear();
            foreach (int index in Enumerable.Range(page * 70, 70))
            {
                var item = file.DeepClone();
                item["path"] = PathOf(index);
                item["object_id"] = $"fixture-{index}";
                objects.Add(item);
            }
            snapshot.Remove("snapshot_sha256");
            snapshot.Remove("snapshot_id");
            string digest = Packets.Digest(snapshot);
            snapshot["snapshot_sha256"] = digest;
            snapshot["snapshot_id"] = AuthAudit.Uuid5(commandId + digest).ToString();
            var scope = report["scopes"]![0]!;
            scope["actual_masks"]!["0cce922f-69ae-11d9-bed3-505054503030"] = 3;
            if (page == 0) { scope["state"] = "partial"; scope["reason_code"] = "coverage_incomplete"; }
            return report;
        }
        foreach (var (report, enabled) in new[] { (Page(0,scan,-8),false), (Page(1,Guid.NewGuid().ToString(),-7),false), (Page(1,scan,-6),true) })
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            Assert.Equal("accepted", (await ingest.Ingest(app,tx,identity,report,ct,()=>new MemoryStream()))["status"]?.ToString());
            var assignment = await client.CheckInAsync(app,tx,identity,ct);
            Assert.Equal(enabled, AgentPolicyAssignments.FindCurrent(assignment["assigned_modules"]!.AsArray(), "sli.file-audit") is not null);
            Assert.Equal(enabled, assignment["file_audit_activity"]?.GetValue<bool>() == true);
            Assert.Equal(!enabled, assignment["file_audit_retry_paged_apply"]?.GetValue<bool>() == true);
            await tx.CommitAsync(ct);
        }

        PacketRecord Row(int record, int eventId, string fields, bool failure = false, int? handle = null, string subject = sid,
            DateTimeOffset? eventTime = null, bool standaloneWrite = false)
        {
            string handleFields = standaloneWrite ? "" : $$"""
                <Data Name="SubjectLogonId">0x12</Data>
                <Data Name="ProcessId">0x10</Data><Data Name="HandleId">0x{{(handle ?? (eventId == 4660 ? record - 1 : record)):x}}</Data>
                """;
            string xml = $$"""
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
                <Provider Name="{{FileAuditPolicy.Provider}}"/><EventID>{{eventId}}</EventID><Keywords>{{(failure ? "0x8010000000000000" : "0x8020000000000000")}}</Keywords>
                <EventRecordID>{{record}}</EventRecordID><TimeCreated SystemTime="{{(eventTime ?? referenceAt).UtcDateTime:O}}"/><Channel>Security</Channel></System>
                <EventData><Data Name="SubjectUserSid">{{subject}}</Data>{{handleFields}}{{fields}}</EventData></Event>
                """;
            return new PacketRecord("event_xml", record, EventXml.Parse(xml,source,"localhost","Security"));
        }
        var rows = Enumerable.Range(0,110).Select(index => Row(index+30,4663,
            $"<Data Name=\"ObjectName\">{(index < 70 ? PathOf(index) : $@"{root}\new-{index}.txt")}</Data><Data Name=\"ObjectType\">File</Data><Data Name=\"AccessMask\">0x2</Data>")).ToList();
        rows.Add(Row(140,4660,""));
        rows.Add(Row(141,5145,$"<Data Name=\"ShareLocalPath\">{root}</Data><Data Name=\"RelativeTargetName\">item-0.txt</Data>", failure:true));
        rows.Add(Row(142,4670,$"<Data Name=\"ObjectName\">{PathOf(0)}</Data><Data Name=\"ObjectType\">File</Data>"));
        string Access(string path, string mask) =>
            $"<Data Name=\"ObjectName\">{path}</Data><Data Name=\"ObjectType\">File</Data><Data Name=\"AccessMask\">{mask}</Data>";
        const string system = "S-1-5-18";
        rows.Add(Row(143,4656,Access(PathOf(1),"0x10000"),handle:143,subject:system));
        rows.Add(Row(144,4663,Access(PathOf(1),"0x10000"),handle:143,subject:system));
        rows.Add(Row(145,4663,Access(PathOf(1)+".moved","0x80"),handle:143,subject:system));
        rows.Add(Row(146,4656,Access(PathOf(2),"0x2"),failure:true,subject:system));
        Cursor Bookmark(long last) => new("bookmark",CanonicalJson.Serialize(new JsonObject
            { ["record_id"] = last, ["bookmark"] = $"fixture-{last}", ["generation"] = generation,
              ["anchor_sha256"] = new string('b',64) }));
        JsonObject Context() => new() { ["policy_revision"] = "2", ["filtered_count"] = 0, ["lost_count"] = 0, ["read_error"] = null };
        // The rejected queue head contained 29 native Security records, all failed logons.
        var wrongEvents = CollectionPacket.Make(source,"Security",generation,
            new JsonObject { ["after_record_id"] = null, ["last_record_id"] = 29 },
            Enumerable.Range(1,29).Select(record => Row(record,4625,"",failure:true)).ToArray(),"not_proven",Context(),now);
        long? previous = 29;
        long sequence = 1;
        var cursor = Bookmark(29);
        if (checkLookupThreshold)
        {
            await fixture.Pg.ApplyMigrationsAsync(MigrationDirectory.Read(464).Select(m => m.Path),ct);
            await PostCollectionPostgres.Sql(owner,"""
                create or replace function sli_plugin_file_audit.rule_known_paths715(
                    p_agent uuid,p_packet uuid,p_scope text,p_before timestamptz,p_end timestamptz,p_paths jsonb)
                returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
                begin
                    raise exception 'known_paths_lookup_called';
                end $$;
                """,ct);
            generation = host.ToString("D");
            previous = null;
            sequence = 0;
            cursor = Cursor.Start("bookmark");
            Task ImportWrites(int first, int count)
            {
                var context = Context();
                var kinds = new JsonObject();
                context["object_kinds"] = kinds;
                var writes = Enumerable.Range(first,count).Select(i =>
                {
                    kinds[i.ToString(System.Globalization.CultureInfo.InvariantCulture)] = "file";
                    return Row(i,4663,Access(PathOf(i),"0x2"),standaloneWrite:true);
                }).ToArray();
                return ImportBurstBatch(writes,first+count-1,context);
            }
            for (int first = 1; first <= 99; first += 25)
                await ImportWrites(first,Math.Min(25,100-first));
            var error = await Assert.ThrowsAsync<PostgresException>(() => ImportWrites(100,1));
            Assert.Equal("known_paths_lookup_called",error.MessageText);
            return;
        }
        var badSample = new Sample(FileAuditPolicy.ModuleId,host.ToString(),"Security",generation,Cursor.Start("bookmark"),cursor,wrongEvents,
            PolicyRevision:"2",ContinuityState:"not_proven",FilteredCount:0,LostCount:0);
        var badPacket = Packets.Make(signer,Agent.ToString(),1,badSample,now);
        JsonObject? originalRejection = null;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var rejection = await service.ReceiveAsync(app,tx,identity,cert,badPacket.ToJson(),ct);
            Assert.Equal("rejected",rejection["status"]?.GetValue<string>());
            Assert.Equal("event_id_not_file_audit",rejection["error_reason"]?.GetValue<string>());
            Assert.True(rejection["transport_advanced"]?.GetValue<bool>());
            if (originalRejection is not null) Assert.True(JsonNode.DeepEquals(originalRejection,rejection));
            originalRejection = rejection;
            await tx.CommitAsync(ct);
        }
        Assert.Equal(0,await Number(owner,"select count(*) from sli_agent_packet_inbox",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from sli_agent_receipts",ct));
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker,"set role adlog_semantic_worker",ct);
        async Task UpgradeAfterFirstPacket()
        {
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                var sourceBinding = (await new SemanticSession(worker,tx).QueryAsync("""
                    select source from public.default_detection_sources()
                    where source#>>'{scope,plugin_id}'='sli.file-audit'
                    """,ct)).Single()!["source"]!;
                var scope = sourceBinding["scope"]!;
                var config = sourceBinding["config"]!;
                string checkpoint = Packets.Digest(new JsonObject
                {
                    ["scope"]=scope.DeepClone(), ["agent_id"]=sourceBinding["agent_id"]!.DeepClone(),
                    ["policy_revision"]=1, ["evaluation_mode"]="enabled",
                    ["source_policy_revision"]=config["policy_revision"]!.DeepClone(),
                    ["threshold"]=config["mass_operation_files"]?.DeepClone() ?? JsonValue.Create(100),
                    ["window_seconds"]=config["mass_operation_seconds"]?.DeepClone() ?? JsonValue.Create(300)
                });
                await using var legacy = new NpgsqlCommand("""
                    insert into semantic_file_ransom_episodes(episode_key,checkpoint_key,scope_json,entity_key,first_seen,last_seen,incomplete)
                    values(repeat('a',64),@checkpoint,@scope,@entity,@first,@last,true)
                    """,owner);
                legacy.Parameters.AddWithValue("checkpoint",checkpoint);
                legacy.Parameters.AddWithValue("scope",NpgsqlDbType.Jsonb,scope.ToJsonString());
                legacy.Parameters.AddWithValue("entity",Packets.Digest(new JsonArray(checkpoint,sid)));
                legacy.Parameters.AddWithValue("first",referenceAt.AddHours(-1));
                legacy.Parameters.AddWithValue("last",referenceAt.AddMinutes(-1));
                await legacy.ExecuteNonQueryAsync(ct);
                await tx.CommitAsync(ct);
            }
            await fixture.Pg.ApplyFileAsync(episodes, null, ct);
            Assert.Equal(1, await Number(owner,"select count(*) from semantic_file_ransom_episodes where incomplete and sealed",ct));
            await fixture.Pg.ApplyMigrationsAsync(MigrationDirectory.Read(465).Select(m => m.Path),ct);
        }

        foreach (var batch in rows.Chunk(25))
        {
            long last = (long)batch[^1].RecordId!.Value;
            var next = Bookmark(last);
            var context = Context();
            // The last 40 files were created after the inventory. The signed
            // readback distinguishes them from directory writes.
            var kinds = new JsonObject(batch.Where(row => row.RecordId >= 100 && row.RecordId <= 139)
                .Select(row => KeyValuePair.Create(row.RecordId!.Value.ToString(System.Globalization.CultureInfo.InvariantCulture), (JsonNode?)JsonValue.Create("file"))));
            if (kinds.Count != 0) context["object_kinds"] = kinds;
            var payload = CollectionPacket.Make(source,"Security",generation,new JsonObject { ["after_record_id"] = previous, ["last_record_id"] = last },
                batch,"not_proven",context,observed);
            var sample = new Sample("sli.file-audit",host.ToString(),"Security",generation,cursor,next,payload,
                PolicyRevision:"2",ContinuityState:sequence == 1 ? "gap" : "not_proven",FilteredCount:0,LostCount:0);
            await using var tx = await app.BeginTransactionAsync(ct);
            var receipt = await service.ReceiveAsync(app,tx,identity,cert,Packets.Make(signer,Agent.ToString(),++sequence,sample,now).ToJson(),ct);
            Assert.True(receipt["status"]?.ToString() == "committed", receipt["error_code"]?.ToString());
            var imported = await AgentWorkstationInboxConsumer.ProcessNextAsync(app,tx,null,ct);
            Assert.True(imported.Imported, imported.PendingReason);
            await tx.CommitAsync(ct);
            cursor = next;
            previous = last;
            if (sequence == 2) await UpgradeAfterFirstPacket();
        }
        Assert.Equal(sequence - 1, await Number(owner,"select count(*) from sli_agent_packet_inbox where imported_at is not null and envelope->>'module_id'='sli.file-audit'",ct));

        var heartbeat = CollectionPacket.Make(source,"Security",generation,
            new JsonObject { ["after_record_id"] = previous, ["last_record_id"] = previous },
            [],"not_proven",Context(),observed);
        var heartbeatSample = new Sample(FileAuditPolicy.ModuleId,host.ToString(),"Security",generation,cursor,cursor,heartbeat,
            PolicyRevision:"2",LostCount:0);

        // A time outside the capture budget is rejected. A lost reply must
        // return the same detail and still let older agents advance the queue.
        var stale = heartbeat.DeepClone().AsObject();
        stale["header"]!["observed_at_utc"] = Iso8601.Format(observed.AddMinutes(-3));
        var invalid = Packets.Make(signer,Agent.ToString(),++sequence,heartbeatSample with { Payload = stale },now);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var rejection = await service.ReceiveAsync(app,tx,identity,cert,invalid.ToJson(),ct);
            Assert.True(Receipt.IsFinalFileAuditRejection(invalid.Envelope,rejection));
            Assert.Equal("invalid_observation_time",rejection["error_detail"]?.GetValue<string>());
            await tx.CommitAsync(ct);
        }

        // A legacy idle read can close the transport gap without projecting an action.
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var signed = Packets.Make(signer,Agent.ToString(),++sequence,heartbeatSample with { ContinuityState = "gap" },now);
            var receipt = await service.ReceiveAsync(app,tx,identity,cert,signed.ToJson(),ct);
            Assert.True(Receipt.IsDeliveryProof(signed.Envelope,receipt),receipt["error_detail"]?.ToString());
            Assert.True(receipt["transport_gap"]?.GetValue<bool>());
            var imported = await AgentWorkstationInboxConsumer.ProcessNextAsync(app,tx,null,ct);
            Assert.True(imported.Imported,imported.PendingReason);
            await tx.CommitAsync(ct);
        }
        Assert.Equal(4, await Number(owner,"select count(distinct event_id) from sli_plugin_file_audit.observations where event_id in (4663,4660,5145,4670)",ct));
        Assert.Equal(110, await Number(owner,"select count(*) from sli_plugin_file_audit.actions where operation='write'",ct));
        Assert.Equal(4, await Number(owner,"select count(*) from sli_plugin_file_audit.actions where operation in ('delete','permissions') or outcome='failure'",ct));
        Assert.Equal(1, await Number(owner,"""
            select count(*) from sli_plugin_file_audit.rule_results where rule_code='file-audit.mass-write'
              and result#>>'{details,distinct_files}'='110' and result#>>'{details,threshold}'='100'
              and result#>>'{details,window_seconds}'='300' and finding_id is not null
            """,ct));
        // Real attested AD inputs exercise both outbox lanes. The file detector
        // uses the same outbox worker that claims the live event.
        var fresh = DateTimeOffset.UtcNow.AddSeconds(-30);
        var adEvents = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [1102, 1102, 1102],
            nativeTimestamps: [SemanticJson.Stamp(fresh.AddMinutes(-30)), SemanticJson.Stamp(fresh.AddMinutes(-29)), SemanticJson.Stamp(fresh)]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, adEvents, ct);
        var produced = await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 3, ct);
        Assert.Equal(1, produced.Number("live_queued"));
        Assert.Equal(2, produced.Number("backfill_queued"));
        Assert.Equal(150_001, await Number(owner, "select count(*) from semantic_processing_outbox where status='queued'", ct));
        // At the head of the historical lane, these rows have real source proof.
        await PostCollectionPostgres.Sql(owner, """
            update semantic_processing_outbox set available_at='1999-01-01 00:00:00+00'::timestamptz
                + source_event_id*interval '1 millisecond'
            where source_event_id>=900001
            """, ct);
        var production = new SemanticProduction(null!, new(true, true, false, true, true, true), SemanticRuntimeSettings.FindingsMode, 1);
        Assert.Equal(1, (await production.ProcessOutbox(worker, ct, prioritizeLive: true)).Number("completed"));
        Assert.Equal(adEvents[2].EventId, await Number(owner, "select source_event_id from semantic_processing_outbox where status='completed'", ct));
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var diagnostics = new DetectionDiagnostics();
            var session = new SemanticSession(worker,tx,diagnostics:diagnostics);
            var sources = await session.QueryAsync("""
                select source from public.default_detection_sources()
                where source#>>'{scope,plugin_id}'='sli.file-audit'
                """,ct);
            var sourceBinding = Assert.Single(sources)!["source"]!;
            Assert.Equal("ready",sourceBinding["ransom_policy"]?["state"]?.GetValue<string>());
            var detection = await SemanticProduction.ManagedRansom(session,sourceBinding,now,ct,diagnostics);
            var failures = new List<string>();
            diagnostics.Write("file_ransom",failures.Add);
            Assert.True(detection.Failed == 0,string.Join(Environment.NewLine,failures));
            Assert.True(detection.Jobs > 0);
            await tx.CommitAsync(ct);
        }
        Assert.Equal(2, await Number(owner,"select count(*) from semantic_file_ransom_episodes",ct));
        var risk = await production.ProcessRisk(worker, ct, fileEpisodesOnly: true);
        Assert.True(risk.Number("published") == 1, risk.ToJsonString() + " " +
            (await fixture.Pg.DiagnosticsAsync(ct)).Split('\n').LastOrDefault(line => line.Contains("ERROR:")));
        Assert.Equal(1, (await production.ProcessOutbox(worker, ct, prioritizeLive: true)).Number("completed"));
        Assert.Equal(adEvents[0].EventId, await Number(owner, "select min(source_event_id) from semantic_processing_outbox where status='completed'", ct));
        Assert.Equal(149_999, await Number(owner, "select count(*) from semantic_processing_outbox where status='queued'", ct));
        Assert.Equal(1, await Number(owner,"""
            select count(*) from public.findings_active
            where rule_code='semantic.qw.file-ransom' and public.is_semantic_finding_published_v1(id)
            """,ct));
        long problem = await Number(owner,"select id from public.findings_active where rule_code='semantic.qw.file-ransom'",ct);
        await AssertProblemDomain(app, problem, ct);
        if (onProblem is not null)
        {
            await onProblem(fixture, owner, problem, root);
            return;
        }
        if (!configuredSourceName) return;
        await PostCollectionPostgres.Sql(owner, """
            insert into sli_plugin_file_audit.actions(action_id,contract_version,agent_id,source_instance_id,
                collection_scope_id,observed_at,subject_sid,path,operation,outcome,projection_version)
            select repeat('c',64),1,agent_id,source_instance_id,collection_scope_id,observed_at,subject_sid,path,
                'access_check','success',1 from sli_plugin_file_audit.actions where operation='rename'
            """,ct);
        await FileAuditReportTests.CheckActivity(fixture,referenceAt,problem,root,ct);

        // The generation starts with a transport gap. Keep the generation and
        // the same root/account for three matching native bursts hours apart.
        Assert.Equal(0, await Number(owner,"select count(*) from semantic_file_ransom_episodes where incomplete and not sealed",ct));
        async Task ImportBurstBatch(PacketRecord[] batch, long last, JsonObject context, int lost=0)
        {
            var next = Bookmark(last);
            var payload = CollectionPacket.Make(source,"Security",generation,
                new JsonObject { ["after_record_id"] = previous, ["last_record_id"] = last },
                batch,"not_proven",context,observed);
            var sample = new Sample(FileAuditPolicy.ModuleId,host.ToString(),"Security",generation,cursor,next,payload,
                PolicyRevision:"2",ContinuityState:lost>0 ? "gap" : "not_proven",FilteredCount:0,LostCount:lost);
            await using var tx = await app.BeginTransactionAsync(ct);
            var signed = Packets.Make(signer,Agent.ToString(),++sequence,sample,now);
            var receipt = await service.ReceiveAsync(app,tx,identity,cert,signed.ToJson(),ct);
            Assert.True(receipt["status"]?.ToString() == "committed",receipt.ToJsonString());
            var imported = await AgentWorkstationInboxConsumer.ProcessNextAsync(app,tx,null,ct);
            if (!imported.Imported)
            {
                await using var read = new NpgsqlCommand("select event_rows::text from sli_agent_packet_inbox where packet_id=@packet",app,tx);
                read.Parameters.AddWithValue("packet",imported.PacketId);
                var eventRows=JsonNode.Parse((string)(await read.ExecuteScalarAsync(ct))!)!.AsArray();
                await FileAuditInboxConsumer.ImportClaimedAsync(app,tx,imported.PacketId,signed.Envelope.ToJson(),payload,eventRows,ct);
            }
            Assert.True(imported.Imported,$"{imported.PendingReason}, records ending at {last}");
            await tx.CommitAsync(ct);
            cursor = next;
            previous = last;
        }
        for (int burst = 0; burst < 3; burst++)
        {
            var end = now.AddHours(2*burst - 6);
            string folder = $@"{root}\burst-{burst}";
            int record = checked((int)previous!.Value);
            for (int firstFile = 0; firstFile < 110; firstFile += 10)
            {
                var opened = new List<PacketRecord>();
                var writes = new List<PacketRecord>();
                var types = new JsonObject();
                var at = end.AddMilliseconds(-40_000 + firstFile * 150);
                for (int file = firstFile; file < firstFile + 10; file++)
                {
                    string path = $@"{folder}\doc-{file+1:000}.txt";
                    int handle = ++record;
                    opened.Add(Row(record,4656,Access(path,"0x120196"),handle:handle,eventTime:at));
                    types[record.ToString(System.Globalization.CultureInfo.InvariantCulture)] = "file";
                }
                var openContext = Context();
                openContext["object_kinds"] = types;
                await ImportBurstBatch(opened.ToArray(),record,openContext);
                for (int i = 0; i < opened.Count; i++)
                {
                    string path = $@"{folder}\doc-{firstFile+i+1:000}.txt";
                    int handle = (int)opened[i].RecordId!.Value;
                    writes.Add(Row(++record,4663,Access(path,"0x6"),handle:handle,eventTime:at.AddMilliseconds(1)));
                }
                await ImportBurstBatch(writes.ToArray(),record,Context());
            }
            var laterRows = new List<PacketRecord>();
            var directoryRecords = new HashSet<long>();
            long witnessedDestination = 0;
            for (int file = 0; file < 110; file++)
            {
                string path = $@"{folder}\doc-{file+1:000}.txt";
                var at = end.AddMilliseconds(-20_000 + file * 10);
                int handle = record + 1;
                laterRows.Add(Row(++record,4656,Access(path,"0x120196"),handle:handle,eventTime:at));
                laterRows.Add(Row(++record,4663,Access(path,"0x6"),handle:handle,eventTime:at.AddMilliseconds(1)));
                laterRows.Add(Row(++record,4656,Access(path,"0x110080"),handle:handle,eventTime:at.AddMilliseconds(2)));
                laterRows.Add(Row(++record,4663,Access(path,"0x10000"),handle:handle,eventTime:at.AddMilliseconds(3)));
                if (file == 0)
                {
                    laterRows.Add(Row(++record,4656,Access(path+".locked","0x80"),handle:handle+20000,
                        eventTime:at.AddMilliseconds(3)));
                    witnessedDestination = record;
                }
                laterRows.Add(Row(++record,4656,Access(folder,"0x100002"),handle:handle+10000,eventTime:at.AddMilliseconds(4)));
                laterRows.Add(Row(++record,4663,Access(folder,"0x2"),handle:handle+10000,eventTime:at.AddMilliseconds(5)));
                directoryRecords.Add(record);
            }
            foreach (var batch in laterRows.Chunk(24))
            {
                long last = (long)batch[^1].RecordId!.Value;
                var context = Context();
                // The native rename can expose only the source and a parent-directory write.
                context["object_kinds"] = new JsonObject(batch.Where(row => (long)row.RecordId!.Value == witnessedDestination
                        || directoryRecords.Contains((long)row.RecordId.Value))
                    .Select(row => KeyValuePair.Create(row.RecordId!.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
                        (JsonNode?)JsonValue.Create((long)row.RecordId.Value == witnessedDestination ? "file" : "directory"))));
                await ImportBurstBatch(batch,last,context);
            }
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                var diagnostics = new DetectionDiagnostics();
                var session = new SemanticSession(worker,tx);
                var sources = await session.QueryAsync("""
                    select source from public.default_detection_sources()
                    where source#>>'{scope,plugin_id}'='sli.file-audit'
                    """,ct);
                var detection = await SemanticProduction.ManagedRansom(session,Assert.Single(sources)!["source"]!,now,ct,diagnostics);
                Assert.Equal(0,detection.Failed);
                Assert.True(detection.Jobs > 0);
                await tx.CommitAsync(ct);
                const string prefix = "file_ransom_evaluation:";
                var lines = new List<string>();
                diagnostics.Write("file_ransom",lines.Add);
                var log = Assert.Single(lines);
                Assert.StartsWith(prefix, log);
                Assert.DoesNotContain(folder, log);
                var evaluation = JsonNode.Parse(log[prefix.Length..])!;
                var results = evaluation["results"]!.AsArray();
                Assert.Equal(results.Count,evaluation.Number("result_count"));
                Assert.Single(results,result => result.Text("episode") == "opened");
                Assert.Contains(results,result => result.Text("episode") == "extended" && result.Number("distinct_files") == 110);
            }
            var burstRisk = await new SemanticProduction(null!,new(true,true,false,true,true,true),SemanticRuntimeSettings.FindingsMode,16)
                .ProcessRisk(worker,ct,fileEpisodesOnly:true);
            Assert.True(burstRisk.Number("published") == 1,burstRisk.ToJsonString());
            Assert.Equal(burst + 2,await Number(owner,"select count(*) from semantic_file_ransom_episodes where not incomplete",ct));
            await FileAuditReportTests.CheckBurst(fixture,end,folder,burst+2,ct);
        }
        // Repeat just the two matching pages, without the intervening foreign scan.
        await PostCollectionPostgres.Sql(owner,"""
            insert into sli_plugin_file_audit.access_snapshots
                (snapshot_id,agent_id,source_instance_id,collection_scope_id,observed_at,contract_version,
                 completeness,snapshot_sha256,snapshot,unread_objects)
            select gen_random_uuid(),agent_id,source_instance_id,collection_scope_id,observed_at+interval '6 hours 5 minutes',
                contract_version,completeness,snapshot_sha256,snapshot,unread_objects
            from sli_plugin_file_audit.access_snapshots where snapshot->>'scan_id' in
                (select snapshot->>'scan_id' from sli_plugin_file_audit.access_snapshots where snapshot->>'page_number'='0')
            """,ct);
        async Task ImportChanges(int minutes,int count,bool rename,bool copy=false,bool moved=false)
        {
            int record = checked((int)previous!.Value);
            var at = now.AddMinutes(-minutes);
            // Standalone writes omit optional handle fields to fit three packets. A rename carries two records per file.
            foreach (var files in Enumerable.Range(0,count).Chunk(rename ? 12 : copy || moved ? 25 : 37))
            {
                var events = new List<PacketRecord>();
                var kinds = new JsonObject();
                // The folder's DELETE right arrives with the final writes in this packet.
                if (moved && files[^1] == count-1)
                {
                    int folderHandle = record+1;
                    events.Add(Row(++record,4656,Access(root,"0x110080"),handle:folderHandle,eventTime:at));
                    events.Add(Row(++record,4663,Access(root,"0x10000"),handle:folderHandle,eventTime:at));
                }
                foreach (int index in files)
                {
                    var path = moved ? $@"{root}\moved\item-{index}.txt" : PathOf(copy ? 1000+index : index);
                    int handle = record+1;
                    if (rename) events.Add(Row(++record,4656,Access(path,"0x110080"),handle:handle,eventTime:at));
                    events.Add(Row(++record,4663,Access(path,rename ? "0x10000" : "0x2"),handle:handle,
                        eventTime:at.AddMilliseconds(1),standaloneWrite:!rename));
                    if (!rename) kinds[record.ToString(System.Globalization.CultureInfo.InvariantCulture)] = "file";
                }
                var context = Context();
                if (!rename) context["object_kinds"] = kinds;
                await ImportBurstBatch(events.ToArray(),record,context);
                at = at.AddSeconds(1);
            }
        }
        async Task PublishChange(int expected)
        {
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                var session = new SemanticSession(worker,tx);
                var sources = await session.QueryAsync("""
                    select source from public.default_detection_sources()
                    where source#>>'{scope,plugin_id}'='sli.file-audit'
                    """,ct);
                var detection = await SemanticProduction.ManagedRansom(session,Assert.Single(sources)!["source"]!,now,ct,new DetectionDiagnostics());
                Assert.Equal(0,detection.Failed);
                await tx.CommitAsync(ct);
            }
            // A burst can queue both the opening result and later extensions.
            var riskResult = await new SemanticProduction(null!,new(true,true,false,true,true,true),SemanticRuntimeSettings.FindingsMode,16)
                .ProcessRisk(worker,ct,fileEpisodesOnly:true);
            Assert.True(expected==riskResult.Number("published"),riskResult.ToJsonString());
        }
        await ImportChanges(100,110,false);
        await PublishChange(1);
        const string changes = "select count(*) from sli_plugin_file_audit.rule_results where rule_code in ('file-audit.mass-write','file-audit.mass-delete')";
        long beforeCopy = await Number(owner,changes,ct);
        await ImportChanges(85,150,false,copy:true);
        Assert.Equal(beforeCopy,await Number(owner,changes,ct));
        await PublishChange(0);
        await ImportChanges(75,110,true);
        await PublishChange(1);
        await ImportChanges(45,120,false,moved:true);
        await PublishChange(1);
        Assert.Equal(7,await Number(owner,"select count(*) from semantic_file_ransom_episodes where not incomplete",ct));

        int nextRecord=checked((int)previous!.Value)+1;
        var lostAt=now.AddMinutes(-30);
        await ImportBurstBatch([Row(nextRecord,4663,Access(PathOf(1),"0x2"),eventTime:lostAt)],nextRecord,Context());
        var lostContext=Context();
        lostContext["lost_count"]=1;
        await ImportBurstBatch([],++nextRecord,lostContext,lost:1);
        await ImportBurstBatch([Row(++nextRecord,4663,Access(PathOf(2),"0x4"),eventTime:lostAt.AddSeconds(1))],nextRecord,Context());
        await using (var tx=await worker.BeginTransactionAsync(ct))
        {
            var session=new SemanticSession(worker,tx);
            var coverage=(await session.QueryAsync("""
                select public.file_ransom_window_has_gap464(source->'scope',$1,$2,$3) as gap,
                    public.file_ransom_window_has_gap464(source->'scope',$1,$4,$5) as earlier_gap
                from public.default_detection_sources()
                where source#>>'{scope,plugin_id}'='sli.file-audit'
                """,ct,Agent,lostAt,lostAt.AddSeconds(1),now.AddHours(-2).AddMinutes(-1),now.AddHours(-2))).Single();
            Assert.True(coverage.Flag("gap"));
            Assert.False(coverage.Flag("earlier_gap"));
            await tx.CommitAsync(ct);
        }
        long projected = await Number(owner,"select count(*) from sli_plugin_file_audit.actions",ct);

        // The preceding schema accepts the migration and rollback preserves
        // the imported projection and its evidence.
        await fixture.RollbackAfterAsync(457,ct);
        Assert.Equal(2, await Number(owner, "select count(*) from semantic_processing_outbox where status='completed'", ct));
        Assert.Equal(0, await Number(owner, "select count(*) from pg_indexes where indexname in ('semantic_outbox_lane_claim463','semantic_outbox_lane_age463')", ct));
        await using (var tx = await app.BeginTransactionAsync(ct))
            Assert.False(await AgentPolicyAssignments.FileActivityAvailableAsync(app,tx,ct));
        Assert.Equal(projected, await Number(owner,"select count(*) from sli_plugin_file_audit.actions",ct));
    }

    [Fact]
    public async Task An_apply_that_stops_at_the_inventory_limit_is_accepted_and_can_be_turned_off()
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture();
        await fixture.StartAsync(ct,throughVersion:593);
        await using var owner=await fixture.Pg.OpenAsync(ct);
        await Register(owner,ct);
        await PostCollectionPostgres.Sql(owner,"""
            update sli_agents set collection_policy=jsonb_set(collection_policy,'{manage_windows_audit}','true');
            insert into public.sli_file_audit_smb_catalog(agent_id,source_id,supported_until,request_id,expires_at,cached_at,cached_shares)
            select id,host_id::text,now()+interval '15 minutes',id,now()-interval '1 minute',now(),
                '[{"Name":"Files","Path":"C:\\Files"}]'::jsonb from public.sli_agents;
            """,ct);
        var (e,_,policy)=AgentFileAuditValidatorTests.ActionPacket("permissions",4670);
        var identity=new AgentIdentity(Agent,AgentFileAuditValidatorTests.ActionHost,new string('a',64),"active");
        var control=new FileAuditControlService(new AgentControlAudit());
        var ingest=new FileAuditIngestService(null!);
        var access=new CapabilityDecisionSet(true,new HashSet<string>(),new HashSet<string>(),[],new Dictionary<string,System.Text.Json.JsonElement>());
        var principal=new Principal("session",1,"admin");
        await using var app=new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using var tx=await app.BeginTransactionAsync(ct);
        await control.Enqueue(app,tx,new JsonObject { ["agent_id"]=Agent.ToString(),["expected_revision"]=1,
            ["config"]=policy.Value.DeepClone(),["enabled"]=true,["activate_collection"]=true,
            ["command"]=new JsonObject { ["contract_id"]="sli.file-audit.audit-command.v1",["command_id"]="explicit-apply",
                ["action"]="apply",["policy_revision"]="2",["collection_scope_ids"]=new JsonArray("scope:files") } },principal,access,ct);

        var report=ReportForRoot(policy,"directory",DateTimeOffset.Parse(e.ObservedAtUtc));
        report["scopes"]![0]=new JsonObject { ["collection_scope_id"]="scope:files",["state"]="failed",["reason_code"]="inventory_limit",
            ["required_masks"]=new JsonObject(),["actual_masks"]=new JsonObject() };
        var snapshot=report["snapshots"]![0]!.AsObject();
        snapshot.Remove("snapshot_sha256");snapshot.Remove("snapshot_id");
        snapshot["completeness"]="partial";
        string digest=Packets.Digest(snapshot);
        snapshot["snapshot_sha256"]=digest;
        snapshot["snapshot_id"]=AuthAudit.Uuid5("explicit-apply"+digest).ToString();
        Assert.Equal("accepted",(await ingest.Ingest(app,tx,identity,report,ct,()=>new MemoryStream()))["status"]!.ToString());

        var status=await control.Status(app,tx,Agent.ToString(),principal,access,ct);
        Assert.Equal("failed",status.GetProperty("state").GetString());
        Assert.True(status.GetProperty("may_own_audit").GetBoolean());
        // The folder row reads its reason from this stored receipt.
        Assert.Equal(1,await Number(app,"select count(*) from sli_agents where file_audit->'scopes'->'scope:files'->>'reason_code'='inventory_limit' and file_audit->'scopes'->'scope:files'->>'state'='failed'",ct));
        var off=await control.ChangeResources(app,tx,new JsonObject { ["agent_id"]=Agent.ToString(),
            ["source_instance_id"]=AgentFileAuditValidatorTests.ActionHost.ToString(),["expected_revision"]=2,
            ["action"]="restore",["collection_scope_ids"]=new JsonArray("scope:files") },principal,access,ct);
        Assert.Equal("pending",off.GetProperty("state").GetString());
    }

    [Fact]
    public async Task Permissions_opt_in_requires_fresh_apply_and_exact_verified_directory()
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture();
        await fixture.StartAsync(ct,throughVersion:405);
        await using var owner=await fixture.Pg.OpenAsync(ct);
        await Register(owner,ct);
        await PostCollectionPostgres.Sql(owner,"""
            update sli_agents set collection_policy=jsonb_set(collection_policy,'{manage_windows_audit}','true')
            where registration_host_name='files.example.test';
            """,ct);
        var (e,body,policy)=AgentFileAuditValidatorTests.ActionPacket("permissions",4670);
        var initial=DateTimeOffset.Parse(e.ObservedAtUtc);
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert=new CertificateRequest("CN=example.test",key,HashAlgorithmName.SHA256)
            .CreateSelfSigned(initial.AddDays(-1),initial.AddDays(1));
        var service=new AgentPacketService(new Clock(initial),new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),
            new AgentIngressDiagnostics(fixture.Pg.Root,NullLogger<AgentIngressDiagnostics>.Instance,new Clock(initial)));
        var identity=new AgentIdentity(Agent,AgentFileAuditValidatorTests.ActionHost,new string('a',64),"active");
        var enroll=new FileAuditIngestService(null!);
        var control=new FileAuditControlService(new AgentControlAudit());
        var client=new AgentClientControlService(new AgentControlAudit(),new Clock(initial));
        var access=new CapabilityDecisionSet(true,new HashSet<string>(),new HashSet<string>(),[],new Dictionary<string,System.Text.Json.JsonElement>());
        var principal=new Principal("session",1,"admin");
        var signer=new EcdsaPacketSigner(key);
        JsonObject Signed(JsonObject packet,string revision,long sequence=1,Cursor? before=null,Cursor? after=null)
        {
            packet["context"]!["policy_revision"]=revision;
            var sample=new Sample("sli.file-audit",e.SourceInstanceId,"Security",e.Generation,before??e.CursorBefore,after??e.CursorAfter,packet,
                PolicyRevision:revision,ContinuityState:"not_proven",FilteredCount:0,LostCount:0);
            return Packets.Make(signer,Agent.ToString(),sequence,sample,initial).ToJson();
        }
        await using var app=new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using(var tx=await app.BeginTransactionAsync(ct))
        {
            Assert.Equal("module_disabled",(await service.ReceiveAsync(app,tx,identity,cert,Signed(body,"1"),ct))["error_code"]!.ToString());
            Assert.False(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app,tx,Agent,null,false,ct));
            var command=new JsonObject { ["contract_id"]="sli.file-audit.audit-command.v1",["command_id"]="explicit-apply",
                ["action"]="apply",["policy_revision"]="2",["collection_scope_ids"]=new JsonArray("scope:files") };
            await control.Enqueue(app,tx,new JsonObject { ["agent_id"]=Agent.ToString(),["expected_revision"]=1,
                ["config"]=policy.Value.DeepClone(),["command"]=command,["enabled"]=true,["activate_collection"]=true },
                principal,access,ct);
            Assert.True(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app,tx,Agent,"2",false,ct));
            var pending=await client.CheckInAsync(app,tx,identity,ct);
            Assert.Equal("apply",(string?)pending["file_audit"]?["command"]?["action"]);
            Assert.Null(AgentPolicyAssignments.FindCurrent(pending["assigned_modules"]!.AsArray(),"sli.file-audit"));
            Assert.Equal("retry_later",(await service.ReceiveAsync(app,tx,identity,cert,Signed(body,"2"),ct))["status"]!.ToString());
            await tx.CommitAsync(ct);
        }
        foreach(var (objectType,offset) in new[] { ("file",-2),("directory",-1) })
        {
            var report=ReportForRoot(policy,objectType,initial.AddSeconds(offset));
            await using var tx=await app.BeginTransactionAsync(ct);
            Assert.Equal("accepted",(await enroll.Ingest(app,tx,identity,report,ct,()=>new MemoryStream()))["status"]!.ToString());
            Assert.Equal(objectType=="directory",await AgentPolicyAssignments.FilePermissionsAllowedAsync(app,tx,Agent,"2",true,ct));
            var current=(await client.CheckInAsync(app,tx,identity,ct))["assigned_modules"]!.AsArray();
            Assert.Equal(objectType=="directory",AgentPolicyAssignments.FindCurrent(current,"sli.file-audit") is not null);
            await tx.CommitAsync(ct);
        }
        await using(var tx=await app.BeginTransactionAsync(ct))
        {
            Assert.False(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app,tx,Agent,"1",true,ct));
            Assert.True(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app,tx,Agent,null,true,ct));
            var stalePacket=await service.ReceiveAsync(app,tx,identity,cert,Signed(body,"1"),ct);
            Assert.Equal("rejected",stalePacket["status"]!.ToString());
            Assert.Equal("2",stalePacket["policy_revision"]!.ToString());
            Assert.Equal(Receipt.FileAuditRevisionMismatch,stalePacket["error_reason"]!.ToString());
            var raw=AgentFileAuditValidatorTests.ActionPacket().Packet;
            Assert.Equal("agent_file_audit_packet_invalid",(await service.ReceiveAsync(app,tx,identity,cert,Signed(raw,"2"),ct))["error_code"]!.ToString());
            Assert.Equal("committed",(await service.ReceiveAsync(app,tx,identity,cert,Signed(body,"2"),ct))["status"]!.ToString());
            var imported=await AgentWorkstationInboxConsumer.ProcessNextAsync(app,tx,null,ct);
            Assert.True(imported.Imported,imported.PendingReason);
            await tx.CommitAsync(ct);
        }
        Assert.Equal(1,await Number(owner,"select count(*) from event_cold_facts where fields->>'operation'='permissions'",ct));
        await FileAuditReportTests.CheckNativePermissionChanges(fixture, owner, Agent, e.SourceInstanceId,
            policy.Roots[0]!["path"]!.GetValue<string>(), body["records"]![0]!["payload"]!.AsObject(), ct);
        Assert.Equal(0,await Number(owner,"select count(*) from sli_agent_packet_inbox where imported_at is null and module_disabled_at is null",ct));
        await using(var tx=await app.BeginTransactionAsync(ct))
        {
            var queuedAction=body["records"]![0]!["payload"]!.DeepClone();
            queuedAction["record_id"]=11;
            var queued=CollectionPacket.Make("files.example.test","Security",e.Generation,
                new JsonObject { ["after_record_id"]=10,["last_record_id"]=11 },
                [new PacketRecord("file_action",11,queuedAction)],"not_proven",body["context"]!.AsObject(),initial);
            var after=JsonNode.Parse(e.CursorAfter.Token)!.AsObject();after["record_id"]=11;after["bookmark"]="synthetic-11";
            var receipt=await service.ReceiveAsync(app,tx,identity,cert,
                Signed(queued,"2",2,e.CursorAfter,new Cursor("bookmark",after.ToJsonString())),ct);
            Assert.True(receipt["status"]?.ToString()=="committed",receipt["error_code"]?.ToString());
            await tx.CommitAsync(ct);
        }
        await using(var lockedInbox=await owner.BeginTransactionAsync(ct))
        {
            await using var claim=new NpgsqlCommand("select packet_id from sli_agent_packet_inbox where imported_at is null for update",owner,lockedInbox);
            Assert.NotNull(await claim.ExecuteScalarAsync(ct));
            await using var tx=await app.BeginTransactionAsync(ct);
            await using var timeout=new NpgsqlCommand("set local lock_timeout='1s'",app,tx);
            await timeout.ExecuteNonQueryAsync(ct);
            var disabled=await Disable(tx,2);
            Assert.Equal(3,disabled.GetProperty("policy_revision").GetInt32());
            var disabledPacket=await service.ReceiveAsync(app,tx,identity,cert,Signed(body,"2"),ct);
            Assert.Equal("rejected",Receipt.Status(disabledPacket));
            Assert.Equal("module_disabled",Receipt.ErrorCode(disabledPacket));
            Assert.Equal("module_disabled",(await service.ReceiveAsync(app,tx,identity,cert,Signed(body,"3"),ct))["error_code"]!.ToString());
            await tx.CommitAsync(ct);
            await lockedInbox.CommitAsync(ct);
        }
        await using(var tx=await app.BeginTransactionAsync(ct))
        {
            await using var write=new NpgsqlCommand("""
                select public.write_file_actions389(packet_id,event_rows)
                from sli_agent_packet_inbox where imported_at is null
                """,app,tx);
            var denied=await Assert.ThrowsAsync<PostgresException>(()=>write.ExecuteNonQueryAsync(ct));
            Assert.Equal("55000",denied.SqlState);
            Assert.Equal("module_disabled",denied.MessageText);
            await tx.RollbackAsync(ct);
        }
        await using(var tx=await app.BeginTransactionAsync(ct))
        {
            Assert.Equal(1,await AgentPolicyAssignments.MarkDisabledAsync(app,tx,16,ct));
            await tx.CommitAsync(ct);
        }
        Assert.Equal(2,await Number(owner,"select count(*) from sli_agent_receipts",ct));
        Assert.Equal(1,await Number(owner,"select count(*) from sli_agent_packet_inbox where imported_at is null and module_disabled_at is not null",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from sli_agent_packet_inbox where imported_at is null and module_disabled_at is null",ct));
        Assert.Equal(2,await Number(owner,"select count(*) from sli_plugin_file_audit.audit_receipts",ct));

        await using(var tx=await app.BeginTransactionAsync(ct))
        {
            await Command(tx,3,"restore-verified","restore");
            await Report(tx,"restore-verified","4","restore",2);
            await Command(tx,4,"apply-before-ack","apply");
            Assert.Equal("apply",(await client.CheckInAsync(app,tx,identity,ct))["file_audit"]?["command"]?["action"]?.ToString());
            await tx.CommitAsync(ct);
        }
        await using(var tx=await app.BeginTransactionAsync(ct))
        {
            await Disable(tx,5);
            Assert.False((await client.CheckInAsync(app,tx,identity,ct)).ContainsKey("file_audit"));
            await Command(tx,6,"restore-after-disable","restore");
            var next=await client.CheckInAsync(app,tx,identity,ct);
            Assert.Equal("restore",(string?)next["file_audit"]?["command"]?["action"]);
            var unrelated=ReportForRoot(policy,"directory",initial.AddSeconds(3),"unrelated-command","5","apply");
            var rejected=await Assert.ThrowsAsync<AgentControlException>(()=>enroll.Ingest(app,tx,identity,unrelated,ct,()=>new MemoryStream()));
            Assert.Equal("file_audit_result_invalid",rejected.Message);
            await Report(tx,"apply-before-ack","5","apply",3);
            await Report(tx,"apply-before-ack","5","apply",3);
            foreach(var rev in new[]{"5","6","7"})
            {
                Assert.False(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app,tx,Agent,rev,true,ct));
                Assert.Equal("module_disabled",(await service.ReceiveAsync(app,tx,identity,cert,Signed(body,rev),ct))["error_code"]!.ToString());
            }
            var pending=await control.Status(app,tx,Agent.ToString(),principal,access,ct);
            Assert.Equal("pending",pending.GetProperty("state").GetString());
            await Report(tx,"restore-after-disable","7","restore",4);
            var restored=await control.Status(app,tx,Agent.ToString(),principal,access,ct);
            Assert.Equal("verified",restored.GetProperty("state").GetString());
            Assert.False(restored.GetProperty("may_own_audit").GetBoolean());
            await tx.CommitAsync(ct);
        }
        Assert.Equal(2,await Number(owner,"select count(*) from sli_agent_receipts",ct));
        Assert.Equal(1,await Number(owner,"select count(*) from event_cold_facts where fields->>'operation'='permissions'",ct));
        Assert.Equal(2,await Number(owner,"select count(*) from sli_plugin_file_audit.audit_receipts where command_id<>'explicit-apply'",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from sli_plugin_file_audit.audit_receipts where command_id='apply-before-ack'",ct));

        var migration=Path.Combine(PostCollectionPostgres.Repository(),"config/postgres_migrations/405_file_permissions_opt_in.sql");
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        Assert.Equal(404,await Number(owner,"select max(version) from schema_migrations",ct));
        Assert.Equal(2,await Number(owner,"""
            select count(*) from schema_migrations
            where (version,name) in ((403,'password_checkpoint_proof'),(404,'password_live_recovery'))
            """,ct));
        Assert.Equal(1,await Number(owner,"""
            select 1 where to_regprocedure('public.password_checkpoint_native_cost403(jsonb,jsonb,bytea,text,text[])') is not null
                and to_regprocedure('public.password_parked_history404(bytea,text)') is not null
            """,ct));
        Assert.Equal(1,await Number(owner,"select count(*) from event_cold_facts where fields->>'operation'='permissions'",ct));
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        Assert.Equal(405,await Number(owner,"select max(version) from schema_migrations",ct));
        await using(var tx=await app.BeginTransactionAsync(ct))
        {
            Assert.False(await AgentPolicyAssignments.FilePermissionsAllowedAsync(app,tx,Agent,null,true,ct));
            await tx.CommitAsync(ct);
        }

        Task<System.Text.Json.JsonElement> Disable(NpgsqlTransaction tx,int revision)=>
            control.Enqueue(app,tx,new JsonObject { ["agent_id"]=Agent.ToString(),["expected_revision"]=revision,["enabled"]=false },
                principal,access,ct);

        async Task Command(NpgsqlTransaction tx,int revision,string commandId,string action)
        {
            var command=new JsonObject { ["contract_id"]="sli.file-audit.audit-command.v1",["command_id"]=commandId,
                ["action"]=action,["policy_revision"]=(revision+1).ToString(),["collection_scope_ids"]=new JsonArray("scope:files") };
            var request=new JsonObject { ["agent_id"]=Agent.ToString(),["expected_revision"]=revision,
                ["config"]=policy.Value.DeepClone(),["command"]=command };
            if(action=="apply") { request["enabled"]=true; request["activate_collection"]=true; }
            await control.Enqueue(app,tx,request,principal,access,ct);
        }

        async Task Report(NpgsqlTransaction tx,string commandId,string revision,string action,int seconds)
        {
            var report=ReportForRoot(policy,"directory",initial.AddSeconds(seconds),commandId,revision,action);
            Assert.Equal("accepted",(await enroll.Ingest(app,tx,identity,report,ct,()=>new MemoryStream()))["status"]!.ToString());
        }
    }

        private static JsonObject ReportForRoot(FileAuditPolicy policy,string type,DateTimeOffset observed,
            string commandId="explicit-apply",string revision="2",string action="apply")
        {
            var masks=new JsonObject(policy.RequiredMasks().Select(x=>
                new KeyValuePair<string,JsonNode?>(x.Key,JsonValue.Create(x.Value))));
            var observation=Iso8601.Format(observed);
            var snapshot=new JsonObject {
                ["contract_id"]="sli.file-audit.inventory.v1",["collection_scope_id"]="scope:files",["policy_revision"]=revision,
                ["observed_at_utc"]=observation,["scan_id"]=AuthAudit.Uuid5(commandId+observation).ToString(),["page_number"]=0,
                ["has_more"]=false,["completeness"]="complete",["unread_objects"]=0,
                ["share"]=new JsonObject { ["name"]="Files",["path"]=@"C:\Files",["dacl"]="",["complete"]=true },
                ["local_groups"]=new JsonObject { ["complete"]=true,["groups"]=new JsonArray() },
                ["objects"]=new JsonArray(new JsonObject { ["path"]=@"C:\Files",["object_id"]="fixture",
                    ["object_type"]=type,["owner_sid"]="S-1-5-18",["dacl"]="",["sacl"]="",
                    ["sacl_protected"]=false,["sacl_missing"]=false })
            };
            string digest=Packets.Digest(snapshot);
            snapshot["snapshot_sha256"]=digest;
            snapshot["snapshot_id"]=AuthAudit.Uuid5(commandId+digest).ToString();
            return new JsonObject { ["contract_id"]="sli.file-audit.audit-result.v1",["command_id"]=commandId,["action"]=action,
                ["policy_revision"]=revision,["observed_at_utc"]=observation,["ownership_remaining"]=action=="apply",["snapshots"]=new JsonArray(snapshot),
                ["scopes"]=new JsonArray(new JsonObject { ["collection_scope_id"]="scope:files",["state"]="verified",["reason_code"]="ok",
                    ["required_masks"]=masks,["actual_masks"]=masks.DeepClone() }) };
        }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Signed_folded_packet_keeps_signature_identity_scope_and_duplicate_checks(bool dedicated)
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture();await fixture.StartAsync(ct,throughVersion:402);
        await using var owner=new NpgsqlConnection(fixture.Pg.ConnectionString);await owner.OpenAsync(ct);
        await Register(owner,ct,@"C:\ΑΡΧΕΙΟΣ");
        var (e,writePacket,_)=AgentFileAuditValidatorTests.ActionPacket();
        var (_,deletePacket,_)=AgentFileAuditValidatorTests.ActionPacket("delete",4660);
        var (_,permissionsPacket,_)=AgentFileAuditValidatorTests.ActionPacket("permissions",4670);
        var write=writePacket["records"]![0]!["payload"]!;
        var delete=deletePacket["records"]![0]!["payload"]!;
        var permissions=permissionsPacket["records"]![0]!["payload"]!;
        write["path"]=@"C:\αρχειος\пример-🚀.txt";
        delete["record_id"]=11;
        delete["path"]=@"C:\αρχειος\удалённый.txt";
        delete["minute_utc"]="2026-09-30T01:02:00Z";
        delete["time_created"]="2026-09-30T01:02:03Z";
        delete["first_seen_utc"]="2026-09-30T01:02:03Z";
        delete["last_seen_utc"]="2026-09-30T01:02:58Z";
        permissions["record_id"]=12;
        permissions["path"]=@"C:\αρχειος\каталог";
        var now=DateTimeOffset.Parse(e.ObservedAtUtc);var clock=new Clock(now);
        var body=CollectionPacket.Make("files.example.test","Security",e.Generation,
            new JsonObject { ["after_record_id"]=null,["last_record_id"]=12 },
            [new PacketRecord("file_action",10,write),new PacketRecord("file_action",11,delete),
                new PacketRecord("file_action",12,permissions)],
            "not_proven",writePacket["context"]!.AsObject(),now);
        var after=JsonNode.Parse(e.CursorAfter.Token)!.AsObject();after["record_id"]=12;
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert=new CertificateRequest("CN=example.test",key,HashAlgorithmName.SHA256).CreateSelfSigned(now.AddDays(-1),now.AddDays(1));
        var sample=new Sample("sli.file-audit",e.SourceInstanceId,"Security",e.Generation,e.CursorBefore,new Cursor("bookmark",after.ToJsonString()),body,
            PolicyRevision:"1",ContinuityState:"not_proven",FilteredCount:0,LostCount:0);
        var signed=Packets.Make(new EcdsaPacketSigner(key),Agent.ToString(),1,sample,now).ToJson();
        var service=new AgentPacketService(clock,new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),
            new AgentIngressDiagnostics(fixture.Pg.Root,NullLogger<AgentIngressDiagnostics>.Instance,clock));
        var identity=new AgentIdentity(Agent,AgentFileAuditValidatorTests.ActionHost,new string('a',64),"active");
        await using var app=new NpgsqlConnection(fixture.Dsn("adlog_user"));await app.OpenAsync(ct);
        async Task<(bool Imported, string? PendingReason)> Import(NpgsqlTransaction tx)
        {
            if (dedicated) {
                var file = await FileAuditInboxConsumer.ProcessNextAsync(app,tx,null,ct);
                return (file.Imported, file.PendingReason);
            }
            var step = await AgentWorkstationInboxConsumer.ProcessNextAsync(app,tx,null,ct);
            return (step.Imported, step.PendingReason);
        }
        await using(var tx=await app.BeginTransactionAsync(ct)) {
            var changed=(JsonObject)signed.DeepClone();changed["payload"]!["records"]![0]!["payload"]!["count"]=8;
            await Assert.ThrowsAsync<ProtocolException>(()=>service.ReceiveAsync(app,tx,identity,cert,changed,ct));
            Assert.Equal("module_disabled",(await service.ReceiveAsync(app,tx,identity,cert,signed,ct))["error_code"]!.GetValue<string>());
            await tx.CommitAsync(ct);
        }
        Assert.Equal(0,await Number(owner,"select count(*) from sli_agent_packet_inbox",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from event_hot",ct));
        await Enable(owner,ct);
        await using(var tx=await app.BeginTransactionAsync(ct)) {
            var wrong=identity with { Id=Guid.NewGuid() };
            Assert.Equal("agent_identity_mismatch",(await service.ReceiveAsync(app,tx,wrong,cert,signed,ct))["error_code"]!.GetValue<string>());
            Assert.Equal("committed",(await service.ReceiveAsync(app,tx,identity,cert,signed,ct))["status"]!.GetValue<string>());
            await tx.CommitAsync(ct);
        }
        await using(var tx=await app.BeginTransactionAsync(ct)) {
            var step=await Import(tx);
            Assert.True(step.Imported,step.PendingReason+"\n"+(step.Imported?"":await fixture.Pg.DiagnosticsAsync(ct)));
            await tx.CommitAsync(ct);
        }
        await using(var tx=await app.BeginTransactionAsync(ct)) {
            Assert.Equal("duplicate",(await service.ReceiveAsync(app,tx,identity,cert,signed,ct))["status"]!.GetValue<string>());
            Assert.False((await AgentWorkstationInboxConsumer.ProcessNextAsync(app,tx,null,ct)).Scanned);
            await tx.CommitAsync(ct);
        }
        var cleared = EventXml.Parse("""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
              <Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID><EventRecordID>13</EventRecordID>
              <TimeCreated SystemTime="2026-09-30T01:02:59Z"/><Channel>Security</Channel>
            </System><EventData/></Event>
            ""","files.example.test","localhost","Security");
        var gapBody=CollectionPacket.Make("files.example.test","Security",e.Generation,
            new JsonObject { ["after_record_id"]=12,["last_record_id"]=13 },
            [new PacketRecord("event_xml",13,cleared)],"not_proven",
            new JsonObject { ["policy_revision"]="1",["filtered_count"]=0,["lost_count"]=null,["read_error"]="file_audit_journal_gap" },now);
        var gapAfter=(JsonObject)after.DeepClone();gapAfter["record_id"]=13;gapAfter["bookmark"]="after-clear";
        var gap=new Sample("sli.file-audit",e.SourceInstanceId,"Security",e.Generation,sample.CursorAfter,
            new Cursor("bookmark",gapAfter.ToJsonString()),gapBody,PolicyRevision:"1",FilteredCount:0,LostCount:null,ContinuityState:"gap");
        var signedGap=Packets.Make(new EcdsaPacketSigner(key),Agent.ToString(),2,gap,now).ToJson();
        await using(var tx=await app.BeginTransactionAsync(ct)) {
            Assert.Equal("committed",(await service.ReceiveAsync(app,tx,identity,cert,signedGap,ct))["status"]!.GetValue<string>());
            var step=await Import(tx);
            Assert.True(step.Imported,step.PendingReason);
            await tx.CommitAsync(ct);
        }
        Assert.Equal(1,await Number(owner,"select count(*) from sli_agent_packet_inbox where imported_at is not null and event_rows->0->>'event_id'='1102'",ct));
        Assert.Equal(3,await Number(owner,"select count(*) from event_hot",ct));
        Assert.Equal(2,await Number(owner,"select count(distinct (time_created_utc at time zone 'UTC')::date) from event_hot",ct));
        Assert.Equal(1,await Number(owner,"select count(*) from event_cold_facts where fields->>'operation'='delete'",ct));
        Assert.Equal(1,await Number(owner,"select count(*) from event_cold_facts where fields->>'operation'='permissions'",ct));
        Assert.Equal(7,await Number(owner,"select event_count from event_cold_daily",ct));
        await ExpiredFilePacketsDrainAutomatically(fixture, owner, ct);
        Assert.Equal(0,await Number(owner,"select count(*) from file_action_projection389",ct));
        Assert.Equal(0,await Number(owner,"""
            select count(*) from unnest(array['adlog_user','adlog_storage_worker']) names(role_name)
            where has_table_privilege(role_name,'public.file_action_projection389','SELECT,INSERT,UPDATE,DELETE')
            """,ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
    [Fact]
    public async Task Folded_actions_are_atomic_weighted_replay_safe_and_expire_independently()
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture();await fixture.StartAsync(ct,throughVersion:402);
        await using var owner=new NpgsqlConnection(fixture.Pg.ConnectionString);await owner.OpenAsync(ct);
        await Register(owner,ct);await Enable(owner,ct);
        foreach(var (operation,kind) in new[] { ("read",4663),("write",4663),("delete",4660),("rename",4663),("permissions",4670),("access_denied",5145) })
            await Seed(owner,ct,operation,kind,(int)await Number(owner,"select count(*)+1 from sli_agent_receipts",ct));
        var another=await Seed(owner,ct,"write",4663,7,p=> {
            var r=p["records"]![0]!["payload"]!;
            r["path"]="C:\\Files\\another.txt";r["minute_utc"]="2026-10-01T01:03:00Z";
            r["time_created"]="2026-10-01T01:03:03Z";r["first_seen_utc"]="2026-10-01T01:03:03Z";r["last_seen_utc"]="2026-10-01T01:03:58Z";
        });
        await using var app=new NpgsqlConnection(fixture.Dsn("adlog_user"));await app.OpenAsync(ct);
        for(int n=0;n<7;n++) {
            await using var tx=await app.BeginTransactionAsync(ct);
            var step=await FileAuditInboxConsumer.ProcessNextAsync(app,tx,null,ct);
            Assert.True(step.Imported,step.PendingReason+"\n"+(step.Imported?"":await fixture.Pg.DiagnosticsAsync(ct)));await tx.CommitAsync(ct);
        }
        Assert.Equal(7,await Number(owner,"select count(*) from event_hot",ct));
        Assert.Equal(3,await Number(owner,"select count(*) from event_cold_facts",ct));
        Assert.Equal(14,await Number(owner,"select event_count from event_cold_daily where method->>'operation'='write'",ct));
        Assert.Equal(7,await Number(owner,"select event_count from event_cold_daily where method->>'operation'='read'",ct));
        Assert.Equal(1,await Number(owner,"select count(*) from event_cold_daily where method->>'operation'='write' and first_seen_utc='2026-10-01T01:02:03Z' and last_seen_utc='2026-10-01T01:03:58Z'",ct));
        Assert.Equal(7,await Number(owner,"select count(*) from event_hot where source_sha256 is not null and method#>>'{$origin,plugin_id}'='sli.file-audit' and method#>>'{$origin,collection_scope_id}'='scope:files'",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from event_hot where method ? '$file_packet' or method ? '$file_ordinal'",ct));
        await Write(app,another.Id,another.Rows,ct);
        Assert.Equal(14,await Number(owner,"select event_count from event_cold_daily where method->>'operation'='write'",ct));
        var concurrent=await Seed(owner,ct,"write",4663,8);
        await using(var second=new NpgsqlConnection(fixture.Dsn("adlog_user"))) {
            await second.OpenAsync(ct);
            await Task.WhenAll(Write(app,concurrent.Id,concurrent.Rows,ct),Write(second,concurrent.Id,concurrent.Rows,ct));
        }
        Assert.Equal(8,await Number(owner,"select count(*) from event_hot",ct));
        Assert.Equal(21,await Number(owner,"select event_count from event_cold_daily where method->>'operation'='write'",ct));
        await PostCollectionPostgres.Sql(owner,"select * from expire_short_storage_partitions342('2026-10-02T00:00:00Z','2026-09-01T00:00:00Z','2026-09-01T00:00:00Z')",ct);
        Assert.Equal(0,await Number(owner,"select count(*) from event_hot",ct));
        Assert.Equal(3,await Number(owner,"select count(*) from event_cold_facts",ct));
        await Write(app,another.Id,another.Rows,ct);
        Assert.Equal(0,await Number(owner,"select count(*) from event_hot",ct));
        Assert.Equal(21,await Number(owner,"select event_count from event_cold_daily where method->>'operation'='write'",ct));
        await PostCollectionPostgres.Sql(owner,"select * from expire_short_storage_partitions342('2026-11-01T00:00:00Z','2026-11-01T00:00:00Z','2026-11-01T00:00:00Z')",ct);
        Assert.Equal(0,await Number(owner,"select count(*) from event_cold_facts",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from event_cold_daily",ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
    [Fact]
    public async Task Invalid_second_action_rolls_back_the_whole_packet_and_disabled_module_imports_nothing()
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture();await fixture.StartAsync(ct,throughVersion:402);
        await using var owner=new NpgsqlConnection(fixture.Pg.ConnectionString);await owner.OpenAsync(ct);await Register(owner,ct);
        var packet=await Seed(owner,ct,"write",4663);
        await using var app=new NpgsqlConnection(fixture.Dsn("adlog_user"));await app.OpenAsync(ct);
        await using(var tx=await app.BeginTransactionAsync(ct)) {
            var step=await FileAuditInboxConsumer.ProcessNextAsync(app,tx,null,ct);
            Assert.False(step.Imported);Assert.Equal("module_disabled",step.PendingReason);await tx.CommitAsync(ct);
        }
        Assert.Equal(0,await Number(owner,"select count(*) from event_hot",ct));
        await Enable(owner,ct);
        // Signed admission rows can still be corrupt in storage: the SQL gate
        // must fail closed even when called without the C# validator.
        var invalid=await Seed(owner,ct,"write",4663,2,p=> {
            var second=p["records"]![0]!.DeepClone();second["record_id"]=11;second["payload"]!["record_id"]=11;
            second["payload"]!["event_id"]=99999;p["records"]!.AsArray().Add(second);
        });
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_packet_inbox set received_at=now()-interval '12 days';
            insert into sli_plugin_file_audit.payload_expirations(packet_id,events,expired_at)
              select packet_id,'[]',now() from sli_agent_packet_inbox where module_disabled_at is not null;
            create temp table originals as select packet_id,packet,event_rows from sli_agent_packet_inbox;
            """, ct);
        await using (var failed = await app.BeginTransactionAsync(ct)) {
            var step = await FileAuditInboxConsumer.ProcessNextAsync(app, failed, null, ct);
            Assert.Equal(invalid.Id, step.PacketId);
            Assert.False(step.Imported);
            await failed.CommitAsync(ct);
        }
        using var state = new StorageLifecycleTests.State();
        await using var deletion = InboxPayloadRetentionPostgresTests.Deletion(fixture);
        var result = await new InboxRetention(deletion, state.Files).RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct);
        Assert.Equal(0, LifecycleJson.Number(result, "deleted_count"));
        Assert.Equal(0, LifecycleJson.Number(result, "payloads_cleared"));
        Assert.Equal(2, await Number(owner, """
            select count(*) from originals o join sli_agent_packet_inbox i using(packet_id)
            where i.packet=o.packet and i.event_rows=o.event_rows and i.imported_at is null
            """, ct));
        Assert.Equal(1, await Number(owner, "select count(*) from sli_plugin_file_audit.payload_expirations", ct));
        var invalidError=await Assert.ThrowsAsync<PostgresException>(()=>Write(app,invalid.Id,invalid.Rows,ct));
        Assert.Equal("file_action_kind_invalid",invalidError.MessageText);
        JsonArray reordered=new(invalid.Rows.Reverse().Select(row=>row!.DeepClone()).ToArray());
        await using(var update=new NpgsqlCommand("update sli_agent_packet_inbox set event_rows=@rows where packet_id=@packet",owner)) {
            update.Parameters.AddWithValue("rows",NpgsqlDbType.Jsonb,reordered.ToJsonString());
            update.Parameters.AddWithValue("packet",invalid.Id);
            await update.ExecuteNonQueryAsync(ct);
        }
        var orderError=await Assert.ThrowsAsync<PostgresException>(()=>Write(app,invalid.Id,reordered,ct));
        Assert.Equal("file_action_attestation_failed",orderError.MessageText);
        var samePath=await Seed(owner,ct,"rename",4663,3,p=> {
            var row=p["records"]![0]!["payload"]!;
            row["path"]=@"C:\Files\ΟΣ";
            row["old_path"]=@"C:\Files\ος";
        });
        var renameError=await Assert.ThrowsAsync<PostgresException>(()=>Write(app,samePath.Id,samePath.Rows,ct));
        Assert.Equal("file_action_scope_invalid",renameError.MessageText);
        Assert.Equal(0,await Number(owner,"select count(*) from event_hot",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from event_cold_daily",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from sli_agent_packet_inbox where imported_at is not null",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from file_action_projection389",ct));
        // Missing stream receipt cannot become an attested file action.
        await PostCollectionPostgres.Sql(owner,"delete from sli_agent_stream_receipts",ct);
        var missingStream=await Assert.ThrowsAsync<PostgresException>(()=>Write(app,packet.Id,packet.Rows,ct));
        Assert.Equal("P0002",missingStream.SqlState);
        Assert.Equal(0,await Number(owner,"select count(*) from event_hot",ct));
    }
    [Theory]
    [InlineData("envelope")]
    [InlineData("body")]
    public async Task Stored_integrity_mismatch_is_rejected_before_file_actions_are_written(string corruptPart)
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture();await fixture.StartAsync(ct,throughVersion:402);
        await using var owner=await fixture.Pg.OpenAsync(ct);await Register(owner,ct);await Enable(owner,ct);
        var packet=await Seed(owner,ct,"write",4663);
        if(corruptPart=="envelope")
            await PostCollectionPostgres.Sql(owner,"update sli_agent_receipts set envelope_sha256=repeat('0',64)",ct);
        else
            await PostCollectionPostgres.Sql(owner,"update sli_agent_packet_inbox set packet=jsonb_set(packet,'{context,filtered_count}','1')",ct);
        await using var app=new NpgsqlConnection(fixture.Dsn("adlog_user"));await app.OpenAsync(ct);
        var error=await Assert.ThrowsAsync<PostgresException>(()=>Write(app,packet.Id,packet.Rows,ct));
        Assert.Equal("file_action_attestation_failed",error.MessageText);
        Assert.Equal(0,await Number(owner,"select count(*) from event_hot",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from event_cold_daily",ct));
        Assert.Equal(0,await Number(owner,"select count(*) from sli_agent_packet_inbox where imported_at is not null",ct));
    }
    [Fact]
    public async Task Migration_requires_388_and_rolls_back_without_deleting_facts()
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture();await fixture.StartAsync(ct,throughVersion:387);
        string migration=Path.Combine(PostCollectionPostgres.Repository(),"config/postgres_migrations/389_file_action_intake.sql");
        await using var db=await fixture.Pg.OpenAsync(ct);
        Assert.Equal(387,await Number(db,"select max(version) from schema_migrations",ct));
        var missing=await Assert.ThrowsAsync<InvalidOperationException>(()=>fixture.Pg.ApplyFileAsync(migration,null,ct));
        Assert.Contains("file_action_intake389_preflight",missing.Message);
        string previous=Path.Combine(PostCollectionPostgres.Repository(),"config/postgres_migrations/388_password_live_first.sql");
        await fixture.Pg.ApplyFileAsync(previous,null,ct);
        Assert.Equal(388,await Number(db,"select max(version) from schema_migrations",ct));

        const string fileDispatch="    if new.method ? '$file_packet' then return public.attest_file_action389(new); end if;\n";
        async Task<(string Definition,string Metadata)> ReadShortEventAttestation()
        {
            await using var command=new NpgsqlCommand("""
                select pg_get_functiondef(oid),jsonb_build_array(proowner::text,proacl::text)::text
                from pg_proc where oid='public.attest_short_event337()'::regprocedure
                """,db);
            await using var reader=await command.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            return (reader.GetString(0),reader.GetString(1));
        }

        var original=await ReadShortEventAttestation();
        Assert.Contains("public.generic_short_event_proof388(",original.Definition);
        Assert.DoesNotContain(fileDispatch,original.Definition);
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        Assert.Equal(389,await Number(db,"select max(version) from schema_migrations",ct));
        var combined=await ReadShortEventAttestation();
        Assert.Contains(fileDispatch,combined.Definition);
        Assert.Equal(original.Definition,combined.Definition.Replace(fileDispatch,"",StringComparison.Ordinal));
        Assert.Equal(original.Metadata,combined.Metadata);
        await Register(db,ct);await Enable(db,ct);var packet=await Seed(db,ct,"delete",4660);await Write(db,packet.Id,packet.Rows,ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        Assert.Equal(original,await ReadShortEventAttestation());
        Assert.Equal(1,await Number(db,"select count(*) from event_cold_facts",ct));
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        Assert.Equal(combined,await ReadShortEventAttestation());
        Assert.Equal(1,await Number(db,"select count(*) from event_cold_facts",ct));
    }
    static async Task ExpiredFilePacketsDrainAutomatically(SqlPostgresFixture fixture, NpgsqlConnection owner, CancellationToken ct, int linked = 0)
    {
        using var state = new StorageLifecycleTests.State();
        await using var deletion = InboxPayloadRetentionPostgresTests.Deletion(fixture);
        var retention = new InboxRetention(deletion, state.Files);
        // The historical consumer fixtures stop at 402/462. Install the narrow
        // 719 read grant here; the current-schema tests use the migration.
        await PostCollectionPostgres.Sql(owner, "grant select on public.sli_agent_stream_receipts to adlog_storage_lifecycle_delete", ct);
        var count = await Number(owner, "select count(*) from sli_agent_packet_inbox", ct);
        Assert.True(count > 0);
        var cutoff = DateTime.UtcNow.AddDays(-7).Date;
        Task<JsonObject> Run() => retention.RunAsync(cutoff, Guid.Empty, 1000, ct);
        async Task Age(int received, int imported)
        {
            await using var cmd = new NpgsqlCommand("update sli_agent_packet_inbox set received_at=@received,imported_at=@imported where imported_at is not null", owner);
            cmd.Parameters.AddWithValue("received", cutoff.AddDays(received));
            cmd.Parameters.AddWithValue("imported", cutoff.AddDays(imported));
            Assert.Equal(count, (long)await cmd.ExecuteNonQueryAsync(ct));
        }
        foreach (var (received, imported) in new[] { (-2, 1), (-2, 0), (0, -1) }) {
            await Age(received, imported);
            var result = await Run();
            Assert.Equal(0, LifecycleJson.Number(result, "deleted_count"));
            Assert.Equal(0, LifecycleJson.Number(result, "payloads_cleared"));
            Assert.Equal(count, await Number(owner, "select count(*) from sli_agent_packet_inbox where packet is not null and event_rows is not null", ct));
        }
        await Age(-2, -1);
        // Simulate a partial restore without manufacturing a success timestamp.
        await PostCollectionPostgres.Sql(owner, """
            create temp table saved_inbox as select packet_id,packet,event_rows from sli_agent_packet_inbox;
            update sli_agent_packet_inbox set event_rows=event_rows || '[{"record_id":999}]'::jsonb;
            """, ct);
        var restored = await Run();
        Assert.Equal(0, LifecycleJson.Number(restored, "deleted_count"));
        Assert.Equal(0, LifecycleJson.Number(restored, "payloads_cleared"));
        Assert.Equal(count, await Number(owner, """
            select count(*) from sli_agent_packet_inbox i join saved_inbox s using(packet_id)
            where i.packet=s.packet and i.event_rows=s.event_rows || '[{"record_id":999}]'::jsonb
            """, ct));
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_packet_inbox i set event_rows=s.event_rows from saved_inbox s where s.packet_id=i.packet_id
            """, ct);
        await PostCollectionPostgres.Sql(owner, """
            create temp table saved_stream as select * from sli_agent_stream_receipts;
            delete from sli_agent_stream_receipts;
            """, ct);
        var missing = await Run();
        Assert.Equal(0, LifecycleJson.Number(missing, "deleted_count"));
        Assert.Equal(0, LifecycleJson.Number(missing, "payloads_cleared"));
        await PostCollectionPostgres.Sql(owner, "insert into sli_agent_stream_receipts select * from saved_stream", ct);
        var expired = await Run();
        Assert.True(count - linked == LifecycleJson.Number(expired, "deleted_count"), expired.ToJsonString());
        if (linked > 0) {
            Assert.Equal(linked, LifecycleJson.Number(expired["held_reasons"]!.AsObject(), "evidence_reference"));
            Assert.Equal(linked, await Number(owner, """
                select count(*) from sli_agent_packet_inbox where packet is not null and jsonb_array_length(event_rows)>0
                """, ct));
            Assert.True(await Number(owner, "select count(*) from sli_plugin_file_audit.rule_actions", ct) > 0);
            await PostCollectionPostgres.Sql(owner, "delete from sli_plugin_file_audit.rule_actions", ct);
            Assert.Equal(linked, LifecycleJson.Number(await Run(), "deleted_count"));
        }
        Assert.Equal(0, LifecycleJson.Number(await Run(), "deleted_count"));
        Assert.Equal(0, await Number(owner, "select count(*) from sli_plugin_file_audit.payload_expirations", ct));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ImportRollbackConcurrentConsumerAndFailedRetryPreservePacket(bool workstation)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion:402);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Register(owner, ct);
        await Enable(owner, ct);
        var sample = await Seed(owner, ct, "write", 4663);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_packet_inbox set received_at=now()-interval '12 days'", ct);
        using var state = new StorageLifecycleTests.State();
        await using var deletion = InboxPayloadRetentionPostgresTests.Deletion(fixture);
        var retention = new InboxRetention(deletion, state.Files);
        async Task Check(bool busy = false)
        {
            var result = await retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct);
            Assert.Equal(busy ? 0L : 1L, LifecycleJson.Number(result, "selected_count"));
            Assert.Equal(0, LifecycleJson.Number(result, "deleted_count"));
            Assert.Equal(0, LifecycleJson.Number(result, "payloads_cleared"));
            await using var cmd = new NpgsqlCommand("select count(*) from sli_agent_packet_inbox where imported_at is null and packet=@body and event_rows=@rows", owner);
            cmd.Parameters.AddWithValue("body", NpgsqlDbType.Jsonb, sample.Body.ToJsonString());
            cmd.Parameters.AddWithValue("rows", NpgsqlDbType.Jsonb, sample.Rows.ToJsonString());
            Assert.Equal(1L, await cmd.ExecuteScalarAsync(ct));
            Assert.Equal(0, await Number(owner, "select count(*) from sli_plugin_file_audit.payload_expirations", ct));
        }
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        async Task<bool> Import(NpgsqlTransaction tx) => workstation
            ? (await AgentWorkstationInboxConsumer.ProcessNextAsync(app, tx, null, ct)).Imported
            : (await FileAuditInboxConsumer.ProcessNextAsync(app, tx, null, ct)).Imported;
        await PostCollectionPostgres.Sql(owner, "update sli_agent_receipts set envelope_sha256=repeat('b',64)", ct);
        for (int retry = 0; retry < 2; retry++) {
            await using var failed = await app.BeginTransactionAsync(ct);
            Assert.False(await Import(failed));
            await failed.CommitAsync(ct);
            await Check();
        }
        await using (var restore = new NpgsqlCommand("update sli_agent_receipts set envelope_sha256=@digest", owner)) {
            restore.Parameters.AddWithValue("digest", Packets.Digest(sample.Envelope));
            await restore.ExecuteNonQueryAsync(ct);
        }
        // Drop the isolated session with a projected but uncommitted import.
        await using (var crashed = new NpgsqlConnection(fixture.Dsn("adlog_user"))) {
            await crashed.OpenAsync(ct);
            await using var pending = await crashed.BeginTransactionAsync(ct);
            Assert.True((await FileAuditInboxConsumer.ProcessNextAsync(crashed, pending, null, ct)).Imported);
            await Check(true);
            await using var terminate = new NpgsqlCommand("select pg_terminate_backend(@pid, 10000)", owner);
            terminate.Parameters.AddWithValue("pid", crashed.ProcessID);
            Assert.Equal(true, await terminate.ExecuteScalarAsync(ct));
            await Assert.ThrowsAnyAsync<NpgsqlException>(async () => await new NpgsqlCommand("select 1", crashed, pending).ExecuteScalarAsync(ct));
        }
        await Check();
        foreach (bool savepoint in new[] { true, false }) {
            await using var tx = await app.BeginTransactionAsync(ct);
            await tx.SaveAsync("before_import", ct);
            Assert.True(await Import(tx));
            await Check(true);
            if (savepoint) {
                await tx.RollbackAsync("before_import", ct);
                await tx.CommitAsync(ct);
            } else await tx.RollbackAsync(ct);
            await Check();
        }
        await using (var tx = await app.BeginTransactionAsync(ct)) {
            Assert.True(await Import(tx));
            await tx.CommitAsync(ct);
        }
        await ExpiredFilePacketsDrainAutomatically(fixture, owner, ct);
    }
}
