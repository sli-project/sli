using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

/// <summary>A stand-in for the server's ledger: commits in order, answers a repeat with <c>duplicate</c>.</summary>
public sealed class FakeServer : IPacketTransport
{
    private readonly Dictionary<(string Module, long Sequence), string> _committed = [];

    public List<(string Module, long Sequence)> Posted { get; } = [];

    public Func<SignedPacket, int, JsonNode?>? Override { get; set; }

    public bool DropAnswerOnce { get; set; }

    public Task<JsonNode?> PostPacketAsync(SignedPacket packet, CancellationToken cancellationToken)
    {
        var envelope = packet.Envelope;
        Posted.Add((envelope.ModuleId, envelope.Sequence));
        if (Override?.Invoke(packet, Posted.Count) is { } forced) return Task.FromResult<JsonNode?>(forced);
        var key = (envelope.ModuleId, envelope.Sequence);
        var repeat = _committed.ContainsKey(key);
        _committed[key] = envelope.PacketId;
        if (DropAnswerOnce)
        {
            // The server committed but the answer never arrived: a timeout on the agent's side.
            DropAnswerOnce = false;
            throw new TransportException();
        }
        return Task.FromResult<JsonNode?>(Helpers.Receipt(packet, repeat ? "duplicate" : "committed"));
    }
}

public sealed class PacketDeliveryTests : IDisposable
{
    [Theory]
    [InlineData(Receipt.DcChannelNotConfigured)]
    [InlineData("agent_source_not_bound")]
    [InlineData("agent_collection_packet_invalid")]
    public async Task FinalDcRefusalQuarantinesOnlyTheHeadAndSignsTheNextPacketAsAGap(string code)
    {
        var first = Capture("", "1", AdDcModule.ModuleId);
        var next = Capture("1", "2", AdDcModule.ModuleId);
        var refusal = Helpers.ExpiredReceipt(first);
        refusal["error_code"] = code;
        refusal["transport_advanced"] = true;
        var server = new FakeServer { Override = (packet, _) =>
        {
            if (packet.Envelope.PacketId == first.Envelope.PacketId) return refusal;
            Assert.Equal(next.Envelope.PacketId, packet.Envelope.PacketId);
            Assert.Equal("gap", packet.Envelope.ContinuityState);
            PacketVerifier.Verify(packet.ToJson(), _key);
            return null;
        }};
        var result = await new PacketDelivery(_queue, server, Helpers.Signer(_key)).DeliverOnceAsync();
        Assert.True(result.Success);
        Assert.Equal(1, result.Acknowledged);
        Assert.Equal([1L, 2L], server.Posted.Select(item => item.Sequence));
        Assert.Empty(_queue.Pending());
        Assert.Equal(first.ToCanonical(), File.ReadAllText(Assert.Single(Directory.GetFiles(_directory, "*.rejected"))));
    }

    [Theory]
    [InlineData("transport_advanced", "false")]
    [InlineData("status", "retry_later")]
    [InlineData("error_code", "agent_sequence_conflict")]
    [InlineData("payload_sha256", "wrong")]
    [InlineData("packet_id", "wrong")]
    public async Task UnconfirmedDcRefusalKeepsTheHead(string field, string value)
    {
        var first = Capture("", "1", AdDcModule.ModuleId);
        Capture("1", "2", AdDcModule.ModuleId);
        var refusal = Helpers.ExpiredReceipt(first);
        refusal["error_code"] = Receipt.DcChannelNotConfigured;
        refusal["transport_advanced"] = true;
        refusal[field] = value;
        var server = new FakeServer { Override = (_, _) => refusal };
        Assert.False((await new PacketDelivery(_queue, server).DeliverOnceAsync()).Success);
        Assert.Single(server.Posted);
        Assert.Equal(first.Envelope.PacketId, _queue.Pending().First().Envelope.PacketId);
        Assert.Empty(Directory.GetFiles(_directory, "*.rejected"));
    }

    [Fact]
    public async Task OnlyAnExactFileRevisionRefusalCanReplaceTheHeadAndTheNewSignatureSurvivesRestart()
    {
        var signer = Helpers.Signer(_key);
        var sample = Helpers.Sample("", "1", FileAuditPolicy.ModuleId) with { PolicyRevision = "18" };
        sample.Payload["context"] = new JsonObject { ["policy_revision"] = "18" };
        var head = _queue.Capture(signer, Helpers.AgentId, sample, Helpers.Now);
        var refusal = Helpers.ExpiredReceipt(head);
        refusal["error_code"] = Receipt.FileAuditInvalid;
        refusal["error_reason"] = Receipt.FileAuditRevisionMismatch;
        refusal["transport_advanced"] = false;
        refusal["policy_revision"] = "23";
        foreach (string field in new[] { "packet_id", "payload_sha256", "status", "transport_advanced", "error_reason" })
        {
            var wrong = refusal.DeepClone();
            wrong[field] = "wrong";
            Assert.Null(_queue.RestampFileAudit(head, wrong, signer));
        }
        foreach (string revision in new[] { "17", "18", "023", "9007199254740992" })
        {
            var wrong = refusal.DeepClone();
            wrong["policy_revision"] = revision;
            Assert.Null(_queue.RestampFileAudit(head, wrong, signer));
        }
        Assert.Equal(head.ToCanonical(), Assert.Single(_queue.Pending()).ToCanonical());
        var server = new FakeServer { Override = (_, _) => refusal };
        var result = await new PacketDelivery(_queue, server, signer).DeliverOnceAsync(limit: 1);
        Assert.Equal(1, result.Attempted);
        Assert.Equal(0, result.Acknowledged);
        _queue.Dispose();
        using var restarted = Helpers.Queue(_directory);
        var pending = Assert.Single(restarted.Pending());
        var verified = PacketVerifier.Verify(pending.ToJson(), _key);
        Assert.Equal("23", verified.PolicyRevision);
        Assert.Equal(head.Envelope.PacketId, verified.PacketId);
        Assert.Equal(head.Envelope.CursorAfter, verified.CursorAfter);
        Assert.False(restarted.Acknowledge(head, Helpers.Receipt(head)));
        Assert.True(restarted.Acknowledge(pending, Helpers.Receipt(pending)));
    }

    [Fact]
    public async Task FinalFileAuditRejectionQuarantinesOnlyTheHeadAndContinuesWithAGap()
    {
        var first = Capture("","1",FileAuditPolicy.ModuleId);
        var next = Capture("1","2",FileAuditPolicy.ModuleId);
        var server = new FakeServer
        {
            Override = (packet,_) =>
            {
                if (packet.Envelope.PacketId == next.Envelope.PacketId)
                {
                    Assert.Equal("gap",packet.Envelope.ContinuityState);
                    return null;
                }
                var refusal = Helpers.ExpiredReceipt(packet);
                refusal["error_code"] = "agent_file_audit_packet_invalid";
                refusal["error_reason"] = "event_id_not_file_audit";
                refusal["transport_advanced"] = true;
                return refusal;
            }
        };
        var result = await new PacketDelivery(_queue,server,Helpers.Signer(_key)).DeliverOnceAsync();
        Assert.True(result.Success);
        Assert.Equal(1,result.Acknowledged);
        Assert.Equal([1L,2L],server.Posted.Select(item => item.Sequence));
        Assert.Empty(_queue.Pending());
        _queue.Dispose();
        using var restarted = Helpers.Queue(_directory);
        Assert.Empty(restarted.Pending());
        Assert.Equal((1L,"event_id_not_file_audit"),restarted.FileAuditQuarantine());
        var quarantined = Assert.Single(Directory.GetFiles(_directory,"*.rejected"));
        Assert.Equal(first.ToCanonical(),File.ReadAllText(quarantined));
    }

    [Theory]
    [InlineData("transport_advanced")]
    [InlineData("status")]
    [InlineData("payload_sha256")]
    public async Task UnconfirmedOrMismatchedFileAuditRejectionKeepsThePacketPending(string field)
    {
        var head = Capture("","1",FileAuditPolicy.ModuleId);
        var server = new FakeServer
        {
            Override = (packet,_) =>
            {
                var refusal = Helpers.ExpiredReceipt(packet);
                refusal["error_code"] = Receipt.FileAuditInvalid;
                refusal["error_reason"] = Receipt.FileAuditWrongEvent;
                refusal["transport_advanced"] = true;
                refusal[field] = field == "status" ? "retry_later" : "wrong";
                return refusal;
            }
        };
        Assert.False((await new PacketDelivery(_queue,server).DeliverOnceAsync()).Success);
        Assert.Equal(head.Envelope.PacketId,Assert.Single(_queue.Pending()).Envelope.PacketId);
        Assert.Empty(Directory.GetFiles(_directory,"*.rejected"));
    }

    [Fact]
    public async Task DisabledModuleStopsDeliveryAcrossRestartAndPreservesOtherModules()
    {
        var first=Capture("","1"); Capture("1","2");
        Capture("","1","sli.other");
        var server=new FakeServer { Override=(packet,_)=> {
            if(packet.Envelope.ModuleId!="sli.test") return null;
            var refusal=Helpers.ExpiredReceipt(packet); refusal["error_code"]="module_disabled"; return refusal;
        } };
        var result=await new PacketDelivery(_queue,server,Helpers.Signer(_key)).DeliverOnceAsync();
        Assert.True(result.Success); Assert.Contains("sli.test",result.DisabledModules);
        Assert.Equal(1,result.Acknowledged); Assert.Equal(2,result.Attempted);
        Assert.Empty(_queue.Pending());
        _queue.Dispose();
        using var restarted=Helpers.Queue(_directory);
        Assert.Empty(restarted.Pending());
        Assert.Equal("2",restarted.Captured("sli.test")!.CursorAfter.Token);
        Assert.Equal(0,(await new PacketDelivery(restarted,server).DeliverOnceAsync()).Attempted);
        var resumed=restarted.Capture(Helpers.Signer(_key),Helpers.AgentId,Helpers.Sample("2","3"),Helpers.Now);
        Assert.Equal("gap",resumed.Envelope.ContinuityState);
        Assert.False(Receipt.IsDeliveryProof(first.Envelope,Helpers.ExpiredReceipt(first)));
    }

    [Theory]
    [InlineData("packet_id")]
    [InlineData("payload_sha256")]
    [InlineData("contract_id")]
    [InlineData("status")]
    [InlineData("committed_cursor")]
    [InlineData("evidence_ref")]
    [InlineData("committed_at_utc")]
    public async Task MalformedDisabledRefusalNeverDiscardsPackets(string field)
    {
        Capture("","1"); Capture("1","2");
        var server=new FakeServer { Override=(packet,_)=> {
            var refusal=Helpers.ExpiredReceipt(packet); refusal["error_code"]="module_disabled"; refusal[field]="wrong"; return refusal;
        } };
        var result=await new PacketDelivery(_queue,server).DeliverOnceAsync();
        Assert.False(result.Success); Assert.Empty(result.DisabledModules); Assert.Equal(2,_queue.Pending().Count);
    }

    [Fact]
    public void DisabledModuleCheckpointSurvivesFailedBodyDeletion()
    {
        var directory=Path.Combine(_directory,"crash");
        var files=new FaultyFiles(new PhysicalDurableFiles());
        using(var queue=Helpers.Queue(directory,files)) {
            var first=queue.Capture(Helpers.Signer(_key),Helpers.AgentId,Helpers.Sample("","1"),Helpers.Now);
            queue.Capture(Helpers.Signer(_key),Helpers.AgentId,Helpers.Sample("1","2"),Helpers.Now);
            queue.Capture(Helpers.Signer(_key),Helpers.AgentId,Helpers.Sample("","1","sli.other"),Helpers.Now);
            var refusal=Helpers.ExpiredReceipt(first); refusal["error_code"]="module_disabled";
            files.FailDelete=_=>true;
            Assert.Throws<IOException>(()=>queue.Acknowledge(first,refusal));
        }
        using var recovered=Helpers.Queue(directory);
        Assert.Equal("sli.other",Assert.Single(recovered.Pending()).Envelope.ModuleId);
        var next=recovered.Capture(Helpers.Signer(_key),Helpers.AgentId,Helpers.Sample("2","3"),Helpers.Now);
        Assert.Equal("gap",next.Envelope.ContinuityState);
    }

    [Fact]
    public async Task ExpiredHeadDoesNotBlockAlreadyQueuedOrNewPackets()
    {
        var signer = Helpers.Signer(_key);
        var old = _queue.Capture(signer, Helpers.AgentId, Helpers.Sample("", "1"), Helpers.Now.AddDays(-8));
        var second = Capture("1", "2");
        Capture("2", "3");
        var seen = new List<SignedPacket>();
        var server = new FakeServer { Override = (packet, _) => {
            PacketVerifier.Verify(packet.ToJson(), _key);
            seen.Add(packet);
            return packet.Envelope.PacketId == old.Envelope.PacketId ? Helpers.ExpiredReceipt(packet) : null;
        } };
        var result = await new PacketDelivery(_queue, server, signer).DeliverOnceAsync();
        Assert.True(result.Success);
        Assert.Equal(3, result.Acknowledged);
        Assert.Empty(_queue.Pending());
        Assert.Equal(second.Envelope.PacketId, seen[1].Envelope.PacketId);
        Assert.Equal("gap", seen[1].Envelope.ContinuityState);
        Assert.Equal("not_proven", seen[2].Envelope.ContinuityState);
        Assert.Equal("not_proven", Capture("3", "4").Envelope.ContinuityState);
        Assert.True((await new PacketDelivery(_queue, server, signer).DeliverOnceAsync()).Success);
    }

    [Theory]
    [InlineData(SnapshotPolicy.Ad)]
    [InlineData(SnapshotPolicy.Gpo)]
    public async Task PermanentSnapshotExpiryReleasesNextPacketWhileTransientFailureRetries(string module)
    {
        var signer = Helpers.Signer(_key);
        var head = Capture("", "1", module);
        var next = Capture("1", "2", module);
        var events = Capture("", "1", "sli.windows-eventlog");
        var server = new FakeServer { Override = (packet, _) =>
        {
            if (packet.Envelope.PacketId != head.Envelope.PacketId) return null;
            var retry = Helpers.ExpiredReceipt(packet);
            retry["status"] = "retry_later";
            return retry;
        } };
        var delivery = new PacketDelivery(_queue, server, signer);
        Assert.False((await delivery.DeliverOnceAsync()).Success);
        Assert.Contains((events.Envelope.ModuleId, 1L), server.Posted);
        Assert.DoesNotContain((module, 2L), server.Posted);
        server.Override = (packet, _) =>
        {
            if (packet.Envelope.PacketId == head.Envelope.PacketId) return Helpers.ExpiredReceipt(packet);
            Assert.Equal(next.Envelope.PacketId, packet.Envelope.PacketId);
            Assert.Equal("gap", PacketVerifier.Verify(packet.ToJson(), _key).ContinuityState);
            return null;
        };
        Assert.True((await delivery.DeliverOnceAsync()).Success);
        Assert.Contains((module, 2L), server.Posted);
        Assert.Empty(_queue.Pending());
    }

    private readonly string _directory = Helpers.TempDirectory();
    private readonly System.Security.Cryptography.ECDsa _key = Helpers.NewKey();
    private readonly FilePacketQueue _queue;

    public PacketDeliveryTests() => _queue = Helpers.Queue(_directory);

    public void Dispose()
    {
        _queue.Dispose();
        _key.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private SignedPacket Capture(string before, string after, string module = "sli.test") =>
        _queue.Capture(Helpers.Signer(_key), Helpers.AgentId, Helpers.Sample(before, after, module), Helpers.Now);

    private SignedPacket WorkstationPacket(string before, string after)
    {
        var sample = Helpers.Sample(before, after, WorkstationsModule.ModuleId, Helpers.HostId, "workstations");
        sample.Payload["continuity"] = new JsonObject { ["status"] = "not_proven" };
        sample.Payload["context"] = new JsonObject { ["workstations"] = new JsonObject { ["policy_revision"] = "1" } };
        return _queue.Capture(Helpers.Signer(_key), Helpers.AgentId, sample, Helpers.Now);
    }

    [Fact]
    public async Task ReenabledWorkstationSignsOnlyTheDiscardedTail()
    {
        var server = new FakeServer();
        var delivery = new PacketDelivery(_queue, server, Helpers.Signer(_key));
        WorkstationPacket("", "1");
        Assert.True((await delivery.DeliverOnceAsync()).Success);
        var first = WorkstationPacket("1", "2");
        WorkstationPacket("2", "3");
        var refusal = Helpers.ExpiredReceipt(first);
        refusal["error_code"] = "module_disabled";
        server.Override = (_, _) => refusal;
        Assert.Contains(WorkstationsModule.ModuleId, (await delivery.DeliverOnceAsync()).DisabledModules);
        Assert.Empty(_queue.Pending());
        WorkstationPacket("3", "4");
        WorkstationPacket("4", "5");
        server.Override = (packet, _) =>
        {
            var envelope = PacketVerifier.Verify(packet.ToJson(), _key);
            var start = packet.Payload["continuity"]![Receipt.DiscardedFrom];
            if (envelope.Sequence == 4)
            {
                Assert.Equal("gap", envelope.ContinuityState);
                Assert.Equal(2L, start!.GetValue<long>());
            }
            else Assert.Null(start);
            return null;
        };
        Assert.Equal(2, (await delivery.DeliverOnceAsync()).Acknowledged);
        Assert.Empty(_queue.Pending());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnlyADurableLegacyGapCanConfirmTheServersRequestedRange(bool pending)
    {
        var first = WorkstationPacket("", "1");
        var receipt = pending ? Helpers.ExpiredReceipt(first) : Helpers.Receipt(first);
        if (pending) receipt["error_code"] = "module_disabled";
        Assert.True(_queue.Acknowledge(first, receipt));
        var path = Path.Combine(_directory, "checkpoints.json");
        var state = JsonNode.Parse(File.ReadAllText(path))!;
        state[WorkstationsModule.ModuleId]!.AsObject().Remove(Receipt.DiscardedFrom);
        File.WriteAllText(path, state.ToJsonString());
        var head = WorkstationPacket("1", "2");
        var gap = Helpers.ExpiredReceipt(head);
        gap["status"] = "retry_later";
        gap["error_code"] = "agent_sequence_gap";
        gap["expected_sequence"] = 1;
        var server = new FakeServer { Override = (_, _) => gap };
        Assert.False((await new PacketDelivery(_queue, server, Helpers.Signer(_key)).DeliverOnceAsync()).Success);
        var retry = Assert.Single(_queue.Pending());
        PacketVerifier.Verify(retry.ToJson(), _key);
        if (pending) Assert.Equal(1L, retry.Payload["continuity"]![Receipt.DiscardedFrom]!.GetValue<long>());
        else Assert.Equal(head.ToCanonical(), retry.ToCanonical());
    }

    [Fact]
    public async Task StaleRevisionKeepsPendingWorkstationPacketsAndResignsOnlyRefusedHeads()
    {
        var head = WorkstationPacket("", "1");
        var tail = WorkstationPacket("1", "2");
        var server = new FakeServer { Override = (packet, _) =>
        {
            var envelope = PacketVerifier.Verify(packet.ToJson(), _key);
            Assert.Equal(envelope.PolicyRevision, packet.Payload["context"]!["workstations"]!["policy_revision"]!.ToString());
            if (envelope.PolicyRevision == "2") return null;
            var stale = Helpers.ExpiredReceipt(packet);
            stale["status"] = "retry_later";
            stale["error_code"] = Receipt.WorkstationRevisionMismatch;
            stale["policy_revision"] = "2";
            return stale;
        }};
        var delivery = new PacketDelivery(_queue, server, Helpers.Signer(_key));
        Assert.False((await delivery.DeliverOnceAsync(workstationRevision: "1")).Success);
        Assert.Equal(new[] { head.ToCanonical(), tail.ToCanonical() }, _queue.Pending().Select(p => p.ToCanonical()));
        Assert.False((await delivery.DeliverOnceAsync(workstationRevision: "2")).Success);
        Assert.Equal(head.Envelope.PacketId, _queue.Pending()[0].Envelope.PacketId);
        Assert.Equal(tail.ToCanonical(), _queue.Pending()[1].ToCanonical());
        Assert.Equal(1, (await delivery.DeliverOnceAsync(workstationRevision: "2")).Acknowledged);
        Assert.Equal(1, (await delivery.DeliverOnceAsync(workstationRevision: "2")).Acknowledged);
        Assert.Empty(_queue.Pending());
    }

    [Fact]
    public async Task DeliversInOrderAndEmptiesTheQueue()
    {
        Capture("", "1");
        Capture("1", "2");
        Capture("2", "3");
        var server = new FakeServer();
        var result = await new PacketDelivery(_queue, server).DeliverOnceAsync();
        Assert.True(result.Success);
        Assert.Equal(3, result.Acknowledged);
        Assert.Equal([1L, 2L, 3L], server.Posted.Select(item => item.Sequence));
        Assert.Empty(_queue.Pending());
    }

    [Fact]
    public async Task ALostAnswerKeepsThePacketAndTheRetryIsAcceptedAsADuplicate()
    {
        var packet = Capture("", "1");
        var server = new FakeServer { DropAnswerOnce = true };
        var delivery = new PacketDelivery(_queue, server);
        var first = await delivery.DeliverOnceAsync();
        Assert.False(first.Success);
        Assert.Single(_queue.Pending());
        var second = await delivery.DeliverOnceAsync();
        Assert.True(second.Success);
        Assert.Empty(_queue.Pending());
        Assert.Equal([1L, 1L], server.Posted.Select(item => item.Sequence));
        Assert.Equal(packet.Envelope.PacketId, packet.Envelope.PacketId);
    }

    [Fact]
    public async Task AFailureBlocksTheRestOfThatModuleButNotOtherModules()
    {
        Capture("", "1", "sli.a");
        Capture("1", "2", "sli.a");
        Capture("", "1", "sli.b");
        var server = new FakeServer { Override = (packet, _) => packet.Envelope.ModuleId == "sli.a" ? Helpers.Receipt(packet, "retry_later") : null };
        var result = await new PacketDelivery(_queue, server).DeliverOnceAsync();
        Assert.False(result.Success);
        // sli.a's second packet is not even tried; sli.b is delivered.
        Assert.Equal([("sli.a", 1L), ("sli.b", 1L)], server.Posted);
        Assert.Equal(2, _queue.Pending().Count);
    }

    [Theory]
    [InlineData("rejected")]
    [InlineData("retry_later")]
    public async Task ARefusalIsNotAnAcknowledgement(string status)
    {
        Capture("", "1");
        var server = new FakeServer { Override = (packet, _) => Helpers.Receipt(packet, status) };
        Assert.False((await new PacketDelivery(_queue, server).DeliverOnceAsync()).Success);
        Assert.Single(_queue.Pending());
    }

    [Fact]
    public async Task ATransportFailureKeepsEverything()
    {
        Capture("", "1");
        var server = new ThrowingTransport(new HttpRequestException());
        Assert.False((await new PacketDelivery(_queue, server).DeliverOnceAsync()).Success);
        Assert.Single(_queue.Pending());
    }

    [Fact]
    public async Task AFailedPacketPostReportsTheHttpStatusAndKeepsThePacket()
    {
        Capture("", "1");
        var server = new ThrowingTransport(new TransportException("agent_service_unavailable", 503));
        var result = await new PacketDelivery(_queue, server).DeliverOnceAsync();
        Assert.False(result.Success);
        Assert.Equal("Server returned HTTP 503.", result.TransportFailure?.Detail);
        Assert.Single(_queue.Pending());
    }

    [Theory]
    [InlineData("agent_http_timeout")]
    [InlineData("agent_tls_client_key_unusable")]
    [InlineData("agent_tls_server_untrusted")]
    [InlineData("agent_tls_name_mismatch")]
    public async Task ATransportDiagnosticKeepsThePacketAndPreservesItsCode(string code)
    {
        Capture("", "1");
        var server = new ThrowingTransport(new TransportException(code));
        var error = await Assert.ThrowsAsync<TransportException>(() => new PacketDelivery(_queue, server).DeliverOnceAsync());
        Assert.Equal(code, error.Code);
        Assert.Single(_queue.Pending());
    }

    [Fact]
    public async Task TheRateLimitCapsPostsPerCycle()
    {
        for (var i = 0; i < 5; i++) Capture(i.ToString(), (i + 1).ToString());
        var server = new FakeServer();
        var result = await new PacketDelivery(_queue, server).DeliverOnceAsync(limit: 2);
        Assert.Equal(2, result.Attempted);
        Assert.Equal(3, _queue.Pending().Count);
    }

    [Fact]
    public async Task HistoryGoesLastAndOnlyAfterLiveDeliverySucceeded()
    {
        Capture("", "1", FilePacketQueue.HistoryModuleId);
        Capture("", "1", "sli.live");
        var server = new FakeServer();
        await new PacketDelivery(_queue, server).DeliverOnceAsync();
        Assert.Equal(["sli.live", FilePacketQueue.HistoryModuleId], server.Posted.Select(item => item.Module));

        Capture("1", "2", "sli.live");
        Capture("1", "2", FilePacketQueue.HistoryModuleId);
        var failing = new FakeServer { Override = (packet, _) => packet.Envelope.ModuleId == "sli.live" ? Helpers.Receipt(packet, "rejected") : null };
        var result = await new PacketDelivery(_queue, failing).DeliverOnceAsync();
        Assert.False(result.Success);
        Assert.DoesNotContain(failing.Posted, item => item.Module == FilePacketQueue.HistoryModuleId);
    }

    [Fact]
    public async Task AFailedHistoryPacketDoesNotCountAgainstTheLiveLoop()
    {
        Capture("", "1", FilePacketQueue.HistoryModuleId);
        var server = new FakeServer { Override = (packet, _) => Helpers.Receipt(packet, "retry_later") };
        Assert.True((await new PacketDelivery(_queue, server).DeliverOnceAsync()).Success);
    }

    [Fact]
    public async Task CancellationIsNotSwallowed()
    {
        Capture("", "1");
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        var server = new ThrowingTransport(new OperationCanceledException());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new PacketDelivery(_queue, server).DeliverOnceAsync(cancellationToken: cancelled.Token));
        Assert.Single(_queue.Pending());
    }

    private sealed class ThrowingTransport(Exception exception) : IPacketTransport
    {
        public Task<JsonNode?> PostPacketAsync(SignedPacket packet, CancellationToken cancellationToken) => Task.FromException<JsonNode?>(exception);
    }
}
