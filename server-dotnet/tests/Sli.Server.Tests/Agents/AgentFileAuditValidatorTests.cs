using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Protocol.Compatibility;
using Sli.Server.Agents.Ingress;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentFileAuditValidatorTests
{
    [Fact]
    public void OversizedMarkerIsAcceptedOnlyAsABoundedChannelGap()
    {
        var fixture = Vectors().OfType<JsonObject>().First();
        var host = Guid.Parse(fixture["host_id"]!.GetValue<string>());
        string hostId = host.ToString("D");
        var config = fixture["config"]!.DeepClone().AsObject();
        config["max_bytes"] = 2048;
        config.Remove("initial_read_hours");
        var policy = FileAuditPolicy.Parse(config);
        var observed = Iso8601.ParseUtc("2026-10-01T01:02:03Z");
        var marker = new JsonObject
        {
            ["channel"] = "Security", ["record_id"] = 1, ["event_id"] = 4663,
            ["time_created"] = Iso8601.Format(observed), ["size"] = 3000,
            ["reason"] = "file_audit_event_size_limit",
        };
        var packet = CollectionPacket.Make(policy.Value["source_name"]?.GetValue<string>() ?? hostId, "Security", hostId,
            new JsonObject { ["after_record_id"] = null, ["last_record_id"] = 1 }, [], "not_proven",
            new JsonObject
            {
                ["policy_revision"] = policy.Revision, ["filtered_count"] = 1, ["lost_count"] = null,
                ["read_error"] = null, ["oversized_records"] = new JsonArray(marker),
            }, observed);
        var state = new JsonObject { ["record_id"] = 1, ["bookmark"] = "bookmark-1", ["generation"] = hostId };
        var envelope = new Envelope(hostId, hostId, hostId, FileAuditPolicy.ModuleId, "1.0.0", policy.Revision,
            "Security", hostId, 1, Cursor.Start("bookmark"), new Cursor("bookmark", CanonicalJson.Serialize(state)),
            CollectionPacket.Contract, Packets.Digest(packet), 0, CanonicalJson.Length(packet), Iso8601.Format(observed), "gap", 1, null);

        Assert.Empty(AgentFileAuditValidator.Validate(envelope, packet, policy, host));
        Assert.Throws<ProtocolException>(() => AgentFileAuditValidator.Validate(envelope with { ContinuityState = "filtered" }, packet, policy, host));
        void Reject(string field, JsonNode? value)
        {
            var invalid = packet.DeepClone().AsObject();
            invalid["context"]!["oversized_records"]![0]![field] = value;
            Assert.Throws<ProtocolException>(() => AgentFileAuditValidator.Validate(envelope, invalid, policy, host));
        }
        Reject("payload", new JsonObject());
        Reject("channel", "System");
        Reject("record_id", 2);
        Reject("size", 10);
        Reject("reason", "other");
        Reject("time_created", "yesterday");
    }

    internal static readonly Guid ActionHost=Guid.Parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");

    [Theory]
    [InlineData(19, 31, true)]
    [InlineData(0, 13, true)]
    [InlineData(19, -31, false)]
    [InlineData(0, -13, false)]
    public void Scoped_file_packets_require_proven_transport_gap_and_valid_observation_time(
        int count, int signingDelayMs, bool accepted)
    {
        const string channel = "Security";
        const int start = 10;
        int last = start + count;
        string host = ActionHost.ToString("D");
        string generation = $"{host}:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        var (_, _, policy) = ActionPacket();
        var observed = new DateTimeOffset(2026, 10, 1, 1, 3, 0, TimeSpan.Zero);
        var records = new List<PacketRecord>();
        for (int id = start + 1; id <= last; id++)
        {
            int eventId = id % 2 == 1 ? 4656 : 4663;
            var xml = $"""
                <Event xmlns="{EventXml.Namespace}">
                  <System>
                    <Provider Name="{FileAuditPolicy.Provider}"/>
                    <EventID>{eventId}</EventID>
                    <EventRecordID>{id}</EventRecordID>
                    <TimeCreated SystemTime="2026-10-01T01:02:03Z"/>
                    <Channel>{channel}</Channel>
                    <Computer>files.example.test</Computer>
                  </System>
                  <EventData>
                    <Data Name="ObjectType">File</Data>
                    <Data Name="ObjectName">C:\Files\item.txt</Data>
                    <Data Name="HandleId">0x44</Data>
                    <Data Name="AccessMask">0x2</Data>
                  </EventData>
                </Event>
                """;
            records.Add(new PacketRecord("event_xml", id, EventXml.Parse(xml, "files.example.test", "localhost", channel)));
        }

        Cursor Bookmark(int id) => new("bookmark", new JsonObject
        {
            ["record_id"] = id,
            ["bookmark"] = $"synthetic-{id}",
            ["generation"] = generation
        }.ToJsonString());
        var payload = CollectionPacket.Make("files.example.test", channel, generation,
            new JsonObject { ["after_record_id"] = start, ["last_record_id"] = last }, records, "not_proven",
            new JsonObject
            {
                ["policy_revision"] = policy.Revision,
                ["filtered_count"] = 0,
                ["lost_count"] = 0,
                ["read_error"] = null
            }, observed);
        var sample = new Sample(FileAuditPolicy.ModuleId, host, channel, generation, Bookmark(start), Bookmark(last),
            payload, PolicyRevision: policy.Revision, ContinuityState: "gap", LostCount: 0);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var packet = Packets.Make(new EcdsaPacketSigner(key), host, 2, sample, observed.AddMilliseconds(signingDelayMs),
            () => Guid.Parse("00000000-0000-4000-8000-000000000001"));
        var envelope = PacketVerifier.Verify(packet.ToJson(), key);

        JsonArray Validate(bool transportGap) => AgentFileAuditValidator.Validate(envelope, packet.Payload, policy,
            ActionHost, serverFileEventsOnly: count > 0, transportGap: transportGap);
        if (accepted)
        {
            Assert.Equal(count, Validate(transportGap: true).Count);
            Assert.Equal("invalid_continuity", Assert.Throws<ProtocolException>(() => Validate(transportGap: false)).Reason);
        }
        else
        {
            Assert.Equal("invalid_observation_time", Assert.Throws<ProtocolException>(() => Validate(transportGap: true)).Reason);
        }
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, true)]
    [InlineData(30_000, true)]
    [InlineData(30_001, false)]
    public void Collection_time_must_precede_signing_within_the_capture_budget(int signingDelayMs, bool accepted)
    {
        var (envelope, packet, policy) = ActionPacket();
        var signedAt = Iso8601.ParseUtc(envelope.ObservedAtUtc).AddMilliseconds(signingDelayMs);
        envelope = envelope with { ObservedAtUtc = Iso8601.Format(signedAt) };
        if (accepted)
            Assert.Single(AgentFileAuditValidator.Validate(envelope, packet, policy, ActionHost));
        else
            Assert.Equal("invalid_observation_time", Assert.Throws<ProtocolException>(() =>
                AgentFileAuditValidator.Validate(envelope, packet, policy, ActionHost)).Reason);
    }

    internal static (Envelope Envelope,JsonObject Packet,FileAuditPolicy Policy) ActionPacket(string operation="write",int eventId=4663)
    {
        var policy=FileAuditPolicy.Parse(new JsonObject {
            ["source_name"]="files.example.test",["roots"]=new JsonArray(new JsonObject {
                ["collection_scope_id"]="scope:files",["share_name"]="Files",["path"]="C:\\Files",["important"]=true,
                ["sacl"]=new JsonObject { ["trustee_sids"]=new JsonArray("S-1-5-21-100000001-200000002-300000003-1001"),["inherit_files"]=true,["inherit_directories"]=true }
            }) });
        var row=new JsonObject {
            ["contract"]="sli.file-audit.action.v1",["record_id"]=10,["event_id"]=eventId,
            ["computer_name"]="files.example.test",["channel"]="Security",["provider_name"]=FileAuditPolicy.Provider,
            ["collection_scope_id"]="scope:files",["path"]="C:\\Files\\item.txt",["old_path"]=operation=="rename"?"C:\\Files\\old.txt":null,
            ["operation"]=operation,["subject_user_sid"]="S-1-5-21-100000001-200000002-300000003-1001",
            ["client_ip"]="192.0.2.10",["minute_utc"]="2026-10-01T01:02:00Z",["time_created"]="2026-10-01T01:02:03Z",
            ["first_seen_utc"]="2026-10-01T01:02:03Z",["last_seen_utc"]="2026-10-01T01:02:58Z",["count"]=7,
            ["outcome"]=operation=="access_denied"?"failure":"success"
        };
        var after=new JsonObject { ["record_id"]=10,["bookmark"]="synthetic",["generation"]=ActionHost.ToString() };
        var packet=CollectionPacket.Make("files.example.test","Security",ActionHost.ToString(),
            new JsonObject { ["after_record_id"]=null,["last_record_id"]=10 },
            [new PacketRecord("file_action",10,row)],"not_proven",
            new JsonObject { ["policy_revision"]="1",["filtered_count"]=0,["lost_count"]=0,["read_error"]=null },
            DateTimeOffset.Parse("2026-10-01T01:03:00Z"));
        var envelope=new Envelope(Guid.NewGuid().ToString(),Guid.NewGuid().ToString(),ActionHost.ToString(),"sli.file-audit","1.0.0","1",
            "Security",ActionHost.ToString(),1,new Cursor("bookmark",""),new Cursor("bookmark",after.ToJsonString()),
            CollectionPacket.Contract,Packets.Digest(packet),1,CanonicalJson.Length(packet),"2026-10-01T01:03:00Z","not_proven",0,0);
        return (envelope,packet,policy);
    }

    [Theory]
    [InlineData("read",4663)] [InlineData("write",4663)] [InlineData("delete",4660)]
    [InlineData("rename",4663)] [InlineData("permissions",4670)] [InlineData("access_denied",5145)]
    public void Folded_actions_preserve_weight_and_scope(string operation,int eventId)
    {
        var (e,p,policy)=ActionPacket(operation,eventId);
        var row=Assert.Single(AgentFileAuditValidator.Validate(e,p,policy,ActionHost));
        Assert.Equal(7,row!["count"]!.GetValue<int>());
        Assert.Equal(operation,row["operation"]!.GetValue<string>());
    }

    [Fact]
    public void File_audit_reasons_distinguish_host_revision_scope_and_event_id()
    {
        var (envelope,packet,policy)=ActionPacket();
        string? Reason(Envelope candidate) =>
            Assert.Throws<ProtocolException>(()=>AgentFileAuditValidator.Validate(candidate,packet,policy,ActionHost)).Reason;
        Assert.Equal("host_mismatch",Reason(envelope with { SourceInstanceId=Guid.Empty.ToString() }));
        Assert.Equal("revision_mismatch",Reason(envelope with { PolicyRevision="2" }));
        var action=packet["records"]![0]!["payload"]!;
        action["path"]=@"C:\Files-other\item.txt";
        Assert.Equal("scope_mismatch",Reason(envelope));
        action["event_id"]=4625;
        Assert.Equal("event_id_not_file_audit",Reason(envelope));
    }

    [Fact]
    public void One_native_record_can_supply_distinct_file_actions_but_not_duplicate_buckets()
    {
        var (e,p,policy)=ActionPacket();
        var read=p["records"]![0]!.DeepClone();read["payload"]!["operation"]="read";
        p["records"]!.AsArray().Add(read);
        e=e with { RecordCount=2,PayloadSha256=Packets.Digest(p),PayloadBytes=CanonicalJson.Length(p) };
        Assert.Equal(2,AgentFileAuditValidator.Validate(e,p,policy,ActionHost).Count);
        read["payload"]!["operation"]="write";
        Assert.Throws<ProtocolException>(()=>AgentFileAuditValidator.Validate(e,p,policy,ActionHost));
    }

    [Fact]
    public void Folded_file_actions_cannot_be_used_as_native_DC_events()
    {
        var (_,p,_)=ActionPacket();
        Assert.Throws<ProtocolException>(()=>AgentCollectionRows.ExtractEvents(p));
    }

    [Theory]
    [InlineData("event_id","99999")] [InlineData("count","0")] [InlineData("count","true")]
    [InlineData("path","\"C:\\\\Other\\\\item.txt\"")]
    [InlineData("old_path","\"C:\\\\Other\\\\old.txt\"")]
    [InlineData("collection_scope_id","\"scope:other\"")]
    [InlineData("last_seen_utc","\"2026-10-01T01:03:00Z\"")]
    [InlineData("first_seen_utc","\"2026-10-01T01:02:59Z\"")]
    [InlineData("provider_name","\"forged\"")]
    public void Folded_actions_reject_invalid_weight_time_origin_or_scope(string key,string value)
    {
        var (e,p,policy)=ActionPacket("rename");
        p["records"]![0]!["payload"]![key]=JsonNode.Parse(value);
        e=e with { PayloadSha256=Packets.Digest(p),PayloadBytes=CanonicalJson.Length(p) };
        Assert.Throws<ProtocolException>(()=>AgentFileAuditValidator.Validate(e,p,policy,ActionHost));
    }
    [Theory]
    [InlineData("0x44",true)]
    [InlineData("0x_44",true)]
    [InlineData("0x__44",false)]
    [InlineData("0044",false)]
    [InlineData("0b101",true)]
    [InlineData("0o10",true)]
    [InlineData("0",false)]
    public void SourceHandleBaseZeroCases(string input,bool expected)
    {
        var helper=typeof(AgentFileAuditValidator).Assembly.GetType("Sli.Server.Agents.Ingress.AgentFileAuditEvents")!;
        var method=helper.GetMethod("PositiveNumber",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static)!;
        Assert.Equal(expected,(bool)method.Invoke(null,[input])!);
    }
    [Fact]
    public void SourcePolicyCountsAstralPathInCodePoints()
    {
        var fixture=Vectors().OfType<JsonObject>().Single(x=>x["name"]!.GetValue<string>()=="events-restart-filter");
        var config=(JsonObject)fixture["config"]!.DeepClone();
        // 32,769 UTF-16 units exceed the agent limit, but the source counts 16,386 code points.
        string path="C:\\"+string.Concat(Enumerable.Repeat("😀",16383));
        config["roots"]![0]!["path"]=path;
        Assert.Throws<AgentException>(()=>FileAuditPolicy.Parse(config));
        var helper=typeof(AgentFileAuditValidator).Assembly.GetType("Sli.Server.Agents.Ingress.AgentFileAuditPolicy")!;
        var method=helper.GetMethod("Parse",System.Reflection.BindingFlags.Public|System.Reflection.BindingFlags.Static)!;
        var parsed=(FileAuditPolicy)method.Invoke(null,[config])!;
        Assert.Equal(path,parsed.Roots[0]!["path"]!.GetValue<string>());
    }
    [Theory]
    [InlineData("STRAßE","straße")]
    [InlineData("STRASSE","strasse")]
    [InlineData("İ","i\u0307")]
    [InlineData("ΟΣ","ος")]
    [InlineData("ΟΣΑ","οσα")]
    [InlineData("ΟΣ\u0301Α","οσ\u0301α")]
    [InlineData("ΟΣ\u0301!","ος\u0301!")]
    public void PythonLowerSourceVectors(string input,string expected)
    {
        Assert.Equal(expected,UnicodeLower.Lower(input));
    }
    [Fact]
    public void ScopePathsDoNotUseUnicodeCaseFold()
    {
        var fixture=Vectors().OfType<JsonObject>().Single(x=>x["name"]!.GetValue<string>()=="events-restart-filter");
        var step=fixture["steps"]![0]!.AsObject(); var host=Guid.Parse(fixture["host_id"]!.GetValue<string>());
        var config=(JsonObject)fixture["config"]!.DeepClone(); var root=(JsonObject)config["roots"]![0]!.DeepClone();
        root["collection_scope_id"]="scope:sharp-s"; root["path"]="C:\\STRASSE"; config["roots"]!.AsArray().Add(root);
        var policy=FileAuditPolicy.Parse(config); var payload=JsonNode.Parse(step["payload_canonical"]!.GetValue<string>())!.AsObject();
        var record=payload["records"]![0]!.AsObject(); var old=record["payload"]!.AsObject();
        string xml=old["xml"]!.GetValue<string>().Replace("C:\\synthetic\\item","C:\\STRAßE\\item",StringComparison.Ordinal);
        Assert.Contains("STRAßE",xml); record["payload"]=EventXml.Parse(xml,host.ToString("D"),"localhost","Security");
        var e=new Envelope("00000000-0000-4000-8000-000000000001","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",host.ToString("D"),"sli.file-audit","1.0.0",policy.Revision,
            "Security",payload["header"]!["generation"]!.GetValue<string>(),1,Cursor.FromJson(step["cursor_before"]),Cursor.FromJson(step["cursor_after"]),
            CollectionPacket.Contract,Packets.Digest(payload),payload["records"]!.AsArray().Count,CanonicalJson.Length(payload),step["now"]!.GetValue<string>(),
            step["continuity_state"]!.GetValue<string>(),step["filtered_count"]!.GetValue<long>(),step["lost_count"]?.GetValue<long>());
        Assert.Throws<ProtocolException>(()=>AgentFileAuditValidator.Validate(e,payload,policy,host));
    }
    private static JsonArray Vectors([CallerFilePath] string path="")
    {
        for (var dir=new FileInfo(path).Directory; dir is not null; dir=dir.Parent)
        {
            var candidate=Path.Combine(dir.FullName,"agent-dotnet","tests","vectors","file-audit-scenarios.json");
            if (File.Exists(candidate))
            {
                var bytes=File.ReadAllBytes(candidate);
                Assert.Equal("84474f140f4a8668eb1a7c0907e3c64716ab78e63fbca954cd008285a57b200e",Convert.ToHexStringLower(SHA256.HashData(bytes)));
                return JsonNode.Parse(bytes)!.AsArray();
            }
        }
        throw new InvalidOperationException("Source file-audit vectors required");
    }
    [Fact]
    public void SourceEventsAndJournalGapAreAcceptedAndTamperingIsRejected()
    {
        foreach(var fixture in Vectors().OfType<JsonObject>())
        foreach(var entry in fixture["steps"]!.AsArray())
        {
            var step=entry!.AsObject(); var host=Guid.Parse(fixture["host_id"]!.GetValue<string>());
            var policy=FileAuditPolicy.Parse(fixture["config"]!.AsObject());
            var payload=JsonNode.Parse(step["payload_canonical"]!.GetValue<string>())!.AsObject();
            var e=new Envelope("00000000-0000-4000-8000-000000000001","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",host.ToString("D"),"sli.file-audit","1.0.0",policy.Revision,
                "Security",payload["header"]!["generation"]!.GetValue<string>(),1,Cursor.FromJson(step["cursor_before"]),Cursor.FromJson(step["cursor_after"]),
                CollectionPacket.Contract,Packets.Digest(payload),payload["records"]!.AsArray().Count,CanonicalJson.Length(payload),step["now"]!.GetValue<string>(),
                step["continuity_state"]!.GetValue<string>(),step["filtered_count"]!.GetValue<long>(),step["lost_count"]?.GetValue<long>());
            Assert.Equal(payload["records"]!.AsArray().Count,AgentFileAuditValidator.Validate(e,payload,policy,host).Count);
            Assert.Throws<ProtocolException>(()=>AgentFileAuditValidator.Validate(e with { PolicyRevision="999" },payload,policy,host));
            if (payload["records"]!.AsArray().Count>0)
            {
                var altered=(JsonObject)payload.DeepClone(); var row=altered["records"]![0]!["payload"]!.AsObject();
                var xml=row["xml"]!.GetValue<string>(); int end=xml.IndexOf('>');
                row["xml"]=xml.Insert(end," unexpected=\"private\"");
                Assert.Throws<ProtocolException>(()=>AgentFileAuditValidator.Validate(e,altered,policy,host));
            }
        }
    }
}

// Source-vector CI selects the validator class. Server shards select non-explicit tests.
public sealed class AgentFileAuditLabReplayTests
{
    [Theory(Explicit = true)]
    [InlineData("0000000000000000161-c811bb2c-e37d-4195-9b56-07ed20cf1c10.rejected", 19)]
    [InlineData("0000000000000000165-ae478289-1060-4c51-aa9e-8737bbe624cc.rejected", 0)]
    public void Replays_captured_file_audit_packet(string fileName, int count)
    {
        string? directory = Environment.GetEnvironmentVariable("SLI_FILE_AUDIT_REPLAY_DIR");
        Assert.SkipWhen(string.IsNullOrEmpty(directory), "Set SLI_FILE_AUDIT_REPLAY_DIR to the lab sample directory.");
        var captured = SignedPacket.FromJson(JsonNode.Parse(File.ReadAllBytes(Path.Combine(directory!, fileName))));
        var envelope = captured.Envelope;
        Assert.Equal(envelope.PayloadSha256, Packets.Digest(captured.Payload));
        Assert.Equal(envelope.PayloadBytes, CanonicalJson.Length(captured.Payload));
        var (_, _, config) = AgentFileAuditValidatorTests.ActionPacket();
        config.Value.Remove("source_name");
        config.Value["policy_revision"] = "7";
        config.Roots[0]!["path"] = @"C:\SLI-Lab-Files\Обмен";
        config.Roots[0]!["share_name"] = "LAB-Exchange";
        var policy = FileAuditPolicy.Parse(config.Value);

        var host = Guid.Parse(envelope.SourceInstanceId);
        Assert.Equal(count, AgentFileAuditValidator.Validate(envelope, captured.Payload, policy, host,
            serverFileEventsOnly: count > 0, transportGap: true).Count);
        var unprovenGap = Assert.Throws<ProtocolException>(() =>
            AgentFileAuditValidator.Validate(envelope, captured.Payload, policy, host, serverFileEventsOnly: count > 0));
        Assert.Equal("invalid_continuity", unprovenGap.Reason);
    }
}
