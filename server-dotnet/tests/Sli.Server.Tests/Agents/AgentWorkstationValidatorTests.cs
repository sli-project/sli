using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentWorkstationValidatorTests
{
    [Fact]
    public void Previous_client_skips_the_security_slot_when_only_firewall_ids_were_filtered()
    {
        var host = Guid.NewGuid();
        var observed = Iso8601.ParseUtc("2026-12-14T01:02:03Z");
        var full = WorkstationPolicy.Parse(new JsonObject { ["allow_event_ids"] = new JsonArray(5157, 7036) });
        var legacy = WorkstationPolicy.Parse(new JsonObject { ["allow_event_ids"] = new JsonArray(7036) });
        var sample = Assert.IsType<Sample>(new WorkstationsModule(host.ToString("D"), legacy, new EmptyLog())
            .Collect(null, observed).Sample);
        Assert.Equal("System", sample.Payload["header"]!["channel"]!.ToString());
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = Packets.Make(new EcdsaPacketSigner(key), Guid.NewGuid().ToString("D"), 1, sample, observed).Envelope;
        Assert.Empty(AgentWorkstationValidator.Validate(envelope, sample.Payload, full, host));
        var withBookmark = full.Value.DeepClone().AsObject();
        withBookmark[WorkstationFirewall.Extension] = true;
        Assert.Throws<ProtocolException>(() =>
            AgentWorkstationValidator.Validate(envelope, sample.Payload, WorkstationPolicy.Parse(withBookmark), host));
    }

    private sealed class EmptyLog : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new([]);
    }

    [Fact]
    public void OversizedMarkerIsAcceptedOnlyAsABoundedChannelGap()
    {
        var host = Guid.Parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        var policy = WorkstationPolicy.Parse(new());
        string hostId = host.ToString("D");
        var observed = Iso8601.ParseUtc("2026-10-01T01:02:03Z");
        var marker = new JsonObject
        {
            ["channel"] = "Security", ["record_id"] = 1, ["event_id"] = 4624,
            ["time_created"] = Iso8601.Format(observed), ["size"] = 45000,
            ["reason"] = "agent_workstations_event_size_limit",
        };
        var context = new JsonObject
        {
            ["policy_revision"] = policy.Revision, ["filtered_count"] = 1, ["dropped_count"] = 0,
            ["dropped_by_event_id"] = new JsonObject(), ["rate_window_seconds"] = policy.RateWindowSeconds,
            ["channel_reset"] = false, ["read_error"] = null, ["oversized_records"] = new JsonArray(marker),
        };
        var packet = CollectionPacket.Make(hostId, "Security", hostId,
            new JsonObject { ["after_record_id"] = null, ["last_record_id"] = 1 },
            [], "not_proven", new JsonObject { ["workstations"] = context }, observed);
        var state = new JsonObject
        {
            ["next"] = 1, ["channels"] = new JsonObject
            {
                ["Security"] = new JsonObject { ["record_id"] = 1, ["bookmark"] = "bookmark-1", ["generation"] = hostId },
            },
            ["rate"] = new JsonObject { ["window"] = observed.ToUnixTimeSeconds() / policy.RateWindowSeconds, ["counts"] = new JsonObject() },
        };
        var envelope = new Envelope(hostId, hostId, hostId, WorkstationsModule.ModuleId, WorkstationsModule.ModuleVersion,
            policy.Revision, "workstations", hostId, 1, Cursor.Start("bookmark"), new Cursor("bookmark", CanonicalJson.Serialize(state)),
            CollectionPacket.Contract, Packets.Digest(packet), 0, CanonicalJson.Length(packet), Iso8601.Format(observed), "gap", 1, null);

        Assert.Empty(AgentWorkstationValidator.Validate(envelope, packet, policy, host));
        Assert.Throws<ProtocolException>(() => AgentWorkstationValidator.Validate(envelope with { ContinuityState = "filtered" }, packet, policy, host));
        void Reject(string field, JsonNode? value)
        {
            var invalid = packet.DeepClone().AsObject();
            invalid["context"]!["workstations"]!["oversized_records"]![0]![field] = value;
            Assert.Throws<ProtocolException>(() => AgentWorkstationValidator.Validate(envelope, invalid, policy, host));
        }
        Reject("payload", new JsonObject());
        Reject("channel", "System");
        Reject("record_id", 2);
        Reject("size", 10);
        Reject("event_id", "4624");
        Reject("time_created", "yesterday");
    }

    [Theory]
    [InlineData("😀","?",true)]
    [InlineData("😀","??",false)]
    [InlineData("abc","a[!d]c",true)]
    [InlineData("axc","a[b-d]c",false)]
    [InlineData("a]c","a[]]c",true)]
    public void SourceFnmatchCases(string path,string pattern,bool expected)
    {
        var helper=typeof(AgentWorkstationValidator).Assembly.GetType("Sli.Server.Agents.Ingress.AgentWorkstationEvidence")!;
        var method=helper.GetMethod("Glob",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static)!;
        Assert.Equal(expected,(bool)method.Invoke(null,[path,pattern])!);
    }
    [Fact]
    public void SourceSignatureBindingRejectsForgedPathAndNaiveMeasurementTime()
    {
        const string path=@"C:\Windows\Temp\sample.exe", now="2026-10-28T12:00:00+00:00";
        string xml="<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/><EventID>4688</EventID><EventRecordID>12</EventRecordID><Channel>Security</Channel><TimeCreated SystemTime=\"2026-10-28T12:00:00Z\"/><Computer>fixture</Computer></System><EventData><Data Name=\"NewProcessName\">"+path+"</Data></EventData></Event>";
        var row=EventXml.Parse(xml,"fixture","localhost","Security"); var rows=new JsonArray(row);
        var entry=new JsonObject { ["contract"]="sli.workstation-file-signature.v1",["record_id"]=12,["path"]=path,
            ["source_sha256"]=Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(xml))),
            ["measurement"]=new JsonObject { ["scope"]="file_at_measurement",["observed_at_utc"]=now,["status"]="signed",["reason"]=null,
                ["sha256_before"]=new string('a',64),["sha256_after"]=new string('a',64),["identity_before"]=new string('b',64),["identity_after"]=new string('b',64),["signer_sha256"]=new string('c',64),["kind"]="embedded" } };
        var entries=new JsonArray(entry); var helper=typeof(AgentWorkstationValidator).Assembly.GetType("Sli.Server.Agents.Ingress.AgentWorkstationEvidence")!;
        var method=helper.GetMethod("ValidateSignatures",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static)!;
        method.Invoke(null,[entries,rows,now]);
        entry["path"]=@"C:\wrong.exe"; Assert.Throws<System.Reflection.TargetInvocationException>(()=>method.Invoke(null,[entries,rows,now]));
        entry["path"]=path; entry["measurement"]!["observed_at_utc"]="2026-10-28T12:00:00";
        Assert.Throws<System.Reflection.TargetInvocationException>(()=>method.Invoke(null,[entries,rows,now]));
    }
    private static JsonArray Vectors([CallerFilePath] string path="")
    {
        for (var dir=new FileInfo(path).Directory; dir is not null; dir=dir.Parent)
        {
            var candidate=Path.Combine(dir.FullName,"agent-dotnet","tests","vectors","workstations-scenarios.json");
            if (File.Exists(candidate))
            {
                var bytes=File.ReadAllBytes(candidate);
                Assert.Equal("b3270f61ab52c44c60fa14fb7f219d1ebd7761a411758a165abcdca5ed0b15b2",Convert.ToHexStringLower(SHA256.HashData(bytes)));
                return JsonNode.Parse(bytes)!.AsArray();
            }
        }
        throw new InvalidOperationException("Source workstation vectors required");
    }
    [Fact]
    public void SourceRotationRateAndTamperScenariosAndWrongBinding()
    {
        foreach(var fixture in Vectors().OfType<JsonObject>())
        foreach(var entry in fixture["steps"]!.AsArray())
        {
            var step=entry!.AsObject(); var host=Guid.Parse(fixture["host_id"]!.GetValue<string>());
            var policy=WorkstationPolicy.Parse(fixture["config"]!.AsObject());
            var payload=JsonNode.Parse(step["payload_canonical"]!.GetValue<string>())!.AsObject();
            var e=new Envelope("00000000-0000-4000-8000-000000000001","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",host.ToString("D"),"sli.workstations","1.1.0",policy.Revision,
                "workstations",host.ToString("D"),1,Cursor.FromJson(step["cursor_before"]),Cursor.FromJson(step["cursor_after"]),
                CollectionPacket.Contract,Packets.Digest(payload),payload["records"]!.AsArray().Count,CanonicalJson.Length(payload),step["now"]!.GetValue<string>(),
                step["continuity_state"]!.GetValue<string>(),step["filtered_count"]!.GetValue<long>(),step["lost_count"]?.GetValue<long>());
            Assert.Equal(payload["records"]!.AsArray().Count,AgentWorkstationValidator.Validate(e,payload,policy,host).Count);
            Assert.Throws<ProtocolException>(()=>AgentWorkstationValidator.Validate(e with { Generation=Guid.Empty.ToString("D") },payload,policy,host));
        }
    }
}
