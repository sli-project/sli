using System.Runtime.CompilerServices;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using Xunit;

namespace Sli.Server.Tests.Agents;
public sealed class AgentAdDcValidatorTests
{
    private static JsonArray Vectors([CallerFilePath] string path="")
    {
        for(var dir=new FileInfo(path).Directory;dir is not null;dir=dir.Parent) {
            var file=Path.Combine(dir.FullName,"agent-dotnet","tests","vectors","ad-dc-scenarios.json");
            if(File.Exists(file)) return JsonNode.Parse(File.ReadAllBytes(file))!.AsArray();
        }
        throw new FileNotFoundException();
    }
    [Fact]
    public void SourceLiveVectorsAcceptedAndTamperedXmlRejected()
    {
        foreach(var scenario in Vectors().OfType<JsonObject>()) foreach(var step in scenario["steps"]!.AsArray().OfType<JsonObject>())
        {
            if(step["expected"] is not JsonObject expected) continue;
            var packet=JsonNode.Parse(expected["payload_canonical"]!.GetValue<string>())!.AsObject();
            var policy=AgentAdDcValidator.NormalizePolicy(scenario["config"]!.AsObject(),false);
            string host=scenario["host_id"]!.GetValue<string>();
            var env=new Envelope("00000000-0000-4000-8000-000000000001","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",host,"sli.windows.ad-dc","1.0.0","1","ad-dc",host,1,Cursor.FromJson(expected["cursor_before"]),Cursor.FromJson(expected["cursor_after"]),CollectionPacket.Contract,Packets.Digest(packet),packet["records"]!.AsArray().Count,CanonicalJson.Length(packet),step["now"]!.GetValue<string>(),expected["continuity_state"]!.GetValue<string>(),expected["filtered_count"]!.GetValue<long>(),expected["lost_count"]?.GetValue<long>());
            var rows=AgentAdDcValidator.Validate(env,packet,policy,policy["source_name"]!.GetValue<string>());
            Assert.Equal(packet["records"]!.AsArray().Count,rows.Count);
            var transportGap=env with { ContinuityState="gap" };
            Assert.Equal(rows.Count,AgentAdDcValidator.Validate(transportGap,packet,policy,policy["source_name"]!.GetValue<string>(),transportGap:true).Count);
            if(env.ContinuityState!="gap")
                Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(transportGap,packet,policy,policy["source_name"]!.GetValue<string>()));
            var forbiddenPolicy=policy.DeepClone().AsObject();
            forbiddenPolicy["channels"]![packet["header"]!["channel"]!.GetValue<string>()]=false;
            Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(env,packet,forbiddenPolicy,policy["source_name"]!.GetValue<string>()));
            var deniedExtension=policy.DeepClone().AsObject();
            deniedExtension["channels"]!["Microsoft-Windows-PowerShell/Operational"]=false;
            Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(env,packet,deniedExtension,policy["source_name"]!.GetValue<string>()));
            var forgedCursor=JsonNode.Parse(env.CursorAfter.Token)!.AsObject();
            forgedCursor["channels"]!["Microsoft-Windows-PowerShell/Operational"]=forgedCursor["channels"]!.AsObject().First().Value!.DeepClone();
            Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(env with { CursorAfter=new Cursor("bookmark",CanonicalJson.Serialize(forgedCursor)) },packet,policy,policy["source_name"]!.GetValue<string>()));
            var legacy=(JsonObject)packet.DeepClone(); legacy["context"]!["ad_dc"]!["channels"]!["Security"]="enabled";
            if(legacy["header"]!["channel"]!.GetValue<string>()=="Security") Assert.Equal(rows.Count,AgentAdDcValidator.Validate(env,legacy,null,policy["source_name"]!.GetValue<string>()).Count);
            if(rows.Count>0) {
                var numeric=(JsonObject)packet.DeepClone(); var eventId=numeric["records"]![0]!["payload"]!["event_id"]!.GetValue<int>();
                numeric["records"]![0]!["payload"]!["event_id"]=JsonNode.Parse(eventId.ToString()+".0");
                Assert.Equal(rows.Count,AgentAdDcValidator.Validate(env,numeric,policy,policy["source_name"]!.GetValue<string>()).Count);
                var bad=(JsonObject)packet.DeepClone(); bad["records"]![0]!["payload"]!["event_id"]=1; Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(env,bad,policy,policy["source_name"]!.GetValue<string>()));
            }
        }
    }
    [Fact]
    public void SourceHistoryDataAndCompletionAcceptedBoundedAndTamperedRejected()
    {
        var path=Path.Combine(Path.GetDirectoryName(SourcePath())!,"ad-dc-history-vectors.json");
        foreach(var fixture in JsonNode.Parse(File.ReadAllBytes(path))!.AsArray().OfType<JsonObject>())
        {
            var sample=fixture["sample"]!.AsObject(); var packet=sample["payload"]!.AsObject();
            var invalidConfig=(JsonObject)fixture["config"]!.DeepClone(); invalidConfig["initial_read_hours"]=null;
            Assert.Throws<ArgumentException>(()=>AgentAdDcValidator.NormalizePolicy(invalidConfig,true));
            var policy=AgentAdDcValidator.NormalizePolicy(fixture["config"]!.AsObject(),true);
            Assert.True(JsonNode.DeepEquals(policy,AgentAdDcValidator.NormalizePolicy(fixture["config"]!.AsObject(),false)));
            string host=sample["source_instance_id"]!.GetValue<string>();
            var env=new Envelope("00000000-0000-4000-8000-000000000001","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",host,"sli.windows.ad-dc-history","1.0.0","1","ad-dc",host,1,Cursor.FromJson(sample["cursor_before"]),Cursor.FromJson(sample["cursor_after"]),CollectionPacket.Contract,Packets.Digest(packet),packet["records"]!.AsArray().Count,CanonicalJson.Length(packet),packet["header"]!["observed_at_utc"]!.GetValue<string>(),sample["continuity_state"]!.GetValue<string>(),sample["filtered_count"]!.GetValue<long>(),sample["lost_count"]?.GetValue<long>());
            Assert.Equal(packet["records"]!.AsArray().Count,AgentAdDcValidator.Validate(env,packet,policy,"fixture-dc").Count);
            var bad=(JsonObject)policy.DeepClone(); bad["history_before_utc"]="2026-10-09T00:00:00Z";
            Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(env,packet,bad,"fixture-dc"));
            foreach(string field in new[]{"bookmark_recovered","channels","channel_generations"}) {
                var invalid=(JsonObject)packet.DeepClone(); invalid["context"]!["ad_dc"]![field]=null;
                Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(env,invalid,policy,"fixture-dc"));
            }
            var missing=(JsonObject)packet.DeepClone(); missing["context"]!["ad_dc"]!.AsObject().Remove("read_error");
            Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(env,missing,policy,"fixture-dc"));
            var wrong=(JsonObject)packet.DeepClone(); wrong["header"]!["source"]="another-dc";
            Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(env,wrong,policy,"fixture-dc"));
        }
    }
    private static string SourcePath([CallerFilePath] string path="")=>path;
    [Fact]
    public void PythonValidWideCursorAndUtcWeekAreAccepted()
    {
        var path=Path.Combine(Path.GetDirectoryName(SourcePath())!,"ad-dc-boundary.json");
        var fixture=JsonNode.Parse(File.ReadAllBytes(path))!.AsObject(); var sample=fixture["sample"]!.AsObject(); var packet=sample["payload"]!.AsObject();
        var policy=AgentAdDcValidator.NormalizePolicy(fixture["config"]!.AsObject(),false); string host=sample["source_instance_id"]!.GetValue<string>();
        var env=new Envelope("00000000-0000-4000-8000-000000000001","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",host,"sli.windows.ad-dc","1.0.0","1","ad-dc",host,1,Cursor.FromJson(sample["cursor_before"]),Cursor.FromJson(sample["cursor_after"]),CollectionPacket.Contract,Packets.Digest(packet),0,CanonicalJson.Length(packet),packet["header"]!["observed_at_utc"]!.GetValue<string>(),sample["continuity_state"]!.GetValue<string>(),sample["filtered_count"]!.GetValue<long>(),sample["lost_count"]?.GetValue<long>());
        Assert.Empty(AgentAdDcValidator.Validate(env,packet,policy,"fixture-dc"));
        var wrong=env with { CursorAfter = new Cursor("bookmark",env.CursorAfter.Token.Replace("2026-W01-1T00:00:00+00:00:00","2026-W54-1T00:00:00+00:00:00")) };
        Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(wrong,packet,policy,"fixture-dc"));
    }

    private sealed class FixedLog(params (long Id, string Xml)[] records) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new(records.Where(r => progress.RecordId is not { } after || r.Id > after).Take(limit).Select(r => new EventRow(r.Xml, "b" + r.Id)).ToList());
    }
    private static string EventXml(long id,string filler="") =>
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4624</EventID><EventRecordID>{id}</EventRecordID>"
        + $"<Channel>Security</Channel><Computer>dc1.example.test</Computer><TimeCreated SystemTime='2026-10-07T00:00:00Z'/></System><EventData><Data Name='A'>{filler}</Data></EventData></Event>";

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    public void NarrowedDcPolicyAcceptsTheNextSampleFromTheExtendedRotation(int reads)
    {
        const string host = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f";
        const string source = "fixture-dc";
        var now = new DateTimeOffset(2026, 10, 7, 12, 0, 0, TimeSpan.Zero);
        var catalog = EventCatalog.Load();
        var settings = new JsonObject { ["source_name"] = source, ["connect_address"] = "fixture-endpoint" };
        var extended = new AdDcModule(host, AdDcConfig.Parse(settings, catalog), new FixedLog(), catalog);
        CapturedPosition? position = null;
        for (var i = 0; i < reads; i++)
        {
            var sample = extended.Collect(position, now).Sample!;
            position = new CapturedPosition(sample.Generation, sample.CursorAfter);
        }

        settings["channels"] = new JsonObject { ["Security"] = true, ["System"] = true, ["Directory Service"] = true };
        settings["policy_revision"] = "2";
        var narrowed = new AdDcModule(host, AdDcConfig.Parse(settings, catalog), new FixedLog((1, EventXml(1))), catalog);
        var next = narrowed.Collect(position, now).Sample!;
        var packet = next.Payload;
        var envelope = new Envelope("00000000-0000-4000-8000-000000000001", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", host,
            next.ModuleId, next.ModuleVersion, next.PolicyRevision, next.Channel, next.Generation, reads + 1,
            next.CursorBefore, next.CursorAfter, CollectionPacket.Contract, Packets.Digest(packet), 1, CanonicalJson.Length(packet),
            packet["header"]!["observed_at_utc"]!.GetValue<string>(), next.ContinuityState, next.FilteredCount, next.LostCount);
        var policy = AgentAdDcValidator.NormalizePolicy(settings, false);

        Assert.Equal(position!.CursorAfter, next.CursorBefore);
        Assert.Equal("Security", packet["header"]!["channel"]!.GetValue<string>());
        Assert.Single(AgentAdDcValidator.Validate(envelope, packet, policy, source));
        Assert.Single(AgentAdDcValidator.Validate(envelope, packet, null, source));

        var overclaimed = packet.DeepClone().AsObject();
        overclaimed["context"]!["ad_dc"]!["channels"]!["DNS Server"] = true;
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(envelope, overclaimed, policy, source));
    }

    private static (Envelope Envelope,JsonObject Packet,JsonObject Policy) OversizedPacket(params (long Id,string Xml)[] records)
    {
        const string host="6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f";
        var settings=new JsonObject { ["source_name"]="fixture-dc",["connect_address"]="fixture-endpoint",["channels"]=new JsonObject { ["Security"]=true,["System"]=false,["Directory Service"]=false } };
        var catalog=EventCatalog.Load();
        var module=new AdDcModule(host,AdDcConfig.Parse(settings,catalog),new FixedLog(records),catalog);
        var sample=module.Collect(null,new DateTimeOffset(2026,10,7,12,0,0,TimeSpan.Zero)).Sample!;
        var packet=sample.Payload;
        var env=new Envelope("00000000-0000-4000-8000-000000000001","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",host,sample.ModuleId,sample.ModuleVersion,sample.PolicyRevision,"ad-dc",host,1,sample.CursorBefore,sample.CursorAfter,CollectionPacket.Contract,Packets.Digest(packet),packet["records"]!.AsArray().Count,CanonicalJson.Length(packet),packet["header"]!["observed_at_utc"]!.GetValue<string>(),sample.ContinuityState,sample.FilteredCount,sample.LostCount);
        return (env,packet,AgentAdDcValidator.NormalizePolicy(settings,false));
    }
    private static string Huge(long id)=>EventXml(id,new string('x',45*1024));

    [Fact]
    public void AnOversizedRecordMarkerIsAcceptedAsACoverageGapAndKeepsTheOrder()
    {
        var (env,packet,policy)=OversizedPacket((1,EventXml(1)),(2,Huge(2)),(3,EventXml(3)));
        Assert.Equal("gap",env.ContinuityState);
        Assert.Null(env.LostCount);
        Assert.Equal(2,AgentAdDcValidator.Validate(env,packet,policy,"fixture-dc").Count);
        var only=OversizedPacket((1,Huge(1)));
        Assert.Empty(AgentAdDcValidator.Validate(only.Envelope,only.Packet,only.Policy,"fixture-dc"));
    }

    [Fact]
    public void AMalformedOrUnbackedOversizedMarkerIsRejected()
    {
        var (env,packet,policy)=OversizedPacket((1,EventXml(1)),(2,Huge(2)),(3,EventXml(3)));
        void Rejects(Action<JsonObject> change,Func<Envelope,Envelope>? envelope=null)
        {
            var copy=(JsonObject)packet.DeepClone(); change(copy["context"]!["ad_dc"]!.AsObject());
            Assert.Throws<ProtocolException>(()=>AgentAdDcValidator.Validate(envelope?.Invoke(env) ?? env,copy,policy,"fixture-dc"));
        }
        static JsonObject Marker(JsonObject context)=>context["oversized_records"]![0]!.AsObject();
        Rejects(c=>Marker(c)["extra"]=1);
        Rejects(c=>Marker(c).Remove("time_created"));
        Rejects(c=>Marker(c)["size"]=100);
        Rejects(c=>Marker(c)["size"]="60000");
        Rejects(c=>Marker(c)["reason"]="other");
        Rejects(c=>Marker(c)["channel"]="System");
        Rejects(c=>Marker(c)["record_id"]=99);
        Rejects(c=>Marker(c)["record_id"]=0);
        Rejects(c=>Marker(c)["record_id"]=3);
        Rejects(c=>Marker(c)["record_id"]=1);
        Rejects(c=>Marker(c)["time_created"]="not a time");
        Rejects(c=>Marker(c)["event_id"]="4624");
        Rejects(c=>Marker(c)["event_id"]=long.MaxValue);
        Rejects(c=>c["oversized_records"]=new JsonArray());
        Rejects(c=>c["oversized_records"]="x");
        Rejects(c=>{ var item=Marker(c).DeepClone(); c["oversized_records"]!.AsArray().Add(item); });
        Rejects(c=>{ var many=new JsonArray(); for(int n=0;n<65;n++){ var m=Marker(c).DeepClone().AsObject(); m["record_id"]=2; many.Add(m);} c["oversized_records"]=many; });
        // The marker is a gap: a packet that claims to be complete or lossless is refused.
        Rejects(_=>{},e=>e with { ContinuityState="not_proven" });
        Rejects(_=>{},e=>e with { LostCount=0 });
        Rejects(_=>{},e=>e with { FilteredCount=0 });
        Rejects(c=>c.Remove("oversized_records"));
    }
}
