using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class WorkstationSigmaTests
{
    private const string Agent = "10000000-0000-0000-0000-000000000000";
    private const string Source = "20000000-0000-0000-0000-000000000000";
    private static readonly DateTimeOffset Now = new(2026, 3, 12, 11, 22, 33, TimeSpan.Zero);
    private static readonly WorkstationPolicy Profile = WorkstationPolicy.Parse(new JsonObject
        { ["allow_event_ids"] = new JsonArray(4688), ["batch_size"] = 128 });
    private static JsonObject Grant() => new()
    {
        ["challenge"] = "30000000-0000-0000-0000-000000000000", ["agent_id"] = Agent, ["source_id"] = Source,
        ["revision"] = 3, ["from_utc"] = Iso8601.Format(Now.AddHours(-1)), ["until_utc"] = Iso8601.Format(Now.AddHours(1)),
    };
    private sealed class SourceRows(EventRow[] rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new(rows);
    }
    private static EventRow Item(int id, string? value, int version = 2, int ageHours = 0) => new($"""
        <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
        <EventID>4688</EventID><Version>{version}</Version><EventRecordID>{id}</EventRecordID>
        <TimeCreated SystemTime="{Now.AddHours(-ageHours).UtcDateTime:O}"/><Channel>Security</Channel><Computer>fixture.test</Computer></System>
        <EventData><Data Name="NewProcessName">fixture.exe</Data>{(value is null ? "" : $"<Data Name=\"CommandLine\">{value}</Data>")}</EventData></Event>
        """, "bookmark-" + id);
    private static Sample Capture(EventRow[] rows, bool consent = true, bool legacy = false)
        => new WorkstationsModule(Source, Profile, new SourceRows(rows), includeProcessCommandLine: legacy,
            sigma: WorkstationSigma.Read(consent ? Grant() : null, Agent, Source, 3, Profile, Now)).Collect(null, Now).Sample!;
    private static JsonObject Collect(EventRow[] rows, bool consent = true, bool legacy = false)
        => Capture(rows, consent, legacy).Payload;

    [Fact]
    public void Grant_requires_current_registration_profile_source_and_clock()
    {
        Assert.NotNull(WorkstationSigma.Read(Grant(), Agent, Source, 3, Profile, Now));
        Assert.Null(WorkstationSigma.Read(null, Agent, Source, 3, Profile, Now));
        Assert.Null(WorkstationSigma.Read(Grant(), Source, Source, 3, Profile, Now));
        Assert.Null(WorkstationSigma.Read(Grant(), Agent, Agent, 3, Profile, Now));
        Assert.Null(WorkstationSigma.Read(Grant(), Agent, Source, 4, Profile, Now));
        Assert.Null(WorkstationSigma.Read(Grant(), Agent, Source, 3, Profile, Now.AddHours(1)));
        Assert.Null(WorkstationSigma.Read(Grant(), Agent, Source, 3, Profile, Now.AddHours(-2)));
        var denied = WorkstationPolicy.Parse(new JsonObject { ["deny_event_ids"] = new JsonArray(4688) });
        Assert.Null(WorkstationSigma.Read(Grant(), Agent, Source, 3, denied, Now));
        var wrong = Grant();
        wrong["until_utc"] = Iso8601.Format(Now.AddDays(1));
        Assert.Null(WorkstationSigma.Read(wrong, Agent, Source, 3, Profile, Now));
    }

    [Fact]
    public void Native_field_is_signed_once_and_is_absent_from_journal_and_later_captures()
    {
        EventRow[] rows = [Item(1, "sample-text"), Item(2, null), Item(3, "-"), Item(4, " "), Item(5, "v0", 0),
            Item(6, new string('я', 513)), Item(7, "past", ageHours: 2), Item(8, "valid", 1)];
        var enabled = Collect(rows);
        var off = Collect(rows, consent: false);
        Assert.Equal(rows.Length, enabled["records"]!.AsArray().Count);
        Assert.True(JsonNode.DeepEquals(enabled["records"], off["records"]));
        Assert.DoesNotContain("sample-text", off.ToJsonString());
        var context = enabled["context"]!["workstations"]![WorkstationSigma.Key]!;
        Assert.Equal(1, context["too_long"]!.GetValue<int>());
        Assert.True(JsonNode.DeepEquals(new JsonObject { ["1"] = "sample-text", ["8"] = "valid" }, context["commands"]));
        var legacy = Collect(rows, legacy: true);
        Assert.True(legacy["context"]!["workstations"]![WorkstationSigma.Key]!["commands"]!["1"]!.GetValue<bool>());
        Assert.Null(legacy["context"]!["workstations"]![WorkstationSigma.Key]!["commands"]!["6"]);
    }

    [Fact]
    public void Supplemental_budget_cannot_displace_journal_records_or_exceed_packet_limit()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        foreach (string value in new[] { "ok", new string('z', 1024), new string('я', 512) })
        {
            var rows = Enumerable.Range(1, 128).Select(i => Item(i, value)).ToArray();
            var packet = Packets.Make(new EcdsaPacketSigner(key), Agent, 1, Capture(rows), Now);
            Assert.InRange(packet.ToCanonical().Length, 1, Packets.MaxPacketBytes);
            var enabled = packet.Payload;
            Assert.True(JsonNode.DeepEquals(enabled["records"], Collect(rows, consent: false)["records"]));
            var extra = enabled["context"]!["workstations"]![WorkstationSigma.Key]!;
            Assert.InRange(extra["commands"]!.AsObject().Count, 1, WorkstationSigma.MaxEntries);
            Assert.All(extra["commands"]!.AsObject(), pair => Assert.Equal(value, pair.Value!.GetValue<string>()));
            Assert.InRange(CanonicalJson.Length(extra), 1, WorkstationSigma.MaxBytes);
            Assert.InRange(CanonicalJson.Length(enabled), 1, 44 * 1024);
        }
    }
}
