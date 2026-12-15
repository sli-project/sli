using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Semantic;
using Sli.Server.Storage.Direct;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class SigmaControlSetTests
{
    private const string Host = "ws.example.test";
    private const string Provider = "Microsoft-Windows-Security-Auditing";
    private const string Timestamp = "2026-01-02T03:04:05Z";

    private static string SecurityXml(int id, int version, string data) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><Provider Name="{Provider}"/><EventID>{id}</EventID><Version>{version}</Version>
            <TimeCreated SystemTime="{Timestamp}"/><EventRecordID>1</EventRecordID>
            <Channel>Security</Channel><Computer>{Host}</Computer></System>
          <EventData>{data}</EventData>
        </Event>
        """;

    private static SigmaEvent Process(string image, string command, bool inline)
    {
        var xml = SecurityXml(4688, 2, $"""
            <Data Name="NewProcessName">{image}</Data>
            <Data Name="CommandLine">{(inline ? command : "")}</Data>
            """);
        var representation = new JsonObject { ["xml"] = xml, ["machine_name"] = Host };
        var row = new JsonObject
        {
            ["scope"] = new JsonObject { ["plugin_id"] = WorkstationsModule.ModuleId },
            ["kind"] = 4688L, ["channel"] = "Security", ["provider"] = Provider,
            ["occurred_at"] = Timestamp, ["record_id"] = 1L,
            ["representation"] = representation.ToJsonString(),
            ["representation_sha256"] = DirectEventIdentityStore.RepresentationDigest(representation),
            ["command_value"] = inline ? JsonValue.Create(true) : JsonValue.Create(command)
        };
        return Assert.IsType<SigmaEvent>(SemanticProduction.ReadWorkstationSigmaEvent(row));
    }

    [Theory]
    [InlineData("proc_creation_win_susp_lsass_dmp_cli_keywords.yml", "ffa6861c-4461-4f59-8a41-578c39f3f23e",
        @"C:\Tools\fixture.exe", "fixture.exe lsass.dmp", "fixture.exe application.dmp")]
    [InlineData("proc_creation_win_schtasks_system.yml", "89ca78fd-b37c-4310-b3d3-81a023f83936",
        @"C:\Windows\System32\schtasks.exe", "schtasks.exe /create /ru SYSTEM /tn Fixture",
        "schtasks.exe /create /ru Operator /tn Fixture")]
    public void Workstation_starter_matches_only_positive_4688(string file, string id, string image,
        string positive, string benign)
    {
        var directory = Path.GetDirectoryName(MigrationDirectory.Read().First().Path)!;
        var rule = SigmaRule.Compile(File.ReadAllText(Path.Combine(directory, "../sigma/starter", file)));
        Assert.Equal(id, rule.Id);
        Assert.True(SemanticProduction.IsSigmaProcessRule(rule.Id));
        Assert.Equal("process_creation", rule.LogSource);
        Assert.Equal("high", (string?)rule.Document["level"]);
        foreach (var inline in new[] { true, false })
        {
            var hit = Process(image, positive, inline);
            var miss = Process(image, benign, inline);
            Assert.Equal("matched", rule.Match(hit.Fields, hit.Unavailable));
            Assert.Equal("not_matched", rule.Match(miss.Fields, miss.Unavailable));
        }
    }

    // No starter uses cidr. Exercise the supported Security history sources.
    [Theory]
    [InlineData(4624, 2)]
    [InlineData(4625, 0)]
    [InlineData(4768, 0)]
    [InlineData(4769, 2)]
    public void Cidr_uses_native_security_addresses(int id, int version)
    {
        var rule = SigmaRule.Compile($"""
            title: Security address control
            id: 00000000-0000-0000-0000-000000000001
            author: Fixture Team
            level: medium
            logsource:
              product: windows
              service: security
            detection:
              selection:
                EventID: {id}
                IpAddress|cidr: ['192.0.2.0/25', '2001:db8::/33']
              condition: selection
            """);
        void Check(string address, string expected)
        {
            var observed = SigmaEvent.Map(SecurityXml(id, version, $"""<Data Name="IpAddress">{address}</Data>"""));
            Assert.Equal(expected, rule.Match(observed.Fields, observed.Unavailable));
        }
        Check("192.0.2.127", "matched");
        Check("192.0.2.128", "not_matched");
        Check("2001:db8:7fff::1", "matched");
        Check("2001:db8:8000::1", "not_matched");
        Check("::ffff:192.0.2.7", "not_matched");
        Check("", "not_evaluable");
        Check("invalid", "not_evaluable");
    }
}
