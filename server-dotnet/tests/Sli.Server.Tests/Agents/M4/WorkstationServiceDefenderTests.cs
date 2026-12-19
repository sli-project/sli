using System.Runtime.CompilerServices;
using System.Text.Json.Nodes;
using Sli.Server.Agents.Consumer;
using Sli.Agent.Core;
using Sli.Server.Storage.Direct;
using Sli.Server.Reporting.V2;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Agents.M4;
public sealed class WorkstationServiceDefenderTests
{
    [Fact]
    public void SourceMixedPacketsAndHashesMatch()
    {
        var file=Path.Combine(Path.GetDirectoryName(SourcePath())!,"workstation-service-defender.json");
        foreach(var f in JsonNode.Parse(File.ReadAllBytes(file))!.AsArray().OfType<JsonObject>()) {
            var actual=Workstation1102Projection.Build(f["packet"]!.AsObject(),f["rows"]!.AsArray(),f["agent_key"]!.GetValue<string>(),23,42);
            var expected=f["observations"]!.AsArray(); Assert.Equal(expected.Count,actual.Count);
            for(int i=0;i<actual.Count;i++) { Assert.Equal(expected[i]!["id"]!.GetValue<string>(),actual[i].Id);Assert.Equal(expected[i]!["hash"]!.GetValue<string>(),actual[i].Hash);Assert.True(JsonNode.DeepEquals(expected[i]!["document"],actual[i].Document)); }
        }
    }
    [Fact]
    public void ProtectionJournalAndImportance()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var log in WorkstationAppControl.JournalLogs.Append(
            new WorkstationAppControl.Log("defender", WorkstationDefender.Channel, WorkstationDefender.Provider, WorkstationPolicy.DefenderIds)))
        foreach (int id in log.Ids)
        foreach (bool failed in id == 1117 ? new[] { true, false } : new[] { false })
        {
            var projection = new Direct4624Projection("test", id, null, [], new Dictionary<string, string>
            {
                ["FilePath"] = "sample.exe", ["Threat Name"] = "Example", ["Detection User"] = "alice",
                ["Old Value"] = "before", ["New Value"] = "after",
                ["Error Code"] = failed ? "0x80070005" : "0x00000000"
            }) { Channel = log.Channel, Provider = log.Provider };
            var native = new JsonObject { ["computer_name"] = "ws.example.test", ["time_created"] = "2026-12-15T01:00:00Z" };
            var row = Assert.IsType<ShortEventRow>(ShortEventRow.Create(1, 1, native, projection, 1, workstation: true));
            if (id is 5004 or 5007)
            {
                Assert.Equal("before", row.Fields["OldValue"]);
                Assert.Equal("after", row.Fields["NewValue"]);
            }
            else
            {
                Assert.Equal("sample.exe", row.Fields["SourceFile"]);
                Assert.Equal("Example", row.Fields["ThreatName"]);
            }
            Assert.Equal("alice", row.Actor);
            string key = $"events.semantic.{log.Channel}:{log.Provider}:{id}.title";
            var english = ReportResult.Message(key, true)["text"]!.ToString();
            var russian = ReportResult.Message(key, false)["text"]!.ToString();
            Assert.NotEqual(key, english);
            Assert.NotEqual(key, russian);
            Assert.NotEqual(english, russian);
            Assert.Null(ShortEventRow.Create(1, 1, native, projection with { Provider = "other" }, 1, workstation: true));
            var observation = new StationObservation(1, null, id, log.Channel, log.Provider, now, now, 1)
                { ActionFailed = row.Fields.GetValueOrDefault("ActionFailed") == "true" };
            var activity = WorkstationActivity.Rank([observation], now.AddMinutes(-1), now.AddMinutes(1), "ws");
            string? expected = failed || id is 1118 or 1119 or 5001 or 5010 or 5012 or 5013 ? "high"
                : id is 8004 or 8007 or 8022 or 8025 or 3077 ? "medium" : null;
            Assert.Equal(expected, activity.Importance(1, null));
        }
    }

    private static string SourcePath([CallerFilePath] string path="")=>path;
}
