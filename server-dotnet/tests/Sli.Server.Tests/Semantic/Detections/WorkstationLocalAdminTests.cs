using System.Text.Json.Nodes;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Xunit;

namespace Sli.Server.Tests.Semantic.Detections;

public sealed class WorkstationLocalAdminTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
    private readonly JsonObject scope = new()
    {
        ["plugin_id"] = "sli.workstations", ["installation_id"] = Guid.NewGuid().ToString(),
        ["source_generation"] = "station", ["source_instance_id"] = "station", ["collection_scope_id"] = ""
    };
    private readonly JsonObject facts = new()
    {
        ["kind"] = 4732, ["channel"] = "Security", ["provider"] = "Microsoft-Windows-Security-Auditing",
        ["member"] = "S-1-5-21-100000001-200000002-300000003-1001", ["target"] = "S-1-5-32-544",
        ["station"] = "ws.example.test", ["agent"] = Guid.NewGuid().ToString(), ["id"] = "1",
        ["at"] = At.ToString("O"), ["activation"] = At.ToString("O"), ["hash"] = new string('a', 64)
    };

    private JsonObject? Match() => WorkstationLocalAdmin.Match(scope, facts, At);

    [Fact]
    public void Replay_and_grouping_do_not_depend_on_actor_or_display_names()
    {
        var first = Assert.IsType<JsonObject>(Match());
        Assert.True(JsonNode.DeepEquals(first, Match()));
        Assert.Null(first["workstation_context"]!["actor"]);
        Assert.Equal("high", first.Text("effective_severity"));
        Assert.Equal("1", first["evidence_refs"]![0].Text("native_id"));
        facts["id"] = "2";
        facts["actor_name"] = "operator";
        facts["member_name"] = "member";
        Assert.NotEqual(first.Text("episode_key"), Match().Text("episode_key"));
        Assert.Equal(first.Text("entity_key"), Match().Text("entity_key"));
        facts["member"] = "S-1-5-21-100000001-200000002-300000003-1002";
        Assert.NotEqual(first.Text("entity_key"), Match().Text("entity_key"));
        facts["member"] = first["workstation_context"]!.Text("member");
        scope["source_instance_id"] = "second";
        scope["source_generation"] = "second";
        facts["agent"] = Guid.NewGuid().ToString();
        Assert.NotEqual(first.Text("entity_key"), Match().Text("entity_key"));
    }

    [Fact]
    public void Activation_is_inclusive_and_mandatory()
    {
        facts["at"] = At.AddTicks(-1).ToString("O");
        Assert.Null(Match());
        facts["at"] = At.AddTicks(1).ToString("O");
        Assert.NotNull(Match());
        facts.Remove("activation");
        Assert.Null(Match());
    }

    [Theory]
    [InlineData("target", "S-1-5-32-545")]
    [InlineData("target", null)]
    [InlineData("member", null)]
    [InlineData("member", "not-a-sid")]
    [InlineData("member", "S-1-5-4294967296")]
    [InlineData("channel", "System")]
    [InlineData("provider", "Other")]
    [InlineData("id", "01")]
    public void Names_and_alternate_sids_cannot_replace_verified_fields(string key, string? value)
    {
        facts[key] = value;
        facts["TargetUserSid"] = "S-1-5-32-544";
        facts["member_name"] = "member";
        Assert.Null(Match());
    }

    [Fact]
    public void Only_workstation_additions_match()
    {
        facts["kind"] = 4733;
        Assert.Null(Match());
        facts["kind"] = 4732;
        scope["plugin_id"] = "sli.windows.ad-dc";
        Assert.Null(Match());
    }
}
